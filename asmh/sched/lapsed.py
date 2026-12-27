"""A question that lapsed without an answer is asked again while the work still waits for it (internal review SW3-01,
CORE2-01; K2 A03, LLD C04 approvals).

An approval request lives for a fixed time. When nobody decided it in that time it is EXPIRED for good (K2 A03), and
the owner can no longer grant it. REVIEW, TEST_REVIEW, judged reviews and persistent waits always had their own way to
ask again; the kinds below had none, so one late answer ended a project without anybody being asked. ``LapsedQuestions``
is the ONE sweep for them (maintenance job ``lapsed_questions``). It never decides anything and never extends an old
request: it creates a new REQUESTED approval with the same question (``ApprovalService.renew``), at most one per lapse.

What still waits, per subject (``QUESTIONS``):

* DISCOVERY of a project: while the project is in DISCOVERY (P02 needs the grant) or REQUIREMENTS (P03/P04 read it for
  the research depth), and, for a project that integrates, until its first merge: every build then starts from baseline
  0, which needs a CURRENT grant (CR-0010 item 3), so a grant that ran out before the first merge is asked again too;
* SPEC of a requirement: while the requirement is PROPOSED (Q02/Q03 wait for it). The requirement's
  ``pending_spec_approval`` names the new request, so a DENY of it still sends the draft back (Q03);
* ASK of a request part's resolution (CR-0021): while the elicitation reports in force still propose exactly that
  resolution (the coverage check counts only an unexpired grant);
* ESCALATION of a task that is FAILED_TERMINAL or SUSPENDED (T17, T11 and T22 wait for the owner), and of a side-effect
  intent in MISMATCH (I07 waits for the owner).

A grant that ran out while its subject still waits counts as lapsed too: every guard above reads only an unexpired one.

Not here: a policy or dependency ASK (FR-POL-05: expiry is the denial of the action that waited), a consultation's ASK
(``RequirementsService.ensure_consultation_asks`` and ``consult_before_replan`` keep it) and anything with its own
sweep (above).

What this trusts: the committed approval, its subject's CURRENT binds (B's providers: a question about content that
changed is never asked again here; its owner asks about the new content) and the subject's committed state. A DENIED or
REVOKED approval of the same content is a person's answer: nothing is asked. A question already open (or a grant still
in force) for the same content is enough: nothing is asked twice."""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Callable, Mapping

from asmh.core.api import Command, Conflict, PreconditionFailed, ReadView, record_digest, thaw
from asmh.sched.budget_raise import reopened_limits
from asmh.sched.project import CONTROL_PLANE

LAPSED = ("EXPIRED", "STALE")
REOPEN_LIMITS = "reopen_limits"        # one record per failed task: the limits its owner stated before granting its escalation
FINISHED = ("RETIRING", "RETIRED")
WAITING_STATES = {("SPEC", "requirement"): ("PROPOSED",), ("ESCALATION", "task"): ("FAILED_TERMINAL", "SUSPENDED"),
                  ("ESCALATION", "side_effect_intent"): ("MISMATCH",)}
ANSWERED_NO = frozenset({("DISCOVERY", "project"), ("ASK", "request_resolution")})      # V-RD-02
QUESTIONS = frozenset({*ANSWERED_NO, *WAITING_STATES})

log = logging.getLogger("asmh.sched.lapsed")


def _at(ts: Any) -> datetime:
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


class LapsedQuestions:
    """``guards``: B's ApprovalGuards (current_digest). ``baseline(project_id)`` -> the latest verified baseline or None;
    ``integrates(project_id)`` -> bool; ``resolutions(project_id)`` -> ids of the resolutions the reports in force
    propose."""

    def __init__(self, engine: Any, approvals: Any, guards: Any, *, clock: Callable[[], datetime],
                 baseline: Callable[[str], Mapping[str, Any] | None], integrates: Callable[[str], bool],
                 resolutions: Callable[[str], set[str]]):
        self.engine, self.approvals, self.guards, self.clock = engine, approvals, guards, clock
        self.baseline, self.integrates, self.resolutions = baseline, integrates, resolutions
        self.actor = {"id": CONTROL_PLANE, "kind": "service"}

    # ---------------------------------------------------------------------------------------- what still waits
    def _waits(self, view: Any, project: Any, kind: str, stype: str, sid: str) -> bool:
        if (kind, stype) == ("DISCOVERY", "project"):
            if project.state in ("DISCOVERY", "REQUIREMENTS"):
                return True
            if not self.integrates(project.entity_id):
                return False
            base = self.baseline(project.entity_id)
            return base is None or base.get("sequence") == 0
        if (kind, stype) == ("ASK", "request_resolution"):
            return sid in self.resolutions(project.entity_id)
        subject = view.projection(stype, sid)
        return subject is not None and subject.state in WAITING_STATES[(kind, stype)]

    def due(self, project_id: str) -> list[str]:
        """The lapsed requests to ask again: per question (kind, subject), the newest one, when the subject still waits,
        nothing is open, in force or answered for its current content, and that request asked about this content."""
        now, out = self.clock(), []
        with self.engine.store.read() as u:
            view = ReadView(u)
            project = view.projection("project", project_id)
            if project is None or project.state in FINISHED:
                return []
            asked: dict[tuple[str, str, str], list] = {}
            for a in view.projections("approval"):
                s = a.data.get("subject") or {}
                if a.data.get("project_id") == project_id and s.get("type") and s.get("id"):
                    asked.setdefault((str(a.data.get("kind")), str(s["type"]), str(s["id"])), []).append(a)
            for (kind, stype, sid), rows in sorted(asked.items()):
                ended = [a for a in rows if a.state in LAPSED
                         or a.state == "GRANTED" and _at(a.data["expires_at"]) <= now]
                if not ended or (kind, stype) not in QUESTIONS:
                    continue
                current = self.guards.current_digest(view, (stype, sid))
                same = [a for a in rows if a.data.get("binds_digest") == current]
                if current is None or any(a not in ended for a in same) or not self._waits(view, project, kind, stype, sid):
                    continue
                mine = [a for a in ended if a in same]
                if mine:
                    out.append(max(mine, key=lambda a: (str(a.data["created_at"]), a.entity_id)).entity_id)
        return out

    def needless(self, project_id: str) -> set[str]:
        """V-SEE-03: open ESCALATIONs whose task or intent does not wait any more (the agent's question was answered, a budget was
        raised, a person resumed or cancelled the task), or waits on a newer escalation that is open or granted. No transition reads an
        answer to such a request, so it is nobody's pending work and holds up nothing; left alone, it runs out (A03)."""
        out = set()
        with self.engine.store.read() as u:
            view = ReadView(u)
            rows = [a for a in view.projections("approval") if a.data.get("project_id") == project_id
                    and a.data.get("kind") == "ESCALATION" and a.state in ("REQUESTED", "GRANTED")
                    and ("ESCALATION", (a.data.get("subject") or {}).get("type")) in WAITING_STATES]
            for a in rows:
                s = (a.data["subject"]["type"], str(a.data["subject"]["id"]))
                p = view.projection(*s)
                if a.state != "REQUESTED" or p is None:
                    continue
                if p.state not in WAITING_STATES[("ESCALATION", s[0])]:
                    out.add(a.entity_id)
                    continue
                now = self.guards.current_digest(view, s)
                if a.data.get("binds_digest") != now and any(b.data.get("binds_digest") == now and b is not a and s == (
                        b.data["subject"]["type"], str(b.data["subject"]["id"])) for b in rows):
                    out.add(a.entity_id)
        return out

    def refused_stops(self, project_id: str) -> list[dict[str, Any]]:
        """The stopped tasks and intents whose current escalation the owner DENIED (SW3-02), and the DISCOVERY and
        request part questions the owner answered with a no while the project still waits for a yes (V-RD-02): a durable
        no. Nothing resumes, reopens or asks again by itself, so each is the owner's pending item, never a silent stop."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            out = self._refused_questions(view, project_id)
            for a in view.projections("approval"):
                s = a.data.get("subject") or {}
                if a.state != "DENIED" or a.data.get("kind") != "ESCALATION" or ("ESCALATION", s.get("type")) not in WAITING_STATES \
                        or a.data.get("project_id") != project_id:
                    continue
                p = view.projection(s["type"], s["id"])
                if p is None or not self._refuses(view, a, p, s):
                    continue
                out.append({"kind": "OWNER_DENIED_STOP", s["type"]: s["id"], "state": p.state, "escalation": a.entity_id,
                            "reason": p.data.get("suspension_reason") or p.data.get("last_failure_class"),
                            "action": "the owner resumes, reopens or cancels it, or changes the requirement"})
        return sorted(out, key=lambda x: x["escalation"])

    def _refuses(self, view: Any, a: Any, p: Any, s: Mapping[str, Any]) -> bool:
        """This DENIED escalation is the owner's no to the stop its subject has now."""
        return p.state in WAITING_STATES[("ESCALATION", s["type"])] and \
            self.guards.current_digest(view, (s["type"], s["id"])) == a.data.get("binds_digest")

    def refused_stop(self, view: Any, stype: str, sid: str) -> str | None:
        """The owner's no to going on with this stopped task or intent, or None: the same rule as `refused_stops`, for one subject."""
        p = view.projection(stype, sid)
        return next((a.entity_id for a in view.projections("approval") if a.state == "DENIED" and a.data.get("kind") == "ESCALATION"
                     and [(a.data.get("subject") or {}).get(k) for k in ("type", "id")] == [stype, sid] and p is not None
                     and self._refuses(view, a, p, a.data["subject"])), None)

    def _refused_questions(self, view: Any, project_id: str) -> list[dict[str, Any]]:
        """V-RD-02: DENIED answers about the CURRENT content (``ANSWERED_NO``) that nothing open or in force replaced and
        that something still waits for. Not SPEC: its no sends the draft back to the agent (Q03)."""
        project, now = view.projection("project", project_id), self.clock()
        if project is None or project.state in FINISHED:
            return []
        rows: dict[tuple[str, str, str], list] = {}
        for a in view.projections("approval"):
            s = a.data.get("subject") or {}
            if a.data.get("project_id") == project_id and (a.data.get("kind"), s.get("type")) in ANSWERED_NO:
                rows.setdefault((a.data["kind"], s["type"], str(s["id"])), []).append(a)
        out = []
        for (kind, stype, sid), asked in sorted(rows.items()):
            current = self.guards.current_digest(view, (stype, sid))
            same = [a for a in asked if current is not None and a.data.get("binds_digest") == current]
            live = any(a.state == "REQUESTED" or a.state == "GRANTED" and _at(a.data["expires_at"]) > now for a in same)
            no = max((a for a in same if a.state == "DENIED"), key=lambda a: (str(a.data["created_at"]), a.entity_id),
                     default=None)
            if no is None or live or not self._waits(view, project, kind, stype, sid):
                continue
            out.append({"kind": "OWNER_DENIED_QUESTION", "question": kind, stype: sid, "state": project.state,
                        "escalation": no.entity_id, "reason": str(no.data.get("decision_notes") or "") or None,
                        "action": "the owner changes the request or cancels the project; new content is asked about again"})
        return out

    def sweep(self, project_id: str) -> list[str]:
        """Ask every due question again; returns the new requests' ids. A question that cannot be asked now never keeps
        the others from being asked: they are asked first, then the first failure is raised (the job is retried, and
        reported when it keeps failing: SW2-06)."""
        out, failed = [], None
        for rid in self.due(project_id):
            try:
                out.append(self.approvals.renew(rid))
            except Exception as exc:  # noqa: BLE001 - raised below, once every other question was asked
                log.warning("project %s: approval %s could not be asked again: %s", project_id, rid, exc)
                failed = failed or exc
        self._name_spec_requests(project_id)
        if failed is not None:
            raise failed
        return out

    def keep_limits(self, project_id: str, task_id: str, limits: Mapping[str, Any], owner: Mapping[str, str]) -> str | None:
        """V-VB-03: the grant alone reopens the task within one maintenance round, so limits stated after it come too late. An
        owner states them before: K4 reopen of a FAILED_TERMINAL task whose escalation is still open keeps the checked limits for
        exactly this failure, and ``reopen_granted`` applies them with the grant. They grant nothing. A later statement replaces an
        earlier one; another failure, whose digest differs, never uses them. Returns the open escalation, or None (nothing kept)."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            t = view.projection("task", task_id)
            if t is None or t.state != "FAILED_TERMINAL" or t.data.get("project_id") != project_id:
                return None
            digest = self.guards.current_digest(view, ("task", task_id))
            ask = next((a.entity_id for a in view.projections("approval") if a.state == "REQUESTED" and a.data.get("kind") == "ESCALATION"
                        and thaw(a.data.get("subject")) == {"type": "task", "id": task_id} and a.data.get("binds_digest") == digest), None)
            if ask is None or digest is None:
                return None
            reopened_limits(view, t, limits)                         # refused now, not when the grant is given
            old = view.projection(f"record:{REOPEN_LIMITS}", task_id)
        rec = {"task": task_id, "failure": digest, "limits": {k: thaw(limits[k]) for k in ("max_attempts", "budget")}, "by": dict(owner),
               "at": self.clock().isoformat()}
        self.engine.put_record(REOPEN_LIMITS, task_id, rec, project_id=project_id, actor=dict(owner),
                               idempotency_key=f"reopen-limits:{record_digest(rec)}", expected_version=0 if old is None else old.version)
        return ask

    def reopen_granted(self, project_id: str) -> list[str]:
        """V-RD-01: the owner's GRANT of a FAILED_TERMINAL task's escalation reopens the task (K2 T17). T17 is a person's
        act, so it is recorded as the act of the person who granted, never of a service; T17's guard (approval_current)
        decides whether the grant answers THIS failure and is unexpired. Read from the committed approval, so a process
        lost between the grant and the reopening loses nothing, and one key per approval: a grant is used once. Returns
        the reopened task ids. Limits an owner stated for this failure before the grant (`keep_limits`) are applied with it."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            granted = [a for a in view.projections("approval") if a.state == "GRANTED" and a.data.get("kind") == "ESCALATION"
                       and a.data.get("project_id") == project_id and (a.data.get("subject") or {}).get("type") == "task"
                       and (a.data.get("approver") or {}).get("kind") == "human"]
            kept = {r.entity_id: thaw(r.data) for r in view.projections(f"record:{REOPEN_LIMITS}")}
            rows = [(t, a.entity_id, thaw(a.data["approver"]), a.data["binds_digest"]) for a in granted
                    if (t := view.projection("task", a.data["subject"]["id"])) is not None
                    and t.state == "FAILED_TERMINAL" and t.data.get("project_id") == project_id
                    and self.guards.current_digest(view, ("task", t.entity_id)) == a.data.get("binds_digest")]
        out = []
        for t, aid, who, digest in rows:
            stated = kept.get(t.entity_id) or {}
            limits = stated["limits"] if stated.get("failure") == digest else {}
            try:
                self.engine.transition(Command("task", t.entity_id, "T17", t.version, {"kind": "human", "id": who["id"]},
                                               f"approval-reopen:{aid}", project_id, payload=limits))
                out.append(t.entity_id)
            except (PreconditionFailed, Conflict):      # expired (asked again by ``sweep``), or the task moved on
                continue
        return out

    def _name_spec_requests(self, project_id: str) -> None:
        """A PROPOSED requirement names its open SPEC request (Q03 reads that one): set after a renewal, and again if a
        crash came between the two writes."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            open_ = {str(a.data["subject"]["id"]): a.entity_id for a in view.projections("approval")
                     if a.state == "REQUESTED" and a.data.get("renews") and a.data.get("kind") == "SPEC"
                     and a.data.get("project_id") == project_id}
            rows = [(r.entity_id, r.version, open_[r.entity_id]) for r in view.projections("requirement")
                    if r.entity_id in open_ and r.state == "PROPOSED"
                    and thaw(r.data).get("pending_spec_approval") != open_[r.entity_id]]
        for rid, version, apr in rows:
            try:
                self.engine.record_data("requirement", rid, {"pending_spec_approval": apr}, expected_version=version,
                                        project_id=project_id, actor=self.actor,
                                        note="SPEC approval asked again (the previous request lapsed undecided)")
            except Conflict:                # the requirement moved: the next sweep reads it again
                continue


__all__ = ["LapsedQuestions", "QUESTIONS"]
