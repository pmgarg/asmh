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

from datetime import datetime
from typing import Any, Callable, Mapping

from asmh.core.api import Command, Conflict, PreconditionFailed, ReadView, thaw
from asmh.sched.project import CONTROL_PLANE

LAPSED = ("EXPIRED", "STALE")
FINISHED = ("RETIRING", "RETIRED")
WAITING_STATES = {("SPEC", "requirement"): ("PROPOSED",), ("ESCALATION", "task"): ("FAILED_TERMINAL", "SUSPENDED"),
                  ("ESCALATION", "side_effect_intent"): ("MISMATCH",)}
QUESTIONS = frozenset({("DISCOVERY", "project"), ("ASK", "request_resolution"), *WAITING_STATES})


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

    def refused_stops(self, project_id: str) -> list[dict[str, Any]]:
        """The stopped tasks and intents whose current escalation the owner DENIED (SW3-02): a durable no. Nothing resumes,
        reopens or asks again by itself, so each is the owner's pending item, never a silent stop."""
        with self.engine.store.read() as u:
            view, out = ReadView(u), []
            for a in view.projections("approval"):
                s = a.data.get("subject") or {}
                where = WAITING_STATES.get(("ESCALATION", s.get("type")))
                if a.state != "DENIED" or a.data.get("kind") != "ESCALATION" or where is None \
                        or a.data.get("project_id") != project_id:
                    continue
                p = view.projection(s["type"], s["id"])
                if p is None or p.state not in where or self.guards.current_digest(view, (s["type"], s["id"])) != \
                        a.data.get("binds_digest"):
                    continue
                out.append({"kind": "OWNER_DENIED_STOP", s["type"]: s["id"], "state": p.state, "escalation": a.entity_id,
                            "reason": p.data.get("suspension_reason") or p.data.get("last_failure_class"),
                            "action": "the owner resumes, reopens or cancels it, or changes the requirement"})
        return sorted(out, key=lambda x: x["escalation"])

    def sweep(self, project_id: str) -> list[str]:
        """Ask every due question again; returns the new requests' ids."""
        out = [self.approvals.renew(rid) for rid in self.due(project_id)]
        self._name_spec_requests(project_id)
        return out

    def reopen_granted(self, project_id: str) -> list[str]:
        """V-RD-01: the owner's GRANT of a FAILED_TERMINAL task's escalation reopens the task (K2 T17). T17 is a person's
        act, so it is recorded as the act of the person who granted, never of a service; T17's guard (approval_current)
        decides whether the grant answers THIS failure and is unexpired. Read from the committed approval, so a process
        lost between the grant and the reopening loses nothing, and one key per approval: a grant is used once. Returns
        the reopened task ids."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            granted = [a for a in view.projections("approval") if a.state == "GRANTED" and a.data.get("kind") == "ESCALATION"
                       and a.data.get("project_id") == project_id and (a.data.get("subject") or {}).get("type") == "task"
                       and (a.data.get("approver") or {}).get("kind") == "human"]
            rows = [(t, a.entity_id, thaw(a.data["approver"])) for a in granted
                    if (t := view.projection("task", a.data["subject"]["id"])) is not None
                    and t.state == "FAILED_TERMINAL" and t.data.get("project_id") == project_id
                    and self.guards.current_digest(view, ("task", t.entity_id)) == a.data.get("binds_digest")]
        out = []
        for t, aid, who in rows:
            try:
                self.engine.transition(Command("task", t.entity_id, "T17", t.version, {"kind": "human", "id": who["id"]},
                                               f"approval-reopen:{aid}", project_id))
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
