"""Human judged review of the source for JUDGED product-validation checks (owner decision 2026-12-15 09:03 UTC, card
"Human review of the source"; FR-VR-17, P10 section 3.3; HUMAN_REVIEW before phase 4, owner direction 2026-12-12).

Every specification prohibition is a critical item of a mandatory JUDGED code review of the source. A qualified judge is
a phase 4 capability (calibrated_judge), so in phase 1 a HUMAN decides it:

* :class:`HumanJudgedReview` is the ``judge`` port of :class:`asmh.verify.product_validation.ProductValidationService`
  (composed through ``ProductValidation(judge=...)``). For one JUDGED check on one frozen source snapshot it looks up the
  human verdict bound to exactly that snapshot (its digest covers commit, tree and every file) and that checklist (the
  digest of the check's oracle). With a decided human verdict it returns the per-item verdicts as a qualified result, and
  :func:`asmh.verify.oracles.judged_verdict` decides (critical FAIL -> FAIL, critical not PASS -> UNVERIFIABLE). Without
  one it asks B's ApprovalService for ONE REVIEW (role reviewer, subject ``judged_review``/<record id>, binds = the
  snapshot and checklist digests) and the check stays UNVERIFIABLE, so the session never PASSes on it.
* :meth:`HumanJudgedReview.decide` is the human's act (API/CLI): a human with the reviewer or QA role (trusted role
  records, never the request) gives a verdict for every checklist item. The verdicts are recorded first, then the REVIEW
  approval is GRANTED (every critical item PASS) or DENIED, through B with the same human, so B's own approver checks
  apply. The evaluation operator, services and agent roles are refused. A verdict counts only when the approval is
  decided by the same human who recorded it and still binds the same digests.
* Nothing here is ever produced on a person's behalf: no stand-in, no synthetic decision, no default PASS.
* Checkpoint 22 cold review C1-10: a record DECIDED whose approval can no longer carry that decision (it expired, went
  STALE or was revoked before the decision was finished, or it was decided otherwise than by the person who recorded
  the verdicts) is superseded (:meth:`HumanJudgedReview.reopen_undecidable`): a new version of the record, status OPEN,
  the earlier verdict kept under ``superseded`` with the approval and its state. A fresh request is then answered by a
  fresh decision of a person; the earlier decision is never applied to it (never re-granted).
* DEC28-C1 (FR-06-3): a page that shows a record more than once is a question of the family :data:`UNIQUENESS`. This port alone
  stands beside the approved requirements, so it says which approved mandatory criteria are about uniqueness
  (:func:`about_uniqueness`); with one, a person decides as above, and the session never PASSes before that.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import Conflict, PolicyDenied, ReadView, ValidationError, new_id, quotas, record_digest, thaw
from asmh.policy.api import binds_digest
from asmh.verify.jobs import CONTROLLER
from asmh.verify.journeys import SHOWS_TWICE, UNIQUENESS

RECORD = "judged_review"
SUBJECT = "judged_review"
REVIEW_KIND = "REVIEW"
REVIEW_ROLE = "reviewer"
DECIDER_ROLES = frozenset({"reviewer", "qa"})
VERDICTS = ("PASS", "FAIL", "UNVERIFIABLE")
OPERATOR_ID = "asmh-eval-operator"
EXPIRES_S = 7 * 86400
# wide on purpose: a word too many costs a person one answer about a page that does show a record twice, a word too few lets a doubling pass
UNIQUENESS_WORDS = re.compile(r"""\b(?:once|twice|thrice|uniq\w*|duplic\w*|dedup\w*|de-dup\w*|distinct\w*|doubl\w*|repeat\w*|repetit\w*|redundan\w*|cop(?:y|ies)|
    same|identical|again|one|single|only|exactly|each|every|per|separate\w*|two|2|multiple|several|count\w*|number|total|times|already|exists?|existing|
    collid\w*|collision\w*|conflict\w*|1)\b""", re.I | re.X)


def about_uniqueness(text: Mapping) -> bool:
    """Could this approved criterion ask that a record is there or shown only once? By its words and its requirement's; a text with letters
    that are not English ones cannot be read that way, so it could."""
    req = text.get("requirement") if isinstance(text.get("requirement"), Mapping) else {}
    said = " ".join(str(v) for v in (*(text.get(k) for k in ("given", "when", "then")), req.get("statement"), req.get("target")) if v)
    return bool(UNIQUENESS_WORDS.search(said)) or any(c.isalpha() and not c.isascii() for c in said)


def uniqueness_question(check: Mapping, mandatory: Iterable[str], texts: Mapping[str, Mapping]) -> dict:
    """{criteria: the approved mandatory criteria about uniqueness, check: what a person is asked}; ``criteria`` empty: no such criterion, and
    nobody is asked. The question names the page and the criteria as approved, never the records: their ids are new in every run. The control plane
    asks with its records, and the verification service with those it authenticated itself (DEC28-19): the same texts give the same question."""
    # a mandatory criterion whose text is not on record cannot be read either
    found = sorted(c for c in mandatory if c not in texts or about_uniqueness(texts[c]))
    if not found:
        return {"criteria": []}
    said = {c: " ".join(f"{k} {texts[c][k]}" for k in ("given", "when", "then") if (texts.get(c) or {}).get(k)) or "(text not on record)" for c in found}
    page = str((check["oracle"].get("checklist") or [{}])[0].get("item"))
    return {"criteria": found, "check": {"id": check.get("id"), "criteria": found, "oracle": {"type": "JUDGED", "family": UNIQUENESS, "checklist": [
        {"item": f"{page}{SHOWS_TWICE}Is {c} kept? {said[c]}", "critical": True} for c in found]}}}


def checklist_digest(oracle: Mapping) -> str:
    return record_digest({"family": oracle.get("family"), "checklist": thaw(oracle.get("checklist") or [])})


def review_binds(snapshot_digest: str, checklist: str) -> dict:
    return {"artifact_digests": sorted([snapshot_digest, checklist])}


def review_id(project_id: str, check_id: str, snapshot_digest: str, checklist: str) -> str:
    h = hashlib.sha256(f"judged-review\0{project_id}\0{check_id}\0{snapshot_digest}\0{checklist}".encode()).digest()
    return new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def judged_review_binds(view: Any, record_id: str) -> dict | None:
    """Binds provider for approval subject type ``judged_review`` (A composes it in ControlPlane.subject_binds): the
    digests the record was opened for; None for an unknown record (B fails closed)."""
    p = view.projection(f"record:{RECORD}", record_id)
    if p is None:
        return None
    d = thaw(p.data)
    return review_binds(d["snapshot_digest"], d["checklist_digest"])


@dataclass
class HumanJudgedReview:
    engine: Any
    approvals: Any                                       # B's ApprovalService
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    project_id: str | None = None
    snapshot: Any = None                                 # FrozenCandidate of the session

    def bind(self, project_id: str, snapshot: Any) -> "HumanJudgedReview":
        """The port for one session: ProductValidationService binds it to its project and frozen snapshot."""
        return HumanJudgedReview(self.engine, self.approvals, quotas.roles_for(self.human_roles, project_id), project_id, snapshot)

    # ------------------------------------------------------------------ the judge port
    def __call__(self, check: Mapping, observations: list) -> dict:
        if self.project_id is None or self.snapshot is None:
            return {"qualified": False, "reason": "the human judged review is not bound to a project and source snapshot"}
        if (check.get("oracle") or {}).get("family") == UNIQUENESS:
            return self._doubled(check)
        return self._asked(check)

    def _doubled(self, check: Mapping) -> dict:
        """:func:`uniqueness_question` of the approved records, with the person's ``answer`` where there is one to ask."""
        from asmh.verify.product_loop import criteria_texts, requirements_view
        with self.engine.store.read() as u:
            view = ReadView(u)
            mandatory, texts = requirements_view(view, self.project_id).mandatory_criteria, thaw(criteria_texts(view, self.project_id))
        asked = uniqueness_question(check, mandatory, texts)
        return {**asked, "answer": self._asked(asked["check"])} if asked["criteria"] else asked

    def _asked(self, check: Mapping) -> dict:
        oracle = check.get("oracle") or {}
        cl = checklist_digest(oracle)
        sd = self.snapshot.digest
        rid = review_id(self.project_id, str(check.get("id")), sd, cl)
        rec = self._record(rid)
        if rec is None:
            self.engine.put_record(RECORD, rid, {
                "check": str(check.get("id")), "family": oracle.get("family"), "checklist": thaw(oracle.get("checklist") or []),
                "checklist_digest": cl, "snapshot_digest": sd, "commit": self.snapshot.commit, "tree": self.snapshot.tree,
                "criteria": list(check.get("criteria") or []), "status": "OPEN"},
                project_id=self.project_id, actor=dict(CONTROLLER), idempotency_key=f"judged-review:{rid}", expected_version=0)
            rec = self._record(rid)
        res = self._decided(rid, rec)
        if res is not None:
            return res
        if self.reopen_undecidable(self.project_id, rid):   # C1-10: half-decided, its request lapsed: asked afresh
            rec = self._record(rid)
            res = self._decided(rid, rec)
            if res is not None:                              # decided meanwhile by another process
                return res
        apr = self._live_request(rid)
        if apr is None:
            apr = self.approvals.request(
                project_id=self.project_id, kind=REVIEW_KIND,
                scope={"action": f"approve.{REVIEW_KIND}", "target": f"{SUBJECT}/{rid}"},
                binds=review_binds(sd, cl), subject=(SUBJECT, rid), requested_by=dict(CONTROLLER),
                required_role=REVIEW_ROLE, expires_in_s=EXPIRES_S, idempotency_key=f"judged-review-request:{rid}")
        return {"qualified": False, "review": rid, "approval": apr,
                "reason": f"awaiting a human review of the source (approval {apr}, record {rid}); phase 1 has no "
                          "qualified judge"}

    def verdict_of(self, view: Any, project_id: str, check: Mapping, commit: str, tree: str) -> dict | None:
        """The decided human verdict about this check on exactly this commit and tree; None: nobody decided it. Reads only."""
        cl = checklist_digest(check["oracle"])
        for p in view.projections(f"record:{RECORD}"):
            if (p.data.get("project_id"), p.data.get("check"), p.data.get("commit"), p.data.get("tree"), p.data.get("checklist_digest")) == (
                    project_id, str(check["id"]), commit, tree, cl) and (got := self._decided(p.entity_id, p, project_id)) is not None:
                return got
        return None

    # ------------------------------------------------------------------ the human's decision
    @quotas.one_act
    def decide(self, project_id: str, record_id: str, principal: Mapping, items: Mapping[str, str], *,
               notes: str = "", signed: Mapping[str, Any] | None = None) -> dict:
        """`signed`: the person's signed decision and the packet it answers (asmh.evals.source_review). It is kept with the verdict, for the
        verification controller's service, which takes a PASS on the person's own signature only (DEC28-01)."""
        p = self._record(record_id, project_id)
        if p is None:
            raise ValidationError(f"no judged review {record_id} in project {project_id}")
        self._check_human(principal)
        d = thaw(p.data)
        names = [i["item"] for i in d["checklist"]]
        got = {str(k): str(v) for k, v in dict(items).items()}
        if set(got) != set(names) or any(v not in VERDICTS for v in got.values()):
            raise ValidationError(f"a verdict ({'/'.join(VERDICTS)}) for exactly every checklist item {names} is needed")
        who = {"kind": "human", "id": str(principal["id"])}
        if d.get("status") == "DECIDED" and self.reopen_undecidable(project_id, record_id):
            # C1-10: its approval can no longer carry the recorded decision: superseded, decided afresh below
            p = self._record(record_id, project_id)
            d = thaw(p.data)
        if d.get("status") == "DECIDED":
            # checkpoint 22 CP21-01 (equivalent defect): the verdict record commits before the approval decision; a
            # process lost between the two leaves the record DECIDED and its approval REQUESTED. Only the SAME person
            # with the SAME verdicts finishes it, on the request the record names; anything else is refused
            if d.get("decided_by") != who or dict(d.get("items") or {}) != got:
                raise PolicyDenied(f"judged review {record_id} is decided already by {d.get('decided_by')}: it is "
                                   "never decided again or otherwise")
            apr = str(d.get("approval") or "")
            if not apr or self.approvals.record(apr)["state"] != "REQUESTED":
                raise ValidationError(f"judged review {record_id} is decided already (approval {apr or None})")
        else:
            apr = self._live_request(record_id, project_id)
            if apr is None:
                raise ValidationError(f"no open REVIEW request for judged review {record_id}")
        rec = self.approvals.record(apr)
        if rec["binds_digest"] != binds_digest(review_binds(d["snapshot_digest"], d["checklist_digest"])):
            raise PolicyDenied("the review request does not bind this source snapshot and checklist")
        if d.get("status") != "DECIDED":
            n = len(d.get("superseded") or ())                # C1-10: one decision per round of the record
            self.engine.put_record(RECORD, record_id, {**d, "status": "DECIDED", "items": got, "decided_by": who,
                                                       "approval": apr, "notes": str(notes)[:2000],
                                                       **({"signed": thaw(dict(signed))} if signed else {})},
                                   project_id=project_id, actor=dict(CONTROLLER),
                                   idempotency_key=f"judged-review-decide:{record_id}" + (f":{n}" if n else ""),
                                   expected_version=p.version)
        crit = [i["item"] for i in d["checklist"] if i.get("critical")]
        if all(got[c] == "PASS" for c in crit):
            self.approvals.grant(apr, who, rec["binds_digest"])
        else:
            self.approvals.deny(apr, who, notes=str(self._record(record_id, project_id).data.get("notes") or ""))
        return {"review": record_id, "approval": apr, "items": got}

    def reopen_undecidable(self, project_id: str | None, record_id: str) -> bool:
        """Checkpoint 22 cold review C1-10: supersede a half-decided record. True when the record was DECIDED but its
        approval can no longer carry that decision (EXPIRED, STALE or REVOKED, missing, or decided otherwise than by
        the person who recorded the verdicts: a pre-correction approval without its reviewer among them) and the
        record is now OPEN again, the earlier verdict kept under ``superseded`` (approval, its state, verdicts, who,
        notes, why). Never while the approval is still REQUESTED (then only the same person with the same verdicts
        finishes it) or the decision is complete. Nothing is granted or denied here: B's approvals are untouched, so
        the earlier decision is never applied to a later request (the next request needs a person's fresh decision).
        Written through the record's own versioned write (optimistic concurrency; concurrent callers write it once)."""
        pid = project_id or self.project_id
        p = self._record(record_id, pid)
        if p is None or p.data.get("status") != "DECIDED" or self._decided(record_id, p, pid) is not None:
            return False
        d = thaw(p.data)
        apr = str(d.get("approval") or "")
        a = next((x for x in self._approvals(record_id, pid) if x.entity_id == apr), None) if apr else None
        if a is not None and a.state == "REQUESTED":
            return False
        state = a.state if a is not None else None
        who = (thaw(a.data.get("approver")) or {}) if a is not None else {}
        why = (f"its approval {apr} is {state} (it can no longer be decided)" if state in ("EXPIRED", "STALE",
                                                                                           "REVOKED")
               else f"its approval {apr} was decided {state} "
                    + ("without its reviewer" if not who.get("id") else "by another principal")
               if state in ("GRANTED", "DENIED") else f"its approval {apr or None} does not exist")
        entry = {"approval": apr or None, "approval_state": state, "items": d.get("items"),
                 "decided_by": d.get("decided_by"), "notes": d.get("notes", ""),
                 "reason": f"the verdict was recorded but never decided: {why}; superseded, asked again (C1-10)"}
        body = {k: v for k, v in d.items() if k not in ("status", "items", "decided_by", "approval", "notes", "signed",
                                                        "superseded", "project_id")}
        body.update(status="OPEN", superseded=[*(d.get("superseded") or ()), entry])
        try:
            self.engine.put_record(RECORD, record_id, body, project_id=pid, actor=dict(CONTROLLER),
                                   idempotency_key=f"judged-review-supersede:{record_id}:{p.version}",
                                   expected_version=p.version)
        except Conflict:                                   # superseded or decided by another process meanwhile
            pass
        return True

    # ------------------------------------------------------------------ reads
    def live_requests(self, project_id: str | None = None) -> list[str]:
        """The project's REVIEW approvals of judged reviews that are still REQUESTED (awaiting the human)."""
        pid = project_id or self.project_id
        with self.engine.store.read() as u:
            return sorted(a.entity_id for a in ReadView(u).projections("approval")
                          if a.data.get("project_id") == pid and a.data.get("kind") == REVIEW_KIND
                          and (a.data.get("subject") or {}).get("type") == SUBJECT and a.state == "REQUESTED")

    def _record(self, rid: str, project_id: str | None = None):
        with self.engine.store.read() as u:
            p = ReadView(u).projection(f"record:{RECORD}", rid)
        pid = project_id or self.project_id
        return p if p is not None and p.data.get("project_id") == pid else None

    def _approvals(self, rid: str, project_id: str | None = None) -> list:
        pid = project_id or self.project_id
        with self.engine.store.read() as u:
            return [a for a in ReadView(u).projections("approval") if a.data.get("project_id") == pid
                    and a.data.get("kind") == REVIEW_KIND and (a.data.get("subject") or {}) == {"type": SUBJECT, "id": rid}]

    def _live_request(self, rid: str, project_id: str | None = None) -> str | None:
        live = sorted((a.data.get("created_at", ""), a.entity_id) for a in self._approvals(rid, project_id)
                      if a.state == "REQUESTED")
        return live[-1][1] if live else None

    def _decided(self, rid: str, rec, project_id: str | None = None) -> dict | None:
        """The human's verdict when it is complete and authentic: record DECIDED by a human, its approval decided
        (GRANTED or DENIED) by that same human, binding the same digests."""
        d = thaw(rec.data)
        if d.get("status") != "DECIDED":
            return None
        who = d.get("decided_by") or {}
        a = next((x for x in self._approvals(rid, project_id) if x.entity_id == d.get("approval")), None)
        if a is None or a.state not in ("GRANTED", "DENIED"):
            return None
        ad = thaw(a.data)
        if (ad.get("approver") or {}).get("id") != who.get("id") or who.get("kind") != "human" \
                or who.get("id") == OPERATOR_ID \
                or ad.get("binds_digest") != binds_digest(review_binds(d["snapshot_digest"], d["checklist_digest"])):
            return None
        return {"qualified": True, "items": dict(d["items"]), "judge": {"kind": "human", "id": who["id"]},
                "review": rid, "approval": a.entity_id, **({"signed": d["signed"]} if d.get("signed") else {})}

    def _check_human(self, principal: Mapping) -> None:
        if not isinstance(principal, Mapping) or principal.get("kind") != "human" or not principal.get("id") \
                or principal.get("id") == OPERATOR_ID:
            raise PolicyDenied("a judged review of the source is decided only by a human (never the evaluation operator, "
                               "a service or an agent role)")
        if not DECIDER_ROLES & set(self.human_roles(str(principal["id"]))):
            raise PolicyDenied(f"a judged review needs a human with a {sorted(DECIDER_ROLES)} role (trusted role records)")


__all__ = ["HumanJudgedReview", "RECORD", "SUBJECT", "checklist_digest", "judged_review_binds", "review_binds",
           "review_id"]
