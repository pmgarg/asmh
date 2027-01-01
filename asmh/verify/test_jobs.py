"""Protected-test authoring orders for the current design (SR-15, K2 P07 protected_suite_ready; LLD C13.3, C13.14; AUTH-4).

P07 needs a usable protected test for every tier-2 test obligation of the project's current design compilation. Nothing
else orders the authoring of those tests, so the verification controller does: :meth:`ProtectedTestJobs.order_missing`
is one idempotent worker step that compares the tier-2 obligations of the current design record with the project's
protected test store and orders ONE VERIFICATION_JOB (assurance type TEST_AUTHORING, role verifier, the test_author
profile: no workspace, product snapshot or candidate mounted) per obligation that has no usable test and no job yet. The
job's agent submits ``protected_test.submit`` through the proposal pipeline (D's committer); a test of a critical
requirement stays PROPOSED until a human TEST_REVIEW is granted (FR-VR-06), which the committer requests.

* Order key: (obligation id, design record digest, requirement versions of its criteria). A new design record or a new
  requirement version is a new key, so a test that went stale gets a new authoring job; the same key never orders twice.
* Reported, never ordered: obligations whose test awaits its TEST_REVIEW (human), obligations whose criteria name a
  requirement the project does not have (the design is wrong, not the suite), and keys whose job ended without a usable
  test (``JOB_ENDED_TEST_MISSING``: a person or a replanner decides; the controller does not loop).
* TEST_REVIEW (FR-VR-06, human): :func:`review_request_port` is the committer's ``request_test_review`` port. It asks B's
  ApprovalService for a TEST_REVIEW (subject ("protected_test", handle), binds = the test body digest + its requirement at
  the version in force, decided by a reviewer). :meth:`ProtectedTestJobs.bind_reviews` is the worker step that binds a
  GRANTED review into the store (``record_review`` re-checks the binding and that a human decided), re-requests one when
  a critical test has no live request bound to it as it is now (requirement changed, request expired), and reports a
  DENIED review without asking again.
* Bounded rework (CR-0016 revision 2, APPROVED 2026-12-15; review CP18-01): a DENIED TEST_REVIEW of a test as it is
  now (the binding unchanged) gets ONE rework TEST_AUTHORING job carrying the denial (reason ``{type REVIEW_DENIED, id,
  record: handle, digest: body digest, findings}``, findings = the deciding service's recorded checks when the CR-0012
  evaluation operator denied). At most :data:`MAX_REWORK` rework jobs per order key, counted from committed
  ``record:test_rework`` records (one per (key, attempt slot), created with expected_version 0, so restarts, duplicate
  steps and concurrent steps never exceed the bound); then the obligation is ESCALATED to the owner (an ESCALATION
  approval, no task). Nothing is granted, no reviewer or check changes: the new test needs its own TEST_REVIEW.
  Checkpoint 23 pass 3 (escalation class): with the plane's WaitBounds (``waits``) that escalation is a bounded ASK-ONLY
  wait (key :func:`rework_wait_key`, the project not held, as before): bound to the wait's escalation digest, asked again
  when it lapses undecided (EXPIRED, REVOKED, STALE), the owner's GRANT used once (the spent slot is RELEASED: one more
  bounded round of MAX_REWORK rework jobs for the order key; the wait DISPOSED), a DENY durable (never asked again,
  listed by ``WaitBounds.denied``; the owner re-opens it). Without WaitBounds the bare approval port asks again on a
  lapse with a NEW idempotency key (before, the reused key and the "any ESCALATION names this record" check swallowed
  every later ask), at most MAX_ESCALATION_ASKS times, then reports REWORK_ESCALATION_UNDECIDED.
* Every criterion of every obligation has a test of its own (E2E-04, DEC28B-01): one test exercises ONE criterion for ONE
  obligation, and evidence is signed only for the criterion a test is filed under. An obligation's first job may file its test
  under any of its criteria (one test per obligation, for cost); once the obligation has a usable test, ONE further job is ordered
  for each other criterion that no test of this obligation is filed under (``_uncovered``; its own order key, rework slots
  and disputes): another obligation's test of the same criterion shows nothing about this one. Until it is usable the obligation is not ready (:func:`suite_status`: P07 and a build
  task's verification wait for it).
* Fail closed: no current design record or no valid compilation -> nothing to order (P07 refuses anyway); no protected
  store composed -> ``NO_STORE`` and nothing ordered.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record, design_record_digest, manual_design_reviewed
import hashlib

from asmh.core.api import AsmhError, Conflict, NotFound, ReadView, Unavailable, named_in, new_id, record_digest, thaw
from asmh.policy.api import binds_digest
from asmh.verify.controller_bodies import write_questions
from asmh.verify.failure_route import DISPUTE_RECORD
from asmh.verify import launch as LAUNCH
from asmh.verify.jobs import CONTROLLER, order_verification_job
from asmh.verify.obligations import cli_only_criteria, cli_only_obligation
from asmh.verify.test_analysis import _QUESTION

REVIEW_SUBJECT = "protected_test"
REVIEW_EXPIRES_S = 7 * 86400
UNREVIEWED = "the current design record has no granted REVIEW yet: its protected tests wait for it"


def review_binds(item: Mapping) -> dict:
    """What a TEST_REVIEW of an awaiting test must bind (ProtectedTestStore.review_binding_problems checks the same):
    the body digest and, for a test with launch settings, their configuration digest (CR-0020) and, for a test with a
    disk expectation, its digest (CR-0022)."""
    extra = [item[k] for k in ("launch_configuration_digest", "disk_expectation_digest") if item.get(k)]
    return {"artifact_digests": [item["body_digest"], *extra], "requirement_versions": [dict(item["requirement"])]}


def _request_review(approvals: Any, project_id: str, item: Mapping, requested_by: Mapping, required_role: str,
                    attempt: int = 0) -> str:
    h, r = item["handle"], item["requirement"]
    return approvals.request(project_id=project_id, kind="TEST_REVIEW",
                             scope={"action": "approve.TEST_REVIEW", "target": f"{REVIEW_SUBJECT}/{h}"},
                             binds=review_binds(item), subject=(REVIEW_SUBJECT, h), requested_by=dict(requested_by),
                             required_role=required_role, expires_in_s=REVIEW_EXPIRES_S,
                             idempotency_key=f"test-review:{h}:{r['id']}@{r['version']}:{item['body_digest']}"
                                             + (f":{item['launch_configuration_digest']}"
                                                if item.get("launch_configuration_digest") else "")
                                             + (f":{item['disk_expectation_digest']}"
                                                if item.get("disk_expectation_digest") else "") + f":{attempt}")


def protected_test_binds(store_of: Callable[[str], Any]) -> Callable[[Any, str], dict | None]:
    """Binds provider for approval subject type ``protected_test`` (B's ApprovalGuards / make_effects, composed by A in
    ControlPlane.subject_binds): (view, handle) -> the binds a TEST_REVIEW of that test must carry NOW, read from the
    project's protected store (the project is the one whose TEST_REVIEW request names the handle). Unknown handle, no
    request, no store, or a non-critical test -> None (B's binds_digest_current fails closed)."""
    def binds(view: Any, handle: str) -> dict | None:
        pids = {p.data.get("project_id") for p in view.projections("approval")
                if (p.data.get("subject") or {}) == {"type": REVIEW_SUBJECT, "id": handle}}
        if len(pids) != 1:
            return None
        store = store_of(pids.pop())
        return None if store is None else store.review_binds_now(CONTROLLER, handle, purpose="TEST_REVIEW binds (FR-VR-06)")
    return binds


QUALIFICATION_SUBJECT = "protected_test_qualification"     # = B's asmh.policy.api.TEST_REVIEW_QUALIFICATION_SUBJECT


def qualification_test_binds(store_of: Callable[[str], Any]) -> Callable[[Any, str], dict | None]:
    """Binds provider for approval subject type ``protected_test_qualification`` (CR-0024 condition 8, B ws-b-policy
    4d14cbd): (view, handle) -> what a human qualification review of that test binds NOW: the TEST_REVIEW binds (body
    digest + requirement at the version in force, launch/disk digests) plus the candidate evidence ids recorded for its
    packet (store.record_qualification_evidence). None when no single project requests it, there is no store, the test
    is unknown or not critical, or no evidence is recorded (B fails closed). ``protected_test`` binds stay unchanged."""
    def binds(view: Any, handle: str) -> dict | None:
        pids = {p.data.get("project_id") for p in view.projections("approval")
                if (p.data.get("subject") or {}) == {"type": QUALIFICATION_SUBJECT, "id": handle}}
        if len(pids) != 1:
            return None
        store = store_of(pids.pop())
        if store is None:
            return None
        try:
            ids = store.qualification_evidence(handle)
        except NotFound:
            return None
        now = store.review_binds_now(CONTROLLER, handle, purpose="qualification review binds (CR-0024 C8)")
        if now is None or not ids:
            return None
        return dict(now, evidence_ids=list(ids))
    return binds


def _ordered_tiers(rec: Any) -> tuple[int, ...]:
    """The obligation tiers a protected test is ordered for. A design the phase 2 compiler wrote (C10) has a tier 1
    obligation per interface, and SR-10 / FR-VR-23 expect evidence for EVERY obligation of a task's criteria, so those
    get a test too; the planner's own phase 1 design keeps the phase 1 rule (tier 2 only)."""
    return (1, 2) if rec is not None and rec.data.get("compiled") else (2,)


def review_request_port(approvals: Any, store_of: Callable[[str], Any], *, requested_by: Mapping = CONTROLLER,
                     required_role: str = "reviewer") -> Callable[[str, str, Mapping, Mapping], str]:
    """``request_test_review`` for :func:`asmh.verify.proposals.proposal_committers`: (project_id, handle, test, task) ->
    approval id of a REQUESTED TEST_REVIEW bound to the admitted test as it is now."""
    def request(project_id: str, handle: str, test: Mapping, task: Mapping) -> str:
        store = store_of(project_id)
        if store is None:
            raise Unavailable(f"no protected test store for project {project_id} (fail closed)")
        # the admitted test as the store holds it now (never the caller's copy): body digest, requirement at the version
        # in force and, CR-0020 (run 39), a launched test's launch configuration, which review_binding_problems and
        # review_binds_now require with the body (else every requested review of a launched test is refused)
        f = store.review_facts(CONTROLLER, handle, purpose="TEST_REVIEW request (FR-VR-06)")
        if f["body_digest"] != test["body"]["content_digest"]:
            raise Conflict(f"protected test {handle}: the admitted body is not the submitted one")
        item = {"handle": handle, "body_digest": f["body_digest"], "requirement": dict(f["requirement"]),
                **({"launch": f["launch"], "launch_configuration_digest": f["launch_configuration_digest"]}
                   if f.get("launch_configuration_digest") else {}),
                **({"disk": f["disk"], "disk_expectation_digest": f["disk_expectation_digest"]}    # CR-0022
                   if f.get("disk_expectation_digest") else {})}
        return _request_review(approvals, project_id, item, requested_by, required_role)
    return request


def request_test_review(approvals: Any, state_store: Any, project_id: str, store: Any, handle: str) -> str:
    """The controller's TEST_REVIEW request of one admitted test as the store holds it now (S2.8.3 regression scenarios): asked
    afresh after an earlier request lapsed (the attempt counts the project's committed requests of this handle). An open or
    granted request of exactly this test is the answer: a stop between the request and the asker's own record asks nobody twice."""
    f = store.review_facts(CONTROLLER, handle, purpose="TEST_REVIEW request (FR-VR-06)")
    item = {"handle": handle, "body_digest": f["body_digest"], "requirement": dict(f["requirement"])}
    want = binds_digest(review_binds(item))
    with state_store.read() as u:
        asks = [p for p in ReadView(u).projections("approval") if p.data.get("project_id") == project_id
                and p.data.get("kind") == "TEST_REVIEW" and (p.data.get("subject") or {}) == {"type": REVIEW_SUBJECT, "id": handle}]
    same = sorted((p.state, str(p.data.get("created_at")), p.entity_id) for p in asks
                  if p.state in ("REQUESTED", "GRANTED") and p.data.get("binds_digest") == want)
    if same:
        return same[0][2]                    # a granted one first
    return _request_review(approvals, project_id, item, CONTROLLER, "reviewer",
                           attempt=sum(1 for p in asks if p.state not in LIVE_ASK))


ORDER_KEY = "test_order"
REWORK_RECORD = "test_rework"
MAX_REWORK = 2          # CR-0016 revision 2: rework jobs per order key before the obligation escalates to the owner
ACCEPTED = "ACCEPTED"   # rework slot: the owner said yes to the open questions of its test (CR-0024 amendment 1)
MAX_WORDS = 1000            # what a wait keeps of the words of its ask
MAX_ESCALATION_ASKS = 3     # TBC (owner-tunable): asks of one rework escalation through the bare approval port
LIVE_ASK = ("REQUESTED", "GRANTED", "DENIED")


def rework_wait_key(key: str) -> str:
    """WaitBounds key of the owner escalation of order key ``key`` whose rework bound is spent (checkpoint 23 pass 3)."""
    return f"test-rework:{key}"
OPERATOR_ID = "asmh-eval-operator"


def rework_id(project_id: str, key: str, slot: int) -> str:
    """Stable art_ id of the rework record of attempt slot `slot` of order key `key` (one per slot)."""
    h = hashlib.sha256(f"test-rework\0{project_id}\0{key}\0{slot}".encode()).digest()
    return new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def rework_task_id(record_id: str) -> str:
    h = hashlib.sha256(f"test-rework-task\0{record_id}".encode()).digest()
    return new_id("tsk", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def decision_checks(view: Any, approval_id: str) -> dict:
    """The failed checks the deciding service recorded for this denial: the CR-0012 evaluation operator's durable
    record:operator_decision (outcome DENY, decided_by asmh-eval-operator). A human denial records no reasons: empty."""
    rec = view.projection("record:operator_decision", approval_id)
    if rec is None:
        return {}
    d = thaw(rec.data)
    if d.get("outcome") != "DENY" or d.get("decided_by") != OPERATOR_ID:
        return {}
    return {k: v for k, v in (d.get("checks") or {}).items() if v}


def open_questions(view: Any, approval_id: str) -> list[str]:
    """CR-0024 amendment 1: what a person has to answer about the test of this denial, when NOTHING else speaks against it: the evaluation
    operator denied it only because the controller's checks left these questions open. Any failed check beside them: empty."""
    rec = view.projection("record:operator_decision", approval_id)
    return [str(q) for q in rec.data.get("questions") or ()] if rec is not None and decision_checks(view, approval_id) else []


def question_words(body: Mapping, criterion: Mapping | None, *, short: int | None = None) -> tuple[str, str]:
    """What the owner is asked about the test of a rework record: (the sentence of its criterion and what a yes and a no do, the question
    itself without the names the analysis gives its checks; it says what would make another answer unnecessary)."""
    c = criterion or {}
    said = " ".join(f"{k.upper()} {str(c[k]).strip().rstrip('.')}" for k in ("given", "when", "then") if str(c.get(k) or "").strip()) or "not approved any more"
    if short and len(said) > short:
        said = said[:short] + " ..."
    return (f"May this test stand although a question about it is open? Protected test {body.get('handle')} is about the criterion \"{said}\" "
            f"({body.get('criterion')}) and was written {body.get('attempt')} times. YES accepts exactly this test, once: the question stays in "
            f"the result of the trial, and later only the review of the test can be taken back. NO ends the work on it, and the criterion "
            f"stays without a test. ", " ".join(str(q).split(f"{_QUESTION}: ", 1)[-1] for q in body.get("questions") or ()))


def owner_answer(escalation: Mapping | None) -> dict:
    """The escalation as the owner was asked, without what the wait keeps beside it (its approval, its asks, its digest)."""
    return {k: v for k, v in thaw(dict(escalation or {})).items() if k not in ("approval", "asks", "reasked_at", "digest")}


def accepted_test(view: Any, project_id: str, handle: str, body_digest: str, requirement: Mapping) -> dict | None:
    """CR-0024 amendment 1: the project owner's yes to the open questions of exactly this test (handle, body, requirement at its version),
    or None. It trusts the approval entity, which only a human owner decides (A01): GRANTED, and bound to the digest of the words it was asked
    with. The rework record beside it only says where to look: its copy of the words counts when it has that digest, so a changed copy is
    no answer. Returns {approval, person, questions}."""
    for p in view.projections(f"record:{REWORK_RECORD}"):
        d = thaw(p.data)
        asked = owner_answer(d.get("asked"))
        told = asked.get("details") or {}
        if d.get("project_id") != project_id or d.get("status") != ACCEPTED or not told.get("questions") \
                or asked.get("key") != rework_wait_key(d.get("key")) or told.get("rework") != p.entity_id \
                or told.get("handle") != handle or told.get("digest") != body_digest or told.get("requirement") != dict(requirement):
            continue
        apr = view.projection("approval", str(d.get("accepted")))
        a = thaw(apr.data) if apr is not None else {}
        who = a.get("approver") or {}
        if apr is None or apr.state != "GRANTED" or a.get("kind") != "ESCALATION" or a.get("project_id") != project_id \
                or a.get("required_role") != "owner" or who.get("kind") != "human" or not who.get("id") or named_in(who["id"], a.get("authors") or ()) \
                or (a.get("binds") or {}).get("artifact_digests") != [record_digest(asked)]:
            continue
        return {"approval": apr.entity_id, "person": str(who["id"]), "questions": [str(q) for q in told["questions"]]}
    return None


ENDED = frozenset({"SUCCEEDED", "FAILED_TERMINAL", "CANCELLED", "INVALIDATED"})
PURPOSE = "protected test authoring order (P07 protected_suite_ready)"


def _compilation(rec) -> tuple[dict | None, str]:
    if rec is None:
        return None, "no current design record"
    content = thaw(rec.data).get("content")
    if not isinstance(content, dict):
        return None, "the design record has no design-compilation content"
    errs = LAUNCH.validate_design_compilation(content)       # K5 + the CR-0020 overlay (startup settings)
    if errs:
        return None, f"the design record is not a K5 design-compilation: {errs[:3]}"
    return content, ""


def criterion_requirement(criterion: str) -> str:
    return str(criterion).split(".", 1)[0]


# CP19-02: a test that a server with one same answer for every request passes is refused as vacuous. An order for one criterion
# (E2E-04) can be about nothing but a status: HTTP 200, or the 404 of a path the product does not have
_BARE_ANSWER = ("; if the criterion states no more than a success status, the test also requests something the product must not answer "
                "that way (a path it does not serve) and asserts that it does not; if it states only an error answer, the test also makes "
                "a request the product serves and asserts its success; without that the test is refused as vacuous")


def served_criteria(view: Any, project_id: str, comp: Mapping, *, phase: int) -> dict[str, list[str]]:
    """Per obligation of the design that a test is ordered for (:func:`_ordered_tiers`), the criteria a protected test must exercise: all it covers but
    the CLI-only ones (the product journey's, CR-0018) and those of requirements that are not APPROVED (no evidence is ever signed for them). A change
    of a finished product can give the tier 1 obligation of an interface another criterion: the test it has does not exercise that one."""
    tiers = _ordered_tiers(current_design_record(view, project_id))
    approved = {p.entity_id for p in view.projections("requirement") if p.data.get("project_id") == project_id
                and p.state == "APPROVED" and not p.data.get("stale")}
    cli_only = cli_only_criteria(comp.get("interfaces"), phase=phase)
    return {o["id"]: [c for c in o.get("criteria") or () if c not in cli_only and criterion_requirement(c) in approved]
            for o in comp.get("test_obligations") or () if o.get("tier") in tiers}


def suite_status(view: Any, project_id: str, comp: Mapping, store: Any, obligation_ids: Any, *, purpose: str, phase: int) -> dict[str, str]:
    """E2E-04: ``obligation_status`` of the named obligations, READY only when every criterion they serve is exercised by a
    usable test of the same obligation too (DEC28B-01); else the worst of those criteria (AWAITING_TEST_REVIEW only
    when each lacks nothing but its review, else MISSING)."""
    out = store.obligation_status(CONTROLLER, purpose=purpose, obligation_ids=obligation_ids)
    served = served_criteria(view, project_id, comp, phase=phase)
    have = store.criterion_status(CONTROLLER, purpose=purpose, obligation_ids=sorted(out)) if out else {}
    for o, st in out.items():
        left = {have.get(o, {}).get(c, "MISSING") for c in served.get(o, ())} - {"READY"}
        if st == "READY" and left:
            out[o] = "MISSING" if "MISSING" in left else "AWAITING_TEST_REVIEW"
    return out


@dataclass
class ProtectedTestJobs:
    engine: Any
    clock: Callable[[], str]
    budget: Mapping[str, Any]
    protected_store_of: Callable[[str], Any]      # project id -> ProtectedTestStore | None
    risk_class: str = "MEDIUM"
    max_attempts: int = 2
    approvals: Any = None                         # B's ApprovalService (bind_reviews re-requests through it)
    waits: Any = None                             # the plane's WaitBounds: a spent bound's escalation is a bounded wait
    review_role: str = "reviewer"
    # phase 2: why the current design may still be replaced (an open extraction question, SR-25 not decided); a test
    # ordered from it now would be authored for a design nobody may build. None: the design stands
    design_unsettled: Callable[[Any, str, Any], str | None] | None = None
    timing_of: Callable[[str], Any] = lambda _pid: None      # decision 9: the routers' `timing` port, as at protected_test.submit
    owner_folder: Any = None                      # where the owner reads a test they are asked about, when its body is in this process
    # FR-SM-07: (project, requirement) pairs whose tests this worker already retired (in memory: after a restart the
    # idempotent call runs once more)
    _retired: set = field(default_factory=set, repr=False, compare=False)

    def retire_superseded(self, project_id: str, store: Any = None) -> list[dict]:
        """FR-SM-07 replan of protected tests: every protected test bound to a SUPERSEDED or WITHDRAWN requirement of
        the project is retired in the store (ProtectedTestStore.requirement_superseded), so its obligation reads MISSING
        and order_missing orders a replacement test under the current requirement version (a new order key); so is a test that
        the design in force can no longer launch. Run by order_missing and bind_reviews before they read the store; idempotent."""
        store = store if store is not None else self.protected_store_of(project_id)
        if store is None:
            return []
        with self.engine.store.read() as u:
            gone = sorted(p.entity_id for p in ReadView(u).projections("requirement")
                          if p.data.get("project_id") == project_id and p.state in ("SUPERSEDED", "WITHDRAWN"))
        out = []
        for rid in gone:
            if (project_id, rid) in self._retired:
                continue
            for h in store.requirement_superseded(CONTROLLER, rid):
                out.append({"handle": h, "requirement": rid, "action": "RETIRED",
                            "reason": "the test's requirement was superseded or withdrawn: a replacement is ordered"})
            self._retired.add((project_id, rid))
        return out + self._retire_unlaunchable(project_id, store)

    def _retire_unlaunchable(self, project_id: str, store: Any) -> list[dict]:
        """FR-07-5: the same for a test whose startup settings the replaced design no longer allows, once the new design has its
        review (an obligation keeps its id when only the settings change)."""
        with self.engine.store.read() as u:
            rec = current_design_record(ReadView(u), project_id)
            comp, _ = _compilation(rec)
        if comp is None or not self._design_reviewed(project_id):
            return []
        key = (project_id, "design", design_record_digest(rec.data))
        if key in self._retired:
            return []
        gone = store.design_replaced(CONTROLLER, comp.get("test_obligations") or (), comp.get("configuration"))
        self._retired.add(key)
        return [{"handle": h, "design": rec.entity_id, "action": "RETIRED",
                 "reason": "the design in force does not allow the test's startup settings: a replacement is ordered"} for h in gone]

    def _read(self, project_id: str):
        with self.engine.store.read() as u:
            view = ReadView(u)
            rec = current_design_record(view, project_id)
            reqs = {p.entity_id: p for p in view.projections("requirement") if p.data.get("project_id") == project_id}
            jobs: dict = {}
            for t in sorted(view.projections("task"), key=lambda t: t.entity_id):
                o = t.data.get(ORDER_KEY)
                if t.data.get("project_id") == project_id and o is not None:
                    prior = jobs.get(o["key"])
                    if prior is None or prior.state in ENDED:     # an open job (order or rework) of the key wins
                        jobs[o["key"]] = t
        return rec, reqs, jobs

    @staticmethod
    def _refs_key(o: Mapping, reqs: Mapping, ddig: str) -> tuple[list, str]:
        refs = sorted(({"id": r, "version": int(reqs[r].data.get("version", 1))}
                       for r in {criterion_requirement(c) for c in o["criteria"]}), key=lambda x: x["id"])
        return refs, record_digest({"obligation": o["id"], "design": ddig, "requirements": refs,
                                    **({"criterion": o["criterion"]} if o.get("criterion") else {})})

    @staticmethod
    def _for_criterion(o: Mapping, criterion: str) -> dict:
        """The obligation as a further order for ONE of its criteria sees it (E2E-04): that criterion, its own key."""
        return dict(o, criteria=[criterion], criterion=criterion)

    def _uncovered(self, view: Any, project_id: str, comp: Mapping, tier2: list, status: Mapping, store: Any) -> list[dict]:
        """E2E-04, DEC28B-01: the order for each criterion of an obligation that no usable test of that obligation exercises. An
        obligation still waiting for its first test waits (that test may be filed under any of its criteria)."""
        served = served_criteria(view, project_id, comp, phase=self.engine.deployed_phase)
        ready = [o for o in tier2 if status.get(o["id"]) == "READY" and served.get(o["id"])]
        have = store.criterion_status(CONTROLLER, purpose=PURPOSE, obligation_ids=sorted(o["id"] for o in ready)) if ready else {}
        return [dict(self._for_criterion(o, c), awaiting=have[o["id"]].get(c) == "AWAITING_TEST_REVIEW")
                for o in ready for c in served[o["id"]] if have[o["id"]].get(c) != "READY"]

    def _no_route(self, view: Any, project_id: str, comp: Mapping) -> dict[str, str]:
        """{obligation: why no test for it can be admitted}, by the rule of protected_test.submit (route_problem_for_test), with this plane's phase
        and calibrations: no author run is
        ordered, or ordered again, for it. It stays without a test, so every gate that asks for one stays shut, and the design stage asks its
        author or the owner (capability_gaps); it is ordered as soon as a corrected design or requirement gives it a route."""
        from asmh.verify.capabilities import design_defect, design_routes
        from asmh.verify.product_loop import criteria_texts
        return {oid: str(why) for oid, (route, why) in design_routes(
                    comp, criteria_texts=criteria_texts(view, project_id), phase=self.engine.deployed_phase,
                    timing=self.timing_of(project_id)).items() if route is None and not design_defect(why)}

    def order_missing(self, project_id: str) -> list[dict]:
        rec, reqs, jobs = self._read(project_id)
        comp, why = _compilation(rec)
        if comp is None:
            return [{"action": "NO_COMPILATION", "reason": why}]
        cli_only = cli_only_criteria(comp.get("interfaces"), phase=self.engine.deployed_phase)          # CR-0018: covered by a product-validation journey
        tier2 = [o for o in comp["test_obligations"]
                 if o.get("tier") in _ordered_tiers(rec) and not cli_only_obligation(o, cli_only)]
        if self.design_unsettled is not None:
            with self.engine.store.read() as u:
                unsettled = self.design_unsettled(ReadView(u), project_id, rec)
            if unsettled:
                return self._supersede(project_id, rec, jobs, set()) + [{"action": "WAITING", "reason": unsettled}]
        ddig = design_record_digest(rec.data)
        current = {self._refs_key(o, reqs, ddig)[1] for o in tier2 if o.get("criteria")
                   and not {criterion_requirement(c) for c in o["criteria"]} - set(reqs)}
        current |= {self._refs_key(self._for_criterion(o, c), reqs, ddig)[1] for o in tier2 for c in o.get("criteria") or ()
                    if criterion_requirement(c) in reqs}
        out = self._supersede(project_id, rec, jobs, current)
        jobs = {k: t for k, t in jobs.items() if k in current}
        if not tier2:
            return out
        if not self._design_reviewed(project_id):              # CORE2-07: no paid author run for a design nobody accepted
            return out + [{"action": "WAITING", "design": rec.entity_id, "reason": UNREVIEWED}]
        from asmh.verify.methods import methods_problem
        with self.engine.store.read() as u:                    # no paid author run on a way of verifying nobody has signed
            unsigned = methods_problem(ReadView(u), project_id, self.engine.confirmed_methods, phase=self.engine.deployed_phase, timing=self.timing_of(project_id))
        if unsigned:
            return out + [{"action": "WAITING", "design": rec.entity_id, "reason": unsigned}]
        store = self.protected_store_of(project_id)
        if store is None:
            return out + [{"action": "NO_STORE", "reason": "no protected test store composed for the project (fail closed)"}]
        out += self.retire_superseded(project_id, store)
        status = store.obligation_status(CONTROLLER, purpose=PURPOSE, obligation_ids=[o["id"] for o in tier2])
        with self.engine.store.read() as u:
            view = ReadView(u)
            reworks = [thaw(p.data) for p in view.projections(f"record:{REWORK_RECORD}")
                       if p.data.get("project_id") == project_id]
            answered = {(r.get("dispute"), r.get("key")) for r in reworks if r.get("dispute")}
            spent = {r["key"]: r for r in reworks if r.get("status") == "ESCALATED"}
            # run 35: a dispute the failure route raised (one per obligation); each order key it touches answers it once
            disputes = {p.data["obligation_id"]: thaw(p.data) for p in view.projections(f"record:{DISPUTE_RECORD}")
                        if p.data.get("project_id") == project_id}
            further = self._uncovered(view, project_id, comp, tier2, status, store)
            noway = self._no_route(view, project_id, comp)
        for o in [*tier2, *further]:
            oid, st = o["id"], status.get(o["id"], "MISSING")
            if o.get("criterion"):              # E2E-04: a criterion of READY obligations that no test exercises
                st = "AWAITING_TEST_REVIEW" if o["awaiting"] else "MISSING"
            if st == "READY":
                continue
            if st == "AWAITING_RETIREMENT":     # DEC28-02: its new test is there, and the owner has not signed that the old one leaves
                out.append({"obligation": oid, "action": "AWAITING_RETIREMENT", "reason": "a test that was set aside leaves the suite by the "
                            "owner's signature only (PROTECTED_TEST retire; \"tests\" in questions.json has the command)"})
                continue
            if st == "AWAITING_TEST_REVIEW":
                out.append({"obligation": oid, "action": "AWAITING_TEST_REVIEW",
                            "reason": "a critical requirement's test needs a human TEST_REVIEW (FR-VR-06)"})
                continue
            unknown = sorted({criterion_requirement(c) for c in o.get("criteria") or []} - set(reqs))
            if unknown or not o.get("criteria"):
                out.append({"obligation": oid, "action": "WAITING",
                            "reason": f"criteria name no requirement of the project: {unknown or 'none'}"})
                continue
            refs, key = self._refs_key(o, reqs, ddig)
            prior = jobs.get(key)
            if oid in noway and (prior is None or prior.state in ENDED):
                # E07, 31 Dec 2026: ten such jobs ran three times each, every test refused by protected_test.submit for this very reason
                out.append({"obligation": oid, "action": "NO_ROUTE", "reason": noway[oid]})
                continue
            if key in spent:                    # the rework bound of this key is spent: the owner decides, no new job
                act = {"action": "REWORK_ESCALATED"}
                if self.waits is not None:      # the bounded wait: a lapsed ask asked again, a decision used once
                    act = self._escalation_wait(project_id, spent[key])
                out.append({"obligation": oid, "rework": spent[key]["id"],
                            "reason": "the rework bound of this obligation is spent; the owner's escalation decides",
                            **act})
                continue
            dispute = disputes.get(oid)
            if dispute is not None and ((dispute["id"], key) in answered or (
                    o.get("criterion") and o["criterion"] not in (dispute.get("criteria") or ()))):
                dispute = None
            if dispute is not None and (prior is None or prior.state in ENDED):
                out.append(self._after_dispute(project_id, rec, ddig, o, refs, key, dispute, reworks))
                continue
            if prior is not None:
                ended = prior.state in ENDED
                out.append({"obligation": oid, "task": prior.entity_id,
                            "action": "JOB_ENDED_TEST_MISSING" if ended else "JOB_OPEN",
                            "reason": f"authoring job is {prior.state}"})
                continue
            out.append({"obligation": oid, "task": self._order(project_id, rec, ddig, o, refs, key), "action": "ORDERED"})
        return out

    def _supersede(self, project_id: str, rec, jobs: Mapping, current: set) -> list[dict]:
        """An open authoring job (first order or rework) whose order key is not a key of the current design record
        (the design was replaced, the obligation was split or removed, or a requirement version changed) is ended:
        T18 (cancel.request) while no worker holds a lease, otherwise T20 (dependency.new_version: the design record it
        was ordered from is no longer current; the live run is cancelled by the coupled run transition). Its late
        submissions are refused by the committer anyway (SR-15: unknown obligation). Real-model run 11."""
        from asmh.core.api import Command
        out = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            stale = [t for t in view.projections("task") if t.data.get("project_id") == project_id
                     and t.data.get(ORDER_KEY) is not None and t.state not in ENDED
                     and t.data[ORDER_KEY]["key"] not in current]
        for t in sorted(stale, key=lambda t: t.entity_id):
            order = t.data[ORDER_KEY]
            changed = sorted({str(order.get("design_record")), t.entity_id} - {"None"})
            done = None
            for tr in (("T18", "T20") if t.state in ("PENDING", "BLOCKED", "READY", "FAILED_RETRYABLE",
                                                       "FAILED_TERMINAL", "SUSPENDED") else ("T20",)):
                try:
                    self.engine.transition(Command("task", t.entity_id, tr, t.version, dict(CONTROLLER),
                                                   f"supersede:{t.entity_id}:{tr}", project_id,
                                                   guard_inputs={"changed": changed}))
                    done = tr
                    break
                except AsmhError as e:
                    why = str(e)
            out.append({"obligation": order.get("obligation_id"), "task": t.entity_id,
                        **({"action": "SUPERSEDED", "transition": done} if done else
                           {"action": "SUPERSEDE_REFUSED", "reason": why}),
                        "design_record": rec.entity_id})
        return out

    def bind_reviews(self, project_id: str) -> list[dict]:
        """:meth:`_bind_reviews`; then the text of a test that nobody is asked about any more goes from the owner's folder."""
        out = self._bind_reviews(project_id)
        if self.waits is not None:
            try:
                self._lay_out(project_id, {})
            except AsmhError as e:                                    # keys revoked, the service away: their own rules take the files
                out.append({"action": "OWNER_FILES_LEFT", "reason": f"{type(e).__name__}: {e.detail}"[:300]})
        return out

    def _bind_reviews(self, project_id: str) -> list[dict]:
        """Worker step for critical tests awaiting their TEST_REVIEW: bind a GRANTED review into the store (BOUND; the store
        re-checks binds and the human decision and may refuse: REFUSED), keep waiting on a live REQUESTED one bound to the
        test as it is now (REQUESTED), report a DENIED one (DENIED, never asked again for the same binding), and otherwise
        request a new one (REQUESTED_NEW: first request lost, expired, or the requirement version changed). Idempotent."""
        store = self.protected_store_of(project_id)
        if store is None:
            return [{"action": "NO_STORE", "reason": "no protected test store composed for the project (fail closed)"}]
        self.retire_superseded(project_id, store)
        items = store.awaiting_review(CONTROLLER, purpose="TEST_REVIEW binding (FR-VR-06)")
        if not items:
            return []
        with self.engine.store.read() as u:
            aps = [(p.entity_id, p.state, thaw(p.data)) for p in ReadView(u).projections("approval")
                   if p.data.get("project_id") == project_id and p.data.get("kind") == "TEST_REVIEW"
                   and (p.data.get("subject") or {}).get("type") == REVIEW_SUBJECT]
            yes = {p.data.get("approval") for p in ReadView(u).projections(f"record:{REWORK_RECORD}")
                   if p.data.get("project_id") == project_id and p.data.get("status") == ACCEPTED}
        out, denied, reviewed = [], [], self._design_reviewed(project_id)
        for it in items:
            h = it["handle"]
            mine = [(rid, st, d) for rid, st, d in aps if (d.get("subject") or {}).get("id") == h
                    and d.get("binds_digest") == binds_digest(review_binds(it))]
            by = {st: rid for rid, st, d in sorted(mine, key=lambda x: x[2].get("created_at", ""))}
            launch_why = self._launch_problems(project_id, it)
            if "GRANTED" in by and launch_why:
                out.append({"handle": h, "approval": by["GRANTED"], "action": "REFUSED",
                            "reason": "test refused at TEST_REVIEW binding: " + "; ".join(launch_why)})
            elif "GRANTED" in by:
                rid = by["GRANTED"]
                d = next(d for r, _, d in mine if r == rid)
                view = {k: v for k, v in d.items() if k != "subject"}
                view.update({"id": rid, "state": "GRANTED"})
                try:
                    signed = self._signature(project_id, store, h)
                    store.record_review(CONTROLLER, h, view, **({"signed": signed} if signed else {}))
                    out.append({"handle": h, "approval": rid, "action": "BOUND"})
                except AsmhError as e:
                    out.append({"handle": h, "approval": rid, "action": "REFUSED", "reason": str(e)})
            elif "REQUESTED" in by:
                out.append({"handle": h, "approval": by["REQUESTED"], "action": "REQUESTED"})
            elif "DENIED" in by and not (by["DENIED"] in yes and reviewed and self.approvals is not None):
                denied.append((it, by["DENIED"]))
                continue
            elif self.approvals is None:
                out.append({"handle": h, "action": "WAITING", "reason": "no approval service composed to request a review"})
            elif not reviewed:
                out.append({"handle": h, "action": "WAITING", "reason": UNREVIEWED})
            else:                  # never asked, lapsed, or denied for a question the owner has since answered with a yes
                rid = _request_review(self.approvals, project_id, it, CONTROLLER, self.review_role, attempt=len(mine))
                out.append({"handle": h, "approval": rid, "action": "REQUESTED_NEW"})
        # E2E-04: a denial answers for its obligation while that has no usable test, then for the test's own criterion
        have = store.obligation_status(CONTROLLER, purpose="denied TEST_REVIEW (FR-VR-06)", obligation_ids=sorted(
            {it["obligation_id"] for it in items if it.get("obligation_id")}))
        slot = {it["handle"]: (it.get("obligation_id"), it.get("criterion") if have.get(it.get("obligation_id")) == "READY"
                               else None) for it in items}
        pending = {slot[o["handle"]] for o in out}              # what a newer test is under review for
        decided = {rid: (d.get("decided_at") or "", d.get("created_at") or "") for rid, _, d in aps}
        latest: dict = {}                                       # per slot, the most recently denied test
        for it, rid in denied:
            o = slot[it["handle"]]
            if o not in latest or (decided.get(rid, ("", "")), rid) > (decided.get(latest[o][1], ("", "")), latest[o][1]):
                latest[o] = (it, rid)
        # E2E-07: the denied test stays listed for ever; once its obligation has a usable test and its criterion one too
        # (or the design no longer asks for one), the denial is answered: no rework, no spent bound, no escalation
        wanted = self._unexercised(project_id, store) if any(o[1] for o in latest) else set()
        for it, rid in denied:
            if not reviewed:                                    # CORE2-07: a rework would write the test of this design
                out.append({"handle": it["handle"], "approval": rid, "action": "DENIED", "reason": UNREVIEWED})
                continue
            o = slot[it["handle"]]
            if o[1] is not None and o not in wanted:
                out.append({"handle": it["handle"], "approval": rid, "action": "DENIED",
                            "reason": "an accepted test of the obligation answers the denial: no rework"})
                continue
            if latest[o][1] != rid:
                out.append({"handle": it["handle"], "approval": rid, "action": "DENIED",
                            "reason": "a later test of this obligation was denied too; the rework answers that one"})
                continue
            out.append(self._after_denial(project_id, it, rid, newer_pending=o in pending, criterion=o[1]))
        return out

    def _signature(self, project_id: str, store: Any, handle: str) -> dict | None:
        """The owner's signed yes to this test, for the verification controller's service, which takes no person's word unsigned (DEC28-01)."""
        from asmh.verify.owner_test_review import signature_of
        facts = store.review_facts(CONTROLLER, handle, purpose="TEST_REVIEW binding (FR-VR-06)")
        with self.engine.store.read() as u:
            return signature_of(ReadView(u), project_id, facts)

    def _unexercised(self, project_id: str, store: Any) -> set[tuple[str, str]]:
        """(obligation, criterion) for each criterion an obligation of the current design serves that no usable test of it exercises."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            comp, _ = _compilation(current_design_record(view, project_id))
            served = {} if comp is None else served_criteria(view, project_id, comp, phase=self.engine.deployed_phase)
        have = store.criterion_status(CONTROLLER, purpose=PURPOSE, obligation_ids=sorted(served))
        return {(o, c) for o, cs in served.items() for c in cs if have.get(o, {}).get(c) != "READY"}

    def _launch_problems(self, project_id: str, item: Mapping) -> list[str]:
        """CR-0020 at TEST_REVIEW binding: the test's launch settings against the CURRENT approved design (a design
        change after admission may have dropped or narrowed the setting). Default-launch tests: only the obligation's
        launch_settings must be none."""
        with self.engine.store.read() as u:
            comp, why = _compilation(current_design_record(ReadView(u), project_id))
        if comp is None:
            return [why] if item.get("launch") else []
        ob = next((o for o in comp.get("test_obligations") or () if o.get("id") == item.get("obligation_id")), None)
        rec = {"mode": item.get("mode") or "BLACK_BOX", "criterion": item.get("criterion"), **({"launch": item["launch"]}
                                                                          if item.get("launch") else {})}
        if ob is not None and item.get("criterion") is None:
            rec["criterion"] = next(iter(ob.get("criteria") or ()), None)
        return LAUNCH.launch_problems(rec, ob, comp.get("configuration"))

    def _design_reviewed(self, project_id: str) -> bool:
        """CORE2-07: tests are written, reviewed and reworked for a design its reviewer accepted. The review binds the
        current record's digest (arch: manual_design_reviewed), so a replaced design waits for its own review. Its age does
        not matter here: a review that passed its date after the build began must not stop the repair of a test."""
        with self.engine.store.read() as u:
            return manual_design_reviewed(ReadView(u), project_id)

    # ------------------------------------------------------------------ bounded rework (CR-0016 revision 2)
    def _after_denial(self, project_id: str, item: Mapping, approval_id: str, *, newer_pending: bool = False,
                      criterion: str | None = None) -> dict:
        """A DENIED TEST_REVIEW of the test as it is now: ONE rework job (or, past MAX_REWORK for the order key, the
        owner's escalation). Never grants, re-requests the same review or changes the reviewer. Waits (DENIED) while a
        newer test of the obligation is under review or an authoring job of its key is open; a rework job that ended
        without a usable test takes the next slot of the same bound. ``criterion`` (E2E-04): the obligation has a usable
        test and only this criterion of it lacks one; the rework is for it, under its own order key."""
        h = item["handle"]
        base = {"handle": h, "approval": approval_id}
        with self.engine.store.read() as u:
            view = ReadView(u)
            rec = current_design_record(view, project_id)
            comp, why = _compilation(rec)
            reqs = {p.entity_id: p for p in view.projections("requirement") if p.data.get("project_id") == project_id}
            reworks = [thaw(p.data) for p in view.projections(f"record:{REWORK_RECORD}")
                       if p.data.get("project_id") == project_id]
            findings, questions = decision_checks(view, approval_id), open_questions(view, approval_id)
        oblig = None if comp is None else next((o for o in comp["test_obligations"]
                                                if o.get("id") == item.get("obligation_id")
                                                and o.get("tier") in _ordered_tiers(rec)), None)
        if oblig is None or not oblig.get("criteria") \
                or {criterion_requirement(c) for c in oblig["criteria"]} - set(reqs):
            return {**base, "action": "DENIED",
                    "reason": f"the denied test's obligation is not one a protected test is ordered for in the current design "
                              f"({why or 'not found'}); no rework ordered"}
        if criterion is not None:
            oblig = self._for_criterion(oblig, criterion)
        _, _, jobs = self._read(project_id)
        ddig = design_record_digest(rec.data)
        refs, key = self._refs_key(oblig, reqs, ddig)
        mine = [r for r in reworks if r.get("key") == key]
        spent = next((r for r in mine if r.get("status") == "ESCALATED"), None)
        if spent is not None:                                   # bound spent: the owner decides (recover a lost request)
            return {**base, **self._escalate(project_id, spent, item), "rework": spent["id"]}
        live = jobs.get(key)
        if live is not None and live.state not in ENDED:
            rw = (live.data.get(ORDER_KEY) or {}).get("rework") or {}
            return {**base, "action": "REWORK_ORDERED" if rw else "DENIED", "task": live.entity_id,
                    **({"attempt": rw["attempt"]} if rw else {}),
                    "reason": f"an authoring job of this obligation is {live.state}"}
        if newer_pending:
            return {**base, "action": "DENIED", "reason": "a newer test of this obligation is under review"}
        n = len(mine)
        escalate = self._bound_spent(mine)
        rid = rework_id(project_id, key, n + 1)
        tid = None if escalate else rework_task_id(rid)
        reason = [{"type": "REVIEW_DENIED", "id": approval_id, "record": h, "digest": item["body_digest"],
                   "requirement": dict(item["requirement"]), "findings": dict(findings)}]
        body = {"id": rid, "key": key, "obligation_id": oblig["id"], "handle": h, "approval": approval_id,
                "digest": item["body_digest"], "findings": dict(findings), "attempt": n + 1,
                **({"questions": questions, "criterion": item.get("criterion"), "requirement": dict(item["requirement"])}
                   if escalate and questions else {}),
                "status": "ESCALATED" if escalate else "REWORK_TASK", "task": tid}
        task_data = None if escalate else self._task_data(project_id, rec, ddig, oblig, refs, key,
                                                          rework={"attempt": n + 1, "record": rid}, reason=reason)
        initial = self.engine.k2.machine("task").initial

        def then(ctx) -> None:
            if task_data is not None:
                ctx.put_entity("task", tid, initial, {**task_data, "project_id": project_id}, 0)

        try:
            # one record per (order key, attempt slot), created with expected_version 0: duplicate or concurrent steps
            # collide on the slot, so the bound can never be exceeded; the job is created in the same transaction
            self.engine.put_record(REWORK_RECORD, rid, body, project_id=project_id, actor=dict(CONTROLLER),
                                   idempotency_key=f"test-rework:{key}:{n + 1}", expected_version=0, then=then)
        except Conflict:
            return {**base, "action": "DENIED", "reason": "another step took this rework slot; re-read next step"}
        if escalate:
            return {**base, **self._escalate(project_id, body, item), "rework": rid}
        return {**base, "action": "REWORK_ORDERED", "rework": rid, "task": tid, "attempt": n + 1}

    def _after_dispute(self, project_id: str, rec, ddig: str, oblig: Mapping, refs: list, key: str, dispute: Mapping,
                       reworks: list) -> dict:
        """Run 35: the failure route disputed the obligation's tests (the same tests failed on distinct candidates, so
        they may not be satisfiable in the verification environment). The obligation stays mandatory and reads MISSING;
        ONE rework TEST_AUTHORING job answers the dispute, taking the next slot of the same bound as a denial rework
        (MAX_REWORK per order key, then the owner's ESCALATION). The new test is admitted and reviewed like any other."""
        oid = oblig["id"]
        base = {"obligation": oid, "dispute": dispute["id"]}
        mine = [r for r in reworks if r.get("key") == key]
        spent = next((r for r in mine if r.get("status") == "ESCALATED"), None)
        item = {"handle": (dispute.get("handles") or [dispute["id"]])[0],
                "body_digest": (dispute.get("tests") or [""])[0], "requirement": dict(refs[0])}
        if spent is not None:
            return {**base, **self._escalate(project_id, spent, item), "rework": spent["id"]}
        n = len(mine)
        escalate = self._bound_spent(mine)
        rid = rework_id(project_id, key, n + 1)
        tid = None if escalate else rework_task_id(rid)
        reason = [{"type": "TEST_DISPUTED", "id": dispute["id"], "record": item["handle"], "digest": item["body_digest"],
                   "requirement": dict(refs[0]), "findings": {"failed_on_distinct_candidates": len(dispute["candidates"])}}]
        body = {"id": rid, "key": key, "obligation_id": oid, "handle": item["handle"], "dispute": dispute["id"],
                "digest": item["body_digest"], "findings": dict(reason[0]["findings"]), "attempt": n + 1,
                "status": "ESCALATED" if escalate else "REWORK_TASK", "task": tid}
        task_data = None if escalate else self._task_data(project_id, rec, ddig, oblig, refs, key,
                                                          rework={"attempt": n + 1, "record": rid, "dispute": dispute["id"]},
                                                          reason=reason)
        initial = self.engine.k2.machine("task").initial

        def then(ctx) -> None:
            if task_data is not None:
                ctx.put_entity("task", tid, initial, {**task_data, "project_id": project_id}, 0)

        try:
            self.engine.put_record(REWORK_RECORD, rid, body, project_id=project_id, actor=dict(CONTROLLER),
                                   idempotency_key=f"test-rework:{key}:{n + 1}", expected_version=0, then=then)
        except Conflict:
            return {**base, "action": "DISPUTED", "reason": "another step took this rework slot; re-read next step"}
        if escalate:
            return {**base, **self._escalate(project_id, body, item), "rework": rid}
        return {**base, "action": "REWORK_ORDERED", "rework": rid, "task": tid, "attempt": n + 1}

    @staticmethod
    def _bound_spent(mine: list) -> bool:
        """The rework bound of an order key: MAX_REWORK rework jobs per owner round (each owner GRANT of the spent
        bound's escalation, a RELEASED slot, allows one more round; checkpoint 23 pass 3)."""
        done = sum(1 for r in mine if r.get("status") == "REWORK_TASK")
        released = sum(1 for r in mine if r.get("status") == "RELEASED")
        return done >= MAX_REWORK * (released + 1)

    def _escalate(self, project_id: str, body: Mapping, item: Mapping) -> dict:
        """The owner's ESCALATION for an obligation whose rework bound is spent (no task). Requested after the
        ESCALATED record commits. With WaitBounds: :meth:`_escalation_wait`. With the bare approval port, a later step
        re-requests it when no LIVE ask (REQUESTED, GRANTED, DENIED) names this record: a lapsed one (EXPIRED,
        REVOKED, STALE) is asked again under a new idempotency key, at most MAX_ESCALATION_ASKS asks."""
        if self.waits is not None:
            return self._escalation_wait(project_id, body)
        target = f"{REWORK_RECORD}/{body['id']}"
        with self.engine.store.read() as u:
            asks = sorted(((p.data.get("created_at") or "", p.entity_id, p.state) for p in ReadView(u).projections("approval")
                           if p.data.get("project_id") == project_id and p.data.get("kind") == "ESCALATION"
                           and (p.data.get("scope") or {}).get("target") == target))
        live = [a for _, a, st in asks if st in LIVE_ASK]
        if live:
            return {"action": "REWORK_ESCALATED", "escalation": live[-1]}
        if self.approvals is None:
            return {"action": "REWORK_ESCALATED", "reason": "no approval service composed to reach the owner"}
        if len(asks) >= MAX_ESCALATION_ASKS:
            return {"action": "REWORK_ESCALATION_UNDECIDED", "escalation": asks[-1][1], "asks": len(asks),
                    "reason": f"{len(asks)} owner asks of this spent rework bound lapsed undecided"}
        eid = self.approvals.request(
            project_id=project_id, kind="ESCALATION", scope={"action": "approve.ESCALATION", "target": target},
            binds=review_binds(item), subject=(REVIEW_SUBJECT, item["handle"]), requested_by=dict(CONTROLLER),
            required_role="owner", expires_in_s=REVIEW_EXPIRES_S,
            idempotency_key=f"test-rework-escalation:{body['id']}:{len(asks) + 1}")   # a new ask per lapse
        return {"action": "REWORK_ESCALATED", "escalation": eid, **({"asks": len(asks) + 1} if asks else {})}

    def _escalation_wait(self, project_id: str, body: Mapping) -> dict:
        """Checkpoint 23 pass 3: the spent bound's escalation as a bounded ASK-ONLY wait of the order key. The owner's
        GRANT of THIS slot's ask (owner_decision: the wait's own ask, bound to its escalation digest) is used once:
        the slot is RELEASED (one more bounded round) and the wait DISPOSED. A GRANT of an earlier slot's ask (its use
        committed, its disposal lost) is disposed of and never applied to this slot. A DENY is durable (REWORK_DENIED:
        never asked again, listed by WaitBounds.denied). A lapsed ask is asked again by ``escalate`` (REASK).
        CR-0024 amendment 1: when only open questions speak against the last test, more of the same work answers none of them. The owner is
        asked about that test instead; the yes accepts it (slot ACCEPTED, one new review of the same body), the no is the durable DENY."""
        key = rework_wait_key(body["key"])
        questions = [str(q) for q in body.get("questions") or ()]
        words = self._question(project_id, body) if questions else ""
        dec = self.waits.owner_decision(project_id, key)
        if dec is not None and dec[0] == "GRANTED":
            mine = ((self.waits.record(project_id, key) or {}).get("escalation") or {}).get("details") or {}
            if mine.get("rework") == body["id"]:
                if not self._release_slot(project_id, body["id"], dec[1], accepted=mine.get("questions")):
                    return {"action": "REWORK_ESCALATED", "escalation": dec[1],
                            "reason": "another step is using the owner's decision; re-read next step"}
                self.waits.dispose(project_id, key, approval=dec[1])
                if mine.get("questions"):
                    return {"action": "TEST_QUESTION_ACCEPTED", "escalation": dec[1],
                            "reason": "the owner accepted the test with its open question recorded; it is reviewed once more"}
                return {"action": "REWORK_RELEASED", "escalation": dec[1],
                        "reason": f"the owner granted another bounded round of {MAX_REWORK} rework jobs"}
            self.waits.dispose(project_id, key, approval=dec[1])     # an earlier slot's decision: already used
        r = self.waits.escalate(
            project_id, key,
            f"the rework bound of protected-test obligation {body.get('obligation_id')} is spent ({body.get('attempt')} "
            f"rework slots): the owner decides (GRANT: another bounded round of {MAX_REWORK}; DENY: no more rework)" if not questions else
            words,
            details={"rework": body["id"], "obligation": body.get("obligation_id"), "key": body["key"],
                     "handle": body.get("handle"), "digest": body.get("digest"),
                     **({k: body.get(k) for k in ("criterion", "requirement", "questions")} if questions else {})},
            hold=False)                         # ask-only, as before: a spent rework bound never held the project
        if r["action"] == "DENIED":
            return {"action": "REWORK_DENIED", "escalation": r.get("escalation"),
                    "reason": "the owner denied more rework of this obligation (durable; only the owner re-opens it)"}
        return {"action": "REWORK_ESCALATED", "escalation": r.get("escalation"),
                **({"asked_again": True} if r["action"] == "ESCALATION_REASKED" else {})}

    def _question(self, project_id: str, body: Mapping) -> str:
        """The words of the ask, and the text of the test where only the owner reads it (V-TCA-02)."""
        from asmh.verify.product_loop import criteria_texts
        with self.engine.store.read() as u:
            criterion = criteria_texts(ReadView(u), project_id).get(str(body.get("criterion")))
        handle, where = str(body["handle"]), ""
        if self.waits.owner_decision(project_id, rework_wait_key(body["key"])) is None:             # asked, or about to be
            try:
                where = self._lay_out(project_id, {handle: "The question: ".join(question_words(body, criterion))}).get(handle, "")
            except AsmhError as e:
                where = f"it cannot be laid out now ({type(e).__name__}: {e.detail[:120]})"
        head, asked = question_words(body, criterion, short=300)
        if callable(getattr(self.protected_store_of(project_id), "owner_questions", None)):
            head += "YES counts with your signature: the command is in questions.json under tests. "
        head += f"READ THE TEST FIRST: {where or 'this run has no folder for the owner, ask for the text'}. The question: "
        room = MAX_WORDS - len(head)
        return head + (asked if len(asked) <= room else asked[:max(room - 30, 0)] + " ... (all of it there)")

    def _lay_out(self, project_id: str, asked: Mapping[str, str]) -> dict[str, str]:
        """Puts the tests in ``asked`` where the owner reads them, and takes those away that nobody is asked about any more. The
        verification controller's service writes into its own folder; a store with its bodies in this process into the owner's."""
        store = self.protected_store_of(project_id)
        keep = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            for p in view.projections(f"record:{REWORK_RECORD}"):
                if p.data.get("project_id") == project_id and p.data.get("status") == "ESCALATED" and p.data.get("questions"):
                    esc = (self.waits.record(project_id, rework_wait_key(p.data["key"])) or {}).get("escalation") or {}
                    ask = view.projection("approval", str(esc.get("approval")))
                    if ask is not None and ask.state == "REQUESTED" and (esc.get("details") or {}).get("rework") == p.entity_id:
                        keep.append(str(p.data.get("handle")))
        if callable(getattr(store, "owner_questions", None)):
            got = store.owner_questions(asked=dict(asked), keep=keep)
            from asmh.verify.controller_reading import READ
            return {h: f"on the computer of the run: {READ} question-{h}" for h in got}
        if store is None or self.owner_folder is None:
            return {}
        return write_questions(Path(self.owner_folder) / project_id / "test-questions", store, asked, keep)

    def _release_slot(self, project_id: str, rid: str, approval: str, *, accepted: Any = None) -> bool:
        """The owner's yes used once: RELEASED (another bounded round), or ACCEPTED with the words of the ask when it was about a question."""
        with self.engine.store.read() as u:
            p = ReadView(u).projection(f"record:{REWORK_RECORD}", rid)
        if p is None or p.data.get("status") != "ESCALATED":
            return False
        try:
            new = {"status": "RELEASED", "released": {"approval": approval, "at": self.clock()}}
            if accepted:
                asked = (self.waits.record(project_id, rework_wait_key(p.data["key"])) or {}).get("escalation")
                new = {"status": ACCEPTED, "accepted": approval, "asked": owner_answer(asked)}
            self.engine.put_record(REWORK_RECORD, rid, {**thaw(p.data), **new},
                                   project_id=project_id, actor=dict(CONTROLLER),
                                   idempotency_key=f"test-rework-release:{rid}", expected_version=p.version)
            return True
        except Conflict:
            return False

    def _sibling_rules(self, project_id: str, obligation_id: str) -> str:
        """Every test of an obligation launches the same way and observes the same disk expectation (CR-0020, CR-0022:
        admission refuses another): what the obligation's usable test declared, for the author of its next one."""
        store = self.protected_store_of(project_id)
        mine = store.usable_tests(CONTROLLER, obligation_id, purpose=PURPOSE)[:1] if store is not None else []
        f = store.review_facts(CONTROLLER, mine[0]["handle"], purpose=PURPOSE) if mine else {}
        return "".join(f"; it declares exactly test.{k} = {json.dumps(thaw(f[k]), sort_keys=True)}, as every test of the "
                       "obligation must" for k in ("launch", "disk") if f.get(k))

    def _task_data(self, project_id: str, rec, ddig: str, obligation: Mapping, refs: list, key: str, *, tid: str = "",
                   rework: Mapping | None = None, reason: list | None = None) -> dict:
        oid = obligation["id"]
        objective = (f"author the protected test for obligation {oid} (criteria {list(obligation['criteria'])}) of the "
                     f"current design compilation")
        if obligation.get("criterion"):
            objective += (": the obligation's other test exercises another criterion; this one exercises exactly this "
                          "criterion")
        if rework is not None and rework.get("dispute"):
            objective = (f"rework (attempt {rework['attempt']} of {MAX_REWORK}): the protected test of obligation {oid} "
                         f"failed on distinct candidates of the build task and is disputed as possibly not satisfiable "
                         f"in the verification environment. Author a new test of the same criteria that a correct "
                         f"product passes there: each test gets its own candidate started ONCE with the design's service "
                         f"command and the controller's fixed environment (no restart); the only environment a test may "
                         f"add are startup settings the approved design declares and the obligation names in "
                         f"launch_settings (test field launch.settings, CR-0020); the test reaches the candidate at "
                         f"ASMH_TARGET (host ASMH_TARGET_HOST). The obligation stays mandatory (run 35)")
        elif rework is not None:
            objective = (f"rework (attempt {rework['attempt']} of {MAX_REWORK}): a reviewer DENIED the protected test of "
                         f"obligation {oid}; author a new test that resolves the denial (CR-0016)")
        if rework is not None and obligation.get("criterion"):
            objective += f". It exercises criterion {obligation['criterion']}"
        objective += _BARE_ANSWER
        if obligation.get("criterion"):
            objective += self._sibling_rules(project_id, oid)
        task = order_verification_job(
            ordered_by=CONTROLLER, task_id=tid or rework_task_id(rework["record"]), project_id=project_id,
            assurance_type="TEST_AUTHORING",
            subject_ref={"artifact_id": rec.entity_id, "digest": ddig},
            request_ref={"artifact_id": rec.entity_id, "digest": key},
            objective=objective, completion_check="protected_test.submit accepted by the protected test store",
            requirement_refs=refs, risk_class=self.risk_class, budget=dict(self.budget), created_at=self.clock(),
            max_attempts=self.max_attempts)
        data = {k: v for k, v in task.items() if k not in ("id", "version", "state")}
        data[ORDER_KEY] = {"key": key, "obligation_id": oid, "design_record": rec.entity_id, "design_digest": ddig,
                           "criteria": list(obligation["criteria"]), "interfaces": list(obligation.get("interfaces") or [])}
        if rework is not None:
            data[ORDER_KEY]["rework"] = dict(rework)
            data["reason"] = [dict(r) for r in reason or ()]
        return data

    def _order(self, project_id: str, rec, ddig: str, obligation: Mapping, refs: list, key: str) -> str:
        tid = new_id("tsk")
        data = self._task_data(project_id, rec, ddig, obligation, refs, key, tid=tid)
        self.engine.create("task", tid, project_id=project_id, actor=dict(CONTROLLER), idempotency_key=f"test-order:{key}",
                           data=data)
        return tid


__all__ = ["accepted_test", "open_questions", "ENDED", "MAX_ESCALATION_ASKS", "MAX_REWORK", "rework_wait_key", "ORDER_KEY", "REWORK_RECORD", "ProtectedTestJobs", "decision_checks", "criterion_requirement", "protected_test_binds", "review_binds",
           "review_request_port", "rework_id", "rework_task_id", "served_criteria", "suite_status"]
