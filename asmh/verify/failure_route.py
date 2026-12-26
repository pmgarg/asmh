"""What happens to a build task whose candidate fails verification (K2 T13 / T10; LLD C13.5, C13.8, C13.10; FR-VR-03,
FR-VR-04; real-model run 19: a refused T12 left the task VERIFYING for good).

`route_failed_verification(engine, task_id, desk, clock)` runs, as the verification controller, after K2 T12 was refused
for the task's current run, on the obligation set the controller recorded for that run (never on caller data):

1. The controller's own record decides whether the CANDIDATE failed: a mandatory expected obligation observed FAIL
   (``failures`` carries the verifier's failure classes per obligation: TEST_FAILED, BUILD_ERROR, CRASH, TIMEOUT ...),
   else a level 1 check it observed FAIL (``own_test_failures``: the clean rebuild or one of the candidate's own
   regression-selected tests; LLD C13.4 makes level 1 deterministic for every build task, so a failing builder test is
   a candidate failure even when every protected test passed). Its defect report names the task's own first criterion
   and the failing own test files (the builder's files, nothing protected). A native product whose own suite is UNVERIFIABLE only
   because its tests skipped themselves (``own_tests_skipped``) goes the same way: the verdict stays, nothing passes, and the
   report names the skipped tests and why that decides nothing, as no other step could ever decide it (P2C-09).
2. Candidate failure: the failure is diagnosed by rule labels (DiagnosisBook, persisted on the task, bound to the failure
   key task + attempt + candidate + observed classes) and ``last_failure`` / ``last_failure_class`` are recorded, which
   A's T14-T16 guards read. CR-0026: a protected test that passed on the task's last-good verified candidate is observed
   PASS_TO_PASS_FAILED instead of TEST_FAILED (asmh.verify.regression), which diagnoses REGRESSION (restore last-good).
   A repairable recovery class (LOCAL_DEFECT, REGRESSION) gets ONE sanitized defect report through
   `DefectReportDesk.deliver` (the only builder-facing path; minimal report: requirement, criterion, failure class,
   never test text) and then K2 T13 (VERIFYING -> FAILED_RETRYABLE, trigger verifier.done, failure class =
   the recovery class) whose outbox effect ``defect_report.deliver`` hands the report to the task's next run.
   At the cap the desk itself moves the task to FAILED_TERMINAL (T10, UNRECOVERABLE, escalation).
3. Anything else (no FAIL observation: missing or unverifiable obligations, unsupported-claim gaps, evidence that does
   not resolve; or a non-repairable diagnosis): K2 T10 to FAILED_TERMINAL with escalation (failure class POLICY for a
   policy diagnosis, INFRA_LIMIT for an environment or infrastructure diagnosis, UNRECOVERABLE otherwise), with the
   refusal recorded on the task. Nothing is retried around a guard and nothing passes: the owner decides (T17).

`DefectDelivery` owns the K2 outbox effect ``defect_report.deliver`` (C13.sanitizer): it records
``record:defect_report_delivery`` {task_id, report_id, attempt, digest} for the task's latest report, once per event.
The report itself is ``record:defect_report`` (K5 entities/defect-report), written by the desk.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

import hashlib

from asmh.core.api import (AsmhError, Command, Conflict, NotFound, PreconditionFailed, ReadView, ValidationError,
                           new_id, thaw)
from asmh.thread.api import obligation_set_problem
from asmh.verify.enforcement import DEFECTS, DefectReportDesk
from asmh.verify.jobs import CONTROLLER
from asmh.verify.obligations import BUILD_TASK_KINDS, derive_obligations
from asmh.verify.recovery import DiagnosisBook, FailureFacts
from asmh.verify.regression import (INTEGRATION_BASELINE, START_BASELINE, observe_pass_to_pass,
                                    with_pass_to_pass)
from asmh.verify.sanitizer import CapReached, Observation, ProtectedMaterial
from asmh.verify.service import LEVEL4_AWAITING_PREFIX, TREE_REFUSED

DELIVER_EFFECT, DELIVER_OWNER = "defect_report.deliver", "C13.sanitizer"
REPORT_RECORD, DELIVERY_RECORD = "defect_report", "defect_report_delivery"
REPAIRABLE_CLASSES = ("LOCAL_DEFECT", "REGRESSION")             # K5 recovery classes T13's repairable_class accepts
INFRA_CLASSES = ("ENVIRONMENT", "INFRASTRUCTURE")


def _task(engine: Any, task_id: str):
    with engine.store.read() as u:
        p = u.projections.get("task", task_id)
    if p is None:
        raise NotFound(f"task {task_id}")
    return p


def failed_obligations(obs: Mapping) -> list[dict]:
    """Mandatory expected obligations the controller observed FAIL on the run's candidate, with the verifier's failure
    classes (from the controller's own ``failures`` entries)."""
    d = derive_obligations(obs.get("expected") or [], obs.get("observed") or [])
    failing = set(d.failing)
    fails = [dict(f) for f in obs.get("failures") or [] if isinstance(f, Mapping) and f.get("obligation_id") in failing
             and f.get("outcome") == "FAIL"]
    by_ob = {e["id"]: e for e in obs.get("expected") or []}
    observed_fail = {o.get("obligation_id") for o in obs.get("observed") or [] if o.get("outcome") == "FAIL"}
    out = []
    for oid in sorted(failing & observed_fail):
        classes = sorted({str(f["failure_class"]) for f in fails if f["obligation_id"] == oid and f.get("failure_class")})
        crits = sorted({str(f["criterion"]) for f in fails if f["obligation_id"] == oid and f.get("criterion")}) \
            or sorted(c for c in str(by_ob.get(oid, {}).get("ref") or "").split(",") if c)
        facts = next((dict(f["facts"]) for f in fails if f["obligation_id"] == oid and isinstance(f.get("facts"), Mapping)),
                     None)
        out.append({"obligation_id": oid, "criteria": crits, "failure_classes": classes or ["TEST_FAILED"],
                    **({"facts": facts} if facts else {})})
    return out


def _requirement_ref(task: Mapping, criterion: str, obs: Mapping | None = None) -> dict:
    """The requirement version a defect report names: the task's own ref, else the version the run's evidence bound
    (run 31: the plan may verify a criterion of another APPROVED requirement that an expected obligation covers)."""
    rid = criterion.rsplit(".", 1)[0]
    for r in task.get("requirement_refs") or []:
        if isinstance(r, Mapping) and r.get("id") == rid:
            return {"id": rid, "version": int(r["version"])}
    bound = (obs or {}).get("requirement_versions") or {}
    if rid in bound:
        return {"id": rid, "version": int(bound[rid])}
    raise ValidationError(f"criterion {criterion} belongs to no requirement of the task")


def not_ready_observation(ref: Mapping, criterion: str, rclass: str, facts: Mapping) -> Observation:
    """Run 24: what the builder can act on when its service never became reachable on the test interface. Only
    builder-observable facts: how the controller started and probed the service, and the tail of the CANDIDATE's own
    output (the driver never connected, so nothing protected was ever sent to it; the driver's output is not used)."""
    cmd = " ".join(str(x) for x in facts.get("service_command") or [])
    names = [str(n) for n in facts.get("launch_settings") or ()]
    # run 38: the setting NAMES the instance was started with (declared in the approved design; values are test inputs)
    env = (f"with the declared startup settings {names} set" if names else "with no startup setting set")
    msg = (f"service did not accept a TCP connection on port {facts.get('port')} within {facts.get('ready_s')} s; "
           f"it was started as `{cmd}` in its own sandbox (non-root, read-only workspace, {env}) and "
           f"probed from another host as candidate:{facts.get('port')}, so it must listen on 0.0.0.0, not 127.0.0.1")
    log = str(facts.get("candidate_log") or "").strip()
    if log:
        msg += "; service output tail: " + log[-(560 - min(len(msg), 400)):].replace("\n", " | ")
    return Observation(ref, criterion, rclass, exception_message=msg, interface=f"candidate:{facts.get('port')}")


MAX_REVERIFY = 2      # verifications of one run that may end without a decision on an obligation before T10


def undecided_obligations(obs: Mapping) -> list[str]:
    """Mandatory expected obligations the run did not decide: never observed, or observed only UNVERIFIABLE (the
    verifier ran no test for it). Neither is a defect of the candidate."""
    seen = {o.get("obligation_id"): o.get("outcome") for o in obs.get("observed") or [] if isinstance(o, Mapping)}
    return sorted(e["id"] for e in obs.get("expected") or [] if isinstance(e, Mapping) and e.get("mandatory", True)
                  and seen.get(e["id"]) in (None, "UNVERIFIABLE"))


def _reverify(engine: Any, p: Any, obs: Mapping, undecided: list[str], clock: Callable[[], str]) -> dict | None:
    """Run 29: a verification that left mandatory obligations undecided (no test ran for them) is the verification
    side's gap, not the builder's: the run's obligation set is set aside (kept under ``superseded_obligation_sets``)
    so the pending verification request is served again on the same frozen candidate, at most MAX_REVERIFY times per
    run; then None (the caller ends the task by T10 as before)."""
    run_id = p.data.get("current_run_id")
    prior = [x for x in thaw(p.data.get("superseded_obligation_sets")) or [] if isinstance(x, Mapping)]
    n = sum(1 for x in prior if x.get("run_id") == run_id and x.get("undecided"))
    if n >= MAX_REVERIFY:
        return None
    entry = dict(thaw(obs), superseded_at=clock(), undecided=list(undecided))
    engine.record_data("task", p.entity_id, {"obligation_set": None, "superseded_obligation_sets": prior + [entry]},
                       expected_version=p.version, project_id=p.data["project_id"], actor=dict(CONTROLLER),
                       note=f"verification controller: obligations {undecided} undecided; verify again ({n + 1} of "
                            f"{MAX_REVERIFY})")
    return {"task": p.entity_id, "action": "REVERIFY", "undecided": list(undecided), "attempt": n + 1}


DISPUTE_RECORD = "test_dispute"
DISPUTE_AFTER = 2     # distinct candidates the SAME protected tests failed (assertions only) on before the controller disputes
TEST_FAILURES = "test_failures"
_PURPOSE = "failure route: tests that failed on distinct candidates (run 35)"


def dispute_id(project_id: str, obligation_id: str) -> str:
    """Stable art_ id of the ONE dispute an obligation may get in a project (created with expected_version 0)."""
    h = hashlib.sha256(f"test-dispute\0{project_id}\0{obligation_id}".encode()).digest()
    return new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def _failing_criteria(store: Any, f: Mapping) -> list[str]:
    """The criteria of the obligation's usable tests that failed (E2E-04: one test per criterion); all of them when the
    failure names none of theirs."""
    have = sorted({t["criterion"] for t in store.usable_tests(CONTROLLER, f["obligation_id"], purpose=_PURPOSE)})
    return [c for c in have if c in (f.get("criteria") or ())] or have


def _failing_tests(store: Any, f: Mapping) -> list[str]:
    crits = _failing_criteria(store, f)
    return sorted(t["body_digest"] for t in store.usable_tests(CONTROLLER, f["obligation_id"], purpose=_PURPOSE)
                  if t["criterion"] in crits)


def _dispute_tests(engine: Any, p: Any, failed: list[dict], obs: Mapping, store: Any,
                   clock: Callable[[], str]) -> tuple[Any, list[str]]:
    """Run 35: a protected test may not be satisfiable in the verification environment (it needed an environment the
    black-box launch never gives), and every builder attempt then fails it until the task ends FAILED_TERMINAL. The
    controller records which exact tests (body digests) each obligation failed on, assertions only (TEST_FAILED; never
    a build error, crash, timeout or a service that never became ready), per candidate. When the SAME tests failed on
    DISPUTE_AFTER distinct candidates of the task, it disputes them ONCE per obligation per project (record:test_dispute,
    expected_version 0): the store marks them unusable, so the obligation reads MISSING and the authoring orders rework it
    (bounded with the denial rework, MAX_REWORK then the owner); the obligation stays mandatory and nothing passes. Failing
    twice on one candidate never counts twice; a second dispute of the obligation is refused and the failure takes the
    normal route (defect report to the builder). Returns (task projection, disputed obligation ids)."""
    if store is None or getattr(store, "project_id", None) != p.data["project_id"]:
        return p, []
    pid, run_id, cand = p.data["project_id"], p.data.get("current_run_id"), obs.get("candidate")
    hist = [dict(x) for x in thaw(p.data.get(TEST_FAILURES)) or [] if isinstance(x, Mapping)]
    new = []
    for f in failed:
        if f["failure_classes"] != ["TEST_FAILED"] or not cand:
            continue
        tests = _failing_tests(store, f)
        if tests and not any(h.get("obligation_id") == f["obligation_id"] and h.get("run_id") == run_id for h in hist):
            new.append({"obligation_id": f["obligation_id"], "tests": tests, "candidate": cand, "run_id": run_id,
                        "attempt": int(p.data.get("attempt", 0) or 0)})
    if new:
        hist += new
        engine.record_data("task", p.entity_id, {TEST_FAILURES: hist}, expected_version=p.version, project_id=pid,
                           actor=dict(CONTROLLER), note="verification controller: protected tests failed on the candidate")
        p = _task(engine, p.entity_id)
    out = []
    for f in failed:
        oid = f["obligation_id"]
        if f["failure_classes"] != ["TEST_FAILED"]:
            continue
        now = next((h["tests"] for h in hist if h.get("obligation_id") == oid and h.get("run_id") == run_id), None)
        cands = sorted({h["candidate"] for h in hist if h.get("obligation_id") == oid and h.get("tests") == now})
        if now is None or len(cands) < DISPUTE_AFTER:
            continue
        rid = dispute_id(pid, oid)
        with engine.store.read() as u:
            if u.projections.get(f"record:{DISPUTE_RECORD}", rid) is not None:
                continue                                   # one dispute per obligation per project: normal route
        runs = sorted({h["run_id"] for h in hist if h.get("obligation_id") == oid and h.get("tests") == now})
        reason = {"type": "FAILED_ON_DISTINCT_CANDIDATES", "dispute": rid, "task": p.entity_id, "candidates": cands,
                  "runs": runs, "tests": list(now)}
        handles = store.dispute(CONTROLLER, oid, reason=reason, criteria=_failing_criteria(store, f))
        body = {"id": rid, "obligation_id": oid, "task": p.entity_id, "candidates": cands, "runs": runs,
                "tests": list(now), "handles": handles, "criteria": list(f["criteria"]), "status": "DISPUTED",
                "at": clock(), "by": CONTROLLER["id"]}
        try:
            engine.put_record(DISPUTE_RECORD, rid, body, project_id=pid, actor=dict(CONTROLLER),
                              idempotency_key=f"test-dispute:{pid}:{oid}", expected_version=0)
        except Conflict:
            continue
        out.append(oid)
    return p, out


def _set_aside(engine: Any, p: Any, obs: Mapping, disputed: list[str], clock: Callable[[], str]) -> dict:
    """Every failing obligation's tests are disputed: nothing is reported to the builder and nothing is retried by it.
    The run's obligation set is set aside so the pending verification request is served again on the same frozen
    candidate once the obligations have usable (reworked, reviewed) tests again (build_jobs waits until then)."""
    prior = [x for x in thaw(p.data.get("superseded_obligation_sets")) or [] if isinstance(x, Mapping)]
    entry = dict(thaw(obs), superseded_at=clock(), disputed=list(disputed))
    engine.record_data("task", p.entity_id, {"obligation_set": None, "superseded_obligation_sets": prior + [entry]},
                       expected_version=p.version, project_id=p.data["project_id"], actor=dict(CONTROLLER),
                       note=f"verification controller: tests of {disputed} disputed; verify again once reworked")
    return {"task": p.entity_id, "action": "TESTS_DISPUTED", "disputed": list(disputed)}


def awaiting_semantic_review(obs: Mapping) -> list[dict] | None:
    """Checkpoint 19 (S1.9.6): the run's ONLY open item is a level 4 human semantic review still being asked (every
    expected obligation decided, nothing failed, every gap a level 4 awaiting gap): the reviews it waits for, else None.
    Waiting is not a defect of the candidate, so it is neither reported to the builder nor ended by T10."""
    waiting = [dict(w) for w in obs.get("awaiting_review") or [] if isinstance(w, Mapping)
               and w.get("review") and w.get("approval")]
    gaps = [str(g) for g in obs.get("gaps") or []]
    if not waiting or not gaps or undecided_obligations(obs) or failed_obligations(obs):
        return None
    if not all(g.startswith(LEVEL4_AWAITING_PREFIX) for g in gaps):
        return None
    return waiting


def _await_review(engine: Any, p: Any, obs: Mapping, waiting: list[dict], clock: Callable[[], str]) -> dict:
    """Set the run's obligation set aside while the human semantic review is open; build_jobs serves the pending
    verification request again on the same frozen candidate once every awaited approval is decided (or lapsed), and
    the decided review then decides level 4."""
    prior = [x for x in thaw(p.data.get("superseded_obligation_sets")) or [] if isinstance(x, Mapping)]
    entry = dict(thaw(obs), superseded_at=clock(), awaiting_review=list(waiting))
    engine.record_data("task", p.entity_id, {"obligation_set": None, "superseded_obligation_sets": prior + [entry]},
                       expected_version=p.version, project_id=p.data["project_id"], actor=dict(CONTROLLER),
                       note="verification controller: level 4 awaits a human semantic review; verify again once decided")
    return {"task": p.entity_id, "action": "AWAITING_HUMAN_REVIEW",
            "approvals": [w["approval"] for w in waiting], "reviews": [w["review"] for w in waiting]}


def _t10(engine: Any, p: Any, failure_class: str, why: str, clock: Callable[[], str]) -> dict:
    engine.record_data("task", p.entity_id, {"verification_refusal": {
        "by": CONTROLLER["id"], "run_id": p.data.get("current_run_id"), "reason": why[:2000],
        "failure_class": failure_class, "at": clock()}}, expected_version=p.version, project_id=p.data["project_id"],
        actor=dict(CONTROLLER), note="verification controller: verification refused, task escalated")
    p = _task(engine, p.entity_id)
    engine.transition(Command("task", p.entity_id, "T10", p.version, dict(CONTROLLER),
                              f"T10:verify:{p.entity_id}:{p.data.get('current_run_id')}", p.data["project_id"],
                              guard_inputs={"failure_class": failure_class}))
    return {"task": p.entity_id, "action": "T10", "failure_class": failure_class, "reason": why}


def route_failed_verification(engine: Any, task_id: str, *, desk: DefectReportDesk, clock: Callable[[], str],
                              refusal: str = "", store: Any = None, evidence_store: Any = None,
                              start_checkpoint: Callable[[str, str], Mapping] | None = None) -> dict:
    """``evidence_store``: B's signed evidence store of the task's project (CR-0026: the controller's verified history
    PASS_TO_PASS_FAILED is computed from; None: no history is confirmed and a failing test stays TEST_FAILED).
    ``start_checkpoint(task_id, dependency_id)``: A's C02.checkpoints ``tag_start`` (CR-0026 addendum): the restore
    target of a regression against the verified tree the task STARTED from, recorded before the repair (T13).
    Checkpoint 27 (CP26-05): when it cannot be recorded (no port, a refusal: a missing Git object, a tampered restore
    source, a tree the task was not leased on) the CONFIRMED regression stays confirmed (PASS_TO_PASS_FAILED,
    diagnosis REGRESSION) and is never repaired as an ordinary failure from the regressed work: the task is held by
    T10 (escalated, dependants blocked) with the reason on ``last_failure.regression_baseline.unrestorable``; reopened
    by the owner, it is leased only once C02 has recorded the start checkpoint (asmh.sched.task_effects).
    A non-AsmhError from the port (a crash) propagates: nothing is decided, the next controller turn routes again."""
    p = _task(engine, task_id)
    d = thaw(p.data)
    run_id = d.get("current_run_id")
    obs = d.get("obligation_set")
    if p.state != "VERIFYING" or d.get("kind") not in BUILD_TASK_KINDS:
        return {"task": task_id, "action": "NONE", "reason": f"task is {p.state} ({d.get('kind')})"}
    if not isinstance(obs, dict) or obs.get("by") != CONTROLLER["id"] or obs.get("run_id") != run_id:
        return {"task": task_id, "action": "NONE", "reason": "no obligation set of the current run recorded by the "
                                                             "verification controller"}
    # checkpoint 30 cold review C1 (finding 5): the `by` field alone is no proof (as the T12 guard): the set must be
    # the controller's own record (the committed event that last changed it is the controller's: ReadView.field_writer)
    with engine.store.read() as u:
        why = obligation_set_problem(ReadView(u), task_id)
    if why:
        return {"task": task_id, "action": "NONE", "reason": f"the obligation set is not the verification "
                                                             f"controller's own record: {why}"}
    stop = d.get("verification_stop")
    if isinstance(stop, Mapping) and stop.get("run_id") == run_id:
        return {"task": task_id, "action": "NONE", "reason": "the verification job of this run was stopped (T19 decides)"}
    if d.get("cancel_requested"):           # checkpoint 30 (E04): no repair or T10 of a task the owner cancels
        return {"task": task_id, "action": "NONE", "reason": "a cancel of the task was requested (T19 decides)"}
    failed = failed_obligations(obs)
    if not failed:
        own = own_tests_failed(obs)
        if own:     # level 1 (LLD C13.4): a failing rebuild or own test is a candidate failure, repaired like one
            return _repair(engine, p, obs, [], own, desk=desk, clock=clock)
        if skipped := [dict(f) for f in obs.get("own_tests_skipped") or [] if isinstance(f, Mapping) and f.get("check") and f.get("detail")]:
            return _repair(engine, p, obs, [], skipped, desk=desk, clock=clock)
        waiting = awaiting_semantic_review(obs)
        if waiting is not None:
            return _await_review(engine, p, obs, waiting, clock)
        undecided = undecided_obligations(obs)
        if undecided:
            again = _reverify(engine, p, obs, undecided, clock)
            if again is not None:
                return again
        return _t10(engine, p, "UNRECOVERABLE", "verification refused without a failing obligation of the candidate "
                    f"(missing, unverifiable, unsupported claim or evidence not current): {refusal}", clock)
    # CR-0026 (FR-VR-09 Option A): a protected test that passed on the task's last-good verified candidate and fails
    # on this one is observed PASS_TO_PASS_FAILED instead of TEST_FAILED, from the controller's own verified history
    # (asmh.verify.regression), BEFORE disputes: a test the last-good candidate passed is satisfiable, so it is never
    # disputed away (only obligations whose classes are exactly TEST_FAILED are counted there)
    p2p = observe_pass_to_pass(engine, task_id, obs, evidence_store=evidence_store)
    baseline = None
    if p2p.tests:
        baseline = {k: p2p.last_good[k] for k in ("kind", "task_id", "run_id", "candidate", "attempt_id", "checkpoint",
                                                   "seq", "workspace_snapshot_digest", "verified_baseline",
                                                   "merge_request", "commit", "tree") if k in p2p.last_good}
        baseline.setdefault("kind", p2p.baseline)
        if p2p.baseline in (START_BASELINE, INTEGRATION_BASELINE):
            # CR-0026 addendum: the restore target (C02's start checkpoint on the dependency's verified tree) is
            # recorded before the repair. Checkpoint 27 (CP26-05): when it cannot be, the verified regression is
            # KEPT and held (T10 in _repair), never downgraded to an ordinary failure repaired from the regressed work
            try:
                if start_checkpoint is None:
                    raise Conflict("no start checkpoint port composed")
                if p2p.baseline == INTEGRATION_BASELINE:
                    # CR-0030: C02's start checkpoint from the verified merge tree the task was leased on
                    cp = start_checkpoint(task_id, None, verified_baseline=p2p.last_good["verified_baseline"])
                else:
                    cp = start_checkpoint(task_id, p2p.last_good["task_id"])
                if cp.get("workspace_snapshot_digest") != baseline.get("workspace_snapshot_digest"):
                    raise Conflict("the start checkpoint does not hold the verified start tree")
                baseline["restore"] = {"run_id": cp["run_id"], "seq": cp["seq"],
                                       "workspace_snapshot_digest": cp["workspace_snapshot_digest"]}
            except AsmhError as e:
                baseline["restore"] = None
                baseline["unrestorable"] = f"{type(e).__name__}: {e}"[:300]
    unconfirmed = None
    if not p2p.tests and p2p.failing and ((p2p.baseline == START_BASELINE
                                           and not p2p.reason.startswith("ABSENT: the task has no dependency"))
                                          or p2p.baseline == INTEGRATION_BASELINE):
        # checkpoint 27 (CP26-05): a start baseline refused (several dependencies, a start tree that is not the
        # dependency's verified tree, an untrusted record ...) is recorded on the failure: visible, not silent
        unconfirmed = p2p.reason[:300]
    failed = with_pass_to_pass(failed, obs, p2p)
    p, _ = _dispute_tests(engine, p, failed, obs, store, clock)
    # the disputes raised on THIS run (idempotent: a repeated step after a crash finds the committed records). E2E-06:
    # each sets the run aside ONCE; the obligation was verified again since (build_jobs waits for its usable test), so
    # a failure now is the reworked test's and takes the normal route (defect report, T13), never another wait
    answered = {o for x in d.get("superseded_obligation_sets") or [] if isinstance(x, Mapping) and x.get("run_id") == run_id
                for o in x.get("disputed") or ()}
    disputed = sorted({r["obligation_id"] for r in _disputed_records(engine, d["project_id"])
                       if r.get("task") == task_id and run_id in (r.get("runs") or [])} - answered)
    if disputed and all(f["obligation_id"] in disputed for f in failed):
        return _set_aside(engine, p, obs, disputed, clock)
    failed = [f for f in failed if f["obligation_id"] not in disputed]
    regressed = any(f.get("pass_to_pass") for f in failed)
    # checkpoint 27 cold review (CP26-05): failing protected tests that passed on the single dependency's verified tree
    # while the task's start tree is UNPROVEN (not recorded at the lease, or not C02's record) may be a regression the
    # plane cannot confirm or restore: held (T10), never an ordinary repair from the possibly regressed work
    live = {f["obligation_id"] for f in failed}
    hold = {ob: ts for ob, ts in p2p.unproven.items() if ob in live} if not regressed and unconfirmed else {}
    return _repair(engine, p, obs, failed, [], desk=desk, clock=clock, baseline=baseline if regressed else None,
                   unconfirmed=None if regressed else unconfirmed, unproven=hold)


def own_tests_failed(obs: Mapping) -> list[dict]:
    """The level 1 checks (rebuild, the candidate's own tests) the controller observed the candidate FAIL on this run."""
    return [dict(f) for f in obs.get("own_test_failures") or [] if isinstance(f, Mapping) and f.get("level") == 1
            and f.get("outcome") in ("FAIL", "ERROR") and f.get("check")]


def _own_criterion(d: Mapping) -> str | None:
    """The criterion a level 1 defect report names: the task's own first acceptance criterion (the builder's own tests
    have no criterion of their own; the report says which own test failed)."""
    crits = sorted(str(c) for c in d.get("acceptance_criteria_refs") or [] if c)
    return crits[0] if crits else None


def _repair(engine: Any, p: Any, obs: Mapping, failed: list[dict], own: list[dict], *, desk: DefectReportDesk,
            clock: Callable[[], str], baseline: Mapping | None = None, unconfirmed: str | None = None,
            unproven: Mapping[str, Any] | None = None) -> dict:
    """Diagnose the candidate's failure (failing obligations, else failing level 1 checks), record ``last_failure``
    and, for a repairable diagnosis, deliver ONE sanitized defect report and fire T13; anything else T10.
    A confirmed regression whose restore could not be recorded (``baseline.unrestorable``) is held: T10, never T13."""
    task_id = p.entity_id
    d = thaw(p.data)
    run_id = d.get("current_run_id")
    attempt = int(d.get("attempt", 0) or 0)
    # V-RD-04: nothing of a candidate whose tree was refused was built, so that is the failure, not "it did not build"
    tree = next((f for f in own_tests_failed(obs) if f.get("failure_class") == TREE_REFUSED and f.get("reason")), None)
    classes = (TREE_REFUSED,) if tree is not None else tuple(sorted(
        {c for f in failed for c in f["failure_classes"]} if failed else {str(f["failure_class"]) for f in own}))
    facts = FailureFacts(task_id, attempt, obs.get("candidate"), classes, run_id)
    book = DiagnosisBook(project_id=d["project_id"], clock=clock, engine=engine)
    diag = book.current_for(facts) or book.record(facts)
    rclass = diag.recovery_class
    p = _task(engine, task_id)
    if not (isinstance(p.data.get("last_failure"), Mapping) and p.data["last_failure"].get("key") == facts.key):
        engine.record_data("task", task_id, {
            "last_failure": {"attempt": attempt, "candidate": obs.get("candidate"), "observed": list(classes),
                             "run_id": run_id, "key": facts.key, "source": "verification",
                             "obligations": [f["obligation_id"] for f in failed],
                             # CR-0026: the regressed protected tests (opaque handles and body digests, never test text)
                             **({"pass_to_pass": {f["obligation_id"]: f["pass_to_pass"] for f in failed
                                                  if f.get("pass_to_pass")}}
                                if any(f.get("pass_to_pass") for f in failed) else {}),
                             # CR-0026 addendum: which verified baseline they passed on (LAST_GOOD or START) and, for
                             # START, the start checkpoint the scheduler restores (asmh.sched.task_effects)
                             **({"regression_baseline": dict(baseline)} if baseline else {}),
                             # checkpoint 27 (CP26-05): why no start baseline confirmed a regression (kept visible)
                             **({"regression_unconfirmed": unconfirmed} if unconfirmed else {}),
                             # checkpoint 27 cold review: the tests a start tree that is not proven leaves undecided
                             **({"start_tree_unproven": {ob: [{"handle": h, "test_digest": dg} for h, dg in ts]
                                                         for ob, ts in sorted(unproven.items())}}
                                if unproven else {}),
                             **({} if failed else {"own_tests": sorted({f["check"] for f in own})})},
            "last_failure_class": rclass if rclass != "UNKNOWN" else "UNKNOWN"},
            expected_version=p.version, project_id=d["project_id"], actor=dict(CONTROLLER),
            note=(f"verification controller: candidate failed {len(failed)} obligation(s), {rclass}" if failed else
                  f"verification controller: candidate failed or skipped {len(own)} of its own level 1 check(s), {rclass}"))
        p = _task(engine, task_id)
    if baseline and baseline.get("unrestorable"):
        # checkpoint 27 (CP26-05): the verified regression keeps its diagnosis; repairing it from the regressed work
        # (T13 without a restore) is refused: held for the owner (T10: escalation, dependants blocked) until a
        # verified restore can be recorded (reopened: the scheduler's lease step records it, the lease waits for it)
        return _t10(engine, p, "UNRECOVERABLE", f"REGRESSION_UNRESTORABLE: diagnosis {rclass}: the confirmed "
                    f"regression against the verified {baseline.get('kind')} tree of "
                    f"{baseline.get('task_id') or baseline.get('verified_baseline')} has no "
                    f"restorable checkpoint ({baseline['unrestorable']}); not repaired from the regressed work",
                    clock)
    if unproven:
        # checkpoint 27 cold review (CP26-05): held for the owner (T10: escalation, dependants blocked); the tree the
        # task started on is not proven, so neither a confirmed regression (restore) nor an ordinary repair applies
        return _t10(engine, p, "UNRECOVERABLE", f"START_TREE_UNPROVEN: diagnosis {rclass}: protected test(s) of "
                    f"{', '.join(sorted(unproven))} passed on the verified tree the task started from (its dependency's "
                    f"or, CR-0030, the verified merge tree) and fail now, but that start is not proven "
                    f"({unconfirmed}); not repaired from possibly regressed work", clock)
    if rclass not in REPAIRABLE_CLASSES or diag.action not in ("REPAIR", "RETRY"):
        fc = "POLICY" if rclass == "POLICY" else "INFRA_LIMIT" if rclass in INFRA_CLASSES else "UNRECOVERABLE"
        return _t10(engine, p, fc, f"candidate failed verification; diagnosis {rclass}/{diag.action} is not "
                    "repairable by the builder", clock)
    defects = thaw(p.data.get(DEFECTS)) or {}
    last = (defects.get("reports") or [{}])[-1]
    if last.get("attempt") != attempt + 1:
        mine = {str(r.get("id")) for r in d.get("requirement_refs") or [] if isinstance(r, Mapping)}
        # prefer a failing criterion of the task's own requirements for the report
        crit = (next((c for f in failed for c in f["criteria"] if c.rsplit(".", 1)[0] in mine),
                     failed[0]["criteria"][0] if failed[0]["criteria"] else None) if failed else _own_criterion(d))
        if crit is None:
            return _t10(engine, p, "UNRECOVERABLE", "a failing obligation names no criterion of the task", clock)
        try:
            # minimal observation: requirement, criterion, failure class. The verifier's detail text names protected
            # tests, so none of it reaches the builder (the sanitizer would degrade it anyway).
            nr = next((f for f in failed if "SERVICE_NOT_READY" in f["failure_classes"] and f.get("facts")), None)
            try:
                if tree is not None:        # the controller's own sentence about the builder's own files
                    ob = Observation(_requirement_ref(d, crit, obs), crit, rclass, exception_message=tree["reason"])
                elif nr is not None:
                    crit = nr["criteria"][0] if nr["criteria"] else crit
                    ob = not_ready_observation(_requirement_ref(d, crit, obs), crit, rclass, nr["facts"])
                elif failed:
                    ob = Observation(_requirement_ref(d, crit, obs), crit, rclass)
                else:
                    # the builder's OWN failing tests (its files, nothing protected): which ones and how they failed
                    ob = Observation(_requirement_ref(d, crit, obs), crit, rclass, exception_message=next((
                        str(f["detail"]) for f in own if f.get("detail")), "") or "own test(s) "
                                     "failed in the clean rebuild: " + ", ".join(
                                         f"{f['check']} {f['outcome']} {f['failure_class']}" for f in own[:5]))
            except ValidationError as e:
                # run 31: deterministic, so never a ROUTE_ERROR re-tried every round; the task ends with the reason
                return _t10(engine, p, "UNRECOVERABLE", f"no defect report can be built for the builder: {e}", clock)
            report = desk.deliver(task_id, ob, ProtectedMaterial.build(()))
        except CapReached:
            state = _task(engine, task_id).state
            if state != "FAILED_TERMINAL":               # said only when it happened: else the wait is counted
                return {"task": task_id, "action": "T10_REFUSED", "reason": f"defect report cap reached, task {state}"}
            return {"task": task_id, "action": "T10", "failure_class": "UNRECOVERABLE",
                    "reason": "defect report cap reached (escalated)"}
        engine.put_record(REPORT_RECORD, report["id"], dict(report, failing_criteria=sorted(
            {c for f in failed for c in f["criteria"]}), **({} if failed else {"own_tests": sorted(
                {f["check"] for f in own})})), project_id=d["project_id"], actor=dict(CONTROLLER),
            idempotency_key=f"defect_report:{report['id']}")
        p = _task(engine, task_id)
    try:
        engine.transition(Command("task", task_id, "T13", p.version, dict(CONTROLLER),
                                  f"T13:{task_id}:{run_id}", d["project_id"], guard_inputs={"failure_class": rclass}))
    except PreconditionFailed as e:
        return {"task": task_id, "action": "T13_REFUSED", "reason": str(e), "failed": thaw(e.extensions.get("failed"))}
    return {"task": task_id, "action": "T13", "failure_class": rclass, "obligations": [f["obligation_id"] for f in failed],
            **({} if failed else {"own_tests": sorted({f["check"] for f in own})})}


def _disputed_records(engine: Any, project_id: str) -> list[dict]:
    with engine.store.read() as u:
        return [thaw(r.data) for r in u.projections.list(f"record:{DISPUTE_RECORD}")
                if r.data.get("project_id") == project_id]


class DefectDelivery:
    """Owner of the K2 outbox effect ``defect_report.deliver`` (C13.sanitizer): records the delivery of the task's
    latest defect report (the one T13 was guarded on) for the task's next run. Idempotent per event."""

    def __init__(self, engine: Any, clock: Callable[[], str]):
        self.engine, self.clock = engine, clock

    def deliver(self, item: Any) -> Mapping[str, Any] | None:
        a = thaw(item.args) or {}
        eid = a.get("entity_id")
        if a.get("machine") not in (None, "task") or not isinstance(eid, str):
            raise ValidationError("defect_report.deliver needs the task (fail closed)")
        rid = "art_" + str(item.event_id).split("_", 1)[-1]
        with self.engine.store.read() as u:
            prior = u.projections.get(f"record:{DELIVERY_RECORD}", rid)
            t = u.projections.get("task", eid)
        if prior is not None:
            return thaw(prior.data)
        if t is None:
            raise NotFound(f"task {eid}")
        last = ((thaw(t.data.get(DEFECTS)) or {}).get("reports") or [None])[-1]
        if not isinstance(last, Mapping) or not last.get("report_id"):
            raise ValidationError(f"task {eid} has no defect report to deliver (fail closed)")
        data = {"task_id": eid, "report_id": last["report_id"], "report_no": last.get("report_no"),
                "attempt": last.get("attempt"), "digest": last.get("digest"), "event_id": item.event_id,
                "delivered_at": self.clock(), "by": CONTROLLER["id"]}
        self.engine.put_record(DELIVERY_RECORD, rid, data, project_id=t.data["project_id"], actor=dict(CONTROLLER),
                               idempotency_key=f"deliver:{item.event_id}")
        return data

    def register(self, dispatcher: Any) -> None:
        dispatcher.register(DELIVER_EFFECT, DELIVER_OWNER, self.deliver)


def delivered_reports(view: Any, task_id: str) -> list[dict]:
    """The defect reports delivered to a task, oldest first (K5 defect-report bodies): what C's context of the task's
    next run shows (sanitized; never test text)."""
    out = []
    for r in view.projections(f"record:{DELIVERY_RECORD}"):
        if r.data.get("task_id") != task_id:
            continue
        rep = view.projection(f"record:{REPORT_RECORD}", r.data.get("report_id"))
        if rep is not None:
            out.append(thaw(rep.data))
    # by time first: the numbers start again when the owner reopens the task (SW3-07)
    return sorted(out, key=lambda x: (str(x.get("created_at")), x.get("report_no") or 0, x.get("id")))


__all__ = ["DISPUTE_AFTER", "DISPUTE_RECORD", "dispute_id", "not_ready_observation", "DELIVER_EFFECT", "DELIVER_OWNER", "DELIVERY_RECORD", "DefectDelivery", "REPORT_RECORD", "delivered_reports",
           "failed_obligations", "route_failed_verification"]
