"""CR-0026 (FR-VR-09, owner decision Option A; overlay governance/change-requests/CR-0026.regression-observation.md): the
controller observation class PASS_TO_PASS_FAILED.

A protected test that PASSED on the task's last-good verified candidate and FAILS on the candidate being verified is a
confirmed regression. The verification controller computes it deterministically from its OWN verified evidence history,
never from caller data, and reports it INSTEAD of TEST_FAILED for those tests (asmh.verify.failure_route); the rule
label PASS_TO_PASS_BROKEN it maps to (asmh.verify.recovery) diagnoses REGRESSION and takes precedence over concurrent
ordinary failures (asmh.verify.diagnosis.map_diagnosis), so the repair restarts from the last-good checkpoint
(asmh.sched.task_effects) and the dependants stay blocked until it succeeds.

Trust anchor (what is trusted, and who can write it):

1. ``record:last_good`` of the task (id checkpoint_id(task, 0)): written only by C02.checkpoints (actor
   ``asmh-checkpoints``) through the T12 outbox effect ``checkpoint.tag_last_good``. Every version of it in the
   hash-chained event log must carry that actor and the projection must equal its latest logged version. It names the
   verified run and candidate.
2. The T12 of that run: the task's K2 T12 event in the event log (VERIFYING -> SUCCEEDED), commanded by the verification
   controller (``asmh-verification-controller``), on that run, with the controller's obligation set of that run and
   candidate. Its ``attempt_id`` is the verification attempt the T12 guards accepted (the latest such version).
3. That attempt (``record:verification_attempt``, written only by the controller, hash-chained, read from the event log
   by ``attempts_of``; any problem disqualifies it): EXECUTED, subject this task, the same run and candidate; ``tests``
   lists {handle, test_digest, outcome} per obligation (CP20-04).
4. B's signed evidence store of the project: the attempt's evidence record for the obligation re-verifies on read
   (DSSE, controller signing identity), is not revoked, is bound to the attempt (``evidence_attempt_problems``: derived
   id, candidate, environment) and its outcome is PASS.

START BASELINE (CR-0026 addendum, approved 2026-12-21: option A, the base the task builds on): on the frozen K2
lifecycle a task records last-good only when it SUCCEEDS and a SUCCEEDED task only moves to INVALIDATED (T20), so a
running task never regresses against its OWN last-good. When the task has NO ``record:last_good`` at all, the baseline
is the verified tree the task STARTED from: the tree it was leased on, built from its dependency's verified state.

5. The task's ``depends_on`` (immutable task basis, admitted by the planner) names exactly ONE dependency D of the same
   project, and D is SUCCEEDED (several dependencies: the start tree is their integration, which no single verified
   checkpoint holds, so there is no start baseline; named residual of the addendum).
6. D's ``record:last_good`` is a tagged tree (not NO_WORK_TREE), written ONCE by C02.checkpoints (one logged version,
   actor ``asmh-checkpoints``, projection equal to it): on the frozen lifecycle a task's last-good is tagged once (one
   T12 per task), so a second version is a rewritten or rolled-back copy (OLDER COPY) and is not trusted.
7. The T12 of D that accepted that run and candidate (trust anchor 2 for D) precedes the task's FIRST lease (its first
   K2 T03 in the event log): the task was leased on that verified tree, never on an older one.
8. Trust anchors 3 and 4 for D's accepted attempt: a protected test of the SAME obligation, handle and body digest that
   PASSED there (B's signed, unrevoked PASS evidence bound to that attempt) and FAILS on the task's candidate is
   PASS_TO_PASS_FAILED. Restore target: the start checkpoint, i.e. a RUN checkpoint of the task's regressing run that
   C02.checkpoints records from D's last-good tree (``Checkpoints.tag_start``; the failure route calls it before T13
   and reports no start-baseline regression when it cannot be recorded), restored by the scheduler's RESTART
   (asmh.sched.task_effects).
9. Checkpoint 27 (CP26-05): the task ACTUALLY started on that tree. ``record:start_tree`` of the task (id = task id) is
   written only by C02.checkpoints (``Checkpoints.record_start_tree``, actor ``asmh-checkpoints``) in the scheduler's
   lease step: exactly one logged version, the projection equal to it, of this task and project, naming the run its
   FIRST T03 created and that lease's event seq, its event AFTER that lease and BEFORE the task's first T04 (no
   builder work in it), and a tree (commit, sha256 digest). Its digest must EQUAL the dependency's last-good tree
   digest (the tree of the verified candidate the signed passing tests ran on, anchor 6). Absent (a plane that records
   no start tree), empty, rewritten, another run or task, recorded after the run started, or another tree (an
   intervening sibling merge, any divergent start): no start baseline (UNBOUND START / DIVERGENT START ...): no
   confirmed regression is claimed and nothing is restored to a tree the task did not start from; the failure route
   records the refusal on the failure (``regression_unconfirmed``). A PROVEN divergent start is an ordinary failure.
   Checkpoint 27 cold review: an UNPROVEN start tree (every other refusal of this anchor: absent, also when the lease
   step could not record it, empty, altered, an older copy, another root, recorded after the run started) whose
   failing protected tests passed on the dependency's verified tree (``PassToPass.unproven``) is never repaired as an
   ordinary failure from possibly regressed work: the failure route holds the task (K2 T10, dependants blocked).

INTEGRATION BASELINE (CR-0030, owner decision 2026-12-21 11:07:45 UTC, "Verified integration baseline"; overlay
governance/change-requests/CR-0030.integration-baseline.md): a task with no own last-good whose start tree is NOT its
single dependency's verified tree (several or no dependencies, an intervening sibling merge, an untrusted start
baseline) and whose recorded start tree names the ``record:verified_baseline`` merge tree it was checked out from has
that merge tree as its baseline (``integration_history``, trust anchors I1-I5 there): a protected test passed on it
only with the integration verification's signed, unrevoked PASS evidence for the same obligation, handle and body
digest bound to that merge. Restore target: the RUN checkpoint C02 records from the start tree
(``Checkpoints.tag_start(verified_baseline=...)``). Applies when the project had a verified baseline of an
increment before the task's first lease (checkpoint 27 cold review 2: read from the RAW records, any writer, rewritten
or not, or a start tree naming one; ``NO_INTEGRATION`` otherwise: the START result stands). A broken anchor (an
untrusted record included) whose merge tree's integration verification shows the failing tests passed leaves the start
UNPROVEN (held, ``unproven``); a
proven start on a tree that is no verified baseline is no baseline (an ordinary failure, the refusal recorded).

A test counts as passed on the baseline only as the triple (obligation, handle, test_digest) with outcome PASS in 3 and
evidence passing 4. A task that HAS a last-good record never falls back to the start baseline (a broken own record
gives no history at all). The current failure is read from the controller's CURRENT attempt (the obligation set's
``attempt_id``; the same attempt checks, subject, run and candidate of the obligation set): tests with outcome FAIL.
The same candidate as last-good is never a regression. Anything absent, empty, altered or not verifying gives no
history: the failure stays an ordinary TEST_FAILED (LOCAL_DEFECT), the behaviour before CR-0026. Only protected
(level 2) tests have a body digest; the builder's own level 1 tests have no stable identity and are never classified.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from asmh.core.api import (BASELINE_WRITER, START_TREE, VERIFIED_BASELINE, AsmhError, LAST_GOOD, checkpoint_id,
                           first_lease, thaw)
from asmh.verify.attempts import COMMIT, attempts_of, evidence_attempt_problems
from asmh.verify.jobs import CONTROLLER

PASS_TO_PASS_FAILED = "PASS_TO_PASS_FAILED"
NO_LAST_GOOD = "ABSENT: the task has no last-good checkpoint"
LAST_GOOD_BASELINE, START_BASELINE, INTEGRATION_BASELINE = "LAST_GOOD", "START", "INTEGRATION"
NO_INTEGRATION = "ABSENT: no verified integration baseline of the project preceded the task's first lease"
CHECKPOINTS_WRITER = {"id": "asmh-checkpoints", "kind": "service"}     # C02.checkpoints (asmh.core.checkpoints)
_LG_TYPE = f"record:{LAST_GOOD}"
_ST_TYPE = f"record:{START_TREE}"
_VB_TYPE = f"record:{VERIFIED_BASELINE}"
_MR_TYPE = "record:merge_request"

Test = tuple[str, str]                    # (handle, test_digest)
DIVERGENT_START = "DIVERGENT START"       # a PROVEN start tree that is not the dependency's verified tree


@dataclass(frozen=True)
class PassToPass:
    """The controller's observation for one failing candidate: obligation -> the protected tests (handle, digest) that
    passed on the baseline and fail now; ``last_good`` {run_id, candidate, attempt_id} (START: also kind, task_id of
    the dependency, its last-good checkpoint, seq and tree digest) when a verified history was found;
    ``reason`` VERIFIED or why there is no history (ABSENT, EMPTY, ALTERED, ...)."""
    tests: Mapping[str, tuple[Test, ...]] = field(default_factory=dict)
    last_good: Mapping[str, str] | None = None
    reason: str = "ABSENT"
    failing: Mapping[str, tuple[Test, ...]] = field(default_factory=dict)   # every FAIL test of the current attempt
    # LAST_GOOD (the task's own), START (its dependency's verified tree) or INTEGRATION (CR-0030: the verified merge
    # tree it was leased on)
    baseline: str = LAST_GOOD_BASELINE
    # checkpoint 27 cold review (CP26-05): the tests that WOULD be PASS_TO_PASS_FAILED against the single dependency's
    # verified tree (anchors 5-8 hold) while the task's start tree is UNPROVEN (absent, empty, altered, an older copy,
    # another root, or recorded after the run started; never a proven divergent start): the failure route holds the
    # task (T10) instead of repairing possibly regressed work as an ordinary failure
    unproven: Mapping[str, tuple[Test, ...]] = field(default_factory=dict)


def _log(engine: Any, project_id: str, subjects: set[tuple[str, str]]) -> dict[tuple[str, str], list[dict]]:
    out: dict[tuple[str, str], list[dict]] = {}
    # checkpoint 27 cold review (NFR-PF-01): each subject's own events (store index events_subject), oldest first, not
    # the whole log
    with engine.store.read() as u:
        events = [ev for st, sid in sorted(subjects) for ev in u.events.of_subject(st, sid)]
    for ev in events:
        env = ev.envelope
        key = (env["subject"]["type"], env["subject"]["id"])
        if env["project_id"] != project_id or key not in subjects:
            continue
        payload = ev.payload or {}
        proj = payload.get("projection")
        if not isinstance(proj, Mapping):
            continue                                 # a refused command: no version was written
        out.setdefault(key, []).append({"version": proj.get("version"), "actor": thaw(env.get("actor")),
                                        "seq": env.get("seq"),
                                        "state": proj.get("state"),
                                        "transition": (payload.get("command") or {}).get("transition_id"),
                                        "data": {k: v for k, v in thaw(proj.get("data") or {}).items()
                                                 if k != "project_id"}})
    return out


def accepted_attempt_id(engine: Any, project_id: str, task_id: str, run_id: str, candidate: str,
                        log: Mapping | None = None) -> str | None:
    """The attempt the T12 of ``run_id`` accepted (trust anchor 2), from the task's event log; None when no such T12."""
    found = _accepted_t12(engine, project_id, task_id, run_id, candidate, log)
    return None if found is None else found[0]


def _accepted_t12(engine: Any, project_id: str, task_id: str, run_id: str, candidate: str,
                  log: Mapping | None = None) -> tuple[str, int] | None:
    """(attempt id, event seq) of the latest T12 of ``task_id`` that accepted ``run_id`` on ``candidate``."""
    versions = (log if log is not None else _log(engine, project_id, {("task", task_id)})).get(("task", task_id), [])
    found = None
    for v in versions:
        os_ = v["data"].get("obligation_set")
        if v["transition"] == "T12" and v["state"] == "SUCCEEDED" and v["actor"] == CONTROLLER \
                and v["data"].get("current_run_id") == run_id and isinstance(os_, Mapping) \
                and os_.get("by") == CONTROLLER["id"] and os_.get("run_id") == run_id \
                and os_.get("candidate") == candidate and isinstance(os_.get("attempt_id"), str):
            found = (os_["attempt_id"], v["seq"])
    return found


def first_lease_seq(engine: Any, project_id: str, task_id: str, log: Mapping | None = None) -> int | None:
    """The event seq of the task's FIRST K2 T03 (the lease it started on), from its event log; None: never leased."""
    versions = (log if log is not None else _log(engine, project_id, {("task", task_id)})).get(("task", task_id), [])
    seqs = [v["seq"] for v in versions if v["transition"] == "T03" and v["state"] == "LEASED"
            and isinstance(v["seq"], int)]
    return min(seqs) if seqs else None


def _attempt_problem(a: Mapping | None, task_id: str, run_id: str, candidate: str, kind: str = "task") -> str | None:
    if a is None:
        return "no such verification attempt"
    d = a.get("data") or {}
    if a.get("problems"):
        return f"attempt {a.get('id')} is not the controller's record: {a['problems'][0]}"
    if d.get("status") != "EXECUTED":
        return f"attempt {a.get('id')} is {d.get('status')}"
    if d.get("subject") != {"kind": kind, "id": task_id}:
        return f"attempt {a.get('id')} is another subject's"
    if d.get("run_id") != run_id or d.get("candidate") != candidate:
        return f"attempt {a.get('id')} is of another run or candidate"
    return None


def _lg_record(engine: Any, project_id: str, task_id: str) -> tuple[Any, dict | None]:
    with engine.store.read() as u:
        lg = u.projections.get(_LG_TYPE, checkpoint_id(task_id, 0))
    if lg is None:
        return None, None
    return lg, {k: v for k, v in thaw(lg.data).items() if k != "project_id"}


def _lg_names_run(lg: Any, lgd: Mapping, project_id: str, task_id: str) -> bool:
    run_id, cand = lgd.get("run_id"), lgd.get("candidate")
    return lg.data.get("project_id") == project_id and lgd.get("task_id") == task_id and lgd.get("tagged") is not False \
        and isinstance(run_id, str) and isinstance(cand, str) and bool(COMMIT.match(cand))


def last_good_history(engine: Any, project_id: str, task_id: str, evidence_store: Any,
                      attempts: Mapping[str, Mapping] | None = None) -> tuple[dict | None, frozenset, str]:
    """(last good {run_id, candidate, attempt_id} | None, {(obligation, handle, digest)} passed there, reason)."""
    lid = checkpoint_id(task_id, 0)
    lg, lgd = _lg_record(engine, project_id, task_id)
    if lg is None:
        return None, frozenset(), NO_LAST_GOOD
    if not _lg_names_run(lg, lgd, project_id, task_id):
        return None, frozenset(), "EMPTY: the last-good record names no verified run and candidate of this task"
    log = _log(engine, project_id, {(_LG_TYPE, lid), ("task", task_id)})
    versions = log.get((_LG_TYPE, lid), [])
    if not versions or any(v["actor"] != CHECKPOINTS_WRITER for v in versions) or versions[-1]["data"] != lgd:
        return None, frozenset(), "ALTERED: the last-good record is not C02.checkpoints' logged record"
    acc = _accepted_t12(engine, project_id, task_id, lgd["run_id"], lgd["candidate"], log)
    if acc is None:
        return None, frozenset(), f"ABSENT: no T12 of this task accepted run {lgd['run_id']} on {lgd['candidate']}"
    return _verified_tests(engine, project_id, task_id, lgd["run_id"], lgd["candidate"], acc[0], evidence_store,
                           attempts)


def _verified_tests(engine: Any, project_id: str, task_id: str, run_id: str, cand: str, aid: str, evidence_store: Any,
                    attempts: Mapping[str, Mapping] | None, kind: str = "task") -> tuple[dict | None, frozenset, str]:
    """Trust anchors 3 and 4: the protected tests the accepted attempt ``aid`` of ``task_id`` PASSED, each with B's
    signed, unrevoked PASS evidence bound to that attempt. CR-0030: ``kind`` merge_request reads the integration
    verification attempt of merge request ``task_id`` (anchor I5)."""
    if attempts is None:
        attempts = {a["id"]: a for a in attempts_of(engine, project_id)}
    a = attempts.get(aid)
    why = _attempt_problem(a, task_id, run_id, cand, kind)
    if why:
        return None, frozenset(), f"ALTERED: {why}"
    ref = {"run_id": run_id, "candidate": cand, "attempt_id": aid}
    tests = a["data"].get("tests")
    if not isinstance(tests, Mapping) or not tests:
        return ref, frozenset(), "EMPTY: the accepted attempt records no executed protected test"
    if evidence_store is None or getattr(evidence_store, "project_id", None) != project_id:
        return ref, frozenset(), "UNCONFIRMED: no signed evidence store of the project"
    try:
        revoked = evidence_store.revoked_ids()
    except AsmhError as e:
        return ref, frozenset(), f"UNCONFIRMED: revocations unreadable ({type(e).__name__})"
    passed = set()
    for ob, ts in sorted(tests.items()):
        eid = (a["data"].get("evidence_ids") or {}).get(ob)
        if not isinstance(eid, str) or eid in revoked:
            continue
        try:
            rec = evidence_store.get(eid)
        except AsmhError:
            continue                                 # not held, or rejected on re-verification
        if (rec.get("result") or {}).get("outcome") != "PASS" or rec.get("obligation_id") != ob \
                or evidence_attempt_problems(rec, a):
            continue
        for t in ts or ():
            if isinstance(t, Mapping) and t.get("outcome") == "PASS" and t.get("handle") and t.get("test_digest"):
                passed.add((str(ob), str(t["handle"]), str(t["test_digest"])))
    return ref, frozenset(passed), "VERIFIED" if passed else "EMPTY: no signed PASS of a protected test on the baseline"


def start_history(engine: Any, project_id: str, task_id: str, evidence_store: Any,
                  attempts: Mapping[str, Mapping] | None = None, unproven: dict | None = None
                  ) -> tuple[dict | None, frozenset, str]:
    """The START baseline (trust anchors 5-8): (ref {kind START, task_id of the dependency, run_id, candidate,
    attempt_id, checkpoint, seq, workspace_commit, workspace_snapshot_digest} | None, the (obligation, handle, digest)
    the dependency's verified tree passed, reason). ``unproven`` (checkpoint 27 cold review): when only trust anchor 9
    fails with an UNPROVEN start tree (not a proven divergent start), what the dependency's verified tree passed is
    put there under "passed" (the refusal is returned as before)."""
    with engine.store.read() as u:
        t = u.projections.get("task", task_id)
        deps = list((t.data.get("depends_on") or ()) if t is not None else ())
        dep = u.projections.get("task", deps[0]) if len(deps) == 1 and isinstance(deps[0], str) else None
    if t is None or t.data.get("project_id") != project_id:
        return None, frozenset(), "ABSENT: no task of this project"
    if not deps:
        return None, frozenset(), "ABSENT: the task has no dependency: it started from no verified tree of a task"
    if len(deps) != 1:
        return None, frozenset(), (f"ABSENT: {len(deps)} dependencies: the start tree is their integration, which no "
                                   "single verified checkpoint holds")
    if dep is None or dep.data.get("project_id") != project_id:
        return None, frozenset(), "ALTERNATE ROOT: the dependency is not a task of this project"
    if dep.state != "SUCCEEDED":
        return None, frozenset(), f"ABSENT: the dependency is {dep.state}, not SUCCEEDED"
    d_id = dep.entity_id
    lid = checkpoint_id(d_id, 0)
    lg, lgd = _lg_record(engine, project_id, d_id)
    if lg is None:
        return None, frozenset(), "ABSENT: the dependency has no last-good checkpoint"
    if not _lg_names_run(lg, lgd, project_id, d_id) or not lgd.get("checkpoint") \
            or not isinstance(lgd.get("seq"), int) or not lgd.get("workspace_commit") \
            or not str(lgd.get("workspace_snapshot_digest") or "").startswith("sha256:"):
        return None, frozenset(), "EMPTY: the dependency's last-good names no verified tree"
    log = _log(engine, project_id, {(_LG_TYPE, lid), ("task", d_id), ("task", task_id), (_ST_TYPE, task_id)})
    versions = log.get((_LG_TYPE, lid), [])
    if not versions or any(v["actor"] != CHECKPOINTS_WRITER for v in versions) or versions[-1]["data"] != lgd:
        return None, frozenset(), "ALTERED: the dependency's last-good is not C02.checkpoints' logged record"
    if len(versions) != 1:
        return None, frozenset(), (f"OLDER COPY: the dependency's last-good was written {len(versions)} times (one T12 "
                                   "per task: a rewritten or rolled-back copy)")
    acc = _accepted_t12(engine, project_id, d_id, lgd["run_id"], lgd["candidate"], log)
    if acc is None:
        return None, frozenset(), f"ABSENT: no T12 of the dependency accepted run {lgd['run_id']}"
    leased = first_lease_seq(engine, project_id, task_id, log)
    if leased is None or acc[1] >= leased:
        return None, frozenset(), ("OLDER COPY: the task was not leased on the dependency's verified tree (its first "
                                   "lease precedes that T12)")
    unbound = start_tree_problem(engine, project_id, task_id, leased, lgd["workspace_snapshot_digest"], log)
    if unbound:
        if unproven is not None and not unbound.startswith(DIVERGENT_START):
            ref, passed, _ = _verified_tests(engine, project_id, d_id, lgd["run_id"], lgd["candidate"], acc[0],
                                             evidence_store, attempts)
            unproven["passed"] = passed if ref is not None else frozenset()
        return None, frozenset(), unbound
    ref, passed, reason = _verified_tests(engine, project_id, d_id, lgd["run_id"], lgd["candidate"], acc[0],
                                          evidence_store, attempts)
    if ref is None:
        return None, passed, reason
    return dict(ref, kind=START_BASELINE, task_id=d_id, checkpoint=lgd["checkpoint"], seq=lgd["seq"],
                workspace_commit=lgd["workspace_commit"], start_tree=lgd["workspace_snapshot_digest"],
                workspace_snapshot_digest=lgd["workspace_snapshot_digest"]), passed, reason


def start_tree_problem(engine: Any, project_id: str, task_id: str, leased: int, verified_digest: str,
                       log: Mapping | None = None) -> str | None:
    """Trust anchor 9: why the task's recorded start tree does not bind the start baseline (None: it does, the task
    was leased on the verified tree ``verified_digest``). ``leased``: the event seq of the task's first T03."""
    spd, why = start_tree_record(engine, project_id, task_id, leased, log)
    if why:
        return why
    if spd["workspace_snapshot_digest"] != verified_digest:
        return (f"{DIVERGENT_START}: the task was leased on tree {spd['workspace_snapshot_digest']}, not its "
                f"dependency's verified tree {verified_digest} (an intervening merge or another start)")
    return None


def start_tree_record(engine: Any, project_id: str, task_id: str, leased: int,
                      log: Mapping | None = None) -> tuple[dict | None, str | None]:
    """Trust anchor 9 without the comparison: (the task's start tree record, None) when it is C02's record written
    once at the task's first lease, before its run started; (None, why) otherwise (an UNPROVEN start tree)."""
    with engine.store.read() as u:
        sp = u.projections.get(_ST_TYPE, task_id)
    if sp is None:
        return None, ("UNBOUND START: no start tree of the task was recorded at its lease (C02.checkpoints "
                      "record:start_tree): the tree it started on is unknown")
    spd = {k: v for k, v in thaw(sp.data).items() if k != "project_id"}
    if log is None or (_ST_TYPE, task_id) not in log:
        log = {**(log or {}), **_log(engine, project_id, {(_ST_TYPE, task_id), ("task", task_id)})}
    versions = log.get((_ST_TYPE, task_id), [])
    if not versions or any(v["actor"] != CHECKPOINTS_WRITER for v in versions) or versions[-1]["data"] != spd:
        return None, "ALTERED: the task's start tree is not C02.checkpoints' logged record"
    if len(versions) != 1:
        return None, (f"OLDER COPY: the task's start tree was written {len(versions)} times (recorded once at the "
                      "lease: a rewritten or rolled-back copy)")
    if not spd.get("workspace_commit") or not str(spd.get("workspace_snapshot_digest") or "").startswith("sha256:") \
            or not isinstance(spd.get("run_id"), str) or not isinstance(spd.get("lease_seq"), int):
        return None, "EMPTY: the task's start tree record names no tree"
    task_versions = log.get(("task", task_id), [])
    first = first_lease(engine, project_id, task_id)            # (seq, the run that lease created), from the log
    if sp.data.get("project_id") != project_id or spd.get("task_id") != task_id or first is None \
            or (spd["lease_seq"], spd["run_id"]) != first or first[0] != leased:
        return None, ("ALTERNATE ROOT: the start tree names another task, run or lease than the run the task's first "
                      "lease created")
    at = versions[0]["seq"]
    started = [v["seq"] for v in task_versions if v["transition"] == "T04" and isinstance(v["seq"], int)]
    if not isinstance(at, int) or at <= leased or (started and at >= min(started)):
        return None, ("UNBOUND START: the start tree was recorded after the task's run started (or before its "
                      "lease): it is not the tree the task was leased on")
    return spd, None


def first_start_tree(engine: Any, project_id: str, task_id: str) -> dict | None:
    """What C02.checkpoints recorded first as the start of the task, in the lease step of its first lease and before its run started
    (V-WB-03: the commit its change is measured from). The log is read and not the record: a copy written later, by whomever, does
    not move the start. None: C02 recorded nothing there. That a rewritten record proves no baseline: `start_tree_record`."""
    log = _log(engine, project_id, {(_ST_TYPE, task_id), ("task", task_id)})
    versions, leased = log.get((_ST_TYPE, task_id), []), first_lease_seq(engine, project_id, task_id, log)
    if not versions or leased is None or versions[0]["actor"] != CHECKPOINTS_WRITER:
        return None
    at, d = versions[0]["seq"], versions[0]["data"]
    started = min((v["seq"] for v in log.get(("task", task_id), []) if v["transition"] == "T04" and isinstance(v["seq"], int)), default=None)
    if not isinstance(at, int) or at <= leased or (started is not None and at >= started) or d.get("task_id") != task_id:
        return None
    return d


def _trusted_baselines(engine: Any, project_id: str, before: int) -> list[dict]:
    """Anchor I2 for every candidate: the project's record:verified_baseline records of an integrated increment
    (sequence >= 1) written ONCE by the integration controller (one logged version, its projection equal to it) whose
    event precedes the event seq ``before`` (the task's first lease), as {id, seq, data}."""
    with engine.store.read() as u:
        recs = [(p.entity_id, {k: v for k, v in thaw(p.data).items() if k != "project_id"})
                for p in u.projections.list(_VB_TYPE) if p.data.get("project_id") == project_id]
    if not recs:
        return []
    log = _log(engine, project_id, {(_VB_TYPE, rid) for rid, _ in recs})
    out = []
    for rid, d in recs:
        vs = log.get((_VB_TYPE, rid), [])
        seq = d.get("sequence")
        if len(vs) == 1 and vs[0]["actor"] == BASELINE_WRITER and vs[0]["data"] == d and isinstance(vs[0]["seq"], int) \
                and vs[0]["seq"] < before and isinstance(seq, int) and not isinstance(seq, bool) and seq >= 1:
            out.append({"id": rid, "seq": vs[0]["seq"], "data": d})
    return out


def _raw_baselines(engine: Any, project_id: str, before: int) -> list[dict]:
    """CR-0030 applicability (cold review 2 of checkpoint 27): EVERY record:verified_baseline of the project with a
    logged version (this project's event log, any writer, any later rewrite) whose event precedes the event seq
    ``before`` (the task's first lease), as {id, versions: [its logged versions]}; a record every version of
    which is the owner-accepted intake (sequence exactly 0) is not an integrated increment and is left out. Trust is
    decided elsewhere (``_trusted_baselines``): an untrusted record still makes the rule apply, so a rewritten,
    rolled-back or forged baseline leads to the unproven (hold) path, never to NO_INTEGRATION."""
    with engine.store.read() as u:
        ids = [p.entity_id for p in u.projections.list(_VB_TYPE)]   # every project: data.project_id may be altered
    if not ids:
        return []
    log = _log(engine, project_id, {(_VB_TYPE, rid) for rid in ids})
    out = []
    for rid in ids:
        vs = log.get((_VB_TYPE, rid), [])
        if not any(isinstance(v["seq"], int) and v["seq"] < before for v in vs):
            continue
        seqs = [v["data"].get("sequence") for v in vs]
        if all(type(x) is int and x == 0 for x in seqs):
            continue
        out.append({"id": rid, "versions": vs})
    return out


def _untrusted_named(raw: list[dict], prior: list[dict], before: int, spd: Mapping) -> list[str]:
    """The untrusted baselines (raw, not in ``prior``) one of whose versions logged before the lease names exactly the
    start tree's merge commit and Git tree: the task was checked out from a verified baseline that no longer proves."""
    trusted = {b["id"] for b in prior}
    return sorted(r["id"] for r in raw if r["id"] not in trusted and any(
        isinstance(v["seq"], int) and v["seq"] < before and v["data"].get("commit") == spd.get("head")
        and v["data"].get("tree") == spd.get("tree") for v in r["versions"]))


def _merge_request_problem(engine: Any, project_id: str, mr_id: Any, commit: str, tree: str) -> tuple[dict | None, str]:
    """Anchor I3: the merge request a verified baseline names is the integration controller's record (every logged
    version by it, the projection equal to the latest), MERGED and reconciled MATCH with exactly that merge commit and
    tree, and its integration verification ran on that tree and PASSED. Returns (merge request data, "") or (None, why)."""
    if not isinstance(mr_id, str):
        return None, "EMPTY: the verified baseline names no merge request"
    with engine.store.read() as u:
        p = u.projections.get(_MR_TYPE, mr_id)
    if p is None or p.data.get("project_id") != project_id:
        return None, f"ALTERNATE ROOT: merge request {mr_id} is not a merge request of this project"
    d = {k: v for k, v in thaw(p.data).items() if k != "project_id"}
    vs = _log(engine, project_id, {(_MR_TYPE, mr_id)}).get((_MR_TYPE, mr_id), [])
    if not vs or any(v["actor"] != BASELINE_WRITER for v in vs) or vs[-1]["data"] != d:
        return None, f"ALTERED: merge request {mr_id} is not the integration controller's logged record"
    rc = d.get("reconciliation") if isinstance(d.get("reconciliation"), Mapping) else {}
    iv = d.get("integration") if isinstance(d.get("integration"), Mapping) else {}
    rec = iv.get("record") if isinstance(iv.get("record"), Mapping) else {}
    if d.get("status") != "MERGED" or rc.get("status") != "MATCH" or rc.get("merge_commit") != commit \
            or rc.get("merged_tree") != tree or rc.get("tested_tree") != tree:
        return None, f"ALTERNATE ROOT: merge request {mr_id} did not merge exactly {commit} with tree {tree}"
    if rec.get("tree") != tree or rec.get("outcome") != "PASS" or rec.get("merge_request") != mr_id:
        return None, f"ALTERED: merge request {mr_id}'s integration verification is not a PASS of tree {tree}"
    return d, ""


def _merge_tree_passed(engine: Any, project_id: str, tree: Any, evidence_store: Any,
                       attempts: Mapping[str, Mapping]) -> frozenset:
    """For a HOLD only (never a confirmed regression): the protected tests the integration verification of a merge
    of exactly ``tree`` PASSED (a merged, reconciled merge request of the integration controller whose attempt's
    signed, unrevoked PASS evidence verifies), read without any verified-baseline record."""
    if not isinstance(tree, str) or not tree:
        return frozenset()
    with engine.store.read() as u:
        mrs = [(p.entity_id, thaw(p.data)) for p in u.projections.list(_MR_TYPE)
               if p.data.get("project_id") == project_id]
    out: set = set()
    for mr_id, d in mrs:
        rc = d.get("reconciliation") if isinstance(d.get("reconciliation"), Mapping) else {}
        if rc.get("merged_tree") != tree:
            continue
        md, why = _merge_request_problem(engine, project_id, mr_id, rc.get("merge_commit"), tree)
        iv = (md or {}).get("integration") or {}
        if why or not isinstance(iv.get("attempt_id"), str) or not isinstance(iv.get("commit"), str):
            continue
        a = attempts.get(iv["attempt_id"])
        ref, passed, _ = _verified_tests(engine, project_id, mr_id, (a or {}).get("data", {}).get("run_id"),
                                         iv["commit"], iv["attempt_id"], evidence_store, attempts, "merge_request")
        out |= set(passed) if ref is not None else set()
    return frozenset(out)


def integration_history(engine: Any, project_id: str, task_id: str, evidence_store: Any,
                        attempts: Mapping[str, Mapping] | None = None, unproven: dict | None = None
                        ) -> tuple[dict | None, frozenset, str]:
    """CR-0030 (owner decision 2026-12-21, "Verified integration baseline"): the INTEGRATION baseline of a task with no
    own last-good: (ref {kind INTEGRATION, verified_baseline, merge_request, commit, tree, sequence, run_id, candidate
    (the prospective merge commit), attempt_id, workspace_snapshot_digest, start_tree} | None, the (obligation, handle,
    digest) the integration verification of that merge tree PASSED, reason). NO_INTEGRATION (the rule does not apply)
    only when NO record:verified_baseline of an increment of the project was logged before the task's first lease (any
    writer, trusted or not: the RAW records, ``_raw_baselines``) and the task's start tree names none; applicability
    never depends on trust (checkpoint 27 cold review 2: rewriting every earlier baseline must not switch the rule
    off). ``unproven``: when the anchors are broken (an untrusted record included) but the start tree (or, unproven,
    the latest trusted verified baseline before the lease, or with none every merge tree an untrusted one named) is a
    merge tree whose integration verification passed tests, those are put under "passed" (a hold, never a confirmed
    regression).

    Trust anchors (what is trusted, and who can write it):

    I1. ``record:start_tree`` of the task (C02.checkpoints, written once in the scheduler's lease step: anchor 9's
        checks without the comparison, ``start_tree_record``). It names the Git ``tree`` of the snapshot, the work
        tree's ``head`` and, when C02 found the work tree to be a clean checkout of a verified baseline's merge commit,
        ``verified_baseline`` {id, commit, tree, sequence}. No such entry: the task was leased on a tree that is no
        verified baseline (DIVERGENT START: a PROVEN start, no baseline, an ordinary failure).
    I2. That ``record:verified_baseline`` (D's integration controller only, actor asmh-integration-controller): of
        this project, exactly one logged version, the projection equal to it, its event BEFORE the task's first lease,
        sequence >= 1, its commit and tree equal to the start tree's head and tree; its gate evidence re-verified in
        B's store at use (signed, unrevoked, PASS, of the merged candidate).
    I3. The merge request it names (``_merge_request_problem``): the integration controller's record, MERGED,
        reconciled MATCH with that merge commit and tree, its integration verification of that tree PASS, naming the
        same attempt and prospective merge commit as the baseline's ``integration``.
    I4. The baseline's ``integration`` {digest, attempt_id, commit}: the verification attempt of the merge tree
        (``record:verification_attempt``, the verification controller's hash-chained record, subject {kind
        merge_request, id}, EXECUTED, candidate = the prospective merge commit, which has the merge commit's tree and
        parents: asmh.verify.integration verify_merge_tree, reconcile).
    I5. B's signed evidence store of the project: the attempt's evidence for the obligation re-verifies, is not revoked,
        is bound to that attempt and is PASS; the attempt lists the test (handle, body digest) PASS (CP20-04).
    """
    with engine.store.read() as u:
        t = u.projections.get("task", task_id)
    if t is None or t.data.get("project_id") != project_id:
        return None, frozenset(), "ABSENT: no task of this project"
    log = _log(engine, project_id, {("task", task_id), (_ST_TYPE, task_id)})
    leased = first_lease_seq(engine, project_id, task_id, log)
    if leased is None:
        return None, frozenset(), NO_INTEGRATION
    prior = _trusted_baselines(engine, project_id, leased)
    # applicability is decided from the RAW records (cold review 2): any verified baseline of the project logged before
    # the lease, trusted or not, or a start tree naming one; only the TRUSTED ones (``prior``) can prove a regression
    raw = _raw_baselines(engine, project_id, leased)
    spd, why = start_tree_record(engine, project_id, task_id, leased, log)
    if not prior and not raw and (why or not isinstance(spd.get("verified_baseline"), Mapping)):
        return None, frozenset(), NO_INTEGRATION
    if attempts is None:
        attempts = {a["id"]: a for a in attempts_of(engine, project_id)}
    if why:
        if unproven is not None:          # the tree the increment workspace port would have checked out
            if prior:
                latest = max(prior, key=lambda b: b["data"]["sequence"])
                trees = {latest["data"].get("tree")}
            else:                         # no trusted baseline: every merge tree an untrusted one named before the lease
                trees = {v["data"].get("tree") for r in raw for v in r["versions"]
                         if isinstance(v["seq"], int) and v["seq"] < leased}
            unproven["passed"] = frozenset().union(*(_merge_tree_passed(engine, project_id, t, evidence_store,
                                                                         attempts) for t in sorted(trees, key=str)))
        return None, frozenset(), why
    if "verified_baseline" not in spd:
        untrusted = _untrusted_named(raw, prior, leased, spd)
        if untrusted:
            # C02 found no trusted baseline at the lease because the one the task was checked out from was already
            # rewritten, rolled back or forged: an UNPROVEN start (held when the merge tree's verification passed
            # the failing tests), never a proven divergent start
            if unproven is not None:
                unproven["passed"] = _merge_tree_passed(engine, project_id, spd.get("tree"), evidence_store, attempts)
            return None, frozenset(), (f"UNPROVEN START: the task was leased on merge tree {spd.get('tree')} of "
                                       f"verified baseline {untrusted[0]}, which is not the integration controller's "
                                       "once-written record (rewritten, rolled back or written by another writer)")
        return None, frozenset(), (f"{DIVERGENT_START}: the task was leased on tree {spd.get('tree')} (commit "
                                   f"{spd.get('head')}), which is no verified integration baseline's merge tree")
    b, why = _baseline_of_start(engine, project_id, spd, prior)
    if why:
        if unproven is not None:
            unproven["passed"] = _merge_tree_passed(engine, project_id, spd.get("tree"), evidence_store, attempts)
        return None, frozenset(), why
    bd = b["data"]
    bad = _baseline_evidence_problem(bd, project_id, evidence_store)
    if bad:
        return None, frozenset(), bad
    integ = bd.get("integration") if isinstance(bd.get("integration"), Mapping) else {}
    aid, cand = integ.get("attempt_id"), integ.get("commit")
    if not isinstance(aid, str) or not isinstance(cand, str):
        return None, frozenset(), ("ABSENT: the verified baseline records no integration verification attempt (no "
                                   "per-test evidence of the merge tree)")
    mr_id = bd.get("merge_request")
    a = attempts.get(aid)
    ref, passed, reason = _verified_tests(engine, project_id, mr_id, (a or {}).get("data", {}).get("run_id"), cand,
                                          aid, evidence_store, attempts, "merge_request")
    if ref is None:
        return None, passed, reason
    return dict(ref, kind=INTEGRATION_BASELINE, verified_baseline=b["id"], merge_request=mr_id, commit=bd["commit"],
                tree=bd["tree"], sequence=bd["sequence"], workspace_snapshot_digest=spd["workspace_snapshot_digest"],
                start_tree=spd["workspace_snapshot_digest"]), passed, reason


def _baseline_evidence_problem(bd: Mapping, project_id: str, evidence_store: Any) -> str | None:
    """Anchor I2, at use: the gate evidence the verified baseline rests on re-verifies in B's store of the project
    (DSSE on read), is not revoked, is PASS and binds the merged candidate (``verified_commit``); None: it does."""
    if evidence_store is None or getattr(evidence_store, "project_id", None) != project_id:
        return "UNCONFIRMED: no signed evidence store of the project"
    ids = bd.get("evidence")
    if not isinstance(ids, (list, tuple)) or not ids:
        return "EMPTY: the verified baseline names no evidence"
    try:
        revoked = evidence_store.revoked_ids()
    except AsmhError as e:
        return f"UNCONFIRMED: revocations unreadable ({type(e).__name__})"
    for eid in ids:
        try:
            rec = evidence_store.get(eid) if eid not in revoked else None
        except AsmhError:
            rec = None
        if rec is None or rec.get("project_id") != project_id or (rec.get("result") or {}).get("outcome") != "PASS" \
                or (rec.get("subject") or {}).get("source_commit") != bd.get("verified_commit"):
            return (f"UNCONFIRMED: the verified baseline's evidence {eid} does not re-verify as signed, unrevoked PASS "
                    "evidence of the merged candidate")
    return None


def _baseline_of_start(engine: Any, project_id: str, spd: Mapping, prior: list[dict]) -> tuple[dict | None, str]:
    """Anchors I2 and I3 for the verified baseline the start tree names: (baseline {id, seq, data}, "") or (None, why)."""
    vb = spd.get("verified_baseline")
    if not isinstance(vb, Mapping) or not isinstance(vb.get("id"), str) or not vb.get("commit") or not vb.get("tree"):
        return None, "EMPTY: the start tree names no verified baseline (id, commit and tree)"
    if (vb.get("commit"), vb.get("tree")) != (spd.get("head"), spd.get("tree")):
        return None, (f"ALTERNATE ROOT: the start tree names verified baseline {vb.get('id')} of another merge tree "
                      f"than the one the task was leased on ({spd.get('head')})")
    bid = vb["id"]
    with engine.store.read() as u:
        p = u.projections.get(_VB_TYPE, bid)
    if p is None or p.data.get("project_id") != project_id:
        return None, f"ALTERNATE ROOT: {bid} is not a verified baseline of this project"
    d = {k: v for k, v in thaw(p.data).items() if k != "project_id"}
    vs = _log(engine, project_id, {(_VB_TYPE, bid)}).get((_VB_TYPE, bid), [])
    if not vs or any(v["actor"] != BASELINE_WRITER for v in vs) or vs[-1]["data"] != d:
        return None, f"ALTERED: verified baseline {bid} is not the integration controller's logged record"
    if len(vs) != 1:
        return None, (f"OLDER COPY: verified baseline {bid} was written {len(vs)} times (written once per merge: a "
                      "rewritten or rolled-back copy)")
    hit = [b for b in prior if b["id"] == bid]
    if not hit:
        return None, (f"UNBOUND START: verified baseline {bid} was not recorded before the task's first lease (or is "
                      "the owner-accepted intake, sequence 0)")
    if (d.get("commit"), d.get("tree"), d.get("sequence")) != (vb.get("commit"), vb.get("tree"), vb.get("sequence")):
        return None, f"ALTERNATE ROOT: verified baseline {bid} is not the merge tree the start tree names"
    md, why = _merge_request_problem(engine, project_id, d.get("merge_request"), d["commit"], d["tree"])
    if why:
        return None, why
    integ = d.get("integration") if isinstance(d.get("integration"), Mapping) else {}
    miv = md.get("integration") or {}
    if integ.get("attempt_id") and ((miv.get("attempt_id"), miv.get("commit")) !=
                                    (integ.get("attempt_id"), integ.get("commit"))):
        return None, (f"ALTERED: verified baseline {bid} names another integration attempt than its merge request "
                      f"{d.get('merge_request')}")
    return hit[0], ""


def failing_tests(attempt_tests: Mapping[str, Iterable[Mapping]] | None) -> dict[str, tuple[Test, ...]]:
    """obligation -> (handle, digest) of the protected tests an attempt observed FAIL."""
    out: dict[str, set] = {}
    for ob, ts in (attempt_tests or {}).items():
        for t in ts or ():
            if isinstance(t, Mapping) and t.get("outcome") == "FAIL" and t.get("handle") and t.get("test_digest"):
                out.setdefault(str(ob), set()).add((str(t["handle"]), str(t["test_digest"])))
    return {k: tuple(sorted(v)) for k, v in sorted(out.items())}


def pass_to_pass_tests(passed: frozenset, attempt_tests: Mapping[str, Iterable[Mapping]] | None
                       ) -> dict[str, tuple[Test, ...]]:
    """obligation -> the tests that FAIL now and passed on last-good: same obligation, handle AND body digest."""
    out = {ob: tuple(t for t in ts if (ob, *t) in passed) for ob, ts in failing_tests(attempt_tests).items()}
    return {ob: ts for ob, ts in out.items() if ts}


def observe_pass_to_pass(engine: Any, task_id: str, obs: Mapping, *, evidence_store: Any) -> PassToPass:
    """The controller's PASS_TO_PASS_FAILED observation for the obligation set ``obs`` it recorded on the task."""
    with engine.store.read() as u:
        t = u.projections.get("task", task_id)
    if t is None or not isinstance(obs, Mapping) or obs.get("by") != CONTROLLER["id"]:
        return PassToPass(reason="ABSENT: no obligation set recorded by the verification controller")
    pid = t.data.get("project_id")
    attempts = {a["id"]: a for a in attempts_of(engine, pid)}
    cur = attempts.get(obs.get("attempt_id")) if isinstance(obs.get("attempt_id"), str) else None
    why = _attempt_problem(cur, task_id, obs.get("run_id"), obs.get("candidate"))
    if why:
        return PassToPass(reason=f"ABSENT: current attempt: {why}")
    failing = failing_tests(cur["data"].get("tests"))
    lg, passed, reason = last_good_history(engine, pid, task_id, evidence_store, attempts)
    kind = LAST_GOOD_BASELINE
    unproven: dict = {}
    if lg is None and reason == NO_LAST_GOOD:        # only a task with NO last-good record starts from a start baseline
        lg, passed, reason = start_history(engine, pid, task_id, evidence_store, attempts, unproven)
        kind = START_BASELINE
        if lg is None:
            # CR-0030: not its single dependency's verified tree (several or no dependencies, an intervening merge, an
            # untrusted record): the verified integration baseline it was leased on, when the project had one
            got: dict = {}
            ilg, ipassed, ireason = integration_history(engine, pid, task_id, evidence_store, attempts, got)
            if ireason != NO_INTEGRATION:
                lg, passed, reason, kind = ilg, ipassed, ireason, INTEGRATION_BASELINE
                unproven["passed"] = frozenset(unproven.get("passed") or ()) | frozenset(got.get("passed") or ())
    if lg is None or not passed:
        return PassToPass(last_good=lg, reason=reason, failing=failing, baseline=kind,
                          unproven=pass_to_pass_tests(unproven.get("passed") or frozenset(), cur["data"].get("tests")))
    if lg["candidate"] == obs.get("candidate"):
        return PassToPass(last_good=lg, reason="SAME_CANDIDATE: the baseline candidate itself", failing=failing,
                          baseline=kind)
    return PassToPass(pass_to_pass_tests(passed, cur["data"].get("tests")), lg, reason, failing, kind)


def with_pass_to_pass(failed: list[dict], obs: Mapping, p2p: PassToPass) -> list[dict]:
    """The failing obligations with PASS_TO_PASS_FAILED reported INSTEAD of TEST_FAILED for the regressed tests:
    TEST_FAILED stays only when another test of the obligation failed without such history, or a non-protected-test
    result of the obligation failed TEST_FAILED (concurrent ordinary failure, kept so the diagnosis records it)."""
    out = []
    for f in failed:
        ob = f["obligation_id"]
        hits = p2p.tests.get(ob) or ()
        if not hits:
            out.append(f)
            continue
        others = set(p2p.failing.get(ob) or ()) - set(hits)
        n_l2 = sum(1 for x in obs.get("failures") or () if isinstance(x, Mapping) and x.get("obligation_id") == ob
                   and x.get("failure_class") == "TEST_FAILED" and x.get("outcome") == "FAIL")
        ordinary = bool(others) or n_l2 > len(p2p.failing.get(ob) or ())
        classes = set(f["failure_classes"])
        if not ordinary:
            classes.discard("TEST_FAILED")
        classes.add(PASS_TO_PASS_FAILED)
        out.append(dict(f, failure_classes=sorted(classes), pass_to_pass=[{"handle": h, "test_digest": d}
                                                                          for h, d in hits]))
    return out


__all__ = ["CHECKPOINTS_WRITER", "INTEGRATION_BASELINE", "LAST_GOOD_BASELINE", "NO_INTEGRATION", "NO_LAST_GOOD",
           "PASS_TO_PASS_FAILED", "PassToPass", "START_BASELINE", "accepted_attempt_id", "failing_tests",
           "first_lease_seq", "integration_history", "last_good_history", "observe_pass_to_pass",
           "first_start_tree", "pass_to_pass_tests", "start_history", "start_tree_problem", "start_tree_record", "with_pass_to_pass"]
