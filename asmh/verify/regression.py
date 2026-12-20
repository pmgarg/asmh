"""CR-0026 (FR-VR-09, owner decision Option A; overlay design/overlays/CR-0026.regression-observation.md): the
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

A test counts as passed on last-good only as the triple (obligation, handle, test_digest) with outcome PASS in 3 and
evidence passing 4. The current failure is read from the controller's CURRENT attempt (the obligation set's
``attempt_id``; the same attempt checks, subject, run and candidate of the obligation set): tests with outcome FAIL.
The same candidate as last-good is never a regression. Anything absent, empty, altered or not verifying gives no
history: the failure stays an ordinary TEST_FAILED (LOCAL_DEFECT), the behaviour before CR-0026. Only protected
(level 2) tests have a body digest; the builder's own level 1 tests have no stable identity and are never classified.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from asmh.core.api import AsmhError, LAST_GOOD, checkpoint_id, thaw
from asmh.verify.attempts import COMMIT, attempts_of, evidence_attempt_problems
from asmh.verify.jobs import CONTROLLER

PASS_TO_PASS_FAILED = "PASS_TO_PASS_FAILED"
CHECKPOINTS_WRITER = {"id": "asmh-checkpoints", "kind": "service"}     # C02.checkpoints (asmh.core.checkpoints)
_LG_TYPE = f"record:{LAST_GOOD}"

Test = tuple[str, str]                    # (handle, test_digest)


@dataclass(frozen=True)
class PassToPass:
    """The controller's observation for one failing candidate: obligation -> the protected tests (handle, digest) that
    passed on last-good and fail now; ``last_good`` {run_id, candidate, attempt_id} when a verified history was found;
    ``reason`` VERIFIED or why there is no history (ABSENT, EMPTY, ALTERED, ...)."""
    tests: Mapping[str, tuple[Test, ...]] = field(default_factory=dict)
    last_good: Mapping[str, str] | None = None
    reason: str = "ABSENT"
    failing: Mapping[str, tuple[Test, ...]] = field(default_factory=dict)   # every FAIL test of the current attempt


def _log(engine: Any, project_id: str, subjects: set[tuple[str, str]]) -> dict[tuple[str, str], list[dict]]:
    out: dict[tuple[str, str], list[dict]] = {}
    for ev in engine.store.iter_events():
        env = ev.envelope
        key = (env["subject"]["type"], env["subject"]["id"])
        if env["project_id"] != project_id or key not in subjects:
            continue
        payload = ev.payload or {}
        proj = payload.get("projection")
        if not isinstance(proj, Mapping):
            continue                                 # a refused command: no version was written
        out.setdefault(key, []).append({"version": proj.get("version"), "actor": thaw(env.get("actor")),
                                        "state": proj.get("state"),
                                        "transition": (payload.get("command") or {}).get("transition_id"),
                                        "data": {k: v for k, v in thaw(proj.get("data") or {}).items()
                                                 if k != "project_id"}})
    return out


def accepted_attempt_id(engine: Any, project_id: str, task_id: str, run_id: str, candidate: str,
                        log: Mapping | None = None) -> str | None:
    """The attempt the T12 of ``run_id`` accepted (trust anchor 2), from the task's event log; None when no such T12."""
    versions = (log if log is not None else _log(engine, project_id, {("task", task_id)})).get(("task", task_id), [])
    found = None
    for v in versions:
        os_ = v["data"].get("obligation_set")
        if v["transition"] == "T12" and v["state"] == "SUCCEEDED" and v["actor"] == CONTROLLER \
                and v["data"].get("current_run_id") == run_id and isinstance(os_, Mapping) \
                and os_.get("by") == CONTROLLER["id"] and os_.get("run_id") == run_id \
                and os_.get("candidate") == candidate and isinstance(os_.get("attempt_id"), str):
            found = os_["attempt_id"]
    return found


def _attempt_problem(a: Mapping | None, task_id: str, run_id: str, candidate: str) -> str | None:
    if a is None:
        return "no such verification attempt"
    d = a.get("data") or {}
    if a.get("problems"):
        return f"attempt {a.get('id')} is not the controller's record: {a['problems'][0]}"
    if d.get("status") != "EXECUTED":
        return f"attempt {a.get('id')} is {d.get('status')}"
    if d.get("subject") != {"kind": "task", "id": task_id}:
        return f"attempt {a.get('id')} is another subject's"
    if d.get("run_id") != run_id or d.get("candidate") != candidate:
        return f"attempt {a.get('id')} is of another run or candidate"
    return None


def last_good_history(engine: Any, project_id: str, task_id: str, evidence_store: Any,
                      attempts: Mapping[str, Mapping] | None = None) -> tuple[dict | None, frozenset, str]:
    """(last good {run_id, candidate, attempt_id} | None, {(obligation, handle, digest)} passed there, reason)."""
    lid = checkpoint_id(task_id, 0)
    with engine.store.read() as u:
        lg = u.projections.get(_LG_TYPE, lid)
    if lg is None:
        return None, frozenset(), "ABSENT: the task has no last-good checkpoint"
    lgd = {k: v for k, v in thaw(lg.data).items() if k != "project_id"}
    run_id, cand = lgd.get("run_id"), lgd.get("candidate")
    if lg.data.get("project_id") != project_id or lgd.get("task_id") != task_id or lgd.get("tagged") is False \
            or not isinstance(run_id, str) or not (isinstance(cand, str) and COMMIT.match(cand)):
        return None, frozenset(), "EMPTY: the last-good record names no verified run and candidate of this task"
    log = _log(engine, project_id, {(_LG_TYPE, lid), ("task", task_id)})
    versions = log.get((_LG_TYPE, lid), [])
    if not versions or any(v["actor"] != CHECKPOINTS_WRITER for v in versions) or versions[-1]["data"] != lgd:
        return None, frozenset(), "ALTERED: the last-good record is not C02.checkpoints' logged record"
    aid = accepted_attempt_id(engine, project_id, task_id, run_id, cand, log)
    if aid is None:
        return None, frozenset(), f"ABSENT: no T12 of this task accepted run {run_id} on {cand}"
    if attempts is None:
        attempts = {a["id"]: a for a in attempts_of(engine, project_id)}
    a = attempts.get(aid)
    why = _attempt_problem(a, task_id, run_id, cand)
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
    return ref, frozenset(passed), "VERIFIED" if passed else "EMPTY: no signed PASS of a protected test on last-good"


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
    if lg is None or not passed:
        return PassToPass(last_good=lg, reason=reason, failing=failing)
    if lg["candidate"] == obs.get("candidate"):
        return PassToPass(last_good=lg, reason="SAME_CANDIDATE: the last-good candidate itself", failing=failing)
    return PassToPass(pass_to_pass_tests(passed, cur["data"].get("tests")), lg, reason, failing)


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


__all__ = ["CHECKPOINTS_WRITER", "PASS_TO_PASS_FAILED", "PassToPass", "accepted_attempt_id", "failing_tests",
           "last_good_history", "observe_pass_to_pass", "pass_to_pass_tests", "with_pass_to_pass"]
