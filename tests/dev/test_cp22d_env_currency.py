"""Checkpoint 22 Fverify-07, owner decision 2026-12-18 (option B rejected): verification evidence is bound to the LIVE
verification environment (verifier image digest, executor identity, dependency lockfile, verification configuration),
pinned per project at its first verification; evidence of another environment is STALE at the task (T12), merge, system
(P12) and release-scope (product qualification) gates; an executor outage fails closed at the decision without crashing;
the owner's bounded re-pin plus fresh verification recovers."""
from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, PreconditionFailed, ReadView, Unavailable, new_id, record_digest, thaw
from asmh.thread.api import evidence_status
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)

COMPONENTS = ("image", "executor", "lockfile", "config")


class FakeExecutor:
    """An isolated executor whose identity the test controls (no Docker): image digest and executor identity."""

    def __init__(self):
        self.ident = {"image": "asmh-eval-runner:dev", "image_id": "sha256:" + "a" * 64, "flags": ["--rm"],
                      "boot": "b", "isolation": "CONTAINER_NOT_MICROVM"}
        self.down = False
        self.reads = 0

    def identity(self):
        from asmh.verify.api import ExecutorUnavailable
        self.reads += 1
        if self.down:
            raise ExecutorUnavailable("isolated executor image unavailable")
        return dict(self.ident)


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _change(component, ex, lock, conf):
    if component == "image":
        ex.ident["image_id"] = "sha256:" + "b" * 64              # the verifier image was rebuilt
    elif component == "executor":
        ex.ident["flags"] = ["--rm", "--privileged"]             # another executor (isolation profile)
    elif component == "lockfile":
        lock.write_text("pytest==9.9.9 --hash=sha256:" + "c" * 64 + "\n")
    else:
        conf["timeout_s"] = 999                                  # the verification configuration changed


def _append(p, rid, commit, outcome, env):
    """A signed controller-observed record bound to environment ``env`` (B's store; synthetic keys)."""
    eid = new_id("evd")
    rec = {"id": eid, "version": 1, "project_id": p.prj, "data_class": "EVIDENCE_AUDIT",
           "created_at": "2026-12-18T09:00:00.000Z", "created_by": dict(IF.VERIFIER), "scope": "CRITERION",
           "subject": {"requirement": {"id": rid, "version": 1, "criterion_id": f"{rid}.AC1"},
                       "source_commit": commit, "artifact_digests": [IF.ART]},
           "test_suite": {"tier": 2, "suite_id": "protected-ac1", "digest": IF.SUITE}, "environment_digest": env,
           "policy_bundle": {"version": "1.0.0-phase1.1", "digest": IF.POL},
           "verifier": {"kind": "service", "identity": IF.VERIFIER["id"], "version": "0.1.0"},
           "execution_profile": "candidate_blackbox", "level": 3,
           "result": {"outcome": outcome, "details": "1/1", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
           "observation": {"channel": IF.CONTROLLER_OBSERVED, "integrity": "NONE"}}
    p.evidence.store(p.prj).append_evidence(p.evidence.producer.produce(rec))
    return eid


def _verified(p, tid, env, candidate=IF.C1):
    """The verification controller's record for ``tid`` (signed evidence first, then the obligation set and job)."""
    rid = thaw(p.proj("task", tid).data["requirement_refs"])[0]["id"]
    p.evidence.current[p.prj] = {"requirements": {rid: 1}, "commit": candidate}
    eid = _append(p, rid, candidate, "PASS", env)
    run_id = p.proj("task", tid).data.get("current_run_id")
    p.controller_record(tid, obligation_set={
        "by": IF.VERIFIER["id"], "run_id": run_id, "candidate": candidate,
        "expected": [{"id": "OB-1", "kind": "CRITERION", "ref": f"{rid}.AC1", "mandatory": True,
                      "requires_controller_observation": True}],
        "observed": [{"obligation_id": "OB-1", "evidence_id": eid, "outcome": "PASS", "current": True,
                      "channel": IF.CONTROLLER_OBSERVED, "candidate": candidate}]},
        verification_job={"by": IF.VERIFIER["id"], "run_id": run_id, "candidate": candidate, "environment_digest": env})
    return rid, eid


@pytest.fixture
def w(store, evidence, tmp_path):  # noqa: F811
    """A platform whose versions in force take the environment from the project's EnvironmentCurrency, exactly as the
    composed plane passes it (verification_versions(environment_digest_of=EnvironmentCurrency.current_digest))."""
    from asmh.verify.api import EnvironmentCurrency
    holder = {}
    p = IF.Platform(store, evidence=evidence, current_versions_of=lambda pid, d: replace(
        evidence.versions(pid, d), environment_digest=holder["env"].current_digest()))
    rid, impl = IF.to_implementation(p)
    ex, lock, conf, clock = FakeExecutor(), tmp_path / "requirements.txt", {"timeout_s": 60}, Clock()
    lock.write_text("pytest==8.3.4 --hash=sha256:" + "d" * 64 + "\n")
    env = EnvironmentCurrency(p.cp.engine, p.prj, ex, lockfile=lock, config_of=lambda: dict(conf), ttl_s=5.0,
                              monotonic=clock, clock=p.cp.clock.iso)
    holder["env"] = env
    p.tick()
    tok = IF.run_task(p, impl)
    p.fire("task", impl, "T06", IF.RUNTIME, token=tok)                          # -> VERIFYING
    pinned = record_digest(env.verification_identity())                         # the first verification pins it
    return SimpleNamespace(p=p, rid=rid, impl=impl, ex=ex, lock=lock, conf=conf, clock=clock, env=env, pinned=pinned)


def _merge_checks(w):
    from asmh.sched.integration.worker import merge_checks
    return merge_checks(w.p.eng, evidence_store_of=w.p.evidence.store, evidence_status=evidence_status,
                        current_versions_of=w.p.cp.current_versions_of, policy_allows=lambda *_: True,
                        policy_version=lambda: "1")


def _system_status(w, eid, env_digest):
    """P12's and product qualification's currency core (asmh.verify.system.system_versions) for a system record that
    ran in the pinned environment, with the composed live environment ``env_digest``."""
    from asmh.verify.system import system_versions
    rec = {"candidate": IF.C1, "candidate_digest": IF.ART, "environment_digest": w.pinned}
    suite_store = SimpleNamespace(suite_digest=lambda: IF.SUITE)
    st = w.p.evidence.store(w.p.prj)
    with w.p.store.read() as u:
        cur = system_versions(ReadView(u), w.p.prj, rec, suite_store, IF.POL, env_digest)
    cur = replace(cur, requirements={w.rid: 1}, suites={"protected-ac1": IF.SUITE})
    return evidence_status(st.get(eid), cur, st.revoked_ids())


def test_the_composed_plane_reads_the_live_environment_never_the_recorded_one(store, evidence, tmp_path):  # noqa: F811
    """Pre-fix: verification_versions, system_evidence and product_qualification were composed without
    environment_digest_of, so the 'current' environment was the digest the job itself recorded."""
    from asmh.sched.integration.plane import verification_plane
    from tests.dev.test_verification_plane import _ports
    p = IF.Platform(store, evidence=evidence)
    IF.to_implementation(p)
    ex = FakeExecutor()
    plane = verification_plane(p.cp, p.prj, **_ports(p, evidence, tmp_path, executor=ex))
    recorded = "sha256:" + "9" * 64
    data = {"project_id": p.prj, "current_run_id": "run_X",
            "verification_job": {"run_id": "run_X", "candidate": IF.C1, "candidate_digest": IF.ART,
                                 "environment_digest": recorded}}
    before = plane.versions(p.prj, data).environment_digest
    assert before is not None and before != recorded                    # the live environment, not the job's own
    ex.ident["image_id"] = "sha256:" + "e" * 64
    if hasattr(plane, "environment") and plane.environment is not None:
        plane.environment._cached = None                                 # past the TTL
    after = plane.versions(p.prj, data).environment_digest
    assert after != before and after != recorded                         # nothing pinned yet: the live one


def test_system_versions_never_fall_back_to_the_records_environment_when_one_is_composed(w):
    """Pre-fix: system_versions used ``environment_digest or rec['environment_digest']``, so a composed reader that
    says 'no current environment' (None) silently read the record's own environment: CURRENT."""
    rid, eid = _verified(w.p, w.impl, w.pinned)
    assert _system_status(w, eid, w.pinned) == "CURRENT"
    assert _system_status(w, eid, None) == "STALE"


def test_unchanged_environment_passes_every_gate(w):
    _rid, eid = _verified(w.p, w.impl, w.pinned)
    mc = _merge_checks(w)
    rows = mc.evidence(w.impl)
    assert [r["current"] for r in rows] == [True] and mc.obligations(w.impl).outcome == "PASS"     # merge, I01
    assert _system_status(w, eid, w.env.current_digest()) == "CURRENT"                             # P12, release
    w.p.fire("task", w.impl, "T12", IF.VERIFIER)                                                   # task
    assert w.p.state("task", w.impl) == "SUCCEEDED"


@pytest.mark.parametrize("component", COMPONENTS)
def test_a_changed_environment_component_makes_evidence_stale_at_every_gate(w, component):
    _rid, eid = _verified(w.p, w.impl, w.pinned)
    _change(component, w.ex, w.lock, w.conf)
    w.clock.t += 6                                                       # past the bounded cache TTL
    assert w.env.digest() != w.pinned and w.env.current_digest() is None
    assert "ENVIRONMENT_CHANGED" in w.env.problem()
    mc = _merge_checks(w)                                                # merge (and I01's recheck): no current evidence
    rows = mc.evidence(w.impl)
    assert [r["current"] for r in rows] == [False] and rows[0]["status"] == "STALE"
    assert mc.obligations(w.impl).outcome != "PASS"
    assert _system_status(w, eid, w.env.current_digest()) == "STALE"    # P12 and product qualification
    with pytest.raises(PreconditionFailed) as exc:                       # task: T12 refused, evidence STALE
        w.p.fire("task", w.impl, "T12", IF.VERIFIER)
    assert "evidence_current_signed" in IF.failed_guards(exc) and "STALE" in str(exc.value.extensions["failed"])
    with pytest.raises(Unavailable, match="ENVIRONMENT_CHANGED"):        # no verification outside the pinned one
        w.env.verification_identity()


def test_the_cache_is_bounded_and_a_verification_always_reads_fresh(w):
    from asmh.core.api import ValidationError
    from asmh.verify.api import EnvironmentCurrency
    with pytest.raises(ValidationError):
        EnvironmentCurrency(w.p.cp.engine, w.p.prj, w.ex, lockfile=w.lock, ttl_s=3600)
    assert w.env.current_digest() == w.pinned
    _change("image", w.ex, w.lock, w.conf)
    with pytest.raises(Unavailable, match="ENVIRONMENT_CHANGED"):        # fresh read: never hidden by the cache
        w.env.verification_identity()
    w.clock.t += 6
    assert w.env.current_digest() is None


def test_executor_unavailable_fails_closed_at_each_decision_without_crashing(w):
    from asmh.sched.integration.worker import IntegrationWorker
    _verified(w.p, w.impl, w.pinned)
    w.ex.down = True
    w.clock.t += 6
    with pytest.raises(Unavailable):
        w.env.current_digest()
    n = w.ex.reads
    with pytest.raises(Unavailable):                                     # cached failure: no 60 s inspect per guard
        w.env.current_digest()
    assert w.ex.reads == n
    with pytest.raises(PreconditionFailed) as exc:                       # T12: refused (guard error), no crash
        w.p.fire("task", w.impl, "T12", IF.VERIFIER)
    assert "Unavailable" in str(exc.value.extensions["failed"]) or "cannot be read" in str(exc.value.extensions["failed"])
    with pytest.raises(Unavailable):                                     # merge checks: the decision is not taken
        _merge_checks(w).evidence(w.impl)
    assert w.env.problem().startswith("ENVIRONMENT_UNAVAILABLE")
    assert w.env.problem(unavailable=False) is None
    # the integration worker: the request's decision waits this round; the worker returns (no exception)

    class Ctl:
        engine = None                                                    # a controller without a store: nothing to recover or to ask

        def project_requests(self):
            mr = SimpleNamespace(task=w.impl, status="AWAITING_VERIFICATION")
            return {"mr_1": mr}

        def superseded(self, _mr):
            raise Unavailable("verification environment: the executor identity cannot be read")
    out = IntegrationWorker(lambda pid: Ctl(), None, job_of=lambda t: None, clock=w.p.cp.clock.iso).work(w.p.prj)
    assert out[0]["action"] == "WAITING" and "Unavailable" in out[0]["reason"]
    w.ex.down = False
    w.clock.t += 6
    assert w.env.current_digest() == w.pinned                            # recovers by itself once readable again


def test_a_refused_t12_in_a_changed_environment_waits_and_is_never_routed(w):
    from asmh.verify.api import VerificationController
    _verified(w.p, w.impl, w.pinned)
    _change("image", w.ex, w.lock, w.conf)
    w.clock.t += 6
    vc = VerificationController(w.p.eng, None, None, w.p.cp.clock.iso)
    vc.environment_problem_of[w.p.prj] = w.env.problem
    vc.route_failure = lambda *a, **k: pytest.fail("an environment change was routed as a failure")
    res = vc._route_or_wait(w.p.prj, w.impl, {"task": w.impl, "action": "T12_REFUSED"})
    assert res["action"] == "WAITING" and "ENVIRONMENT_CHANGED" in res["environment"]
    assert w.p.state("task", w.impl) == "VERIFYING"


def test_owner_recovery_repins_and_fresh_evidence_passes(w):
    from asmh.verify.api import recover_environment
    from asmh.verify.env_currency import MAX_REPINS
    roles = IF.DIRECTORY.human_roles
    _verified(w.p, w.impl, w.pinned)
    _change("lockfile", w.ex, w.lock, w.conf)
    w.clock.t += 6
    with pytest.raises(PolicyDenied):                                    # not an owner
        recover_environment(w.env, IF.PO, "rebuilt the runner image", human_roles=roles)
    with pytest.raises(PolicyDenied):                                    # a service never re-pins
        recover_environment(w.env, IF.VERIFIER, "x", human_roles=roles)
    report = recover_environment(w.env, IF.OWNER, "lockfile security update", human_roles=roles)
    new = record_digest(w.env.identity(fresh=True))
    assert report["pin"] == new != w.pinned and report["reverify"] == [w.impl]
    t = w.p.proj("task", w.impl).data
    assert t.get("obligation_set") is None and t["superseded_obligation_sets"][-1]["environment_changed"] == w.pinned
    assert w.env.current_digest() == new and w.env.problem() is None
    _rid, eid = _verified(w.p, w.impl, record_digest(w.env.verification_identity()))   # fresh verification
    assert _system_status(w, eid, w.env.current_digest()) == "CURRENT"   # fresh evidence: P12 / release currency
    mc = _merge_checks(w)
    assert [r["current"] for r in mc.evidence(w.impl)] == [True] and mc.obligations(w.impl).outcome == "PASS"
    w.p.fire("task", w.impl, "T12", IF.VERIFIER)
    assert w.p.state("task", w.impl) == "SUCCEEDED"
    # a SUCCEEDED, unmerged task whose evidence is of another environment goes back to planning by K2 T20 (bounded)
    for i in range(MAX_REPINS - 1):
        _change("config", w.ex, w.lock, w.conf)
        w.conf["n"] = i
        w.clock.t += 6
        r = recover_environment(w.env, IF.OWNER, f"config change {i}", human_roles=roles)
        if i == 0:
            assert r["returned"] == [w.impl] and w.p.state("task", w.impl) == "INVALIDATED"
    w.conf["n"] = "last"
    w.clock.t += 6
    with pytest.raises(PolicyDenied, match="change request"):            # bounded: MAX_REPINS, then a CR
        recover_environment(w.env, IF.OWNER, "one more", human_roles=roles)
