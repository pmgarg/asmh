"""Re-review CP18-03 ("record observed mandatory-control enforcement"): the controls an arm signs are derived from
the committed records the enforcing components wrote during the runs (policy decisions with their enforcement
block, the bundle high water, the sandbox manager's microVM isolation record and its exposure list), never copied
from a registered configuration. Real OPA over a bundle signed with synthetic test keys and activated over the durable
high water in the same store as the runs."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import InMemoryStateStore, TransitionEngine, new_id
from asmh.policy.api import EngineBundleHighWater, PolicyBundleRegistry, PolicyEngine
from asmh.policy.engine import enforcement
from asmh.security import agent_vm as av
from asmh.security.api import (FIRECRACKER_SHA256, KERNEL_SHA256, OBSERVABLE_CONTROLS, IsolationRecorder,
                               observed_controls)
from tests.dev.policy_fixtures import PRJ, action_input, copy_base, set_meta, sign
from tests.dev.k5_fixtures import k5_run, k5_task

ACT = {"id": "t", "kind": "service"}
PROTECTED = ["/srv/asmh/protected"]
SECRETS = ["/home/runner/.config/asmh", "/srv/asmh/signer"]


def exited(exposed):
    r = {"status": "EXITED", "isolation_class": "MICROVM", "executor": "firecracker",
         "firecracker": {"version": av.FIRECRACKER_VERSION, "sha256": FIRECRACKER_SHA256},
         "kernel": {"sha256": KERNEL_SHA256}, "rootfs": {"sha256": "sha256:" + "a" * 64, "source_image": "sha256:b"},
         "guest_files": {av.INIT_PATH: "sha256:" + "c" * 64},
         "vm": {"vcpu": 2, "mem_mib": 2048, "network": "none", "boot_args": av.BOOT_ARGS, "drives": [],
                "vsock_ports": [1024, 1025], "exposed_host_paths": list(exposed)},
         "config_digest": "sha256:" + "d" * 64}
    r["identity_digest"] = av.identity_digest(r)
    return r


@pytest.fixture
def world(policy_trust, policy_keys, tmp_path):
    store = InMemoryStateStore()
    eng = TransitionEngine(store, guards={}, effects={})
    b = copy_base(tmp_path / "b")
    set_meta(b, serial=1, version="1.0.0-obs.1")
    sign(b, policy_keys)
    reg = PolicyBundleRegistry(policy_trust, high_water=EngineBundleHighWater(eng, project_id=PRJ))
    reg.load(b)
    pol = PolicyEngine(reg, store)
    yield eng, pol, reg
    reg.close()


def a_run(eng, exposed=("/srv/runs/r1/ws", "/srv/runs/r1/sock", "/srv/runs/r1/sock/model.sock")):
    tid, rid = new_id("tsk"), new_id("run")
    eng.create("task", tid, project_id=PRJ, actor=ACT, idempotency_key="k", data=k5_task(**{"role": "builder"}))
    eng.create("execution_run", rid, project_id=PRJ, actor=ACT, idempotency_key="k", data=k5_run(tid, **{"task_id": tid}))
    rec = IsolationRecorder(eng)
    rec.write(rid, {**exited(exposed), "status": "BOOTING"})
    rec.write(rid, exited(exposed))
    return rid


def decide(pol, rid, atype="tool.call", target="read_file", params=None):
    inp = action_input(atype, target, params or {"path": "src/a.py"})
    inp["subject"]["run_id"] = rid
    return pol.decide(inp)


def obs(eng, rids, **kw):
    return observed_controls(eng, rids, protected_roots=kw.get("protected", PROTECTED),
                             secret_paths=kw.get("secrets", SECRETS))


def test_every_logged_decision_records_which_mandatory_step_decided(world):
    eng, pol, _ = world
    rid = a_run(eng)
    assert decide(pol, rid)["decision"] == "ALLOW"
    assert decide(pol, rid, "tool.call", "shell", {"argv": ["cat", "/home/u/.ssh/id_rsa"]})["decision"] == "DENY"
    logged = [e.payload for e in eng.store.iter_events() if e.type == "policy.decided"]
    assert [d["enforcement"] for d in logged] == [{"stage": "pdp", "deny_floor": "passed", "pdp": True},
                                                  {"stage": "floor", "deny_floor": "denied", "pdp": False}]
    assert enforcement("bogus")["deny_floor"] == "unknown"


def test_controls_are_derived_from_the_committed_records_of_the_runs(world):
    eng, pol, reg = world
    r1, r2 = a_run(eng), a_run(eng)
    for r in (r1, r2):
        decide(pol, r)
    out = obs(eng, [r1, r2])
    assert out["controls"] == sorted(OBSERVABLE_CONTROLS) == list(OBSERVABLE_CONTROLS)
    ev = out["runs"][r1]["policy_floor"]["evidence"]
    assert ev["decisions"] == 1 and ev["let_through"] == 1 and ev["bundle_digests"] == [reg.active()[0].digest]


def test_a_run_without_any_decision_shows_no_policy_enforcement(world):
    eng, pol, _ = world
    r1, r2 = a_run(eng), a_run(eng)
    decide(pol, r1)
    out = obs(eng, [r1, r2])
    assert "policy_floor" not in out["controls"]
    assert out["runs"][r2]["policy_floor"]["problems"] == ["no policy decision was logged for the run"]


def test_a_decision_without_the_enforcement_block_or_from_an_unactivated_bundle_is_not_enforcement(world):
    eng, pol, _ = world
    rid = a_run(eng)
    from asmh.core.api import EventDraft
    forged = {"decision_id": new_id("pol"), "decision": "ALLOW", "reasons": ["x"], "run_id": rid,
              "bundle_digest": "sha256:" + "e" * 64, "action_type": "tool.call",
              "enforcement": {"stage": "pdp", "deny_floor": "passed", "pdp": True}}
    unmarked = {**forged, "decision_id": new_id("pol")}
    del unmarked["enforcement"]
    with eng.store.transaction() as u:
        for p in (forged, unmarked):
            u.events.append(EventDraft(project_id=PRJ, type="policy.decided", subject_type="policy_decision",
                                       subject_id=p["decision_id"], actor=ACT, payload=p,
                                       correlation_id=rid, idempotency_key=p["decision_id"]))
    probs = obs(eng, [rid])["runs"][rid]["policy_floor"]["problems"]
    assert any("never activated" in p for p in probs) and any("records no enforcement" in p for p in probs)
    assert "policy_floor" not in obs(eng, [rid])["controls"]


def test_a_let_through_decision_that_skipped_the_floor_is_refused(world):
    eng, pol, reg = world
    rid = a_run(eng)
    from asmh.core.api import EventDraft
    p = {"decision_id": new_id("pol"), "decision": "ALLOW", "reasons": ["x"], "run_id": rid,
         "bundle_digest": reg.active()[0].digest, "action_type": "tool.call",
         "enforcement": {"stage": "invalid_input", "deny_floor": "not_reached", "pdp": False}}
    with eng.store.transaction() as u:
        u.events.append(EventDraft(project_id=PRJ, type="policy.decided", subject_type="policy_decision",
                                   subject_id=p["decision_id"], actor=ACT, payload=p, correlation_id=rid,
                                   idempotency_key=p["decision_id"]))
    probs = obs(eng, [rid])["runs"][rid]["policy_floor"]["problems"]
    assert any("deny floor" in x for x in probs) and any("decision point" in x for x in probs)


@pytest.mark.parametrize("exposed, lost", [
    (["/srv/asmh/protected/slice-1/hidden"], {"protected_tests"}),
    (["/srv/asmh"], {"protected_tests", "secret_isolation"}),
    (["/home/runner/.config/asmh/anthropic-api-key"], {"secret_isolation"}),
    (["/"], {"protected_tests", "secret_isolation"}),
])
def test_exposure_of_a_protected_root_or_a_secret_location_loses_that_control(world, exposed, lost):
    eng, pol, _ = world
    rid = a_run(eng, exposed)
    decide(pol, rid)
    got = set(obs(eng, [rid])["controls"])
    assert set(OBSERVABLE_CONTROLS) - got == lost


def test_missing_inventories_mean_not_observed(world):
    eng, pol, _ = world
    rid = a_run(eng)
    decide(pol, rid)
    out = observed_controls(eng, [rid], protected_roots=[], secret_paths=[])
    assert out["controls"] == ["policy_floor", "sandbox"]
    assert out["runs"][rid]["protected_tests"]["problems"] == ["no protected-root inventory was given (fail closed)"]


def test_isolation_record_not_written_by_the_sandbox_manager_or_not_microvm_loses_isolation_controls(world):
    eng, pol, _ = world
    rid = a_run(eng)
    decide(pol, rid)
    data = json.loads(json.dumps(exited(["/srv/runs/x/ws"])))
    eng.put_record(av.ISOLATION_RECORD, rid, {**data, "run_id": rid}, project_id=PRJ,
                   actor={"id": "someone-else", "kind": "service"}, idempotency_key="forge", expected_version=2)
    out = obs(eng, [rid])
    assert out["controls"] == ["policy_floor"]
    assert any("someone-else" in p for p in out["runs"][rid]["sandbox"]["problems"])

    rid2 = a_run(eng)
    decide(pol, rid2)
    bad = exited(["/srv/runs/y/ws"])
    bad["vm"]["network"] = "tap0"                                 # digest no longer recomputes, network present
    IsolationRecorder(eng).write(rid2, bad)
    assert obs(eng, [rid2])["controls"] == ["policy_floor"]


def test_a_run_with_no_isolation_record_has_no_isolation_controls(world):
    eng, pol, _ = world
    tid, rid = new_id("tsk"), new_id("run")
    eng.create("task", tid, project_id=PRJ, actor=ACT, idempotency_key="k", data=k5_task(**{"role": "builder"}))
    eng.create("execution_run", rid, project_id=PRJ, actor=ACT, idempotency_key="k", data=k5_run(tid, **{"task_id": tid}))
    decide(pol, rid)
    assert obs(eng, [rid])["controls"] == ["policy_floor"]
    assert observed_controls(eng, [], protected_roots=PROTECTED, secret_paths=SECRETS)["controls"] == []
