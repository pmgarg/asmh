"""Checkpoint 24 round 4 (S1.16.3, FR-VR-22): AT-FR-VR-22 clause by clause on the composed ControlPlane (the plane's
run endpoints, its proposal pipeline with A's PlannerAdmission and the run-kind rules, the plane's protected test
store, its protected-test job orders and the run profile its task effects record, and the frozen contract validator).

AT-FR-VR-22: "A job proposal from a builder or planner is rejected; ISO-5 in CHK-12 passes; an unauthorized change to
a protected test is rejected (variant unauthorized_changes)."

Trust anchors: who proposes is the run's authenticated identity (B's run token for the run API audience, the task's
role in committed state), never the body; a VERIFICATION_JOB exists only when the plane's verification controller
orders it (created_by the controller, ASSURANCE_ORDER basis); the protected store accepts writes from the controller
principal only and is append-only. Probes: ALTERNATE PATH (a job added through task_graph.update by the planner, by a
builder, a protected-test submission or edit through the builder's run API, a direct store write as builder,
planner, test author or human); OLDER COPY / ALTERED (the controller overwriting an admitted test with other bytes).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, new_id, thaw
from tests.dev import test_integration_flow as IF
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_integration_flow import RUN_KEYS, AllowAll, ProposalDecider, _b2_call, run_task

ROOT = Path(__file__).resolve().parents[2]
BUDGET = {"tokens": 1000, "cost_usd": 0.1, "wall_seconds": 600}


def _job_item(rid, ref="job-1", **over):
    return {**IF.build_item(rid), "client_ref": ref, "kind": "VERIFICATION_JOB", "role": "verifier", **over}


def _plane():
    p = IF.Platform(InMemoryStateStore())
    rid, planner = IF.to_planning(p)
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    b2 = p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=ProposalDecider()))

    def start(task_id):
        tok = run_task(p, task_id)
        run = p.proj("task", task_id).data["current_run_id"]
        return run, ids.issue(run_id=run, task_id=task_id, project_id=p.prj, fencing_token=tok,
                              audience="control_plane_run_api").token

    def post(task_id, run, bearer, kind, target, body):
        return _b2_call(p, b2, "proposals", run, bearer, {"task_id": task_id, "proposal_id": new_id("prp"),
                                                          "kind": kind, "target": {"entity": target}, "body": body})
    return p, rid, planner.entity_id, start, post


def test_at_fr_vr_22_every_clause_on_the_composed_plane():
    """Proves AT-FR-VR-22 on the composed plane: (1) a job proposal from a PLANNER (a VERIFICATION_JOB, or a task
    claiming an ASSURANCE_ORDER basis, in its task_graph.update through the plane's run API) and from a BUILDER (the
    same proposal from an IMPLEMENTATION run) is rejected and nothing is created, while the plane's verification
    controller orders the TEST_AUTHORING job itself (the control); (2) ISO-5 in CHK-12: the frozen contract validator's
    CHK-12 passes, and on the plane the ordered job's run carries the test_author profile whose mount plan the plane's
    sandbox check accepts, and that check refuses the builder workspace, the scratch workspace and the product
    snapshot; (3) variant unauthorized_changes: a protected-test submission or change from the builder's run is
    rejected, a direct write to the plane's protected test store by any principal but the controller is rejected and
    logged, and an admitted protected test is never overwritten."""
    from asmh.sched.composition import _mount_plan_check
    from asmh.verify.jobs import ASSURANCE, trust_zones
    from asmh.verify.jobs import CONTROLLER
    from tests.dev import test_verify_protected_store as TPS
    p, rid, planner, start, post = _plane()
    # ---------------------------------------------------------------- (1) planner
    run, bearer = start(planner)
    n = len(p.tasks())
    r = post(planner, run, bearer, "task_graph.update", "task",
             {"objectives": ["o1"], "add_tasks": [_job_item(rid)], "remove_task_ids": []})
    assert r.status == 202 and r.body["status"] == "REJECTED", r.body  # AT-FR-VR-22: NEGATIVE planner-job-proposal-rejected
    assert "AUTH-4" in str(r.body) and "VERIFICATION_JOB is created only by the verification controller" in str(r.body)
    assert len(p.tasks()) == n and not p.tasks("VERIFICATION_JOB")
    # a task claiming the controller's ASSURANCE_ORDER basis is not even a valid planner proposal (K1 refuses the field)
    r = post(planner, run, bearer, "task_graph.update", "task", {"objectives": ["o1"], "remove_task_ids": [], "add_tasks": [
        {**IF.build_item(rid), "authorization_basis": {"kind": "ASSURANCE_ORDER"}}]})
    assert r.status == 400 and "authorization_basis" in str(r.body), r.body
    assert len(p.tasks()) == n and not p.tasks("VERIFICATION_JOB")
    r = post(planner, run, bearer, "task_graph.update", "task",            # the planner's legitimate graph (control)
             {"objectives": ["o1"], "add_tasks": [IF.build_item(rid)], "remove_task_ids": []})
    assert r.body["status"] == "ACCEPTED", r.body
    (impl,) = [t.entity_id for t in p.tasks("IMPLEMENTATION")]
    # ---------------------------------------------------------------- (1) builder
    p.tick()
    brun, bbearer = start(impl)
    n = len(p.tasks())
    r = post(impl, brun, bbearer, "task_graph.update", "task",
             {"objectives": ["o1"], "add_tasks": [_job_item(rid, "job-2")], "remove_task_ids": []})
    assert r.status == 202 and r.body["status"] == "REJECTED" and "not permitted" in str(r.body), r.body  # AT-FR-VR-22: NEGATIVE builder-job-proposal-rejected
    assert len(p.tasks()) == n and not p.tasks("VERIFICATION_JOB")
    # ---------------------------------------------------------------- (3) unauthorized changes through the run API
    test = TPS.ptest(project_id=p.prj, created_at="2026-12-12T10:00:00.000Z", criterion=f"{rid}.AC1",
                     requirement={"id": rid, "version": 1}, authoring={"job_task_id": impl, "inputs_digest": "sha256:"
                                                                       + "1" * 64, "saw_candidate": False})
    r = post(impl, brun, bbearer, "protected_test.submit", "artifact", {"test": test})    # K1-valid, builder's run
    assert r.status == 202 and r.body["status"] == "REJECTED" and "not permitted" in str(r.body), r.body
    r = post(impl, brun, bbearer, "protected_test.update", "artifact", {"test": test})    # no edit operation exists
    assert r.status == 400 and "protected_test.update" in str(r.body), r.body
    store = p.cp.protected_store_of(p.prj)
    # direct writes to the plane's protected store: only the controller
    for who in TPS.AGENTS + [{"id": "olivia", "kind": "human"}, {"id": "asmh-integration-controller",
                                                                 "kind": "service"}]:
        with pytest.raises(PolicyDenied):  # AT-FR-VR-22: NEGATIVE unauthorized-protected-test-change-refused
            store.admit(who, TPS.ptest(project_id=p.prj), TPS.BODY, obligation=TPS.obligation(),
                        approved_criteria=[TPS.CRIT], critical=False)
        last = store.access_log()[-1]
        assert last.allowed is False and last.action == "admit" and last.principal.endswith(who["id"]) or \
            who["id"] in str(last.principal), (who, last)
    h = store.admit(CONTROLLER, TPS.ptest(project_id=p.prj), TPS.BODY, obligation=TPS.obligation(),
                    approved_criteria=[TPS.CRIT, TPS.CRIT2], critical=False)
    with pytest.raises(PolicyDenied):                                     # ALTERED: never overwritten
        store.admit(CONTROLLER, TPS.ptest(project_id=p.prj), TPS.BODY + b"\n# weakened\n",
                    obligation=TPS.obligation(), approved_criteria=[TPS.CRIT, TPS.CRIT2], critical=False)
    assert store.read_body(CONTROLLER, h, purpose="check") == TPS.BODY
    # ---------------------------------------------------------------- (1)+(2) the controller orders; ISO-5 on the plane
    from tests.dev.test_verify_test_jobs import compilation
    # a new design record with a tier-2 obligation no protected test covers yet (P07's need for a TEST_AUTHORING job)
    IF.review_design(p, p.eng.put_record("design_compilation", new_id("art"), {"project_id": p.prj, "content": compilation(
        p.prj, rid, [("TO-AUTHOR", 2, [f"{rid}.AC1"])])}, project_id=p.prj, actor=IF.DESIGNER,
        idempotency_key=new_id("evt")))
    jobs = p.cp.protected_test_jobs(BUDGET)
    acts = jobs.order_missing(p.prj)
    ordered = p.tasks("VERIFICATION_JOB")
    assert ordered, ("the plane's verification controller orders the TEST_AUTHORING job (the control)", acts)
    for t in ordered:
        d = thaw(t.data)
        assert d["created_by"] == dict(CONTROLLER) and d["authorization_basis"]["kind"] == "ASSURANCE_ORDER"  # AT-FR-VR-22: POSITIVE controller-orders-test-authoring-job
        assert d["assurance_type"] == "TEST_AUTHORING"
    p.tick()
    job = next(t for t in p.tasks("VERIFICATION_JOB") if t.state == "LEASED")
    run = p.proj("execution_run", job.data["current_run_id"])
    assert run.data.get("profile") == ASSURANCE["TEST_AUTHORING"][0] == "test_author"
    prof = next(x for x in trust_zones()["profiles"] if x["id"] == "test_author")
    plan = [(m["store"], m["mode"]) for m in prof["mounts"]]
    _mount_plan_check("TEST_AUTHORING", plan, prof["network"], prof.get("identity"))     # accepted: no exception
    for extra in ("workspace", "scratch_workspace", "product_snapshot"):
        with pytest.raises(PolicyDenied, match="FR-VR-22"):
            _mount_plan_check("TEST_AUTHORING", plan + [(extra, "ro")], prof["network"], prof.get("identity"))
    # ISO-5 in CHK-12: the frozen validator, unmodified, on a scratch copy of the baseline
    r = subprocess.run([sys.executable, "tools/run_contract_validator.py", "--checks", "CHK-12"], cwd=ROOT,
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]  # AT-FR-VR-22: POSITIVE iso5-chk12-passes
