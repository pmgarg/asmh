"""PiTrial (asmh.adapters.api): the runtime side a trial driver composes on A's ControlPlane. The trial probes the
real Pi image (sandbox probes, no fixture), the plane chooses the runtime at T03 from that evidence, and each
`launch_all(project)` turns REQUESTED runs into real Pi containers that work through the plane's B2 endpoints
(B's run tokens, proposals into A's ProposalPipeline) and its budgeted model gateway. Only the model is scripted."""
from __future__ import annotations

import json

import pytest

from asmh.adapters.api import PiTrial
from asmh.adapters.pi.model_channel import unix_transport
from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.req.api import proposal_committers, request_ref_of
from asmh.sched.proposals import ProposalPipeline, planner_committers
from asmh.security.model_routes import ScriptedTransport  # B cp45: a test double declares paid=False
from asmh.security.api import RunRequirements
from tests.dev.greenfield import AllowStandIn
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.scripted_model import ScriptedModel
from tests.dev.test_integration_flow import (DIRECTORY, RUN_KEYS, SVC, UNOWNED_EFFECTS, UNOWNED_GUARDS,
                                             CheckpointControlPlane, Clock, Jobs, discovery_report, fire_project,
                                             standin, standin_effect)
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, PROFILE, ROUTE
from tests.dev.test_runflow import MINE, MODEL, AllowAll, pinned_routing
from tests.dev.k5_fixtures import admit_synthetic, k5_project

PROFILE_DOC = {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE", "PROJECT_MEMORY", "TEST_DATA"],
               "max_output_tokens": 128000, "context_window": 1000000}   # run 20: Pi limits come from it
REQUEST = "Build an expense approval API: employees submit expenses, their manager approves or rejects them."


@pytest.fixture
def trial(tmp_path, pi_image):  # noqa: F811
    clock = Clock()
    store = InMemoryStateStore(clock=clock.dt)
    (tmp_path / "model").mkdir()
    (tmp_path / "model").chmod(0o777)
    model = ScriptedModel(tmp_path / "model" / "model.sock", [])
    t = PiTrial(root=tmp_path / "trial", model_profiles=[PROFILE], clock=lambda: clock.at,
                require_qualification=False)  # not a conformance test: see test_pi_composed_qualification
    cp = CheckpointControlPlane(store, DIRECTORY, clock, review_jobs=Jobs(), workspace_of=lambda run: None,
                                standin_guards={n: standin(n) for n in UNOWNED_GUARDS if n not in MINE},
                                standin_effects={n: standin_effect(n) for n in UNOWNED_EFFECTS},
                                **t.control_plane_kwargs())
    decide = AllowStandIn()
    cs = planner_committers(cp.engine, cp.leases)
    cs.update(proposal_committers(cp.requirements))
    t.bind(cp, model_gateway_for=cp.model_gateway_for(
               ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
               transports={ROUTE.name: ScriptedTransport(unix_transport(tmp_path / "model" / "model.sock"))},
               requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"}))),
           run_identity=cp.run_identity(RUN_KEYS, "k1"), policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE,
           routing=pinned_routing(served=lambda prov, mid: mid in ROUTE.gateway.prices), profile_document=PROFILE_DOC, gateway_allows=lambda dc: True,
           state_dirs=(str(tmp_path / "state"),),
           pipeline=ProposalPipeline(store, committers=cs, decide=decide, clock=lambda: clock.at),
           qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [])
    yield t, cp, model
    t.close()
    model.close()
    store.close()


def test_launch_all_runs_a_real_pi_planner_whose_proposal_commits_on_the_plane(trial):
    t, cp, model = trial
    caps = {r.capability: r.passed for r in t.probes.records()}
    # run 14: the planner is offered only the policies this trial's catalogue serves (what T03 leases on)
    assert t.context.policies_served == t.catalogue.served_policies
    from asmh.verify import api as verify_api                   # run 19: D's defect-report reader, when composed
    assert t.context.delivered_reports is getattr(verify_api, "delivered_reports", None)
    # run 20: Pi's per-call output limit is the pinned profile's
    assert t.adapter.model_profile_of({"model_profile": PROFILE})["max_output_tokens"] == 128000
    served = t.context._policies_view()["policies_by_runtime"]
    assert served and all(t.catalogue.select({"required_policies": ps}).runtime for ps in served.values())
    pid, rid = new_id("prj"), new_id("art")
    ref = request_ref_of(cp.engine.put_record("project_request", rid, {"artifact_type": "PROJECT_REQUEST",
                                                                       "project_id": pid, "status": "ACCEPTED",
                                                                       "text": REQUEST},
                                              project_id=pid, actor=SVC, idempotency_key="req"))
    cp.engine.create("project", pid, project_id=pid, actor=SVC, idempotency_key="c",
                     data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                           "budget": BUDGET, "kind": "GREENFIELD", "request_ref": ref}))
    admit_synthetic(cp, pid)            # checkpoint 27 CP26-02: phase 1 runs only on owner-admitted synthetic data
    fire_project(cp.engine, pid, "P01", actor=SVC, key="p01")
    cp.scheduler(pid).tick()
    r = discovery_report(pid)
    r["report"]["request_ref"] = ref                                            # cites the accepted request
    from tests.dev.stage_fixtures import as_this_run
    r = as_this_run(r)                                                         # produced_by = this run and task
    model.script += [{"tools": [{"name": "propose", "input": {"kind": "discovery_report.submit", "body": r}}]},
                     {"text": "done"}]
    assert t.launch_all(new_id("prj")) == []                                    # another project: nothing
    (run,) = t.launch_all(pid)
    with cp.store.read() as u:
        st = u.projections.get("execution_run", run).state
    with cp.store.read() as u:
        errs = [(i.effect, i.last_error) for i in u.outbox.items() if i.last_error]
    if errs:
        from asmh.adapters.sdk import message_issues
        errs.append(message_issues("runtime/start-request", t.manager._runs._build(run, "start", "k" * 16)))
    assert st in ("STARTING", "RUNNING") and not errs, (st, errs)
    assert t.launch_all(pid) == []                                              # launched once

    def state(machine, eid):
        with cp.store.read() as u:
            return u.projections.get(machine, eid).state
    assert wait_for(lambda: state("execution_run", run) == "COMPLETED", timeout=240), state("execution_run", run)
    with cp.store.read() as u:
        proj = thaw(u.projections.get("project", pid).data)
        acks = [thaw(a.data) for a in u.projections.list("record:proposal_ack") if a.data.get("run_id") == run]
    assert [a["status"] for a in acks] == ["ACCEPTED"] and proj["discovery_report"]["project_id"] == pid
    first = json.dumps(model.requests[0])
    assert REQUEST in first and "discovery_report.submit" in first             # the TaskContext bundle
    # run 20: the pinned profile's 128000, lowered only to the route gateway's own max_output_tokens (B's 64000 floor)
    assert {r["max_tokens"] for r in model.requests} == {min(128000, ROUTE.gateway.max_output_tokens)}
    # real sandbox probes passed; capabilities without an implemented trial probe (cancel needs a live start
    # request) are recorded as failed, i.e. absent: never assumed
    assert {c for c, ok in caps.items() if ok} >= {"egress_control", "fs_confinement", "secret_isolation"}, caps
    assert caps["cancel"] is False
