"""A-PRN-1 on the composed control plane: a real Pi container runs the project's DISCOVERY task, reads the task context
the RequestBuilder sent (asmh.context TaskContext: objective with what to propose, the accepted request), asks for the
body schema, and proposes a discovery report through its `propose` tool. The proposal travels control.sock -> B2
proposals endpoint -> EngineRunSink -> A's ProposalPipeline (envelope and body schema, run/lease/fencing, proposal
kinds, K6 decision) -> C's discovery committer, which records the report and requests the DISCOVERY approval.

Only the model is scripted (tests/dev/scripted_model.py); the probe evidence is a ProbeLedger fixture and the K6
decision point a stand-in that allows (B's PolicyEngine is exercised in B's tests and A's pipeline tests)."""
from __future__ import annotations

import json

import pytest

from asmh.adapters.api import proposal_kinds_for, workspace_mode
from asmh.context.api import BundleStore, TaskContext
from asmh.core.api import InMemoryStateStore, SqliteStateStore, new_id, thaw
from asmh.req.api import proposal_committers, request_ref_of
from asmh.security.api import sandbox_plan
from asmh.sched.proposals import ProposalPipeline, planner_committers
from tests.dev.stage_fixtures import as_this_run
from tests.dev.test_integration_flow import SVC, Clock, discovery_report, fire_project
from tests.dev.test_pi_composed import BUDGET, PiPlatform, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_runflow import MODEL
from tests.dev.k5_fixtures import admit_synthetic, k5_project

REQUEST = "Build an expense approval API: employees submit expenses, their manager approves or rejects them."
PROFILE_DOC = {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE", "PROJECT_MEMORY", "TEST_DATA"],
               "max_output_tokens": 128000, "context_window": 1000000}   # run 20: Pi limits come from it


class Allow:
    def __init__(self):
        self.inputs = []

    def __call__(self, inp):
        self.inputs.append(inp)
        return {"decision": "ALLOW", "reasons": ["test stand-in"]}


@pytest.fixture(params=["memory", "sqlite"])
def disc(request, tmp_path, pi_image):  # noqa: F811
    clock = Clock()
    s = (InMemoryStateStore(clock=clock.dt) if request.param == "memory"
         else SqliteStateStore(tmp_path / "s.db", clock=clock.dt))
    bundles, decide = BundleStore(), Allow()

    def context(plat):
        plat.task_context = TaskContext(s, bundles=bundles, model_of=lambda t: (MODEL, PROFILE_DOC),
                                        gateway_allows=lambda dc: True, proposal_kinds_of=proposal_kinds_for,
                                        protected_of=_protected_of(plat, s))
        return plat.task_context

    def pipeline(plat):
        cs = planner_committers(plat.eng, plat.leases)
        cs.update(proposal_committers(plat.req))
        return ProposalPipeline(s, committers=cs, decide=decide, clock=lambda: clock.at)

    p = PiPlatform(s, clock, tmp_path, [], bundles=bundles, context=context, pipeline=pipeline,
                   workspace_port=lambda plat: lambda t: {"ref": "wt/1", "mode": workspace_mode(t["role"])})
    p.decide = decide
    yield p
    p.close()
    s.close()


def to_discovery(p):
    """A project with an accepted request in DISCOVERY; its DISCOVERY task leased with a run requested."""
    p.prj = new_id("prj")
    rid = new_id("art")
    ref = request_ref_of(p.eng.put_record("project_request", rid, {
        "artifact_type": "PROJECT_REQUEST", "project_id": p.prj, "status": "ACCEPTED", "title": "Expense approval",
        "text": REQUEST}, project_id=p.prj, actor=SVC, idempotency_key="req"))
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": BUDGET, "kind": "GREENFIELD", "request_ref": ref}))
    admit_synthetic(p.cp, p.prj)        # checkpoint 27 CP26-02: phase 1 runs only on owner-admitted synthetic data
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    t = p.task_of("DISCOVERY")
    assert t.state == "LEASED"
    return t.entity_id, t.data["current_run_id"], ref


def test_a_real_pi_planner_proposes_the_discovery_report_through_the_pipeline(disc):
    p = disc
    tid, run, ref = to_discovery(p)
    report = as_this_run(discovery_report(p.prj))
    report["report"]["request_ref"] = ref                                        # the accepted request's ref
    p.model.script = [
        {"tools": [{"name": "propose", "input": {"kind": "discovery_report.submit", "schema_only": True}}]},
        {"tools": [{"name": "propose", "input": {"kind": "merge.request", "body": {}}}]},
        {"tools": [{"name": "propose", "input": {"kind": "discovery_report.submit", "body": {"report": {}}}}]},
        {"tools": [{"name": "propose", "input": {"kind": "discovery_report.submit", "body": report,
                                                 "rationale": "the request read in full"}}]},
        {"text": "Discovery report proposed."},
    ]
    p.tokens["wl-" + run] = run
    p.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert p.state("execution_run", run) == "RUNNING", p.state("execution_run", run)
    assert wait_for(lambda: len(p.model.tool_results()) >= 4 and p.state("execution_run", run) != "RUNNING"), (
        p.model.tool_results(), p.state("execution_run", run))
    results = p.model.tool_results()

    # the context the model saw: the objective with what to propose, and the accepted request (C12 bundle)
    first = json.dumps(p.model.requests[0])
    assert "Deliver exactly one `discovery_report.submit`" in first and REQUEST in first
    assert "You are the planner for one DISCOVERY task" in first
    tools = {t["name"] for t in p.model.requests[0]["tools"]}
    assert "propose" in tools and "proposal_schema" not in tools                     # FR-RT-12

    schema = json.loads(results[0])
    assert schema["required"] == ["report"] and "$defs" in schema
    assert '"NOT_SENT"' in results[1]                                        # not a DISCOVERY kind: never sent
    refused = json.loads(results[2])                                          # the shim's K5 check, before sending
    assert refused["status"] == "NOT_SENT" and any("/body/report" in e for e in refused["errors"]), refused
    ack = json.loads(results[3])
    assert ack["status"] == "ACCEPTED" and ack["committed"]["entity"] == "project", results[3]
    assert ack["committed"]["id"] == p.prj

    # C's committer recorded the report on the project and asked for the DISCOVERY approval bound to it
    pj = thaw(p.proj("project", p.prj).data)
    assert pj["discovery_report"]["problem_statement"] == report["report"]["problem_statement"]
    apr = [a for a in p.listing("approval") if a.data.get("kind") == "DISCOVERY"]
    assert len(apr) == 1, [thaw(a.data) for a in p.listing("approval")]
    # K6 was asked for proposal.commit by the planner run, once per proposal that passed the envelope checks
    assert [i["action"]["params"]["kind"] for i in p.decide.inputs] == ["discovery_report.submit"]
    assert p.decide.inputs[0]["subject"]["role"] == "planner"
    # the planner's read-only run completed on the commit it was given, its proposal named in the result
    assert (p.state("execution_run", run), p.state("task", tid)) == ("COMPLETED", "VERIFYING")
    assert sandbox_plan(p.eng, run)["stores"] == {"workspace": "ro", "context_bundle": "ro"}   # B's planner profile
    p.adapter.finished(run)


def _protected_of(plat, store):
    """C4: the plane's protected material (D's store through the composed control plane, when it has one)."""
    from asmh.context.api import plane_protected_of
    from asmh.verify.api import CONTROLLER
    return plane_protected_of(store, lambda pid: plat.cp.protected_store_of(pid), CONTROLLER,   # read when used
                              qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [])   # none held here


# ------------------------------------------------------------------ CP17-01: mw.completion_gate on a real Pi run
def _launch(p, run):
    p.tokens["wl-" + run] = run
    p.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert p.state("execution_run", run) == "RUNNING", p.state("execution_run", run)


def test_a_discovery_run_that_stops_without_its_report_is_told_and_completes_after_delivering_it(disc):
    """CP17-01 (real-model run 49356314941: DISCOVERY settled with nothing delivered, P02 stalled). The completion
    gate refuses the COMPLETED result (R12/T06 run_result_valid); the Pi runtime gives the refusal to the model as a
    new turn of the same session; the model proposes, the report is ACCEPTED, and the second completion is accepted."""
    p = disc
    tid, run, ref = to_discovery(p)
    report = as_this_run(discovery_report(p.prj))
    report["report"]["request_ref"] = ref
    p.model.script = [
        {"text": "I have read the request."},                                        # stops without its deliverable
        {"tools": [{"name": "propose", "input": {"kind": "discovery_report.submit", "body": report,
                                                 "rationale": "the request read in full"}}]},
        {"text": "Discovery report proposed."},
    ]
    _launch(p, run)
    assert wait_for(lambda: p.state("execution_run", run) != "RUNNING"), p.state("execution_run", run)
    assert (p.state("execution_run", run), p.state("task", tid)) == ("COMPLETED", "VERIFYING")
    second = json.dumps(p.model.requests[1])
    assert "The harness refused to complete this task (1 of 2)" in second and "completion_gate" in second
    assert "I have read the request." in second                     # the same session continues: earlier turns kept
    with p.store.read() as u:
        res = [thaw(e.envelope) for e in u.events.since(0, project_id=p.prj)
               if (e.envelope.get("subject") or {}).get("id") == run and e.envelope.get("type") == "request.rejected"]
    assert res and "completion_gate" in json.dumps(res[0])           # the refusal is in the event log
    assert thaw(p.proj("project", p.prj).data)["discovery_report"]["problem_statement"]
    p.adapter.finished(run)


def test_a_run_that_never_delivers_fails_after_the_bounded_refusals_and_is_retried_by_the_frozen_rules(disc):
    """The Nth (COMPLETION_GATE_REFUSALS = 2) refused completion ends the run FAILED, class OUTPUT_INVALID; T09 takes
    the task to FAILED_RETRYABLE (T14/T15 then bound the retries). Nothing is manufactured: no report is recorded."""
    from asmh.adapters.pi.runtime import COMPLETION_GATE_FAILURE_CLASS, COMPLETION_GATE_REFUSALS
    assert (COMPLETION_GATE_REFUSALS, COMPLETION_GATE_FAILURE_CLASS) == (2, "OUTPUT_INVALID")
    p = disc
    tid, run, _ = to_discovery(p)
    p.model.script = [{"text": "Nothing to propose."}, {"text": "Still nothing."}, {"text": "never asked"}]
    _launch(p, run)
    assert wait_for(lambda: p.state("execution_run", run) != "RUNNING"), p.state("execution_run", run)
    assert (p.state("execution_run", run), p.state("task", tid)) == ("FAILED", "FAILED_RETRYABLE")
    assert len(p.model.requests) == 2                                 # one correction turn, then FAILED
    res = thaw(p.proj("record:run_result", run).data)
    assert res["result"]["failure"]["class"] == "OUTPUT_INVALID" and "completion_gate" in res["result"]["failure"]["detail"]
    assert "discovery_report" not in thaw(p.proj("project", p.prj).data)
    p.adapter.finished(run)
