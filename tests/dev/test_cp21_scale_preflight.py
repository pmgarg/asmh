"""Zero-model-cost SCALE preflight for the paid real-model trial (owner 2026-12-17: our tests only used small requests,
so size and scale failures were found in paid runs; checkpoint 20 re-review section 11: a USD 0 preflight before every
paid run).

Real-model run 46 stalled because the RESEARCH prompt of an 18-requirement specification (~142 KB) was one argv entry
and Linux refuses one argument of 128 KiB or more. This module builds a LARGE but realistic project on A's composed
control plane, through the plane's own stage paths (accepted request, DISCOVERY approval, 32 requirements of 3
criteria each drafted, specification-reviewed with request coverage and SPEC-approved, the research branch, a
reviewed design compilation with one interface and one tier-2 obligation per requirement, D's protected-test orders,
interface contracts and ADRs, a planning cycle, a build task with five delivered defect reports, prior run spend on the
budget ledger), builds every growing stage's context bundle with C's TaskContext (composed as PiTrial composes it) and
then, for every stage whose context grows with the project (ELICITATION re-run, RESEARCH, DESIGN, PLANNING,
IMPLEMENTATION, REPAIR, TEST_AUTHORING), starts the REAL Pi runtime image (asmh-pi-runtime) through C's PiAdapter with
B's RoutedGateway (the paid route's size limits) in front of the scripted model (no provider call, USD 0), and checks:

* the runtime starts, ends on its own and reports a K1 result (never a silent hang);
* the scripted model receives the adapter's prompt byte for byte (the whole bundle, non-ASCII text included);
* every size limit on the path accepts the stage or refuses it with a recorded reason: Pi's maxTokens/contextWindow
  (from the pinned model profile, the route's output cap), B's gateway request-size limit, the model channel's body
  limit, K1 message limits, the context bundle's per-item cap (each cut is marked and reported), the per-argument and
  environment limits of the sandbox command lines, files written into the container or microVM, the control and tool
  channels' JSON bodies, and the first call's worst-case reservation against the task budget of the dispatched model.

Every measurement goes to a report (ASMH_SCALE_REPORT, JSON) that tools/scale_preflight.py summarises without any
content (sizes, counts, reasons only; the workflow's logs are public). ASMH_MODEL_ID and ASMH_MODEL_BUDGET_USD name
the model and budget of the paid run the preflight guards (defaults: claude-haiku-5-5 at the workflow cap, USD 10)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.core.interfaces import bytes_digest
from tests.dev import test_integration_flow as F
from tests.dev.test_pi_adapter import Env, pi_image  # noqa: F401 (fixture)
from tests.dev.k5_fixtures import k5_project

N_REQUIREMENTS = 32
N_CRITERIA = 3
N_DEFECTS = 5                                   # D's DEFAULT_CAP: the most a build task is ever re-run with
MAX_ARG_STRLEN = 131072                         # Linux: one argv or environment string must be shorter (run 46)
STAGES = ("ELICITATION", "RESEARCH", "DESIGN", "PLANNING", "IMPLEMENTATION", "REPAIR", "TEST_AUTHORING")
GROWING = ("ELICITATION", "RESEARCH", "DESIGN", "PLANNING", "IMPLEMENTATION", "REPAIR")   # bundles over 128 KiB here
ROLE = {"ELICITATION": "planner", "RESEARCH": "research", "DESIGN": "planner", "PLANNING": "planner",
        "IMPLEMENTATION": "builder", "REPAIR": "builder", "TEST_AUTHORING": "verifier"}
PROFILE = {"RESEARCH": "research", "TEST_AUTHORING": "test_author"}      # Z4 profile when it is not the role
K1_KIND = {"TEST_AUTHORING": "VERIFICATION_JOB"}
RUN_TIMEOUT_S = 240                             # a stage run not ended by then is a hang (each takes ~3 s)
FIRST_THRESHOLD = 0.70                         # of the window: the first compaction stage (asmh.context.strategy)
BYTES_PER_TOKEN = 4                             # the usual request bytes per input token (prose and JSON)
PROJECT_BUDGET = {"tokens": 40_000_000, "cost_usd": 10.0, "wall_seconds": 36000}   # the paid run's (PiRuntime)
TASK_SHARE = 0.6        # a control-plane task's share of the paid run's budget (PiRuntime.TASK_BUDGET, run 43)
REPORT: dict[str, Any] = {"stages": {}, "boundaries": {}}


def paid_model() -> tuple[str, float]:
    """The model of the paid run this preflight guards and the budget of its whole TRIAL, of which a task has its share in every
    generation (V-P1B-05); without that one, what this generation may spend (the paid step's own ASMH_MODEL_BUDGET_USD)."""
    return (os.environ.get("ASMH_MODEL_ID") or "claude-haiku-5-5",
            float(os.environ.get("ASMH_TRIAL_BUDGET_USD") or os.environ.get("ASMH_MODEL_BUDGET_USD") or 10.0))


def paid_route(budget_usd: float):
    """The paid trial's route exactly as tests/dev/kvm_real_model_trial.py builds it (prices, cache-read factor and
    B's GatewayConfig defaults: max_request_bytes, max_output_tokens), with a dummy secret: nothing is forwarded to a
    provider here, the transport is the scripted model's socket."""
    from asmh.security.gateway import GatewayConfig, Price
    from asmh.security.model_routes import ModelRoute
    from tests.dev.kvm_real_model_trial import CACHE_READ, PRICES
    model, _ = paid_model()
    price = Price(*PRICES[model], **({"cache_read_factor": CACHE_READ[model]} if model in CACHE_READ else {}))
    return ModelRoute("public", GatewayConfig("models.scripted.invalid", {model: price}, budget_usd,
                                              lambda: "not-a-key"),
                      frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "PROJECT_MEMORY"}), "US", True, 30)


def paid_profile() -> dict[str, int]:
    from tests.dev.kvm_real_model_trial import DOCUMENTED
    doc = DOCUMENTED[paid_model()[0]]
    return {"context_window": doc["context_window"], "max_output_tokens": doc["max_output_tokens"]}


# ------------------------------------------------------------------------------------------------ the large project
INTRO = (
    "Expense approval service: product request for the finance team of a mid-sized company.",
    "Today claims travel by e-mail and spreadsheet, approvals take a week and the auditors find gaps every quarter; "
    "the finance team wants one service that holds every claim, every decision and every export, so that a claim "
    "can be followed from its submission to its payment.",
    "The users are employees who submit claims from a browser or a script, line managers who decide on the claims of "
    "their direct reports, finance clerks who export approved claims for payment, and auditors who read the decision "
    "history.",
    "Receipts come from cafés, hôtels, taxis and train operators across Europe; amounts are kept in euro with two "
    "decimals and names keep their accents (Zoë, Søren, Łukasz).")


def statement(i: int) -> str:
    return (f"Claims of cost centre `CC-{i:02d}` are decided by the line manager of the claimant: the manager approves "
            "the claim, rejects it with a written reason or returns it to the claimant for a corrected receipt, and "
            f"every decision on a claim of cost centre `CC-{i:02d}` is appended to the audit log with the manager's "
            "name, the decision and the decision time in UTC.")


def request_text(n: int = N_REQUIREMENTS) -> str:
    return "\n\n".join(INTRO) + "\n\n" + "\n".join(f"- {statement(i)}" for i in range(n))


ACTIONS = ("approves the claim", "rejects the claim with the reason 'receipt unreadable'",
           "returns the claim for a corrected receipt")
THENS = ("the claim is APPROVED and the audit log holds one entry with the manager's name, APPROVED and the decision "
         "time in UTC",
         "the claim is REJECTED with that reason and the audit log holds one entry with the manager's name, REJECTED "
         "and the decision time in UTC",
         "the claim is RETURNED to the claimant and the audit log holds one entry with the manager's name, RETURNED "
         "and the decision time in UTC")


def _task(proj) -> dict[str, Any]:
    return {**thaw(proj.data), "id": proj.entity_id}


def build_project() -> dict[str, Any]:
    """The large project on A's composed plane (test_integration_flow.Platform), every stage reached through the
    plane's own paths; returns the plane, the stage tasks and C's TaskContext composed as PiTrial composes it."""
    from asmh.adapters.proposal_tool import kinds_for
    from asmh.adapters.trial import _delivered_reports
    from asmh.context.api import BundleStore, TaskContext, plane_protected_of
    from asmh.core.api import ReadView
    from asmh.sched.api import PlannerAdmission
    from asmh.verify.api import CONTROLLER, Observation, ProtectedMaterial
    from asmh.verify.failure_route import DELIVERY_RECORD, REPORT_RECORD
    from asmh.req.api import request_statements
    from tests.dev.test_runflow import MODEL

    p = F.Platform(InMemoryStateStore())
    text = request_text()
    p.prj = new_id("prj")
    F.REQUEST_TEXT[p.prj] = text
    ref = F.accept_request(p.eng, p.prj)
    p.eng.create("project", p.prj, project_id=p.prj, actor=F.SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "request_ref": ref, "owner": "olivia",
                       "risk_class": "LOW", "budget": PROJECT_BUDGET}))
    F.fire_project(p.eng, p.prj, "P01", actor=F.SVC, key="p01")
    p.tick()
    disc = p.task_of("DISCOVERY")
    p.grant(p.req.submit_discovery(_task(disc), F.discovery_report(p.prj), brownfield=False))
    F.fire_project(p.eng, p.prj, "P02", actor=F.SVC, key="p02")
    p.tick()
    elic = p.task_of("ELICITATION")
    # the requirements, each citing its request statement (request coverage, CR-0021) and carrying its values
    n_intro = len(request_statements(text)) - N_REQUIREMENTS
    rids = []
    for i in range(N_REQUIREMENTS):
        refs = [{"source_id": "request", "kind": "SECTION", "value": f"S{n_intro + i + 1}"}]
        if i == 0:
            refs = [{"source_id": "request", "kind": "SECTION", "value": f"S{k + 1}"} for k in range(n_intro)] + refs
        crits = [{"given": statement(i), "when": f"the line manager {ACTIONS[k]}", "then": THENS[k]}
                 for k in range(N_CRITERIA)]
        rids.append(p.req.draft(_task(elic), {
            "title": f"Decisions on claims of cost centre CC-{i:02d}",
            "statement": f"The line manager decides on claims of cost centre CC-{i:02d} and each decision is audited.",
            "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": crits, "source_refs": refs,
            "assumption_ids": []}, idempotency_key=f"draft-{i}"))
    for i, rid in enumerate(rids):
        assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,
                                 idempotency_key=f"spec-{i}") == "PROPOSED"
    # C06.7 (FR-RQ-13; checkpoint 23 B2/Fruntime-01): SPEC approval needs the requirement-quality review of the whole
    # current set and the stakeholder map, decided through C's real path (record_quality_review + B's grant by the
    # reviewer), labelled DEVELOPMENT (an in-process principal, never qualified evidence)
    apr = F.quality_review(p)
    reviews = [r.data for r in p.listing("record:requirement_review") if r.data.get("approval") == apr]
    assert [(r["status"], r["use"]) for r in reviews] == [("DECIDED", "DEVELOPMENT")], reviews
    assert p.proj("record:stakeholder_map", p.prj).data["use"] == "DEVELOPMENT"
    for rid in rids:
        p.grant(p.proj("requirement", rid).data["pending_spec_approval"], F.OWNER)
        p.fire("requirement", rid, "Q02")
    # research branch (a new product: level 2 research, expert-reviewed plan)
    F.fire_project(p.eng, p.prj, "P03", actor=F.SVC, key="p03")
    p.tick()
    research = p.task_of("RESEARCH")
    F.expert_reviewed_research(p)
    F.fire_project(p.eng, p.prj, "P05", actor=F.SVC, key="p05")
    p.tick()
    design = p.task_of("DESIGN")
    # the reviewed design compilation: one node, interface and tier-2 obligation per requirement
    with p.store.read() as u:
        versions = F.DS.approved_requirement_versions(ReadView(u), p.prj)
    crits_of = {rid: list(thaw(p.proj("requirement", rid).data)["criteria"]) for rid in rids}
    base = json.loads((F.ROOT / "asmh/schemas/examples/artifacts/design-compilation/valid-min.json").read_text())
    iface0, ob0, node0 = base["interfaces"][0], base["test_obligations"][0], base["nodes"][0]
    ifs, obs, nodes = [], [], []
    for i, rid in enumerate(rids):
        op = f"POST /cost-centres/cc{i:02d}/claims/{{claim_id}}/decision"
        ifs.append(dict(iface0, id=f"IF-CC{i:02d}", kind="API_OPERATION", name=f"decide a claim of CC-{i:02d}",
                        location=f"service/decisions/cc{i:02d}.py", realises=crits_of[rid],
                        requirement_nodes=[f"RN-{i}"], signature={"operation": op, "event_in": f"IF-CC{i:02d}.requested", "event_out": f"IF-CC{i:02d}.done"},
                        semantics=dict(iface0["semantics"], operation=op, postconditions=[
                            f"the claim of CC-{i:02d} holds the decision", "one audit entry per decision"])))
        obs.append(dict(ob0, id=f"TO-CC{i:02d}", interfaces=[f"IF-CC{i:02d}"], criteria=crits_of[rid], tier=2,
                        contract=dict(ob0["contract"], trigger={"kind": "CALL", "ref": op})))
        nodes.append(dict(node0, id=f"RN-{i}", requirement={"id": rid, "version": versions[rid]}))
    comp = dict(base, project_id=p.prj, nodes=nodes, interfaces=ifs, test_obligations=obs,
                requirement_versions=[{"id": k, "version": v} for k, v in sorted(versions.items())],
                implementation_order=[{"interfaces": [f"IF-CC{i:02d}" for i in range(N_REQUIREMENTS)],
                                       "layer": "api", "step": 1}])
    comp["domain_profile"] = "GENERIC"
    rec = p.cp.design_compiler.commit(p.prj, comp, by=F.DESIGNER, idempotency_key="design-1")
    comp = F.thaw(rec.data)["content"]           # the obligations of both tiers and the order are the compiler's
    F.review_compiled_design(p, rec.entity_id)
    # D's protected-test orders: one TEST_AUTHORING verification job per obligation (SR-15)
    orders = p.cp.protected_test_jobs({"tokens": 100000, "cost_usd": 1.0, "wall_seconds": 600}).order_missing(p.prj)
    assert sum(o.get("action") == "ORDERED" for o in orders) == len(comp["test_obligations"]) >= N_REQUIREMENTS, orders[:3]
    test_job = p.tasks("VERIFICATION_JOB")[0]
    F.protected_tests(p, comp)
    F.fire_project(p.eng, p.prj, "P07", actor=F.SVC, key="p07")
    p.tick()
    planner = p.task_of("PLANNING")
    # further design artifacts: interface contracts (one per interface of the first eight) and two ADRs
    ic = json.loads((F.ROOT / "asmh/schemas/examples/artifacts/interface-contract/valid-full.json").read_text())
    for i in range(8):
        F.DS.put_artifact(p.eng, F.DS.INTERFACE_CONTRACT, dict(ic, project_id=p.prj, interface=dict(
            ic["interface"], id=f"IF-CC{i:02d}", realises=crits_of[rids[i]], signature=ifs[i]["signature"])),
            project_id=p.prj, actor=F.DESIGNER, idempotency_key=f"ic-{i}")
    adr = json.loads((F.ROOT / "asmh/schemas/examples/entities/architecture-decision/valid-full.json").read_text())
    for i, title in enumerate(("Append-only audit log in SQLite with a hash chain", "One HTTP service, no queue")):
        aid = new_id("art")
        p.eng.put_record("architecture_decision", aid, dict(adr, id=aid, project_id=p.prj, title=title,
                                                            context="Claims are decided per cost centre. " * 20),
                         project_id=p.prj, actor=F.DESIGNER, idempotency_key=f"adr-{i}")
    # planning: one capability, the derived priority, one build task carrying every criterion (CR-0019)
    refs = [{"id": r, "version": versions[r]} for r in rids]
    every = sorted(c for r in rids for c in crits_of[r])
    p.cp.capabilities.define(p.prj, [{"id": "CAP-1", "name": "claim decisions", "requirement_refs": refs}],
                             actor=F.SVC, idempotency_key="caps-0")
    sig = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
           "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}
    assert p.cp.capabilities.plan_cycle(p.prj, [{"objective": "o1", "class": "GROWTH", "capability": "CAP-1",
                                                 "signals": sig}], actor=F.SVC, idempotency_key="plan-1") == ["o1"]
    item = dict(F.build_item(rids[0]), requirement_refs=refs, acceptance_criteria_refs=every)
    (impl,) = PlannerAdmission(p.eng, p.leases).submit(planner.entity_id, planner.data["lease_token"],
                                                       {"objectives": ["o1"], "add_tasks": [item],
                                                        "remove_task_ids": []}, idempotency_key="graph-1")
    p.tick()
    # the build failed verification N_DEFECTS times: D's sanitized reports, each delivered to the task
    for n in range(N_DEFECTS):
        rep = p.cp.defects.deliver(impl, Observation(refs[n], crits_of[rids[n]][0], "LOCAL_DEFECT", http_status=500,
                                                     exception_type="KeyError", exception_message="'cost_centre'",
                                                     interface=ifs[n]["signature"]["operation"]),
                                   ProtectedMaterial.build(()))
        p.eng.put_record(REPORT_RECORD, rep["id"], dict(rep, failing_criteria=every), project_id=p.prj,
                         actor=dict(CONTROLLER), idempotency_key=f"defect-{n}")
        p.eng.put_record(DELIVERY_RECORD, new_id("art"), {
            "task_id": impl, "report_id": rep["id"], "report_no": n + 1, "attempt": n + 1,
            "digest": "sha256:" + "0" * 64,
            "event_id": f"evt-defect-{n}", "delivered_at": "2026-12-17T09:00:00Z", "by": CONTROLLER["id"]},
            project_id=p.prj, actor=dict(CONTROLLER), idempotency_key=f"delivery-{n}")
    # prior run history: model calls reserved and settled on the runs of every stage so far (B's gateway does this)
    runs = [t.data["current_run_id"] for t in p.tasks() if t.data.get("current_run_id")]
    for k, run in enumerate(runs):
        for c in range(4):
            rid_ = p.cp.budget.reserve_or_suspend(run, {"tokens": 200 + c, "cost_usd": 0.02, "wall_seconds": 60},
                                                  purpose="model", idempotency_key=f"model:{run}:{c}")
            p.cp.budget.ledger.settle(rid_, {"tokens": 150 + c, "cost_usd": 0.01, "wall_seconds": 20})
    impl_task = _task(p.proj("task", impl))
    tasks = {"ELICITATION": _task(p.proj("task", elic.entity_id)),
             "RESEARCH": _task(p.proj("task", research.entity_id)),
             "DESIGN": _task(p.proj("task", design.entity_id)), "PLANNING": _task(p.proj("task", planner.entity_id)),
             "IMPLEMENTATION": impl_task, "REPAIR": {**impl_task, "kind": "REPAIR"},
             "TEST_AUTHORING": _task(p.proj("task", test_job.entity_id))}
    bundles = BundleStore()
    ctx = TaskContext(p.store, bundles=bundles, model_of=lambda t: (MODEL, F.scripted_profile()),
                      gateway_allows=lambda dc: True, proposal_kinds_of=lambda role, kind: kinds_for(role, kind),
                      protected_of=plane_protected_of(p.store, p.cp.protected_store_of, CONTROLLER,
                                                      qa_reference_of=lambda pid: [],
                                                      grader_material_of=lambda pid: []),
                      delivered_reports=_delivered_reports(),
                      verification_environment=lambda t: F.trial_verification_environment(),
                      test_environment=lambda t: {"runner": "pytest", "target_env": "ASMH_TARGET",
                                                  "host_env": "ASMH_TARGET_HOST", "port_env": "ASMH_TARGET_PORT"},
                      launch_configuration=True)
    return {"p": p, "rids": rids, "tasks": tasks, "ctx": ctx, "request": text, "design": comp, "runs": runs}


@pytest.fixture(scope="module")
def project():
    t0 = time.monotonic()
    out = build_project()
    out["bundles"] = {}
    for stage, task in out["tasks"].items():
        run = task.get("current_run_id") or new_id("run")
        out["bundles"][stage] = out["ctx"].build({"id": run}, task)
    REPORT["project"] = {"requirements": len(out["rids"]), "criteria_per_requirement": N_CRITERIA,
                         "request_chars": len(out["request"]),
                         "design_compilation_bytes": len(json.dumps(out["design"])),
                         "defect_reports": N_DEFECTS, "prior_runs": len(out["runs"]),
                         "build_s": round(time.monotonic() - t0, 1)}
    yield out


@pytest.fixture(scope="module", autouse=True)
def _report():
    yield
    _write_report()


def _write_report() -> None:
    path = os.environ.get("ASMH_SCALE_REPORT")
    if path:
        Path(path).write_text(json.dumps(REPORT, indent=1, sort_keys=True))


CUT = re.compile(r"\n\[asmh: cut at (\d+) of (\d+) characters\]$")


def test_the_preflight_project_is_large_and_every_growing_stage_is_over_the_argument_limit(project):
    """The scale this preflight stands for: at least 30 APPROVED requirements of 3 criteria, a long request with
    non-ASCII text, several design artifacts, defects, prior runs; every growing stage's bundle is over the kernel's
    per-argument limit (run 46's failure class) and over run 46's 142 KB research prompt. Each bundle's size, the
    items the per-item cap cut (each says so in its text) and items showing Python reprs go to the report."""
    p = project["p"]
    with p.store.read() as u:
        reqs = [r for r in u.projections.list("requirement") if r.data.get("project_id") == p.prj]
        designs = [x for t in ("design_compilation", "interface_contract", "architecture_decision")
                   for x in u.projections.list(f"record:{t}") if x.data.get("project_id") == p.prj]
    # the compiled design reaches every stage that reads it whole: no obligation is lost to the per-item cap
    for stage in ("DESIGN", "PLANNING", "IMPLEMENTATION", "REPAIR"):
        (item,) = [v for k, v in json.loads(project["bundles"][stage].blob)["contents"].items()
                   if k.startswith("design_compilation/")]
        shown = json.loads(item.split("\n", 1)[1])["content"]
        assert not CUT.search(item) and [o["id"] for o in shown["test_obligations"]] == [
            o["id"] for o in project["design"]["test_obligations"]], stage
        assert len(json.dumps(shown)) < len(json.dumps(project["design"])) / 2
    assert len(reqs) >= 30 and all(r.state == "APPROVED" and len(r.data["criteria"]) == N_CRITERIA for r in reqs)
    assert len(project["request"]) > 10000 and "Łukasz" in project["request"]
    assert len(designs) >= 10, len(designs)
    for stage in STAGES:
        b = project["bundles"][stage]
        c = json.loads(b.blob)
        cut = {ref: {"kind": next(i["kind"] for i in c["manifest"]["items"] if i["ref"] == ref),
                     "shown": int(m.group(1)), "of": int(m.group(2))}
               for ref, text in c["contents"].items() for m in [CUT.search(text)] if m}
        REPORT["stages"].setdefault(stage, {}).update(
            bundle_bytes=len(b.blob), items=len(c["contents"]), cut_items=len(cut),
            python_repr_items=sum("FrozenDict(" in text for text in c["contents"].values()),
            cut_by_kind={k: sum(1 for v in cut.values() if v["kind"] == k)
                         for k in sorted({v["kind"] for v in cut.values()})},
            largest_cut_of=max((v["of"] for v in cut.values()), default=0))
        if stage in GROWING:
            assert len(b.blob) > MAX_ARG_STRLEN + 40_000, (stage, len(b.blob))     # run 46's prompt: ~142 KB


# ------------------------------------------------------------------------------------------------ real Pi runs
class Recorder:
    """K1 sink of the stand-alone RunEndpoints (k1_support.Sink) that keeps each result body."""

    def __init__(self, sink):
        self.sink, self.results = sink, []
        orig = sink.result

        def result(uow, run, body):
            self.results.append(dict(body))
            return orig(uow, run, body)
        sink.result = result


class StageRun(Env):
    """test_pi_adapter.Env (C's real PiAdapter, the real Pi image, B2 RunEndpoints, the scripted model) with the PAID
    route's gateway (B's RoutedGateway: max request bytes and output cap as the paid run) and the paid model profile
    (Pi's maxTokens and contextWindow). Records every request body the gateway was handed and what it answered."""

    def __init__(self, tmp_path, script, *, budget_usd=None):
        super().__init__(tmp_path, script)
        from asmh.adapters.pi.model_channel import unix_transport
        from asmh.security.api import ScriptedTransport
        from asmh.security.model_routes import RoutedGateway, RunRequirements
        from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN
        model, budget = paid_model()
        # the paid run's gateway budget (was capped at the plumbing ledger's USD 1, so on claude-opus-5-5 every stage's
        # first call, worst case over USD 1 for its 64,000 output tokens alone, was refused BUDGET_EXHAUSTED and the
        # preflight could never pass for an Opus dispatch); its aggregate-ledger reservation covers exactly it
        route = paid_route(budget if budget_usd is None else budget_usd)
        ledger = {**LEDGER, "entries": [{**LEDGER["entries"][0], "reserved_usd": route.gateway.budget_usd}]}
        self.route, self.calls, self.configs = route, [], {}
        sockdir = tmp_path / "model"

        def gateway_for(request):
            g = RoutedGateway(LEDGER_RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (route,), ledger,
                              {"public": ScriptedTransport(unix_transport(sockdir / "model.sock"))},
                              run_budget=self.budget,
                              run_id=request["run_id"])
            inner = g.handle

            def handle(path, headers, body):
                from asmh.security.gateway import write_factor
                from asmh.security.model_routes import redact_request
                out = inner(path, headers, body)
                clean = redact_request(body)[0]            # what B's gateway sizes, prices and forwards
                self.calls.append({"bytes": len(body), "gateway_bytes": len(clean), "write_factor": write_factor(clean),
                                   "status": out[0],
                                   "answer": out[2][:300].decode("utf-8", "replace") if out[0] != 200 else ""})
                return out
            g.handle = handle
            self.gateways.append(g)
            return g
        self.adapter.gateway_for = gateway_for
        prof = paid_profile()
        self.adapter.model_profile_of = lambda req: prof
        self.recorder = Recorder(self.sink)
        prep = self.adapter._prepare_run

        def prepare(request, bundle):                 # the run config exactly as the adapter wrote it
            prep(request, bundle)
            self.configs[request["run_id"]] = json.loads(
                (self.adapter._runs_root / request["run_id"] / "config.json").read_text())
        self.adapter._prepare_run = prepare
        self.model_id = model

    def stage_request(self, stage: str, blob: bytes) -> dict[str, Any]:
        from asmh.adapters.container.stores import expected_workspace
        from asmh.adapters.sdk import start_idempotency_key
        from tests.dev.k1_support import start_request
        role, kind = ROLE[stage], K1_KIND.get(stage, stage)
        profile = PROFILE.get(stage, role)
        self.adapter.profile_of = lambda req: profile
        ws = expected_workspace(profile, self.view.run_id)
        self.bundles["bundle/stage"] = blob
        v = self.view
        req = start_request(v.run_id, v.task_id, v.fencing_token, clock=self.clock, kind=kind, role=role,
                            tool_allowlist=["view", "search", "edit", "write", "shell"],
                            context_bundle={"ref": "bundle/stage", "digest": bytes_digest(blob)},
                            middleware_manifest=__import__("tests.dev.test_pi_adapter", fromlist=["MREF"]).MREF,
                            model={"provider": "anthropic", "model_id": self.model_id, "model_version": "2026-10-01"},
                            workspace={"ref": ws.get("ref", "wt/1"), "mode": ws["mode"]})
        req["idempotency_key"] = start_idempotency_key(v.run_id, v.fencing_token)
        return req

    def run(self, request, timeout=RUN_TIMEOUT_S) -> dict[str, Any]:
        t0 = time.monotonic()
        ack = self.adapter.start(request)
        assert ack["status"] == "STARTED", ack
        logs = self.wait(timeout)
        elapsed = time.monotonic() - t0
        return {"elapsed_s": round(elapsed, 1), "alive": self.adapter.alive(self.view.run_id), "logs": logs,
                "config": self.configs.get(self.view.run_id)}


def first_user_text(body: dict[str, Any]) -> str:
    first = next(m for m in body["messages"] if m["role"] == "user")
    c = first["content"]
    return c if isinstance(c, str) else "".join(x.get("text", "") for x in c if isinstance(x, dict))


def reservation_usd(request_bytes: int, max_tokens: int, model: str, factor: float | None = None) -> float:
    """B's worst-case reservation of one call (asmh.security.gateway.worst_case_usd, the paid route's prices) for a
    body of this size and cache-write factor (default: the dearest, when the body was not observed)."""
    from asmh.security.gateway import CACHE_WRITE_FACTOR_1H, OVERHEAD_TOKENS, Price
    from tests.dev.kvm_real_model_trial import PRICES
    price = Price(*PRICES[model])
    bound = request_bytes + OVERHEAD_TOKENS
    rin, rout = price.rates(bound)
    return (bound * rin * (CACHE_WRITE_FACTOR_1H if factor is None else factor) + max_tokens * rout) / 1e6


PROBE = ("python3 -c \"import os,json; r={}\n"
         "for d in os.listdir('/proc'):\n"
         "  if not d.isdigit(): continue\n"
         "  try:\n"
         "    a=open('/proc/'+d+'/cmdline','rb').read().split(b'\\\\0')\n"
         "    e=open('/proc/'+d+'/environ','rb').read().split(b'\\\\0')\n"
         "  except OSError: continue\n"
         "  r[d]=[max(map(len,a)), sum(map(len,a)), max(map(len,e)), sum(map(len,e)),\n"
         "        b' '.join(a[:2]).decode()[-80:]]\n"
         "print('PROBE'+json.dumps(r))\"")
BIG_FILE = "big.txt"
BIG_TEXT = ("Approve, reject or return: €, Zoë, Søren, Łukasz.\n" * 12000)          # ~ 650 KB in ONE tool call


@pytest.mark.parametrize("stage", STAGES)
def test_every_growing_stage_reaches_the_scripted_model_whole_on_the_real_pi_runtime(project, stage, tmp_path,
                                                                                   pi_image):  # noqa: F811
    """The whole stage prompt travels adapter -> config file -> runtime -> Pi's stdin -> Pi -> model channel -> B's
    gateway -> the scripted model, and the run ends with its K1 result. The build stage also checks, from inside the
    sandbox, that no process carries prompt-scale argv or environment strings (MAX_ARG_STRLEN), and that one tool
    call of ~650 KB (Pi -> extension -> tool socket -> runtime) writes its file byte for byte."""
    from asmh.adapters.pi.adapter import default_prompt
    from asmh.adapters.proposal_tool import proposal_config
    blob = project["bundles"][stage].blob
    script = [{"text": f"{stage}: done."}]
    if stage == "IMPLEMENTATION":
        script = [{"tools": [{"name": "shell", "input": {"command": PROBE}}]},
                  {"tools": [{"name": "write", "input": {"path": BIG_FILE, "content": BIG_TEXT}}]}, *script]
    env = StageRun(tmp_path, script)
    try:
        env.seed({"README.md": "claims service\n"})
        req = env.stage_request(stage, blob)
        got = env.run(req)
        rec = REPORT["stages"].setdefault(stage, {})
        rec.update(run_s=got["elapsed_s"])
        assert not got["alive"], f"{stage}: the runtime was still running after {RUN_TIMEOUT_S} s (a silent hang)"
        cfg = got["config"]
        kinds = proposal_config(ROLE[stage], K1_KIND.get(stage, stage))["proposal_kinds"]
        prompt = default_prompt(req, blob, kinds=kinds)
        assert cfg["prompt"] == prompt                                    # the adapter put the whole bundle in it
        assert all(text in prompt for text in json.loads(blob)["contents"].values())
        assert env.model.requests, (stage, got["logs"][-3000:])
        sent = first_user_text(env.model.requests[0])
        # byte for byte, after B's gateway redaction (the only rewrite on the path; recorded as a finding when it
        # changes the prompt: the build stages' pinned commit command names a git identity at asmh.invalid)
        from asmh.security.model_routes import redact_text
        expected, redactions = redact_text(prompt)
        assert sent.encode("utf-8") == expected.encode("utf-8"), (stage, len(sent), len(expected))
        rec.update(gateway_redactions=redactions)
        if redactions:
            rec["gateway_redacted"] = sorted(set(re.findall(r"\[REDACTED_[A-Z]+\]", expected)))
        # every call was accepted by B's gateway (none over its request size; max_tokens within the route's cap)
        assert env.calls and all(c["status"] == 200 for c in env.calls), env.calls
        body0 = env.model.requests[0]
        prof = paid_profile()
        assert cfg["max_tokens"] == min(prof["max_output_tokens"], env.route.gateway.max_output_tokens) \
            == body0["max_tokens"] and 0 < cfg["context_window"] <= prof["context_window"]
        # the run ended with a K1 result the plane accepted
        (res,) = [r for r in env.recorder.results if r["status"] == "COMPLETED"] or [None]
        assert res is not None, (stage, env.recorder.results, got["logs"][-3000:])
        model, budget = paid_model()
        first = env.calls[0]["gateway_bytes"]
        rec.update(prompt_bytes=len(prompt.encode()), config_bytes=len(json.dumps(cfg).encode()),
                   first_request_bytes=env.calls[0]["bytes"], first_gateway_bytes=first,
                   write_factor=env.calls[0]["write_factor"],
                   gateway_max_request_bytes=env.route.gateway.max_request_bytes,
                   request_headroom=round(env.route.gateway.max_request_bytes / first, 2),
                   max_tokens=cfg["max_tokens"], context_window=cfg["context_window"],
                   prompt_tokens_upper_bound=first, model_calls=len(env.calls),
                   first_call_reservation_usd=round(reservation_usd(first, cfg["max_tokens"], model,
                                                                    env.calls[0]["write_factor"]), 4),
                   task_budget_usd=round(TASK_SHARE * budget, 2))
        assert first < env.route.gateway.max_request_bytes and first < cfg["context_window"]
        if stage == "IMPLEMENTATION":
            probe = next(r for r in env.model.tool_results() if "PROBE" in r)
            procs = json.loads(probe.split("PROBE", 1)[1].split("\n", 1)[0])
            worst = {k: max(v[i] for v in procs.values()) for i, k in enumerate(
                ("argv_max", "argv_total", "env_max", "env_total"))}
            REPORT["boundaries"]["sandbox_argv_environ"] = {**worst, "processes": len(procs),
                                                            "limit_per_string": MAX_ARG_STRLEN}
            assert any(v[4].endswith("/pi") or v[4].split(" ")[0].endswith("pi") for v in procs.values()), procs
            assert worst["argv_max"] < 4096 and worst["env_max"] < 4096, worst
            assert worst["argv_total"] + worst["env_total"] < MAX_ARG_STRLEN, worst
            assert (env.ws / BIG_FILE).read_bytes() == BIG_TEXT.encode()
            REPORT["boundaries"]["tool_call_json_body"] = {"bytes": len(json.dumps({"content": BIG_TEXT}).encode()),
                                                           "status": "ACCEPTED"}
    finally:
        env.close()


# cold review P2-11: the completion-feedback turn (asmh/adapters/pi/runtime.py: a refused completion continues the
# run's own Pi session with `--continue -p`, the feedback on Pi's stdin). A large refusal (the completion gate names
# every missing deliverable): over the kernel's one-argument limit, so an argv path would fail with E2BIG.
FEEDBACK_REFUSAL = ("completion_gate: the run has not delivered its deliverable proposal; missing for every "
                    "criterion of the specification (Zoë, Łukasz, €): "
                    + "; ".join(f"req_{i:02d}.AC{j} — no design_compilation.submit names it"
                                for i in range(N_REQUIREMENTS) for j in range(1, N_CRITERIA + 1)) + " ")
FEEDBACK_REFUSAL = (FEEDBACK_REFUSAL * (MAX_ARG_STRLEN // len(FEEDBACK_REFUSAL.encode()) + 2)).strip()


def completion_feedback(refusals: int, limit: int, refusal: str) -> str:
    """The completion-feedback turn exactly as asmh/adapters/pi/runtime.py words it (pinned: the model must receive
    this text, byte for byte)."""
    return (f"The harness refused to complete this task ({refusals} of {limit}): {refusal}. Deliver "
            "what the task asks for now, through `propose` (`schema_only: true` shows a kind's schema); read each "
            "answer and "
            "fix and resend a REJECTED proposal. Stop only once it is ACCEPTED.")


def _text_of(message: dict[str, Any]) -> str:
    c = message["content"]
    return c if isinstance(c, str) else "".join(x.get("text", "") for x in c if isinstance(x, dict))


def test_a_large_completion_feedback_reaches_the_model_whole_as_the_next_user_turn_on_the_real_pi_runtime(
        tmp_path, pi_image):  # noqa: F811
    """The control plane refuses the run's first COMPLETED result with a large completion-gate refusal (well over
    MAX_ARG_STRLEN, non-ASCII text). The REAL Pi runtime continues the same Pi session (`--continue -p`, the feedback
    on stdin): the scripted model's second request carries the first turn, the model's first answer and then the
    feedback, byte for byte, as ONE new user turn; the second completion is accepted."""
    from asmh.adapters.pi.runtime import COMPLETION_GATE_REFUSALS
    from asmh.security.model_routes import redact_text
    env = StageRun(tmp_path, [{"text": "first answer: nothing proposed."}, {"text": "second answer: delivered."}])
    refused: list[dict[str, Any]] = []
    accept = env.sink.result

    def result(uow, run, body):                    # the completion gate refuses the first COMPLETED result
        if body["status"] == "COMPLETED" and not refused:
            refused.append(dict(body))
            return {"run_id": run.run_id, "status": "REJECTED", "errors": [FEEDBACK_REFUSAL]}
        return accept(uow, run, body)
    env.sink.result = result
    try:
        env.seed({"README.md": "claims service\n"})
        blob = json.dumps({"manifest": {}, "contents": {"objective": "Propose the design compilation."}}).encode()
        got = env.run(env.stage_request("DESIGN", blob))
        assert not got["alive"], "the runtime hung on the completion-feedback turn"
        feedback = completion_feedback(1, COMPLETION_GATE_REFUSALS, FEEDBACK_REFUSAL)
        expected, redactions = redact_text(feedback)
        assert redactions == 0 and expected == feedback       # nothing on the path may rewrite it
        assert len(refused) == 1 and len(env.model.requests) == 2, (len(refused), len(env.model.requests),
                                                                    got["logs"][-3000:])
        first, second = env.model.requests
        users = [m for m in second["messages"] if m["role"] == "user" and _text_of(m)]
        # the second request continues the first: the first turn, the model's first answer, then the feedback
        assert _text_of(users[0]) == first_user_text(first)
        assert any(m["role"] == "assistant" and "first answer: nothing proposed." in json.dumps(m)
                   for m in second["messages"])
        last = second["messages"][-1]
        assert last["role"] == "user" and len(users) == 2 and users[-1] is last
        assert _text_of(last).encode("utf-8") == feedback.encode("utf-8"), (len(_text_of(last)), len(feedback))
        assert len(feedback.encode()) > MAX_ARG_STRLEN
        assert all(c["status"] == 200 for c in env.calls), env.calls
        # the refused completion never reached the plane's sink; the continued run's completion was accepted
        assert [r["status"] for r in env.recorder.results] == ["COMPLETED"], env.recorder.results
        REPORT["boundaries"]["completion_feedback_turn"] = {
            "feedback_bytes": len(feedback.encode()), "limit_per_argument": MAX_ARG_STRLEN,
            "model_calls": len(env.calls),
            "second_request_bytes": env.calls[1]["bytes"], "byte_exact": True, "status": "ACCEPTED", "finding": "ok"}
    finally:
        env.close()


def test_the_sandbox_command_lines_never_carry_the_prompt(project, tmp_path, pi_image):  # noqa: F811
    """MAX_ARG_STRLEN / ARG_MAX on the host side: the container (or microVM) launch argv and every flag of every
    stage are the same for the large project as for a one-line bundle; the prompt and the bundle reach the sandbox
    only as files (the run config and the bundle mount)."""
    env = StageRun(tmp_path, [])
    try:
        tiny = json.dumps({"manifest": {}, "contents": {"objective": "x"}}).encode()
        worst = {"longest": 0, "total": 0}
        for stage in STAGES:
            lines = []
            for blob in (tiny, project["bundles"][stage].blob):
                image, argv, flags = env.adapter.launch_spec(env.stage_request(stage, blob))
                lines.append([image, *argv, *flags])
            assert lines[0] == lines[1], stage                     # nothing in the command line follows the bundle
            longest = max(len(x.encode()) for x in lines[1])
            worst = {"longest": max(worst["longest"], longest),
                     "total": max(worst["total"], sum(len(x.encode()) + 1 for x in lines[1]))}
            assert longest < 4096, (stage, longest)
        REPORT["boundaries"]["launch_command_line"] = {"max_longest": worst["longest"], "max_total": worst["total"],
                                                       "depends_on_bundle": False}
    finally:
        env.close()


# ------------------------------------------------------------------------------------------------ boundaries
def test_a_request_over_the_gateway_size_limit_ends_the_run_failed_with_the_reason(tmp_path, pi_image):  # noqa: F811
    """B's gateway refuses a request body over max_request_bytes (2,000,000 bytes on the paid route). Pi then ends
    with the gateway's error and the run ends FAILED with the reason in its K1 result, in seconds: never a silent hang.
    The report also says whether the run's context window (from the pinned profile, as the adapter configured it) lets it
    compact before a growing conversation reaches that limit (pi_context_window_vs_gateway)."""
    env = StageRun(tmp_path, [{"text": "never reached"}])
    try:
        env.seed({"README.md": "x\n"})
        cap = env.route.gateway.max_request_bytes
        objective = "Decide the claims of every cost centre. " * (cap // 40 + 2000)
        blob = json.dumps({"manifest": {}, "contents": {"objective": objective}}).encode()
        got = env.run(env.stage_request("DESIGN", blob))
        assert not got["alive"], "the runtime hung on a refused oversized request"
        over = [c for c in env.calls if c["gateway_bytes"] > cap]
        assert over and all(c["status"] in (403, 413) and re.search(r"request[ _]too[ _]large", c["answer"])
                            for c in over), env.calls
        # nothing over the limit reached the model; the run compacts on such a refusal and asks twice more
        assert all(c["status"] == 200 for c in env.calls if c not in over)
        assert all(len(json.dumps(r).encode()) < cap for r in env.model.requests)
        (res,) = env.recorder.results
        assert res["status"] == "FAILED" and res["failure"]["class"] in ("POLICY", "UNKNOWN"), res.get("failure")
        assert re.search(r"request[ _]too[ _]large", res["final_message"]), res["final_message"][-500:]
        window = got["config"]["context_window"]
        compacts_at = int(window * FIRST_THRESHOLD)
        REPORT["boundaries"]["gateway_request_size"] = {
            "limit_bytes": cap, "refused_bytes": env.calls[0]["bytes"], "answer_status": env.calls[0]["status"],
            "outcome": f"FAILED {res['failure']['class']} (request too large)", "refusal_s": got["elapsed_s"],
            "pi_calls": len(env.calls), "pi_compaction_calls": len(env.calls) - len(over)}
        # the run compacts from 70 % of its window on (LLD C12.2). At the usual ~4 bytes
        # per token a request reaches the gateway's byte limit near cap / 4 tokens; a window above that lets a long
        # run fail at the gateway instead of compacting
        REPORT["boundaries"]["pi_context_window_vs_gateway"] = {
            "pi_context_window_tokens": window, "profile_context_window_tokens": paid_profile()["context_window"],
            "pi_compacts_above_tokens": compacts_at, "gateway_max_request_bytes": cap,
            "gateway_limit_near_tokens": cap // BYTES_PER_TOKEN,
            "finding": ("a long run fails at the gateway's byte limit before it ever compacts"
                        if compacts_at > cap // BYTES_PER_TOKEN else "ok")}
    finally:
        env.close()


def test_a_first_prompt_over_the_model_channel_limit_ends_the_run_and_its_outcome_is_recorded(tmp_path,
                                                                                         pi_image):  # noqa: F811
    """A prompt over the model channel's MAX_BODY (8,000,000 bytes; C) is answered 413 request_too_large before the
    gateway sees it. The run takes that for a context overflow, compacts and asks twice more. The run must end and report a
    K1 result (never a hang). Its outcome is recorded: Pi 0.73 exits 0 with no output after a failed overflow
    recovery, so today's runtime reports COMPLETED with "(no output)" (report: model_channel_overflow). The channel
    also keeps the connection open after the 413 and reads the unread body as a next request (answered 414). The fix
    is C's (/tmp/wpre-adapters.patch): the channel closes the connection after the 413, and a run whose last model
    call failed is never COMPLETED."""
    from asmh.adapters.pi import model_channel as MC
    env = StageRun(tmp_path, [{"text": "a compaction summary"}])
    try:
        env.seed({"README.md": "x\n"})
        objective = "Decide the claims of every cost centre. " * (MC.MAX_BODY // 40 + 2000)
        blob = json.dumps({"manifest": {}, "contents": {"objective": objective}}).encode()
        got = env.run(env.stage_request("DESIGN", blob))
        assert not got["alive"], "the runtime hung on a request over the model channel's limit"
        assert all(c["gateway_bytes"] < MC.MAX_BODY for c in env.calls)     # nothing that large reached the gateway
        (res,) = env.recorder.results
        silent = res["status"] == "COMPLETED"
        REPORT["boundaries"]["model_channel_overflow"] = {
            "prompt_bytes": len(blob), "limit_bytes": MC.MAX_BODY, "result": res["status"],
            "failure_class": (res.get("failure") or {}).get("class"), "run_s": got["elapsed_s"],
            "failure_detail": str((res.get("failure") or {}).get("detail", ""))[:300],
            "finding": "silent COMPLETED with no model answer" if silent else "ok"}
    finally:
        env.close()


def test_k1_messages_of_the_largest_build_pass_the_shim_check_and_the_run_endpoint(project, tmp_path):
    """K1 limits (final_message 20,000 characters, rationale 4,000, progress 500, claims): the result of a build run
    that claims every criterion of the project after a long conversation passes the shim's own K5 check (a local
    refusal leaves the run without a result until its lease expires: run 46's class) and B2's run endpoint, over the
    real control socket (HTTP/1.1 JSON over a Unix socket)."""
    from asmh.adapters.endpoints import RunEndpoints
    from asmh.adapters.pi.channel import control_transport, serve_json
    from asmh.adapters.pi.runtime import claims_of
    from asmh.adapters.shim import Shim, ShimConfig
    from tests.dev.k1_support import Clock, Decider, Runs, Sink
    every = sorted(project["tasks"]["IMPLEMENTATION"]["acceptance_criteria_refs"])
    text = "".join(f"CLAIM {c}: the line manager's decision on the claim is recorded with its audit entry (Zoë)\n"
                   for c in every) + "Long build log — €\n" * 4000
    claims, refused = claims_of(text, every)
    assert len(claims) == len(every) and not refused
    clock = Clock()
    runs, sink = Runs(clock), Sink()
    ep = RunEndpoints(store=InMemoryStateStore(), runs=runs, sink=sink, policy=Decider(), clock=clock)
    v = runs.add()
    sock = tmp_path / "control.sock"
    srv, _ = serve_json(sock, lambda path, headers, body: (lambda r: (r.status, r.body))(ep.handle(
        path.strip("/").split("/")[3], path.strip("/").split("/")[2],
        token=(headers.get("Authorization") or "")[7:] or None, idempotency_key=headers.get("Idempotency-Key"),
        body=body)))
    try:
        shim = Shim(ShimConfig(run_id=v.run_id, task_id=v.task_id, project_id=v.project_id, lease_id=v.lease_id,
                               fencing_token=v.fencing_token, workspace=tmp_path),
                    control_transport(str(sock), v.run_id, f"tok-{v.run_id}"), stop_runtime=lambda: None)
        files = [f"service/decisions/cc{i:02d}.py" for i in range(N_REQUIREMENTS)] + \
                [f"tests/test_cc{i:02d}.py" for i in range(N_REQUIREMENTS)]
        arts = [{"path": f, "digest": "sha256:" + "a" * 64, "bytes": 4000, "media_type": "text/x-python"}
                for f in files]
        ack = shim.submit_result(status="COMPLETED", final_message=text[-20000:], commit="a" * 40,
                                 usage={"tokens_in": 0, "tokens_out": 0, "cost_usd": 0, "wall_seconds": 1.0},
                                 changed_files=files, artifacts=arts, claims=claims,
                                 idempotency_key=f"{v.run_id}:result")
        assert ack["status"] == "ACCEPTED", ack
        assert ("result", v.run_id, "COMPLETED") in sink.calls
        msg = {"final_message": text[-20000:], "claims": claims, "changed_files": files, "artifacts": arts}
        REPORT["boundaries"]["k1_result"] = {"claims": len(claims), "final_message_chars": 20000,
                                             "body_bytes": len(json.dumps(msg).encode()), "status": "ACCEPTED"}
    finally:
        srv.shutdown()
        srv.server_close()
        ep.close()


def test_large_control_channel_bodies_round_trip_whole(tmp_path):
    """The control and tool sockets carry one JSON body per request with Content-Length (no line limit): a 3 MB
    proposal-sized body (a design compilation of a project ten times this one) arrives whole and is answered."""
    from asmh.adapters.pi.channel import serve_json, unix_post
    got = {}

    def handler(path, headers, body):
        got["body"] = body
        return 202, {"n": len(body["blob"])}
    srv, _ = serve_json(tmp_path / "c.sock", handler)
    try:
        blob = ("IF-CC00 realises req_01.AC1 — Zoë; " * 90000)
        status, ans = unix_post(str(tmp_path / "c.sock"), "/v1/runs/x/proposals", {"blob": blob}, timeout=30)
        assert status == 202 and ans == {"n": len(blob)} and got["body"]["blob"] == blob
        REPORT["boundaries"]["control_channel_json_body"] = {"bytes": len(json.dumps({"blob": blob}).encode()),
                                                             "status": "ACCEPTED"}
    finally:
        srv.shutdown()
        srv.server_close()


def test_model_channel_refuses_a_body_over_its_limit_as_request_too_large(tmp_path):
    """The run's model channel (C) reads at most MAX_BODY bytes: a request announcing more is answered 413
    request_too_large (the shape Pi treats as a context overflow) at once, before its body is read, and the gateway is
    never called. The gateway's own, lower limit (B) is the one a run meets first (test above), so this limit is only
    reached if the gateway's is raised above it. (The channel answers without draining the body: a client that writes
    the whole body before reading, like Python's http.client, sees a broken pipe instead of the 413. Any answer the
    channel then gives the unread body, read as a next request on the kept-alive connection, is recorded.)"""
    import socket
    from asmh.adapters.pi import model_channel as MC
    from asmh.security.gateway import GatewayConfig
    called = []
    srv = MC.serve_model_channel(tmp_path / "m.sock", lambda path, headers, body: called.append(1) or
                                 (200, "application/json", b"{}"))
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(30)
        s.connect(str(tmp_path / "m.sock"))
        # a JSON body has no line break in its first 64 KiB, like Pi's
        s.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                  + f"Content-Length: {MC.MAX_BODY + 10}\r\n\r\n".encode() + b'{"a": "' + b"x" * 70000)
        raw = b""
        try:
            while chunk := s.recv(65536):
                raw += chunk
        except ConnectionResetError:
            pass
        s.close()
        head, _, rest = raw.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 413"), head[:200]
        n = int(re.search(rb"Content-Length: (\d+)", head).group(1))
        assert json.loads(rest[:n])["error"]["type"] == "request_too_large" and not called
        after = [x.decode() for x in re.findall(rb"HTTP/1\.1 \d{3}", rest[n:])]
        gw = GatewayConfig("x", {}, 1.0, lambda: "k").max_request_bytes
        assert gw < MC.MAX_BODY
        REPORT["boundaries"]["model_channel_body"] = {
            "limit_bytes": MC.MAX_BODY, "gateway_limit_bytes": gw, "outcome": "413 request_too_large",
            "answers_after_the_413": after,
            "finding": f"unread body read as a next request on the kept-alive connection ({after}): Pi sees that, "
                       "not the 413" if after else "ok"}
    finally:
        srv.shutdown()
        srv.server_close()


def test_microvm_file_drives_hold_the_largest_run_config(project, tmp_path):
    """Files written into the agent microVM (B's agent_vm): each `-v` file is its own ext4 drive sized from its
    content. The largest stage's run config (prompt + proposal schemas) and bundle fit and read back byte for byte."""
    import shutil
    from asmh.security import agent_vm
    if shutil.which("mkfs.ext4") is None or shutil.which("debugfs") is None:
        pytest.fail("mkfs.ext4 and debugfs are required (the KVM runner and CI have e2fsprogs)")
    blob = max((project["bundles"][s].blob for s in STAGES), key=len)
    data = json.dumps({"prompt": blob.decode() * 4}).encode()             # four times the largest prompt
    seed = tmp_path / "seed"
    seed.mkdir()
    (seed / "config.json").write_bytes(data)
    img = tmp_path / "drive.ext4"
    agent_vm.make_drive(img, seed, spare_mib=16)
    out = subprocess.run(["debugfs", "-R", "cat /config.json", str(img)], capture_output=True, timeout=120)
    assert out.stdout == data, (len(out.stdout), len(data), out.stderr[-300:])
    REPORT["boundaries"]["microvm_file_drive"] = {"file_bytes": len(data), "drive_bytes": img.stat().st_size,
                                                  "status": "ACCEPTED"}


def test_the_first_call_of_every_stage_fits_the_paid_task_budget(project):
    """The paid run's gateway reserves each call's worst case before forwarding it (B), against a task budget of
    TASK_SHARE of the run budget (A). At this scale the first call of every stage must fit the dispatched model's task
    budget, else the paid run is refused BUDGET_EXHAUSTED on its first call: a deterministic blocker, found here at
    USD 0. Request sizes and cache-write factors are the ones the real runs above sent through the gateway (the
    bundle size, at the dearest factor, when a stage's run was not executed). The table for every dispatchable model
    goes to the report."""
    from asmh.security.gateway import GatewayConfig
    from tests.dev.kvm_real_model_trial import DOCUMENTED, PRICES
    model, budget = paid_model()
    cap = GatewayConfig("x", {}, 1.0, lambda: "k").max_output_tokens
    table = {}
    for m in PRICES:
        max_tokens = min(DOCUMENTED[m]["max_output_tokens"], cap)
        table[m] = {}
        for stage in STAGES:
            rec = REPORT["stages"].get(stage, {})
            size = rec.get("first_gateway_bytes") or len(project["bundles"][stage].blob)
            table[m][stage] = round(reservation_usd(size, max_tokens, m, rec.get("write_factor")), 4)
    out = table[model]
    REPORT["boundaries"]["first_call_reservation"] = {
        "model": model, "budget_usd": budget, "allowance_usd": float(os.environ.get("ASMH_MODEL_BUDGET_USD") or budget), "task_budget_usd": round(TASK_SHARE * budget, 2),
        "max_usd": max(out.values()), "by_model_max_usd": {m: max(v.values()) for m, v in table.items()},
        "min_budget_usd_by_model": {m: round(max(v.values()) / TASK_SHARE, 2) for m, v in table.items()}}
    too_big = {s: u for s, u in out.items() if u > TASK_SHARE * budget}
    assert not too_big, (f"{model} at USD {budget}: the first call of {sorted(too_big)} reserves more than the task "
                         f"budget (USD {TASK_SHARE * budget:.2f}): {too_big}")


# ------------------------------------------------------------------------------------------------ the strict gate
def test_the_strict_gate_needs_the_dispatchs_model_and_budget_and_judges_only_the_dispatched_model(monkeypatch,
                                                                                                    capsys):
    """Cold review P1-7: tools/scale_preflight.py --strict is the paid run's gate. It refuses to run on the default
    model and budget (the workflow feeds the dispatch's ASMH_MODEL_ID and ASMH_MODEL_BUDGET_USD), and its budget
    finding is about the dispatched model only: a Haiku dispatch at USD 3 is not blocked because Opus would need
    more, while an Opus dispatch below its minimum is."""
    import tools.scale_preflight as T
    for unset in ("ASMH_MODEL_ID", "ASMH_MODEL_BUDGET_USD"):
        monkeypatch.setenv("ASMH_MODEL_ID", "claude-haiku-5-5")
        monkeypatch.setenv("ASMH_MODEL_BUDGET_USD", "3")
        monkeypatch.delenv(unset)
        assert T.main(["--strict"]) == 2                     # refused before any pytest run
        assert f"--strict needs the paid run's {unset}" in capsys.readouterr().out
    table = {"claude-haiku-5-5": 0.62, "claude-sonnet-5-5": 2.48, "claude-opus-5-5": 4.95}

    def report(model, budget):
        return {"boundaries": {"first_call_reservation": {"model": model, "budget_usd": budget,
                                                          "min_budget_usd_by_model": table}}}
    assert T.findings(report("claude-haiku-5-5", 3.0)) == []
    assert T.findings(report("claude-sonnet-5-5", 3.0)) == []
    (f,) = T.findings(report("claude-opus-5-5", 3.0))
    assert f.startswith("first_call_reservation: claude-opus-5-5 needs a budget of at least USD 4.95")
    assert T.findings(report("claude-opus-5-5", 10.0)) == []


@pytest.mark.parametrize("spent", [0, 1.5, 2.5, 4, 4.9])
def test_a_resumed_trial_is_measured_by_its_whole_budget_and_told_what_is_left(monkeypatch, capsys, tmp_path, spent):
    """V-P1B-05: a USD 5 trial whose dearest first call reserves USD 2.05 (a task has 60% of 5) goes on whatever it has spent; a rest
    below that call is a note, because a trial that only waited for a person needs no agent run."""
    import tools.scale_preflight as T
    for k, v in {"ASMH_MODEL_ID": "claude-sonnet-5-5", "ASMH_MODEL_BUDGET_USD": str(5 - spent), "ASMH_TRIAL_BUDGET_USD": "5"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setitem(REPORT, "stages", {s: {"first_gateway_bytes": 1000, "write_factor": 1.0} for s in STAGES})
    monkeypatch.setitem(REPORT, "boundaries", {})
    monkeypatch.setitem(globals(), "reservation_usd", lambda *a: 2.05)
    test_the_first_call_of_every_stage_fits_the_paid_task_budget({"bundles": {}})
    path = tmp_path / "r.json"

    def run(cmd, **kw):
        path.write_text(json.dumps({"stages": {}, "boundaries": REPORT["boundaries"]}))
        return subprocess.CompletedProcess(cmd, 0)
    monkeypatch.setattr(T.subprocess, "run", run)
    assert T.main(["--strict", "--report", str(path)]) == 0
    assert ("NOTE: " in capsys.readouterr().out) is (5 - spent < 2.05)
    monkeypatch.setenv("ASMH_TRIAL_BUDGET_USD", "3")                      # a trial that is too small from the start stays refused
    with pytest.raises(AssertionError, match="reserves more than the task budget"):
        test_the_first_call_of_every_stage_fits_the_paid_task_budget({"bundles": {}})


@pytest.mark.parametrize("whole", ["1", "nan", "inf", "x", "0"])
def test_a_trial_budget_below_this_generations_allowance_stops_the_strict_gate(monkeypatch, capsys, whole):
    import tools.scale_preflight as T
    for k, v in {"ASMH_MODEL_ID": "claude-sonnet-5-5", "ASMH_MODEL_BUDGET_USD": "3", "ASMH_TRIAL_BUDGET_USD": whole}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(T.subprocess, "run", lambda *a, **kw: pytest.fail("measured with a wrong budget"))
    assert T.main(["--strict"]) == 2 and "ASMH_TRIAL_BUDGET_USD" in capsys.readouterr().out
