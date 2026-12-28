"""S1.6.5 on the run path (FR-MR-01, FR-MR-03; AT-FR-MR-01, AT-FR-MR-03; LLD C05.1): the routing table is the run
path's model port (asmh.router.api.RoutedModels), each run's route is recorded before it starts, and a routing change
without a covering evaluation report refuses the start (asmh.adapters.api.routing_gate), durably per project."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from asmh.adapters.api import ROUTE_RECORD, ROUTING_RECORD, routing_gate
from asmh.core.api import InMemoryStateStore, SqliteStateStore, new_id, thaw
from asmh.core.interfaces import PolicyDenied, ValidationError, record_digest
from asmh.router.api import ModelProfiles, RoutedModels, table_digest
from tests.dev.test_runflow import MODEL, PROFILE, RunPlatform, _workspace, started
from tests.dev.test_integration_flow import Clock, to_implementation
from tests.dev.k5_fixtures import k5_run

ROOT = Path(__file__).resolve().parents[2]
PDIG = "sha256:" + "a" * 64


def entry(provider="anthropic", model_id=MODEL["model_id"], version=MODEL["model_version"], ref=PROFILE, digest=PDIG):
    return {"provider": provider, "model_id": model_id, "model_version": version,
            "model_profile": {"ref": ref, "digest": digest}, "params": {}}


def table(**over):
    t = {"entries": {k: entry() for k in ("IMPLEMENTATION", "REPAIR", "DESIGN", "PLANNING", "ELICITATION",
                                          "DISCOVERY", "RESEARCH", "TEST_AUTHORING", "VERIFICATION_JOB")},
         "data_class_providers": {"SOURCE_CODE": ["anthropic"], "SPEC": ["anthropic"]},
         "eval_report_ref": "sha256:" + "0" * 64}
    t.update(over)
    return t


def report(models, *, trials=5):
    r = {"status": "COMPLETE", "grading": "SEPARATE_PROCESS/1", "own_report": [], "trials_per_task": trials, "configurations": [{"model": m} for m in models]}
    r["report_digest"] = record_digest(r)
    return r


def verify(r):
    return record_digest({k: v for k, v in r.items() if k != "report_digest"}) == r["report_digest"]


def changed(old, version="2026-12-01", **over):
    new = copy.deepcopy(old)
    for e in new["entries"].values():
        e["model_version"] = version
    new.update(over)
    return new


def composed(tmp_path, kind, *, accepted, reports=lambda ref: None, tbl=None):
    """RunPlatform whose RequestBuilder takes its model from the routing table and starts through routing_gate."""
    tbl = tbl or table()
    holder = {}

    def routing(p):
        routed = RoutedModels(tbl, data_classes_of=lambda task: ["SOURCE_CODE"])
        holder["routed"] = routed
        return routed, routing_gate(p.eng, routed, accepted=accepted, reports=reports, verify_report=verify)
    clock = Clock()
    s = InMemoryStateStore(clock=clock.dt) if kind == "memory" else SqliteStateStore(tmp_path / "s.db", clock=clock.dt)
    return RunPlatform(s, clock, _workspace(tmp_path), routing=routing), s, holder


@pytest.fixture(params=["memory", "sqlite"])
def kind(request):
    return request.param


def attempt(p):
    """Drive a build task to its launch through the real runtime path; return (run id, run state)."""
    _, impl = to_implementation(p)
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    try:
        p.launcher.launch(run)
        p.cp.dispatcher.drain()
    except PolicyDenied:
        pass
    return run, p.state("execution_run", run)


def _record(p, rtype, rid):
    return p.proj(f"record:{rtype}", rid)


def test_a_run_starts_on_the_routed_model_and_its_route_is_recorded_before_it_runs(tmp_path, kind):
    p, s, h = composed(tmp_path, kind, accepted=table())
    try:
        impl, run, _ = started(p)
        rr = thaw(_record(p, ROUTE_RECORD, run).data)
        assert rr["model"] == MODEL and rr["model_profile"] == {"ref": PROFILE, "digest": PDIG}
        assert rr["table_digest"] == h["routed"].digest and rr["task_type"] == "IMPLEMENTATION"
        # AT-FR-MR-01: the ExecutionRun itself carries provider, model id, version and the pinned profile (K5)
        r = thaw(p.proj("execution_run", run).data)
        assert r["model"] == MODEL and r["model_profile"] == {"artifact_id": PROFILE, "digest": PDIG}
        pin = thaw(_record(p, ROUTING_RECORD, p.prj).data)
        assert pin["digest"] == table_digest(table()) and pin["previous"] == table_digest(table())
    finally:
        p.close()
        s.close()


def test_an_unreported_routing_change_refuses_the_start_and_calls_no_model(tmp_path, kind):
    # the deployed (accepted) table pins 2026-10-01; the composed one changes every version without a report
    accepted = changed(table(), version="2025-01-01")
    p, s, _ = composed(tmp_path, kind, accepted=accepted, tbl=table(eval_report_ref=None))
    try:
        run, state = attempt(p)
        assert state != "RUNNING" and p.adapter.launches == 0     # no runtime process: no model call was possible; AT-FR-MR-03: NEGATIVE unreported-routing-change-refused
        assert _record(p, ROUTING_RECORD, p.prj) is None and _record(p, ROUTE_RECORD, run) is None
    finally:
        p.close()
        s.close()


def test_a_routing_change_with_a_covering_report_is_recorded_with_its_previous_table(tmp_path, kind):
    accepted = changed(table(), version="2025-01-01")
    good = report([MODEL["model_id"]])
    tbl = table(eval_report_ref=good["report_digest"])
    p, s, _ = composed(tmp_path, kind, accepted=accepted, tbl=tbl, reports={good["report_digest"]: good}.get)
    try:
        _, run, _ = started(p)
        pin = thaw(_record(p, ROUTING_RECORD, p.prj).data)
        assert pin["digest"] == table_digest(tbl) and pin["previous"] == table_digest(accepted)
        assert pin["eval_report_ref"] == good["report_digest"]  # AT-FR-MR-03: POSITIVE routing-change-with-covering-report-recorded
    finally:
        p.close()
        s.close()


def test_the_project_record_gates_later_changes_not_the_deployment_table(tmp_path, kind):
    """Once a project's runs started on a table, a later change is checked against THAT table: re-presenting the
    deployment table, or a change without a new report, is refused at the next start."""
    p, s, h = composed(tmp_path, kind, accepted=table())
    try:
        _, run, _ = started(p)
        start = {"model": MODEL, "model_profile": PROFILE}
        new = changed(table())                               # same report ref as before: not a new evaluation
        gate = routing_gate(p.eng, RoutedModels(new, data_classes_of=lambda t: ["SOURCE_CODE"]), accepted=new,
                            reports=lambda r: None, verify_report=verify)
        with pytest.raises(PolicyDenied, match="reuses the previous evaluation report"):
            gate(run, {**start, "model": {**MODEL, "model_version": "2026-12-01"}})
        good = report([MODEL["model_id"]])
        new2 = changed(table(), eval_report_ref=good["report_digest"])
        routed2 = RoutedModels(new2, data_classes_of=lambda t: ["SOURCE_CODE"])
        gate2 = routing_gate(p.eng, routed2, accepted=None, reports={good["report_digest"]: good}.get,
                             verify_report=verify)
        with pytest.raises(PolicyDenied, match="not the routed one"):
            gate2(run, start)                                # the start request must carry the routed model
        with pytest.raises(PolicyDenied, match="launched on another route"):
            gate2(run, {**start, "model": {**MODEL, "model_version": "2026-12-01"}})   # the run kept its R01 route
        assert _record(p, ROUTING_RECORD, p.prj).version == 1     # a refused start records no table change
        # a new run (no R01 route yet) of the same project starts on the reported table, which is then recorded
        # (FR-DT-01: a K5 run never records a null model, so it is a new run of the same task, not one unrouted)
        tid = p.proj("execution_run", run).data["task_id"]
        fresh = new_id("run")
        p.eng.create("execution_run", fresh, project_id=p.prj, actor={"id": "test", "kind": "service"},
                     idempotency_key="fresh-run", data=k5_run(tid, project_id=p.prj))
        gate2(fresh, {**start, "model": {**MODEL, "model_version": "2026-12-01"}})
        pin = thaw(_record(p, ROUTING_RECORD, p.prj).data)
        assert pin["digest"] == routed2.digest and pin["previous"] == h["routed"].digest
        assert _record(p, ROUTING_RECORD, p.prj).version == 2
    finally:
        p.close()
        s.close()


def test_without_an_accepted_table_the_first_table_itself_needs_a_report(tmp_path):
    p, s, _ = composed(tmp_path, "memory", accepted=None, tbl=table(eval_report_ref=None))
    try:
        run, state = attempt(p)
        assert state != "RUNNING" and p.adapter.launches == 0  # AT-FR-MR-03: NEGATIVE first-table-without-report-refused
    finally:
        p.close()
        s.close()


# ------------------------------------------------------------------------------------- composition checks

PROFILE_DOC = json.loads((ROOT / "asmh/schemas/examples/artifacts/model-profile/valid-full.json").read_text())


def _store():
    st = ModelProfiles()
    digest = st.add("art_01JF0000000000000000000001", PROFILE_DOC)
    return st, digest


def test_the_table_must_pin_the_store_s_profiles_by_digest_and_model():
    st, digest = _store()
    ok = entry(provider=PROFILE_DOC["provider"], model_id=PROFILE_DOC["model_id"], version=PROFILE_DOC["model_version"],
               ref="art_01JF0000000000000000000001", digest=digest)
    RoutedModels(table(entries={"IMPLEMENTATION": ok}, data_class_providers={"SOURCE_CODE": [ok["provider"]]}),
                 data_classes_of=lambda t: ["SOURCE_CODE"], profiles=st)
    for bad, why in ((dict(ok, model_profile={"ref": "art_01JF0000000000000000000009", "digest": digest}),
                      "not in the profile store"),
                     (dict(ok, model_profile={"ref": ok["model_profile"]["ref"], "digest": PDIG}), "another digest"),
                     (dict(ok, model_version="other-version"), "describes"),      # refused at every bundle otherwise
                     (dict(ok, model_id="other-model"), "describes")):
        with pytest.raises(ValidationError, match=why):
            RoutedModels(table(entries={"IMPLEMENTATION": bad}, data_class_providers={"SOURCE_CODE": [bad["provider"]]}),
                         data_classes_of=lambda t: ["SOURCE_CODE"], profiles=st)


def test_a_table_naming_a_model_the_gateway_does_not_serve_is_refused_at_composition():
    with pytest.raises(ValidationError, match="does not serve anthropic/claude-haiku-5-5"):
        RoutedModels(table(), data_classes_of=lambda t: ["SOURCE_CODE"], served=lambda prov, mid: mid == "other")
    RoutedModels(table(), data_classes_of=lambda t: ["SOURCE_CODE"], served=lambda prov, mid: True)


def test_qa_kinds_prefer_another_family_and_the_choice_is_in_the_decision():
    t = table(data_class_providers={"SOURCE_CODE": ["anthropic", "openai"]})
    t["entries"]["VERIFICATION_JOB"] = dict(entry(), alternatives=[entry("openai", "gpt-6-mini", "2026-09-01",
                                                                         ref="art_01JF0000000000000000000002")])
    r = RoutedModels(t, data_classes_of=lambda task: ["SOURCE_CODE"])
    d = r.decision({"kind": "VERIFICATION_JOB"})
    assert d.provider == "openai" and d.diversity == "DIFFERENT_FAMILY"
    assert r({"kind": "IMPLEMENTATION"}) == (MODEL, PROFILE)
    with pytest.raises(PolicyDenied):                     # a data class the table allows no provider for
        RoutedModels(t, data_classes_of=lambda task: ["CUSTOMER_DATA"])({"kind": "IMPLEMENTATION"})


# ------------------------------------------------------------------------- arm identity of the context strategy

def test_the_context_strategy_arm_identity_separates_f_from_f_minus_and_refuses_what_pi_cannot_apply():
    from asmh.adapters.api import DEFAULT_CONTEXT_CONFIG, context_config_identity
    from asmh.adapters.sdk import LaunchRefused
    kinds, models = ("IMPLEMENTATION", "DESIGN"), (MODEL["model_id"],)
    f = context_config_identity(DEFAULT_CONTEXT_CONFIG, task_kinds=kinds, model_ids=models)
    f_minus = context_config_identity({"context.strategy": "continue"}, task_kinds=kinds, model_ids=models)
    assert f["digest"] != f_minus["digest"]
    assert set(f["strategies"].values()).isdisjoint(f_minus["strategies"].values())
    mixed = context_config_identity({"context.strategy": {"default": "compact", "per_task_kind": {"DESIGN": "continue"}}},
                                    task_kinds=kinds, model_ids=models)
    assert mixed["strategies"][f"{MODEL['model_id']}/IMPLEMENTATION"] != mixed["strategies"][f"{MODEL['model_id']}/DESIGN"]
    with pytest.raises(LaunchRefused, match="CONTEXT_STRATEGY_UNSUPPORTED"):
        context_config_identity({"context.strategy": {"default": "compact", "per_task_kind": {"DESIGN": "summarise"}}},
                                task_kinds=kinds, model_ids=models)


def test_pi_trial_takes_exactly_one_model_port(tmp_path):
    from asmh.adapters.api import PiTrial
    t = PiTrial(root=tmp_path / "pi", model_profiles=[PROFILE], require_qualification=False)
    for kw in ({}, {"model": lambda task: (MODEL, PROFILE), "routing": {"table": table()}}):
        with pytest.raises(ValidationError, match="exactly one of model= .* and routing="):
            t.bind(object(), model_gateway_for=lambda r: None, run_identity=None, policy_bundle=lambda r: None,
                   profile_document={}, gateway_allows=lambda dc: True, state_dirs=(), **kw)


def test_an_evaluation_trial_refuses_a_fixed_model_port(tmp_path):
    from asmh.adapters.api import PiTrial
    t = PiTrial.__new__(PiTrial)                  # only the binding check runs: no runtime is built
    t.evaluation = True
    with pytest.raises(PolicyDenied, match="never a fixed model="):
        t.bind(object(), model_gateway_for=lambda r: None, run_identity=None, policy_bundle=lambda r: None,
               model=lambda task: (MODEL, PROFILE), profile_document={}, gateway_allows=lambda dc: True, state_dirs=())
