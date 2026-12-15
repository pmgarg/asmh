"""S1.14.4 (FR-EV-11, AT: usage reconciles with the ledger within 1%) on the production run path: every answered
model call of an agent run, forwarded by B's routed gateway and settled on A's budget ledger, yields one K5 usage
record priced from the pinned model profile (C05.2 ModelProfiles, priced exactly as the gateway charges); the run's
records reconcile with the ledger's settled model spend, and the per-component cost report reads them. A call that
cannot be priced is never recorded at zero: the reconciliation shows the difference."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asmh.api.api import RunUsageRecorder, cost_report, ledger_model_spend, reconcile_run, usage_records_of
from asmh.core.api import ReadView, ValidationError
from asmh.router.api import ModelProfiles, gateway_pricing, validate_profile
from tests.dev.test_integration_flow import to_implementation
from tests.dev.test_pi_adapter import ROUTE
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_runflow import MODEL, AllowAll
from tests.dev.test_scripted_agent import _debug, _trial

ROOT = Path(__file__).resolve().parents[2]
PROFILE_REF = "art_01JF0000000000000000000001"


def profile_doc(model_id=MODEL["model_id"]):
    """A K5 model profile for the scripted route's model, priced from that route's gateway price."""
    d = json.loads((ROOT / "asmh/schemas/examples/artifacts/model-profile/valid-min.json").read_text())
    d.update({k: MODEL[k] for k in ("provider", "model_id", "model_version")}, model_id=model_id,
             pricing=gateway_pricing(ROUTE.gateway.prices[MODEL["model_id"]]))
    validate_profile(d)
    return d


def test_the_profile_store_pins_validated_profiles_and_prices_like_the_gateway():
    store = ModelProfiles({PROFILE_REF: profile_doc()})
    assert store(PROFILE_REF)["pricing"] == {"input_per_mtok": 1.0, "output_per_mtok": 5.0,
                                            "cached_input_per_mtok": 0.1, "cache_write_per_mtok": 1.25}
    assert store.for_model(MODEL["model_id"])[0] == PROFILE_REF and store("art_01JF0000000000000000000009") is None
    with pytest.raises(ValidationError, match="already pinned"):
        store.add(PROFILE_REF, {**profile_doc(), "context_window": 2})
    with pytest.raises(ValidationError, match="two profiles"):
        store.add("art_01JF0000000000000000000002", profile_doc())
    with pytest.raises(ValidationError):
        store.add("art_01JF0000000000000000000003", {"model_id": "x"})       # not a K5 profile
    with pytest.raises(ValidationError):
        store.add("not-a-ref", profile_doc("other"))


def _run(t, p, agent):
    rid, impl = to_implementation(p, budget=BUDGET)
    agent.plan = lambda kind, task_id: [] if kind != "IMPLEMENTATION" else [
        ("write", "a.py", "x = 1\n"), ("commit", "a"),
        ("merge.request", None, {"source_branch": f"task/{task_id}", "target_branch": "main", "commit": "{{commit}}"}),
        ("text", "done")]
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED"), timeout=180), \
        _debug(p, agent, run, impl)
    return impl, run


def test_every_answered_call_of_a_real_run_is_a_usage_record_that_reconciles_with_the_ledger(tmp_path, pi_image):  # noqa: F811
    box = {}

    def usage_of(p):
        box["r"] = RunUsageRecorder(p.eng, ModelProfiles({PROFILE_REF: profile_doc()}))
        return box["r"]
    for t, p, agent, merges in _trial(tmp_path, lambda store: AllowAll(), usage_of=usage_of):
        impl, run = _run(t, p, agent)
        assert p.state("execution_run", run) == "COMPLETED", agent.tool_results(impl)
        with p.store.read() as u:
            view = ReadView(u)
            recs, spent, rc = usage_records_of(view, run), ledger_model_spend(view, run), reconcile_run(view, run)
        assert len(recs) == len(agent.requests) >= 4, (len(recs), len(agent.requests))   # one per model call
        assert [r["call_id"] for r in recs] == [f"{run}/{i}" for i in range(1, len(recs) + 1)]
        assert all(r["component"] == "C11" and r["role"] == "builder" and r["run_id"] == run and r["task_id"] == impl
                   and r["model"]["model_id"] == MODEL["model_id"] for r in recs)
        assert spent > 0 and rc.ok, (rc.problems, spent)                      # within 1% of the settled spend
        assert abs(rc.by_account["PROJECT"]["usage_usd"] - spent) <= 1e-9
        rep = cost_report(recs)
        assert rep["calls"] == len(recs) and rep["component"]["C11"]["calls"] == len(recs)
        assert box["r"].gaps == {} and t.adapter.usage_errors == {}


def test_calls_that_cannot_be_priced_are_never_recorded_at_zero(tmp_path, pi_image):  # noqa: F811
    box = {}

    def usage_of(p):                                  # a store without the run's model
        box["r"] = RunUsageRecorder(p.eng, ModelProfiles({PROFILE_REF: profile_doc("another-model")}))
        return box["r"]
    for t, p, agent, merges in _trial(tmp_path, lambda store: AllowAll(), usage_of=usage_of):
        impl, run = _run(t, p, agent)
        with p.store.read() as u:
            view = ReadView(u)
            recs, rc = usage_records_of(view, run), reconcile_run(view, run)
        assert recs == [] and not rc.ok and "differs" in rc.problems[0], rc.problems
        assert len(box["r"].gaps[run]) == len(agent.requests) and "no model profile" in box["r"].gaps[run][0]
