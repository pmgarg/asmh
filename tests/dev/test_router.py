"""C05 model router: S1.6.5 (FR-MR-01, FR-MR-03; AT-FR-MR-01, AT-FR-MR-03) and S1.6.8 (FR-MR-04; AT-FR-MR-04)."""
import ast
import copy
import json
from pathlib import Path

import pytest

from asmh.adapters.conformance import ProbeLedger, ProbeRecord, negotiate
from asmh.core.interfaces import PolicyDenied, ValidationError, new_id, record_digest
from asmh.router.api import (check_routing_change, estimate_cost_usd, family, profile_gaps, route, validate_profile)
from tests.dev.k1_support import Clock, ProcessAdapter, declaration

ROOT = Path(__file__).resolve().parents[2]
PROFILE = json.loads((ROOT / "asmh/schemas/examples/artifacts/model-profile/valid-full.json").read_text())
PDIG = "sha256:" + "a" * 64


def entry(provider="anthropic", model_id="claude-haiku-5-5", version="2026-10-01", **kw):
    return {"provider": provider, "model_id": model_id, "model_version": version,
            "model_profile": {"ref": f"art_{model_id}", "digest": PDIG}, "params": {}, **kw}


def table(**over):
    t = {"entries": {"IMPLEMENTATION": entry(), "VERIFICATION_JOB": entry(alternatives=[
            entry("openai", "gpt-6-mini", "2026-09-01")])},
         "data_class_providers": {"SOURCE_CODE": ["anthropic", "openai"], "SPEC": ["anthropic", "openai"],
                                  "CUSTOMER_DATA": ["private"]},
         "eval_report_ref": "sha256:" + "0" * 64}
    t.update(over)
    return t


# ------------------------------------------------------------------------------------------------- S1.6.5

def test_route_returns_the_pinned_model_and_run_fields():
    d = route(table(), task_type="IMPLEMENTATION", data_classes=["SOURCE_CODE", "SPEC"])
    assert d.model() == {"provider": "anthropic", "model_id": "claude-haiku-5-5", "model_version": "2026-10-01"}
    assert d.run_fields() == {"model": d.model(), "model_profile": "art_claude-haiku-5-5"}


def test_disallowed_data_class_refuses_the_route():
    with pytest.raises(PolicyDenied):
        route(table(), task_type="IMPLEMENTATION", data_classes=["CUSTOMER_DATA"])


@pytest.mark.parametrize("bad", [
    lambda t: t["entries"]["IMPLEMENTATION"].update(model_version="latest"),
    lambda t: t["entries"]["IMPLEMENTATION"].pop("model_profile"),
    lambda t: t["entries"]["IMPLEMENTATION"]["model_profile"].update(digest="nope"),
    lambda t: t.pop("data_class_providers"),
])
def test_unpinned_or_incomplete_tables_are_invalid(bad):
    t = table()
    bad(t)
    with pytest.raises(ValidationError):
        route(t, task_type="IMPLEMENTATION", data_classes=["SPEC"])


def test_judge_prefers_a_different_family_from_the_builder_and_records_it():
    fam = lambda e: family({"provider": e["provider"], "model_id": e["model_id"]})   # noqa: E731
    builder = route(table(), task_type="IMPLEMENTATION", data_classes=["SPEC"])
    bf = family({"provider": builder.provider, "model_id": builder.model_id})
    j = route(table(), task_type="VERIFICATION_JOB", data_classes=["SPEC"], role="judge", builder_family=bf,
              family_of=fam)
    assert j.provider == "openai" and j.diversity == "DIFFERENT_FAMILY"
    t = table()
    t["data_class_providers"]["SPEC"] = ["anthropic"]
    j2 = route(t, task_type="VERIFICATION_JOB", data_classes=["SPEC"], role="judge", builder_family=bf, family_of=fam)
    assert j2.provider == "anthropic" and j2.diversity == "SAME_FAMILY_NO_ALLOWED_ALTERNATIVE"


def _report(models, *, trials=5, status="COMPLETE"):
    r = {"status": status, "grading": "SEPARATE_PROCESS/1", "own_report": [], "trials_per_task": trials, "configurations": [{"model": m} for m in models]}
    r["report_digest"] = record_digest(r)
    return r


def _verify(r):
    body = {k: v for k, v in r.items() if k != "report_digest"}
    return record_digest(body) == r["report_digest"]


def test_routing_change_without_an_eval_report_is_rejected():
    old = table()
    new = copy.deepcopy(old)
    new["entries"]["IMPLEMENTATION"]["model_version"] = "2026-12-01"
    new.pop("eval_report_ref")
    assert "without an evaluation report" in check_routing_change(old, new, reports=lambda r: None,
                                                                 verify_report=_verify)[0]
    new["eval_report_ref"] = old["eval_report_ref"]
    assert "reuses the previous" in check_routing_change(old, new, reports=lambda r: None, verify_report=_verify)[0]


def test_routing_change_with_a_valid_covering_report_is_allowed_and_gaps_are_named():
    old = table()
    new = copy.deepcopy(old)
    new["entries"]["IMPLEMENTATION"]["model_version"] = "2026-12-01"
    good = _report(["claude-haiku-5-5"])
    new["eval_report_ref"] = good["report_digest"]
    assert check_routing_change(old, new, reports={good["report_digest"]: good}.get, verify_report=_verify) == []
    other = _report(["gpt-6-mini"], trials=3, status="INVALID")
    new["eval_report_ref"] = other["report_digest"]
    errs = check_routing_change(old, new, reports={other["report_digest"]: other}.get, verify_report=_verify)
    assert len(errs) == 3 and any("not evaluated" in e for e in errs)
    tampered = dict(good, trials_per_task=50)
    new["eval_report_ref"] = good["report_digest"]
    assert check_routing_change(old, new, reports=lambda r: tampered, verify_report=_verify) == \
        ["evaluation report digest does not verify"]


def test_profile_change_is_a_model_change():
    old = table()
    new = copy.deepcopy(old)
    new["entries"]["IMPLEMENTATION"]["model_profile"]["digest"] = "sha256:" + "b" * 64
    assert check_routing_change(old, new, reports=lambda r: None, verify_report=_verify)
    assert check_routing_change(old, copy.deepcopy(old), reports=lambda r: None, verify_report=_verify) == []


# ------------------------------------------------------------------------------------------------- S1.6.8

def test_example_profile_validates_and_pins_by_digest():
    assert validate_profile(PROFILE) == record_digest(PROFILE)
    bad = dict(PROFILE, context_window=0)
    with pytest.raises(ValidationError):
        validate_profile(bad)


@pytest.mark.parametrize("need,change", [
    ("IMAGES", lambda p: p.update(inputs=["TEXT"])),
    ("STRUCTURED_OUTPUT", lambda p: p.update(structured_output=False)),
    ("REASONING_CONTROL", lambda p: p.update(reasoning={"supported": False, "control": "NONE", "levels": []})),
    ("PARALLEL_TOOL_CALLS", lambda p: p.update(parallel_tool_calls=False)),
])
def test_profile_gaps(need, change):
    p = copy.deepcopy(PROFILE)
    p.update(inputs=["TEXT", "IMAGE"], structured_output=True, parallel_tool_calls=True,
             reasoning={"supported": True, "control": "EFFORT_LEVEL", "levels": ["low"]})
    assert profile_gaps(p, [need]) == []
    change(p)
    assert profile_gaps(p, [need]) == [need]


def test_mismatched_feature_routing_is_refused_at_negotiation():
    clock = Clock()
    a = ProcessAdapter(clock=clock, decl=declaration(model_profiles=["art_p"], max_context_tokens=10**7))
    d = a.declare()
    led = ProbeLedger([ProbeRecord(new_id("evd"), "cancel", d["adapter"]["digest"], d["runtime"]["name"],
                                   d["runtime"]["version"], True, "2026-12-12T08:00:00Z", "t")])
    req = {"task_id": new_id("tsk"), "run_id": new_id("run"), "adapter_digest": a.digest, "required_policies": ["cancel"],
           "required_model_features": ["IMAGES", "LONG_CONTEXT"], "min_context_tokens": 500_000, "model_profile": "art_p"}
    text_only = dict(PROFILE, inputs=["TEXT"], context_window=200_000)
    res = negotiate(a, req, led, now=clock(), profile=text_only)
    assert res["outcome"] == "REJECTED" and res["missing_model_features"] == ["IMAGES", "LONG_CONTEXT"]  # AT-FR-MR-04: NEGATIVE images-and-long-context-refused-by-text-profile
    assert negotiate(a, req, led, now=clock(), profile=None)["outcome"] == "REJECTED"        # unresolved: closed
    ok = dict(PROFILE, inputs=["TEXT", "IMAGE"], context_window=1_000_000)
    assert negotiate(a, req, led, now=clock(), profile=ok)["outcome"] == "ACCEPTED"  # AT-FR-MR-04: POSITIVE capable-profile-accepted-at-negotiation


def test_cost_estimate_uses_profile_pricing():
    p = dict(PROFILE, pricing={"input_per_mtok": 1.0, "cached_input_per_mtok": 0.1, "cache_write_per_mtok": 1.25,
                               "output_per_mtok": 5.0})
    assert estimate_cost_usd(p, input_tokens=1_000_000, output_tokens=200_000, cached_input_tokens=1_000_000) == \
        pytest.approx(2.1)


PROVIDERS = {"anthropic", "openai", "openrouter", "google", "gemini", "mistral", "bedrock", "vertex", "azure",
             "cohere", "ollama"}
ALLOWED_DIRS = ("asmh/adapters/", "asmh/security/")


def test_no_control_plane_module_branches_on_a_provider_name():
    """AT-FR-MR-04 (import and grep check): provider-name comparisons only inside adapters and the gateway."""
    hits = []
    for f in sorted((ROOT / "asmh").rglob("*.py")):
        rel = f.relative_to(ROOT).as_posix()
        if rel.startswith(ALLOWED_DIRS):
            continue
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Compare, ast.match_case, ast.Dict)):
                for c in ast.walk(node):
                    if isinstance(c, ast.Constant) and isinstance(c.value, str) and c.value.lower() in PROVIDERS:
                        hits.append(f"{rel}:{c.lineno} {c.value}")
    assert hits == []


# ------------------------------------------------------------------------------------------------- S1.14.4

from asmh.api.api import (call_cost_usd, cost_report, input_breakdown, pareto_frontier,  # noqa: E402
                          reconcile, usage_record)
from asmh.security.api import USAGE_PROTOCOL_VERSION  # noqa: E402

PRICED = dict(PROFILE, pricing={"input_per_mtok": 1.0, "cached_input_per_mtok": 0.1, "cache_write_per_mtok": 1.25,
                                "output_per_mtok": 5.0})
PRINCIPAL = {"id": "svc-gateway", "kind": "service"}
TS = "2026-12-12T09:00:00Z"


def settlement(toks, charged=None):
    """CR-0028: the gateway settlement a usage record carries (measured; by default settled at the profile figure)."""
    charged = round(call_cost_usd(PRICED, toks), 9) if charged is None else charged
    return {"basis": "MEASURED", "usage_status": "COMPLETE", "usage_protocol": USAGE_PROTOCOL_VERSION,
            "reserved_usd": 1.0, "charged_usd": charged, "uncertain_usd": 0.0, "over_reservation": False,
            "aggregate_settlement_recorded": True,
            "pricing": {"profile_ref": new_id("art"), "profile_digest": validate_profile(PRICED),
                        "price_table_digest": "sha256:" + "b" * 64},
            "ledger_reservation_ref": new_id("art")}


def _call(n, *, component="C11", role="builder", purpose="MAIN_TURN", account="PROJECT", unc=1000, read=0, write=0,
          out=100, reasoning=0, charged=None, **pos):
    toks = {"input_uncached": unc, "input_cache_read": read, "input_cache_write": write, "output": out,
            "reasoning": reasoning}
    return usage_record(project_id=new_id("prj"), call_id=f"call-{n}", component=component, role=role,
                        purpose=purpose, account=account, principal=PRINCIPAL, profile=PRICED, tokens=toks,
                        breakdown=input_breakdown(unc + read + write, **pos), ts=TS, run_id=new_id("run"),
                        task_id=new_id("tsk"), settlement=settlement(toks, charged))


def test_usage_record_is_valid_and_costed_from_the_profile():
    """CR-0028: the record's cost IS the gateway's settled amount (here deliberately not the profile figure); the
    profile pricing gives the informative estimate (`estimated_cost_usd`). Name kept for the registers."""
    r = _call(1, unc=2000, read=10_000, write=500, out=300, reasoning=200, system_prompt=1500, tool_schemas=800,
              task_and_spec=700, repeated_context=9000, new_tool_output=400, charged=0.0123)
    assert r["model"] == {k: PRICED[k] for k in ("provider", "model_id", "model_version")}
    assert r["cost_usd"] == r["settlement"]["charged_usd"] == 0.0123
    assert r["estimated_cost_usd"] == pytest.approx((2000 * 1 + 10_000 * 0.1 + 500 * 1.25 + 500 * 5) / 1e6)
    assert r["input_breakdown"]["other"] == 100 and r["produced_by"]["run_id"] == r["run_id"]
    assert call_cost_usd(PRICED, r["tokens"]) == pytest.approx(r["estimated_cost_usd"])
    assert r["tokens"]["input_cache_write_unsplit"] == 500                  # no TTL split given: all unsplit


@pytest.mark.parametrize("bad", [
    lambda: input_breakdown(10, system_prompt=11),
    lambda: input_breakdown(10, prompt=1),
    lambda: _call(2, component="X1"),
    lambda: _call(3, unc=-1),
    lambda: usage_record(project_id=new_id("prj"), call_id="c", component="C11", role="builder", purpose="MAIN_TURN",
                         account="PROJECT", principal=PRINCIPAL, profile=PRICED,
                         tokens={"input_uncached": 10, "input_cache_read": 0, "input_cache_write": 0, "output": 1,
                                 "reasoning": 0}, breakdown=input_breakdown(9), ts=TS, settlement=settlement({
                                     "input_uncached": 10, "input_cache_read": 0, "input_cache_write": 0,
                                     "output": 1, "reasoning": 0})),
])
def test_invalid_usage_is_refused(bad):
    with pytest.raises(ValidationError):
        bad()


def test_usage_reconciles_with_the_ledger_within_one_percent():
    recs = [_call(i, unc=10_000, out=1000) for i in range(10)] + [_call(99, account="EVALUATION", purpose="JUDGE",
                                                                         role="judge", component="C13")]
    proj = sum(r["cost_usd"] for r in recs if r["account"] == "PROJECT")
    ev = recs[-1]["cost_usd"]
    assert reconcile(recs, {"PROJECT": proj * 1.009, "EVALUATION": ev}).ok
    bad = reconcile(recs, {"PROJECT": proj * 1.02, "EVALUATION": ev})
    assert not bad.ok and "PROJECT" in bad.problems[0]
    assert not reconcile(recs, {"PROJECT": proj}).ok                         # evaluation usage missing in ledger
    assert not reconcile(recs[:1], {"PROJECT": recs[0]["cost_usd"], "OPTIMISATION": 0.5}).ok   # unrecorded spend
    with pytest.raises(ValidationError):
        reconcile(recs + recs[:1], {"PROJECT": proj})                         # a call counted twice


def test_reconcile_against_the_gateway_budget_ledger():
    from asmh.security.gateway import Budget
    b = Budget(1.0)
    recs = []
    for i in range(5):
        r = _call(i, unc=20_000, out=2000)
        b.reserve(0.05)
        b.settle(0.05, r["cost_usd"])
        recs.append(r)
    assert reconcile(recs, {"PROJECT": b.spent}).ok


def test_cost_report_per_component_and_position():
    recs = [_call(1, component="C11", system_prompt=200, repeated_context=700, new_tool_output=100),
            _call(2, component="C11", role="builder", purpose="COMPACTION", system_prompt=200, repeated_context=800),
            _call(3, component="C13", role="judge", purpose="JUDGE", account="EVALUATION", task_and_spec=1000)]
    rep = cost_report(recs)
    assert rep["component"]["C11"]["calls"] == 2 and rep["component"]["C13"]["calls"] == 1
    assert rep["total_cost_usd"] == pytest.approx(sum(r["cost_usd"] for r in recs))
    assert rep["purpose"]["COMPACTION"]["cost_usd"] == pytest.approx(recs[1]["cost_usd"])
    assert rep["input_position_share"]["repeated_context"] == pytest.approx(1500 / 3000)
    assert sum(rep["input_position_share"].values()) == pytest.approx(1.0)


def test_pareto_frontier():
    pts = [{"config": "plain", "cost_usd": 1.0, "success": 0.87}, {"config": "bon", "cost_usd": 4.0, "success": 0.65},
           {"config": "sr", "cost_usd": 2.0, "success": 0.87}, {"config": "harness", "cost_usd": 3.0, "success": 0.95}]
    assert [p["config"] for p in pareto_frontier(pts)] == ["plain", "harness"]
    with pytest.raises(ValidationError):
        pareto_frontier([{"config": "x", "cost_usd": 1.0, "success": 1.5}])
