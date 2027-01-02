"""CP33-IR07: the scripted double reports usage a provider could have reported, for every answer, and the trial report reconciles
provider money, the double's notional usage and the project's budget call by call. In the protected free run 51956599580 one answer of
the double was booked at its maximum: it carried 2 bytes more than its reported tokens allow (the opening "input": {} of a tool call)."""
from __future__ import annotations

import pytest

from asmh.adapters import scripted_agent as SA
from asmh.security.gateway import PROTOCOL, assess_usage
from tests.dev import scripted_model as SM
from tests.dev.trial_accounting import accounting, earlier_generations, provider_total


def _answer(mod, size: int, tools: int = 1):
    turn = {"tools": [{"name": "write", "input": {"c": "x" * size}} for _ in range(tools)], "text": "done"}
    return mod._sse(mod.turn_events(turn, 1))


@pytest.mark.parametrize("mod", [SA, SM], ids=["adapter", "tests"])
def test_every_answer_of_the_double_is_measured_whatever_its_length(mod):
    """Two whole periods of the gateway's 64-byte bound: no length falls between the reported tokens and the content."""
    bad = [n for n in range(1200, 1200 + 2 * PROTOCOL.output_bytes_per_token)
           if not assess_usage(200, "text/event-stream", _answer(mod, n)).complete]
    assert bad == []
    assert assess_usage(200, "text/event-stream", _answer(mod, 0, tools=40)).complete


@pytest.mark.parametrize("mod", [SA, SM], ids=["adapter", "tests"])
def test_the_double_never_reports_a_longer_answer_than_the_request_allowed(mod):
    """A 650 KB answer was reported as 213,000 tokens of a call limited to 64,000: the free size check then refused every paid run at USD 5."""
    turn = {"tools": [{"name": "write", "input": {"c": "x" * 650_000}}], "text": "done"}
    for most, said in ((64_000, 64_000), (None, 162_506), (100, 10_157)):       # 100: never less than the gateway accepts for that content
        v = assess_usage(200, "text/event-stream", mod._sse(mod.turn_events(turn, 1, most=most)))
        assert v.complete and v.usage["output_tokens"] == pytest.approx(said, abs=3), (most, v.usage)


def test_the_gateway_still_refuses_an_answer_that_reports_too_little():
    body = _answer(SA, 5000)
    n = assess_usage(200, "text/event-stream", body).usage["output_tokens"]
    low = body.replace(f'"output_tokens": {n}}}'.encode(), b'"output_tokens": 21}')
    assert low != body and assess_usage(200, "text/event-stream", low).status == "INVALID"


def _rec(call: str, usd: float, *, status: str = "COMPLETE", basis: str = "MEASURED", uncertain: float = 0.0):
    return {"call_id": call, "tokens": {"input_uncached": 10, "input_cache_read": 0, "input_cache_write": 0, "output": 7, "reasoning": 0},
            "settlement": {"usage_status": status, "basis": basis, "reserved_usd": 0.4, "charged_usd": usd,
                           "uncertain_usd": uncertain}}


def test_a_clean_scripted_run_reconciles_with_no_provider_money():
    a = accounting({"r1": [_rec("r1/1", 0.001), _rec("r1/2", 0.002)], "r2": [_rec("r2/1", 0.003)]},
                   {"r1": "TEST_DOUBLE", "r2": "TEST_DOUBLE"}, budget_account_usd=0.006)
    assert a["ok"], a["problems"]
    assert a["synthetic"] == {"calls": 3, "usd": 0.006, "real_money": False, "uncertain_calls": 0}
    assert a["provider"] == {"calls": 0, "usd": 0, "probe_usd": 0.0, "real_money": True} and a["provider_runs"]["calls"] == 0
    assert a["budget"] == {"usage_records_usd": 0.006, "account_usd": 0.006} and len(a["calls"]) == 3


def test_an_uncertain_call_stays_in_the_report_and_fails_it():
    a = accounting({"r1": [_rec("r1/1", 0.001), _rec("r1/7", 0.35817, status="INVALID", basis="MAXIMUM", uncertain=0.35817)]},
                   {"r1": "TEST_DOUBLE"}, budget_account_usd=0.35917)
    assert not a["ok"] and any("r1/7" in x for x in a["problems"])
    assert a["synthetic"]["uncertain_calls"] == 1 and len(a["calls"]) == 2


@pytest.mark.parametrize("kw,why", [
    ({"budget_account_usd": 0.002}, "add up to"),
    ({"budget_account_usd": 0.001, "gateway_calls": [{"usd": 0.5}]}, "provider calls"),
    ({"budget_account_usd": 0.001, "usage_problems": ["ledger differs"]}, "ledger differs"),
])
def test_figures_that_do_not_agree_are_a_problem(kw, why):
    a = accounting({"r1": [_rec("r1/1", 0.001)]}, {"r1": "TEST_DOUBLE"}, **kw)
    assert not a["ok"] and any(why in x for x in a["problems"])


def test_a_call_of_a_run_with_no_recorded_model_is_a_problem():
    a = accounting({"r1": [_rec("r1/1", 0.001)]}, {}, budget_account_usd=0.001)
    assert not a["ok"] and any("UNRECORDED" in x for x in a["problems"])


def test_provider_money_is_the_runs_records_plus_the_probe():
    recs, prov = {"r1": [_rec("r1/1", 0.01), _rec("r1/2", 0.02)]}, {"r1": "PROVIDER"}
    paid = [{"usd": 0.001}, {"usd": 0.01}, {"usd": 0.02}]
    a = accounting(recs, prov, budget_account_usd=0.03, gateway_calls=paid, probe_usd=0.001)
    assert a["ok"] and a["provider"]["usd"] == 0.031 and a["provider_runs"]["usd"] == 0.03, a["problems"]
    a = accounting(recs, prov, budget_account_usd=0.03, gateway_calls=paid + [{"usd": 0.005}], probe_usd=0.001)
    assert not a["ok"] and any("the provider was paid" in x for x in a["problems"])


def _generation(meta: dict, report: dict) -> dict:
    """What tests/dev/kvm_real_model_trial keeps at a generation's orderly end and reads back at the next one's start."""
    kept = provider_total(report, earlier_generations(meta))
    return {"history": [*meta.get("history", ()), {"generation": len(meta.get("history", ())) + 1, "ended": "SUSPENDED_AWAITING_HUMAN"}],
            "carried": {"provider": kept}}


def _paid(*usd: float, probe: float = 0.001) -> dict:
    return {"calls": [{"usd": probe}, *({"usd": x} for x in usd)], "protocol_probe": {"usd": probe}}


def _trial(records: dict, meta: dict, report: dict, budget: float):
    return accounting(records, dict.fromkeys(records, "PROVIDER"), budget_account_usd=budget, gateway_calls=report["calls"],
                      probe_usd=report["protocol_probe"]["usd"], earlier=earlier_generations(meta))


def test_a_resumed_generation_is_compared_with_the_provider_money_of_the_whole_trial():
    """The verifier's probe: records 0.01, gateway calls 0.01 + 3.00. Before, a resumed generation skipped the comparison and said ok."""
    meta = _generation(_generation({}, _paid(0.01)), _paid(0.02, 0.03))
    assert meta["carried"]["provider"] == {"calls": 5, "usd": 0.062, "upper_usd": 0.062, "uncertain_usd": 0.0, "probe_usd": 0.002}
    recs = {"r1": [_rec("r1/1", 0.01)], "r2": [_rec("r2/1", 0.02), _rec("r2/2", 0.03)], "r3": [_rec("r3/1", 0.04)]}
    a = _trial(recs, meta, _paid(0.04), 0.1)
    assert a["ok"] and a["trial"] == {"calls": 7, "usd": 0.103, "probe_usd": 0.003} and a["provider"]["usd"] == 0.041, a["problems"]
    a = _trial(recs, meta, _paid(0.04, 3.00), 0.1)
    assert not a["ok"] and any("the provider was paid 3.103" in x for x in a["problems"])


def test_provider_money_missing_from_an_earlier_generations_records_is_still_a_problem_after_the_resume():
    meta = _generation({}, _paid(0.01, 0.5))
    a = _trial({"r1": [_rec("r1/1", 0.01)], "r2": [_rec("r2/1", 0.02)]}, meta, _paid(0.02), 0.03)
    assert not a["ok"] and any("the provider was paid" in x for x in a["problems"])


def test_a_generation_that_made_no_call_and_a_trial_that_recorded_one_do_not_agree():
    a = accounting({"r1": [_rec("r1/1", 0.01)]}, {"r1": "PROVIDER"}, budget_account_usd=0.01)
    assert not a["ok"] and any("the provider was paid 0.000000" in x for x in a["problems"])


@pytest.mark.parametrize("meta,why", [
    ({"history": [{"generation": 1, "ended": "LOST"}], "carried": {}}, "generation 1 was lost"),
    ({"history": [{"generation": 1, "ended": "STOPPED"}], "carried": {}}, "kept no figure"),
])
def test_an_earlier_generation_whose_provider_money_is_unknown_is_a_problem(meta, why):
    a = _trial({"r1": [_rec("r1/1", 0.01)]}, meta, _paid(0.01), 0.01)
    assert not a["ok"] and any(why in x for x in a["problems"])


def test_an_uncertain_charge_the_owner_accepted_is_named_and_no_problem():
    recs = {"r1": [_rec("r1/1", 0.3, status="MISSING", basis="MAXIMUM", uncertain=0.3), _rec("r1/2", 0.3, status="MISSING", basis="MAXIMUM", uncertain=0.3)]}
    a = accounting(recs, {"r1": "PROVIDER"}, budget_account_usd=0.6, gateway_calls=[{"usd": 0.3}, {"usd": 0.3}], accepted_by_owner=["r1/1"])
    assert a["accepted_by_owner"] == ["r1/1"] and not a["ok"]
    assert [x for x in a["problems"] if "r1/2" in x] and not [x for x in a["problems"] if "r1/1" in x]
    assert a["provider_runs"]["uncertain_calls"] == 2


def test_the_paid_driver_fails_a_trial_whose_accounts_do_not_agree():
    import inspect

    from tests.dev import kvm_real_model_trial as K
    assert 'report.get("accounting") or {}).get("ok") is True' in inspect.getsource(K._drive)
