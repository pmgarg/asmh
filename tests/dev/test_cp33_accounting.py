"""CP33-IR07: the scripted double reports usage a provider could have reported, for every answer, and the trial report reconciles
provider money, the double's notional usage and the project's budget call by call. In the protected free run 51956599580 one answer of
the double was booked at its maximum: it carried 2 bytes more than its reported tokens allow (the opening "input": {} of a tool call)."""
from __future__ import annotations

import pytest

from asmh.adapters import scripted_agent as SA
from asmh.security.gateway import PROTOCOL, assess_usage
from tests.dev import scripted_model as SM
from tests.dev.trial_accounting import accounting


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
    assert a["provider"] == {"calls": 0, "usd": 0, "real_money": True} and a["provider_runs"]["calls"] == 0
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
