"""The one tiny call before a paid generation (trial run 51758007523 booked USD 2.07 before it was known that no answer of the provider
settled measured), through the real gateway with an offline provider."""
from __future__ import annotations

import json

import pytest

from asmh.security import reservation_registry as RR
from asmh.security.api import RESERVATION_TRIAL, Budget
from tests.dev.test_cp22_aggregate_budget import entry, ledger_file
from tests.dev.test_cp23_usage_completeness import CAP, MODEL, STOP, Provider, route, sse
from tests.dev.test_cp25_gateway_schema import S, cb_stop, ijd, today_delta, tool_start

pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")

TOOL = (tool_start(caller={"type": "direct"}), {"type": "content_block_delta", "index": 0, "delta": ijd('{"sum": 4}')}, cb_stop())


def answer(**usage) -> bytes:
    return sse({**S, "message": {**S["message"], "usage": {**S["message"]["usage"], **usage}}}, *TOOL,
               today_delta({"thinking_tokens": 0}, stop="tool_use"), STOP)


def probe(tmp_path, monkeypatch, provider):
    from tests.dev import kvm_real_model_trial as K
    monkeypatch.setattr(K.time, "sleep", lambda s: None)
    rm = {"ledger_run": "r:probe", "route": route(CAP), "ledger": {}, "reservation_purpose": RESERVATION_TRIAL, "model_id": MODEL,
          "ledger_path": ledger_file(tmp_path / "gov.json", entry("r:probe", CAP)), "process_budget": Budget(CAP)}
    calls = []
    try:
        return K.protocol_probe(rm, calls, transports={"anthropic": provider}), calls, rm
    except RuntimeError as e:
        return e, calls, rm


def test_an_answer_of_today_settles_measured_and_is_counted(tmp_path, monkeypatch):
    p = Provider(answer(inference_geo="global", service_tier="standard"))
    out, calls, rm = probe(tmp_path, monkeypatch, p)
    assert out["usage_status"] == "COMPLETE" and out["problem"] == "" and len(p.calls) == 1
    acct = RR.account("r:probe")
    assert acct["uncertain_calls"] == 0 and 0 < acct["measured_usd"] < 0.001
    assert acct["measured_usd"] == pytest.approx(out["usd"], abs=1e-6)
    assert [r.charged_usd for g in calls for r in g.records] == [pytest.approx(acct["measured_usd"])]     # in the trial's report
    assert rm["process_budget"].spent == pytest.approx(acct["measured_usd"])                              # and in its cap


def test_an_answer_the_protocol_does_not_know_stops_the_generation_with_its_reason(tmp_path, monkeypatch):
    p = Provider(answer(inference_geo="global", a_new_figure=7))
    out, calls, _rm = probe(tmp_path, monkeypatch, p)
    assert isinstance(out, RuntimeError) and "usage.a_new_figure = 7" in str(out) and len(p.calls) == 1
    assert calls[0].records[-1].charged_usd < 0.02                      # one tiny call at its maximum, never an agent's


def test_a_busy_provider_is_asked_three_times_and_no_more(tmp_path, monkeypatch):
    p = Provider(json.dumps({"type": "error", "error": {"type": "overloaded_error", "message": "busy"}}).encode(),
                 "application/json", status=529)
    out, _calls, _rm = probe(tmp_path, monkeypatch, p)
    assert isinstance(out, RuntimeError) and "529" in str(out) and len(p.calls) == 3


def test_the_question_is_one_the_models_accept_and_a_refusal_is_reported_in_the_providers_words(tmp_path, monkeypatch):
    """Claude 5.5 models refuse a forced tool and switched-off or budgeted thinking (run 51793438541 asked with `any`)."""
    said = "tool_choice: type \"tool\" and \"any\" are not supported for this model."
    p = Provider(json.dumps({"type": "error", "error": {"type": "invalid_request_error", "message": said}}).encode(),
                 "application/json", status=400)
    out, _calls, _rm = probe(tmp_path, monkeypatch, p)
    assert isinstance(out, RuntimeError) and "are not supported for this model" in str(out) and len(p.calls) == 1
    asked = json.loads(p.calls[0])
    assert asked["tool_choice"] == {"type": "auto"} and asked["max_tokens"] >= 1024
    assert not {"thinking", "temperature", "top_p", "top_k"} & set(asked)


def test_the_paid_slices_leave_the_probe_to_the_driver_and_check_protection_before_the_trial_opens():
    from pathlib import Path
    for name, opens in (("kvm_rm_research_slice", "S.drive("), ("kvm_rm_slice2_t2", "P.drive(")):
        src = (Path(__file__).parent / f"{name}.py").read_text("utf-8")
        assert "probe" not in src and src.index("PC.with_deployed_keys(K.require_protected_runner)") < src.index("K.require_product_vm(") < src.index(opens), name
        assert "assert K.microvm_problems(rep) == []" in src, name                  # CP33-IR01
