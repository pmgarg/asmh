"""VER-05: a PERFORMANCE check never passes a product that answers with errors, does not answer, or was not measured."""
from __future__ import annotations

import json

import pytest

from asmh.verify import oracles as OR

ORACLE = {"type": "PERFORMANCE", "quantile": 0.95, "max_ms": 200, "min_samples": 20}
OK = {"code": 200, "latency_ms": 5}


def verdict(answers, actions=None):
    it = iter(answers)
    c = {"id": "perf", "channel": "API", "criteria": ["AC-9"], "mandatory": True, "oracle": ORACLE,
         "actions": actions or [{"op": "api", "name": "list"}] * len(answers)}
    (r,) = OR.run_checks(lambda a: dict(next(it)), {"checks": [c]})
    return r["verdict"], r["failure_class"]


@pytest.mark.parametrize("bad", [{"code": 500, "latency_ms": 1}, {"code": None, "status": "DOWN", "latency_ms": 1},
                                 {"status": "TIMEOUT"}])
def test_an_error_or_no_answer_fails_the_check_however_fast(bad):
    assert verdict([bad] * 20)[0] == "FAIL"
    assert verdict([OK] * 39 + [bad])[0] == "FAIL"                     # one lost sample is never dropped


def test_what_was_not_measured_is_not_a_pass():
    assert verdict([OK] * 20 + [{"code": 200}] * 20)[0] == "UNVERIFIABLE"
    assert verdict([{"code": 404, "latency_ms": 1}] * 20)[0] == "UNVERIFIABLE"
    assert verdict([OK] * 19)[0] == "UNVERIFIABLE"


def test_a_working_product_is_still_judged_by_its_latency():
    assert verdict([OK] * 20) == ("PASS", None)
    refused = {"code": 409, "latency_ms": 5}
    assert verdict([OK] * 20 + [refused] * 5)[0] == "PASS"                                 # a refusal beside enough answers
    assert verdict([OK] * 20 + [{"code": 409, "latency_ms": 500}] * 5)[0] == "FAIL"        # and it is not dropped when slow
    assert verdict([{"status": "PASS"}, *[OK] * 20], [{"op": "restart"}, *[{"op": "api", "name": "list"}] * 20])[0] == "PASS"
    assert verdict([{"code": 200, "latency_ms": 500}] * 20) == ("FAIL", "WRONG_ANSWER")


@pytest.mark.parametrize("answers, names", [
    ([{"code": 201, "latency_ms": 5}] + [{"code": 404, "latency_ms": 1}] * 20, ["create"] + ["get"] * 20),
    ([{"code": 201, "latency_ms": 5}] * 20 + [{"code": 404, "latency_ms": 1}] * 20, ["create"] * 20 + ["get"] * 20),
    ([OK] + [{"code": 429, "latency_ms": 1}] * 20, None), ([{"latency_ms": 1}] * 20, None), ([{"status": "ERROR", "latency_ms": 1}] * 20, None),
    ([{"code": 200, "latency_ms": -5}] * 20, None), ([{"code": 200, "latency_ms": True}] * 20, None),
    ([{"code": 200, "latency_ms": float("nan")}] * 20, None), ([{"code": True, "latency_ms": 1}] * 20, None)])
def test_one_good_answer_hides_nothing(answers, names):
    """The verifier's cases of 26 December: one accepted setup call made 20 refusals a measurement."""
    actions = [{"op": "api", "name": n} for n in names] if names else None
    assert verdict(answers, actions)[0] == "UNVERIFIABLE"


def test_a_page_with_half_its_loads_unmeasured_is_no_measurement():
    it = iter([{"status": "PASS", "latency_ms": 5}, {"status": "PASS"}] * 20)
    c = {"id": "p", "channel": "BROWSER", "criteria": ["AC-9"], "mandatory": True, "oracle": ORACLE, "actions": [{"op": "page", "page": "/"}] * 40}
    (r,) = OR.run_checks(lambda a: next(it), {"checks": [c]})
    assert r["verdict"] == "UNVERIFIABLE"


def test_the_adapter_measures_calls_by_name_and_pages_for_a_check_that_judges_time(monkeypatch):
    """V-PA-02: a call by name carried no time, so a correct product was UNVERIFIABLE. Every other caller still gets the reduced
    answer, which the expected-state model compares whole."""
    from types import SimpleNamespace

    from asmh.verify.product_runtime import ProductSandbox
    a = object.__new__(ProductSandbox)
    a.manifest = {"interfaces": {"api": [{"name": "list", "kind": "list", "http": {"path": "/x"}}], "page_routes": {"/": "/"}}}
    a._product, a._browser, a._adapter, a.log = "c", None, "ad", []
    raw = {"code": 200, "body": {"items": [], "latency_ms": 9999}, "text": "<form id=f action=/x method=post></form>", "latency_ms": 7.0, "cost_ms": 7.0}
    monkeypatch.setattr(a, "_docker", lambda *x, **k: SimpleNamespace(stdout=json.dumps(raw).encode()))
    monkeypatch.setattr(a, "_url", lambda p: p)
    named = {"op": "api", "name": "list"}
    for action in (named, {"op": "page", "page": "/"}, {"op": "click", "control": "f", "body": {}}):
        answer = a.act({**action, "timed": True})
        assert answer["latency_ms"] == 7.0 and answer["cost_ms"] == 7.0, answer
        assert "latency_ms" not in a.act(action)
    assert "latency_ms" not in a.act({"op": "api", "name": "nothing", "timed": True})      # nothing was sent, nothing is measured
    check = {"id": "p", "channel": "API", "actions": [named] * 20, "oracle": ORACLE}
    assert OR.run_checks(a.act, {"checks": [check]})[0]["verdict"] == "PASS"
    assert OR.run_checks(a.act, {"checks": [{**check, "oracle": {**check["oracle"], "max_ms": 5}}]})[0]["verdict"] == "FAIL"
