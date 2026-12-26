"""VER-05: a PERFORMANCE check never passes a product that answers with errors, does not answer, or was not measured."""
from __future__ import annotations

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
    assert verdict([OK] * 15 + [{"code": 409, "latency_ms": 5}] * 5)[0] == "PASS"          # a refusal is an answer
    assert verdict([{"status": "PASS"}, *[OK] * 20], [{"op": "restart"}, *[{"op": "api", "name": "list"}] * 20])[0] == "PASS"
    assert verdict([{"code": 200, "latency_ms": 500}] * 20) == ("FAIL", "WRONG_ANSWER")
