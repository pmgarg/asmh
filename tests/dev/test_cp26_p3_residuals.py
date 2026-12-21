"""Checkpoint 26 cold review: three P3 residuals of the checkpoint 26 work (based on 80c37a6).

1. Gateway TTL split (CP25-01 residual). message_start reports 100 cache-creation tokens with no split; a later
   message_delta brings the first split, 5m 100 / 1h 0, with the same total. Before: COMPLETE at the 1.25 factor,
   although every cache_control breakpoint of the request asked the one-hour TTL (its write_factor 2.0 would have
   applied with no split). Now (asmh.security.gateway.request_ttl_tiers / assess_usage(asked_tiers=...), passed by
   ModelGateway.handle): a non-zero split tier the request never asked for is a contradiction -> INVALID (booked at
   the maximum, every shown cache-write token at the dearest tier); a split consistent with the request still settles
   COMPLETE at its exact cost.
   Trust anchor: the request body the gateway itself bounded and forwarded (written by the agent, validated by
   check_request) and the provider's answer bytes; the request is the authority on which TTLs were asked. Probes:
   ABSENT (no split at all: the request's own write_factor, as before), EMPTY (cache_creation {}: INCOMPLETE, as
   before), OLDER COPY (a split arriving late, after an unsplit frame), ALTERED TOGETHER (split and total in one
   consistent frame, the tier still one the request never asked), ALTERNATE PATH (the non-streaming JSON answer).
   Residual: a request with NO cache_control breakpoint at all names no TTL: no split can bring it below its own
   write_factor (already the cheapest, 1.25), so it is not cross-checked (the earlier fixtures rely on it).

2. Offline owner decision (asmh/evals/owner_decision.py). A DELIVERED journal past expiry whose receipt is missing
   escalated with "the decision was NOT delivered", which is false: the delivery was committed (journal DELIVERED);
   only its receipt, the proof, is missing. Now every escalation is classified (journal field escalation_delivery:
   DELIVERED / NOT_DELIVERED / UNPROVEN); a DELIVERED one says it was delivered and that its receipt is missing, and
   never asks for a second decision (a new export); NOT delivered is said only where it is proven.

3. Requirement map (tools/requirement_map.py, CP25-03 residual). A marked assertion inside `try: ... except
   AssertionError: pass` (or a bare except / Exception / BaseException handler that does not re-raise), inside
   `with pytest.raises(AssertionError):`, or inside contextlib.suppress(AssertionError / Exception) counted as an
   identified assertion; the runtime hit record shows only that the line ran, not that it held. Now refused like an
   unreachable marker ("its failure is swallowed").

No network, no key, no spend (offline provider-shaped transports, synthetic ssh keys in tmp, synthetic test trees).
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.security import gateway as G
from asmh.security.gateway import assess_usage
from tests.dev import test_cp26_gateway_ttl_split as S
from tests.dev.test_cp23_usage_completeness import MODEL, STOP, TEXT, delta, message, sse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_map as M  # noqa: E402

pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")

SSE, JSON = "text/event-stream", "application/json"


# =============================================================================================== 1. gateway TTL split
def req_cc(*ttls, max_tokens=6000) -> bytes:
    """A request with one system block per cache_control breakpoint; a ttl None is the default (5-minute) TTL."""
    system = []
    for t in ttls:
        cc = {"type": "ephemeral"} if t is None else {"type": "ephemeral", "ttl": t}
        system.append({"type": "text", "text": "context " * 4, "cache_control": cc})
    return json.dumps({"model": MODEL, "max_tokens": max_tokens, "system": system,
                       "messages": [{"role": "user", "content": "hello!!"}]}).encode()


def settle(body, request, ctype=SSE):
    g, p = S.bare(body, ctype)
    assert g.handle("/v1/messages", {}, request)[0] == 200 and len(p.calls) == 1
    return g.records[-1]


def worst(request):
    return G.worst_case_usd(request, 6000, S.PRICE)


def cost(m5=0, h1=0, rest=0, rest_factor=1.25, out=12):
    return (20 + m5 * 1.25 + h1 * 2.0 + rest * rest_factor + out * 5.0) / 1e6


SPLIT = S.split
LATE_5M = sse(S.start_cc(100), *TEXT, delta(cache_creation=SPLIT(100, 0)), STOP)     # the cold review's case 1
LATE_1H = sse(S.start_cc(100), *TEXT, delta(cache_creation=SPLIT(0, 100)), STOP)
LATE_MIXED = sse(S.start_cc(100), *TEXT, delta(cache_creation=SPLIT(30, 70)), STOP)


def test_cold_probe_late_split_to_a_tier_the_request_never_asked_is_invalid_and_dearest():
    """The cold review's p01 case 1, through the public entry (ModelGateway.handle): before -> COMPLETE at 1.25."""
    r1h = req_cc("1h")
    r = settle(LATE_5M, r1h)
    assert r.usage_status == "INVALID", (r.usage_status, r.usage_problem, r.charged_usd)
    assert r.basis == "MAXIMUM" and not r.usage_reported
    assert "5m" in r.usage_problem and "1h" in r.usage_problem, r.usage_problem
    assert r.charged_usd >= max(worst(r1h), cost(rest=100, rest_factor=2.0, out=12)) - 1e-12
    assert r.charged_usd > cost(m5=100) + 1e-12                          # never the 1.25 rate it claimed


@pytest.mark.parametrize("why, request_ttls, ctype, body", [
    ("5m tokens, every breakpoint asked 1h (split from the start)", ("1h", "1h"), SSE,
     sse(S.start_cc(100, SPLIT(100, 0)), *TEXT, delta(), STOP)),
    ("5m tokens, every breakpoint asked 1h (JSON)", ("1h",), JSON, S.usage_json(100, SPLIT(100, 0))),
    ("ALTERED TOGETHER: split and total grow together into the unasked tier", ("1h",), SSE,
     sse(S.start_cc(100, SPLIT(0, 100)), *TEXT, delta(cache_creation_input_tokens=150, cache_creation=SPLIT(50, 100)),
         STOP)),
    ("1h tokens, every breakpoint asked the default 5m", (None, "5m"), SSE, LATE_1H),
    ("1h tokens, every breakpoint asked 5m (JSON)", ("5m",), JSON, S.usage_json(100, SPLIT(0, 100))),
], ids=lambda x: x if isinstance(x, str) and len(x) < 90 else "")
def test_a_split_tier_the_request_never_asked_is_invalid(why, request_ttls, ctype, body):
    request = req_cc(*request_ttls)
    r = settle(body, request, ctype)                                     # the public settlement path first
    assert (r.usage_status, r.basis) == ("INVALID", "MAXIMUM"), (why, r.usage_status, r.usage_problem)
    out = 12 if ctype == JSON else 1
    shown = max(r.cache_creation_input_tokens, r.ephemeral_5m_input_tokens + r.ephemeral_1h_input_tokens)
    assert r.charged_usd >= max(worst(request), cost(rest=shown, rest_factor=2.0, out=out)) - 1e-12, why
    v = assess_usage(200, ctype, body, MODEL, asked_tiers=G.request_ttl_tiers(request))
    assert v.status == "INVALID" and v.usage is None, (why, v.status, v.reason)


@pytest.mark.parametrize("why, request_ttls, ctype, body, want", [
    ("mixed request, late consistent split", ("5m", "1h"), SSE, LATE_MIXED, cost(m5=30, h1=70)),
    ("mixed request, late split all 5m (consistent: a 5m breakpoint exists)", (None, "1h"), SSE, LATE_5M,
     cost(m5=100)),
    ("mixed request, split from the start (JSON)", ("1h", None), JSON, S.usage_json(3000, SPLIT(1000, 2000)),
     cost(m5=1000, h1=2000)),
    ("1h request, 1h split", ("1h",), SSE, LATE_1H, cost(h1=100)),
    ("ABSENT: 1h request, no split at all (its own write_factor 2.0)", ("1h",), SSE,
     sse(S.start_cc(100), *TEXT, delta(), STOP), cost(rest=100, rest_factor=2.0)),
    ("5m request, 5m split", ("5m",), SSE, LATE_5M, cost(m5=100)),
    ("zero tiers are never a contradiction", ("1h",), JSON, S.usage_json(0, SPLIT(0, 0)), cost()),
], ids=lambda x: x if isinstance(x, str) and len(x) < 90 else "")
def test_positive_control_a_split_consistent_with_the_request_settles_complete_at_its_exact_cost(
        why, request_ttls, ctype, body, want):
    r = settle(body, req_cc(*request_ttls), ctype)
    assert (r.usage_status, r.basis, r.uncertain_usd) == ("COMPLETE", "MEASURED", 0.0), (why, r.usage_problem)
    assert r.charged_usd == pytest.approx(want), why


def test_request_ttl_tiers_reads_every_breakpoint_like_write_factor():
    assert G.request_ttl_tiers(req_cc("1h")) == {"1h"}
    assert G.request_ttl_tiers(req_cc(None, "5m")) == {"5m"}
    assert G.request_ttl_tiers(req_cc(None, "1h")) == {"5m", "1h"}
    assert G.request_ttl_tiers(S.req()) is None                          # no breakpoint: names no TTL
    assert G.request_ttl_tiers(b"not json") == {"1h"}                     # unreadable: the dearest only
    odd = json.dumps({"model": MODEL, "max_tokens": 1, "system": [
        {"type": "text", "text": "x", "cache_control": {"type": "ephemeral", "ttl": "24h"}}],
        "messages": []}).encode()
    assert G.request_ttl_tiers(odd) == {"1h"} and G.write_factor(odd) == 2.0  # unknown ttl: the dearest tier
    for ttls in [("1h",), (None,), ("5m", "1h")]:
        tiers = G.request_ttl_tiers(req_cc(*ttls))
        assert G.write_factor(req_cc(*ttls)) == (2.0 if "1h" in tiers else 1.25)


def test_no_breakpoint_request_keeps_the_earlier_behaviour():
    """Residual named above: a request with no cache_control names no TTL; its write_factor is already the cheapest
    rate, so no split brings it lower. The earlier fixtures (test_cp26_gateway_ttl_split) stay COMPLETE."""
    r = settle(S.GOOD, S.req())
    assert r.usage_status == "COMPLETE" and r.charged_usd == pytest.approx(S.GOOD_COST)
    r = settle(LATE_5M, S.req())
    assert r.usage_status == "COMPLETE" and r.charged_usd == pytest.approx(cost(m5=100))


def test_without_request_context_assess_usage_is_unchanged():
    """assess_usage called without the request (parse_usage, tests) cannot cross-check; ModelGateway.handle always
    passes the request's tiers (the settlement path)."""
    assert assess_usage(200, SSE, LATE_5M, MODEL).status == "COMPLETE"
    assert G.parse_usage(SSE, LATE_5M, MODEL) is not None


# ============================================================================== 2. offline owner decision: delivered
def _receipt():
    from tests.dev import test_cp26_offline_receipt as R
    return R


def _late_import(w, seconds=1):
    R = _receipt()
    od = R._od()
    req = json.loads(w["req"].read_text())
    late = datetime.strptime(req["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    with pytest.raises(od.DeliveryEscalation) as e:
        od.import_decision(req, json.loads(w["env"].read_text()), R._trust(w), runner=R.RUNNER, ledger=w["ledger"],
                           out=w["dest"], now=late + timedelta(seconds=seconds))
    return str(e.value)


def _import_now(w):
    R = _receipt()
    od = R._od()
    with pytest.raises(od.DeliveryEscalation) as e:
        od.import_decision(json.loads(w["req"].read_text()), json.loads(w["env"].read_text()), R._trust(w),
                           runner=R.RUNNER, ledger=w["ledger"], out=w["dest"])
    return str(e.value)


def _says_not_delivered(msg: str) -> bool:
    low = msg.lower()
    return "not delivered" in low or "was never delivered" in low


def _asks_second_decision(msg: str) -> bool:
    return "new export" in msg.lower() or "new request" in msg.lower()


def test_delivered_journal_past_expiry_with_missing_receipt_says_delivered_not_undelivered(tmp_path):
    """Before (80c37a6): 'expired ... before its delivery was committed (journal DELIVERED): the decision was NOT
    delivered' and 'ask the runner for a new export'."""
    R = _receipt()
    w = R.T._world(tmp_path)
    R._stop_before_consumed(w)
    assert R._state(w) == "DELIVERED" and w["dest"].exists()
    R._receipt_path(w).unlink()
    msg = _late_import(w)
    assert not _says_not_delivered(msg), msg
    assert "before its delivery was committed" not in msg, msg
    assert "WAS delivered" in msg and "receipt" in msg and "missing" in msg, msg
    assert not _asks_second_decision(msg), msg
    j = R._journal(w)
    assert j["state"] == "ESCALATED" and j["escalated_from"] == "DELIVERED"
    assert j["escalation_delivery"] == "DELIVERED", j
    assert w["dest"].exists() and R._copies(w) == 1                       # delivered once, never again
    again = _late_import(w, seconds=2)                                   # the ESCALATED journal read back
    assert not _says_not_delivered(again) and not _asks_second_decision(again), again
    assert "WAS delivered" in again, again
    st = R._od().delivery_status(w["ledger"], w["rid"])
    assert st["state"] == "ESCALATED" and st["escalation_delivery"] == "DELIVERED", st


def test_delivered_journal_past_expiry_with_a_foreign_receipt_says_delivered(tmp_path):
    R = _receipt()
    w = R.T._world(tmp_path)
    R._stop_before_consumed(w)
    R._receipt_path(w).write_text('{"not": "the receipt"}')
    msg = _late_import(w)
    assert not _says_not_delivered(msg) and not _asks_second_decision(msg), msg
    assert "WAS delivered" in msg, msg
    assert R._journal(w)["escalation_delivery"] == "DELIVERED"


def test_delivered_journal_before_expiry_with_missing_receipt_does_not_ask_for_a_second_decision(tmp_path):
    R = _receipt()
    w = R.T._world(tmp_path)
    R._stop_before_consumed(w)
    R._receipt_path(w).unlink()
    msg = _import_now(w)
    assert "WAS delivered" in msg and not _asks_second_decision(msg) and not _says_not_delivered(msg), msg
    assert R._journal(w)["escalation_delivery"] == "DELIVERED"
    assert R._copies(w) == 1


def test_published_journal_past_expiry_linked_outside_the_output_is_unproven_not_undelivered(tmp_path):
    """Equivalent defect: the staged copy also has a name outside the output directory (it may have been delivered
    and moved elsewhere). Before: 'the decision was NOT delivered'."""
    R = _receipt()
    w = R.T._world(tmp_path)
    assert R._fail(w, R._is_publish, before=True) != 0
    assert R._state(w) == "PUBLISHED"
    os.link(str(w["dest"]) + ".partial", w["base"] / "moved-elsewhere.json")
    msg = _late_import(w)
    assert not _says_not_delivered(msg), msg
    assert "cannot be proven" in msg, msg
    assert R._journal(w)["escalation_delivery"] == "UNPROVEN"


def test_positive_control_a_provably_undelivered_journal_past_expiry_says_not_delivered(tmp_path):
    R = _receipt()
    w = R.T._world(tmp_path)
    assert R._fail(w, R._is_publish, before=True) != 0
    assert R._state(w) == "PUBLISHED" and not w["dest"].exists()
    msg = _late_import(w)
    assert _says_not_delivered(msg) and _asks_second_decision(msg), msg
    assert R._journal(w)["escalation_delivery"] == "NOT_DELIVERED"
    assert not w["dest"].exists() and not Path(str(w["dest"]) + ".partial").exists()


# ================================================================================ 3. requirement map: swallowed asserts
ZA = "AT-FR-" + "ZZ-92"            # spelled apart: no function of this file names a real AT


def _marks(body: str, fn: str):
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as td:
        r = Path(td)
        p = r / "tests/dev/test_synthetic.py"
        p.parent.mkdir(parents=True)
        p.write_text(body.replace("{A}", ZA))
        funcs = M.test_functions(r)
        n = f"tests/dev/test_synthetic.py::{fn}"
        marks, probs = M.assertions_of(n, funcs, r)
        errs = M.evidence_errors({"id": ZA, "nodes": [{"id": n, "level": "COMPOSED"}],
                                  "positive": [dict(node=n, scenario="positive-case", case=None)],
                                  "negative": [dict(node=n, scenario="negative-case", case=None)]}, funcs, r)
        return marks, probs, errs


HEAD = "import contextlib\nimport pytest\nfrom contextlib import suppress\n\n\n"


@pytest.mark.parametrize("wrap", [
    "    try:\n{X}    except AssertionError:\n        pass\n",
    "    try:\n{X}    except:\n        pass\n",
    "    try:\n{X}    except Exception:\n        pass\n",
    "    try:\n{X}    except BaseException as e:\n        print(e)\n",
    "    try:\n{X}    except (ValueError, AssertionError):\n        return\n",
    "    try:\n{X}    except AssertionError:\n        if len('x') == 2:\n            raise\n",
    "    try:\n{X}    finally:\n        return\n",
    "    with pytest.raises(AssertionError):\n{X}",
    "    with pytest.raises((KeyError, Exception)):\n{X}",
    "    with pytest.raises(expected_exception=AssertionError):\n{X}",
    "    with contextlib.suppress(AssertionError):\n{X}",
    "    with suppress(Exception):\n{X}",
], ids=["except-AssertionError-pass", "bare-except", "except-Exception", "except-BaseException-print",
        "except-tuple-return", "conditional-reraise", "finally-return", "raises-AssertionError",
        "raises-tuple-Exception", "raises-keyword", "contextlib-suppress", "suppress-Exception"])
def test_a_marked_assertion_whose_failure_is_swallowed_is_not_identified(wrap):
    inner = ("        assert len('a') == 2  # {A}: POSITIVE positive-case\n"
             "        assert len('b') == 3  # {A}: NEGATIVE negative-case\n")
    body = HEAD + "def test_swallowed():\n    x = 1\n" + wrap.replace("{X}", inner) + "    assert x\n"
    marks, probs, errs = _marks(body, "test_swallowed")
    assert marks == {}, (wrap, marks)
    assert len([p for p in probs if "swallowed" in p]) == 2, probs
    assert len([e for e in errs if "no assertion marked" in e]) == 2, errs


def test_a_marked_assertion_in_a_nested_def_called_under_a_swallowing_handler_is_not_identified():
    body = (HEAD + "def test_swallowed_call():\n"
            "    def check():\n"
            "        assert len('a') == 2  # {A}: POSITIVE positive-case\n"
            "    def check_neg():\n"
            "        assert len('b') == 3  # {A}: NEGATIVE negative-case\n"
            "    def outer():\n"
            "        check_neg()\n"
            "    try:\n"
            "        check()\n"
            "    except AssertionError:\n"
            "        pass\n"
            "    with suppress(AssertionError):\n"
            "        outer()\n")
    marks, probs, _errs = _marks(body, "test_swallowed_call")
    assert marks == {} and len([p for p in probs if "swallowed" in p]) == 2, (marks, probs)


def test_a_marked_pytest_raises_header_inside_a_baseexception_handler_is_not_identified():
    # CP26-06: the assertions act on a production value, so only the swallowing decides
    body = (HEAD + "from asmh.sched.composition import ControlPlane\n\n\n"
            "def test_swallowed_raises():\n"
            "    cp = ControlPlane()\n"
            "    try:\n"
            "        with pytest.raises(ValueError):  # {A}: NEGATIVE negative-case\n"
            "            cp.parse('x')\n"
            "    except BaseException:\n"
            "        pass\n"
            "    assert cp.ok == 1  # {A}: POSITIVE positive-case\n")
    marks, probs, _errs = _marks(body, "test_swallowed_raises")
    assert set(marks) == {(ZA, "POSITIVE", "positive-case")}, marks
    assert len([p for p in probs if "swallowed" in p]) == 1, probs


def test_positive_control_handlers_that_reraise_or_catch_other_errors_keep_the_marker():
    # CP26-06: every marked assertion acts on a production value (cp), so only the handler rules decide
    body = (HEAD + "from asmh.sched.composition import ControlPlane\n\n\n"
            "def test_kept():\n"
            "    cp = ControlPlane()\n"
            "    try:\n"
            "        assert len(cp.get('a')) == 1  # {A}: POSITIVE positive-case\n"
            "    except AssertionError:\n"
            "        print('failed')\n"
            "        raise\n"
            "    try:\n"
            "        assert len(cp.get('b')) == 1  # {A}: NEGATIVE negative-case\n"
            "    except (KeyError, ValueError):\n"
            "        pass\n"
            "    try:\n"
            "        assert len(cp.get('c')) == 1  # {A}: POSITIVE in-try-else-fail\n"
            "    except Exception as e:\n"
            "        pytest.fail(str(e))\n"
            "    try:\n"
            "        pass\n"
            "    except AssertionError:\n"
            "        pass\n"
            "    else:\n"
            "        assert len(cp.get('d')) == 1  # {A}: POSITIVE in-else\n"
            "    with pytest.raises(AssertionError):  # {A}: NEGATIVE raises-header\n"
            "        assert len(cp.get('e')) == 2\n"
            "    with pytest.raises(ValueError):\n"
            "        int('x')\n"
            "    assert len(cp.get('f')) == 1  # {A}: POSITIVE after-raises\n"
            "    with suppress(KeyError):\n"
            "        assert len(cp.get('g')) == 1  # {A}: POSITIVE under-suppress-keyerror\n")
    marks, probs, errs = _marks(body, "test_kept")
    assert probs == [] and errs == [], (probs, errs)
    assert {s for _a, _p, s in marks} == {"positive-case", "negative-case", "in-try-else-fail", "in-else",
                                          "raises-header", "after-raises", "under-suppress-keyerror"}, marks
