"""Checkpoint 26, finding CP25-01 (P1 before paid): a contradictory cache-creation TTL split settled as COMPLETE.

The independent probe: message_start reports 100 cache-creation tokens written at the one-hour TTL
(ephemeral_1h_input_tokens 100); a later message_delta reports the same 100 at the five-minute TTL (5m 100, 1h 0),
the total unchanged. The gateway's parser checked only the four USAGE_FIELDS across frames, never the TTL split, and
`_take` kept no split in the partial figures: the stream settled COMPLETE at the cheaper last split (75 base input
token equivalents less at the 2.0 / 1.25 factors).

The rule now (pinned protocol anthropic-messages/2023-06-01/asmh-cp26, asmh.security.gateway.PROTOCOL; the earlier
asmh-cp24 is listed in SUPERSEDED_PROTOCOLS and its records stay distinguishable by `usage_protocol`):
* a `cache_creation` split, when present, names BOTH pinned tiers (a missing tier is INCOMPLETE: never taken as zero;
  any other non-zero tier is UNSUPPORTED) and, in every frame that also carries cache_creation_input_tokens, sums to
  exactly that total (INVALID otherwise);
* every split figure is cumulative: it never goes down from one frame to the next (INVALID), and once a split has been
  reported the final split sums to the final cache_creation_input_tokens (INVALID otherwise);
* the partial figures keep the largest value seen per tier (a lower bound, recorded);
* an answer that is not COMPLETE is charged at least every cache-write token it shows at the DEAREST tier (the
  one-hour factor 2.0), never at the cheaper split it claims; uncertain_usd stays charge minus the proven lower bound.

Trust anchor: the provider's answer bytes (written by the provider over the gateway's pinned TLS transport; in tests
by a provider-shaped double) and the PROTOCOL table (code, changed only by a reviewed commit). Probes below: ABSENT
(no split anywhere / split absent in a later frame), EMPTY (cache_creation {}), OLDER COPY (a rolled-back split frame),
ALTERED TOGETHER WITH ITS OWN METADATA (split and total lowered together in a later frame; a fully consistent forged
stream is not detectable at the gateway: residual, the provider is the billing authority), ALTERNATE PATH (the
non-streaming JSON path, the bare ModelGateway and B's RoutedGateway with the reservation registry).

No network, no key, no spend: offline provider-shaped transports only."""
from __future__ import annotations

import pytest

from asmh.security import reservation_registry as RR
from asmh.security import gateway as G
from asmh.security.gateway import GatewayConfig, ModelGateway, assess_usage
from tests.dev.test_cp22_aggregate_budget import entry, ledger_file
from tests.dev.test_cp23_usage_completeness import (CAP, MODEL, PRICE, STOP, TEXT, WORST, Provider, delta, gateway,
                                                    message, req, sse, start)

pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")

SSE, JSON = "text/event-stream", "application/json"
OLD_PROTOCOL = "anthropic-messages/2023-06-01/asmh-cp24"


def split(m5, h1):
    return {"ephemeral_5m_input_tokens": m5, "ephemeral_1h_input_tokens": h1}


def start_cc(total, cc=None, **more):
    u = dict(input_tokens=20, output_tokens=1, cache_creation_input_tokens=total, cache_read_input_tokens=0, **more)
    if cc is not None:
        u["cache_creation"] = cc
    return start(**u)


def usage_json(total, cc=None):
    u = {"input_tokens": 20, "output_tokens": 12, "cache_creation_input_tokens": total, "cache_read_input_tokens": 0}
    if cc is not None:
        u["cache_creation"] = cc
    return message(u)


START_1H = start_cc(100, split(0, 100))
GOOD = sse(START_1H, *TEXT, delta(), STOP)
# the reviewer's probe: the same total, reclassified to the cheaper tier in the final cumulative frame
RECLASSIFIED = sse(START_1H, *TEXT, delta(cache_creation=split(100, 0)), STOP)
GOOD_COST = (20 + 100 * 2.0 + 12 * 5.0) / 1e6
BIG = 1_000_000                                           # far above the request's bound: the charge shows it


def bare(body, ctype=SSE, budget=10.0):
    """A bare ModelGateway (no aggregate account) over an offline transport that does not reach the provider."""
    p = Provider(body, ctype)
    return ModelGateway(GatewayConfig("api.anthropic.com", {MODEL: PRICE}, budget, lambda: "not-a-key"), p), p


def charge(body, ctype=SSE):
    g, p = bare(body, ctype)
    assert g.handle("/v1/messages", {}, req())[0] == 200 and len(p.calls) == 1
    return g.records[-1]


# ============================================================================== the reviewer's probe, both sides
def test_reviewer_probe_same_total_reclassification_is_invalid_not_complete():
    ok = assess_usage(200, SSE, GOOD, MODEL)
    assert ok.status == "COMPLETE" and ok.usage["ephemeral_1h_input_tokens"] == 100
    v = assess_usage(200, SSE, RECLASSIFIED, MODEL)
    assert v.status == "INVALID", (v.status, v.usage, v.reason)
    assert v.usage is None
    assert v.partial["ephemeral_1h_input_tokens"] == 100 and v.partial["ephemeral_5m_input_tokens"] == 100


def test_same_total_reclassification_books_the_maximum_not_the_cheaper_split():
    r = charge(RECLASSIFIED)
    assert r.usage_status == "INVALID" and r.basis == "MAXIMUM" and not r.usage_reported, r.usage_problem
    assert r.charged_usd == pytest.approx(WORST, abs=1e-12)
    assert r.ephemeral_1h_input_tokens == 100                          # the lower bound is recorded


# ================================================================================ per-category reduction / rollback
@pytest.mark.parametrize("why, body", [
    ("1h goes down while the total goes up (sum consistent per frame)",
     sse(START_1H, *TEXT, delta(cache_creation_input_tokens=150, cache_creation=split(100, 50)), STOP)),
    ("1h goes down in a frame without the total",
     sse(START_1H, *TEXT, delta(cache_creation=split(0, 40)), STOP)),
    ("OLDER COPY: a rolled-back split frame after a newer one",
     sse(START_1H, *TEXT, delta(out=5, cache_creation_input_tokens=150, cache_creation=split(50, 100)),
         delta(out=12, cache_creation=split(0, 100)), STOP)),
    ("ALTERED TOGETHER: split and total lowered together in the last frame",
     sse(START_1H, *TEXT, delta(cache_creation_input_tokens=60, cache_creation=split(60, 0)), STOP)),
], ids=lambda x: x if isinstance(x, str) and len(x) < 90 else "")
def test_a_per_category_reduction_is_invalid(why, body):
    v = assess_usage(200, SSE, body, MODEL)
    assert v.status == "INVALID", (why, v.status, v.usage)
    assert v.partial.get("ephemeral_1h_input_tokens", 0) == 100       # the largest value seen per tier


@pytest.mark.parametrize("why, ctype, body, want", [
    ("split below the total (JSON)", JSON, usage_json(100, split(10, 20)), "INVALID"),
    ("split below the total (stream frame)", SSE, sse(start_cc(100, split(10, 20)), *TEXT, delta(), STOP), "INVALID"),
    ("a later total the split no longer covers", SSE,
     sse(START_1H, *TEXT, delta(cache_creation_input_tokens=300), STOP), "INVALID"),
    ("a split naming one tier only (JSON)", JSON, usage_json(100, {"ephemeral_1h_input_tokens": 100}), "INCOMPLETE"),
    ("EMPTY: cache_creation {} (stream)", SSE, sse(start_cc(100, {}), *TEXT, delta(), STOP), "INCOMPLETE"),
], ids=lambda x: x if isinstance(x, str) and len(x) < 90 else "")
def test_a_split_inconsistent_with_its_total_is_not_complete(why, ctype, body, want):
    v = assess_usage(200, ctype, body, MODEL)
    assert v.status == want, (why, v.status, v.usage)


# ======================================================================================= partial split (stream cut)
@pytest.mark.parametrize("cc, m5, h1", [(split(0, BIG), 0, BIG), (split(BIG, 0), BIG, 0)], ids=["1h", "5m"])
def test_a_cut_stream_keeps_the_split_lower_bound_and_charges_the_dearest_tier(cc, m5, h1):
    body = sse(start_cc(BIG, cc), *TEXT)                              # cut after the content: no delta, no stop
    v = assess_usage(200, SSE, body, MODEL)
    assert v.status == "INCOMPLETE" and v.usage is None
    assert (v.partial.get("ephemeral_5m_input_tokens", 0), v.partial.get("ephemeral_1h_input_tokens", 0)) == (m5, h1)
    r = charge(body)
    dearest = (20 + BIG * 2.0 + 1 * 5.0) / 1e6                        # every written token at the one-hour factor
    lower = (20 + m5 * 1.25 + h1 * 2.0 + 1 * 5.0) / 1e6               # what the partial split proves
    assert r.charged_usd == pytest.approx(dearest), r.charged_usd
    assert (r.ephemeral_5m_input_tokens, r.ephemeral_1h_input_tokens) == (m5, h1)
    assert r.uncertain_usd == pytest.approx(dearest - lower) and r.over_reservation and r.basis == "MAXIMUM"


# ================================================================================================== unknown tier
@pytest.mark.parametrize("ctype, body", [
    (JSON, usage_json(BIG, {"ephemeral_24h_input_tokens": BIG})),
    (SSE, sse(start_cc(BIG, {**split(0, 0), "ephemeral_24h_input_tokens": BIG}), *TEXT, delta(), STOP)),
], ids=["json", "sse"])
def test_an_unknown_tier_is_unsupported_and_charged_at_the_dearest_tier(ctype, body):
    r = charge(body, ctype)
    assert r.usage_status == "UNSUPPORTED" and r.basis == "MAXIMUM", r.usage_problem
    out = 12 if ctype == JSON else 1
    assert r.charged_usd == pytest.approx((20 + BIG * 2.0 + out * 5.0) / 1e6), r.charged_usd


# ================================================================================================= repeated delta
def test_a_repeated_identical_split_delta_is_counted_once():
    d = delta(cache_creation_input_tokens=100, cache_creation=split(0, 100))
    v = assess_usage(200, SSE, sse(START_1H, *TEXT, d, d, STOP), MODEL)
    assert v.status == "COMPLETE" and v.usage["ephemeral_1h_input_tokens"] == 100
    assert charge(sse(START_1H, *TEXT, d, d, STOP)).charged_usd == pytest.approx(GOOD_COST)


def test_a_repeated_delta_that_moves_tokens_between_tiers_is_invalid():
    body = sse(START_1H, *TEXT, delta(out=6, cache_creation=split(0, 100)), delta(out=12, cache_creation=split(100, 0)),
               STOP)
    v = assess_usage(200, SSE, body, MODEL)
    assert v.status == "INVALID", (v.status, v.usage)
    assert charge(body).charged_usd == pytest.approx(WORST, abs=1e-12)


# ====================================================================================== no-charge positive controls
@pytest.mark.parametrize("why, ctype, body, cost", [
    ("consistent split in message_start (stream)", SSE, GOOD, GOOD_COST),
    ("consistent split (JSON)", JSON, usage_json(3000, split(1000, 2000)), (20 + 1000 * 1.25 + 2000 * 2.0 + 60) / 1e6),
    ("split grows consistently across frames", SSE,
     sse(START_1H, *TEXT, delta(cache_creation_input_tokens=300, cache_creation=split(100, 200)), STOP),
     (20 + 100 * 1.25 + 200 * 2.0 + 60) / 1e6),
    ("ABSENT: no split anywhere (the request's own 5-minute factor)", SSE,
     sse(start_cc(100), *TEXT, delta(), STOP), (20 + 100 * 1.25 + 60) / 1e6),
    ("ABSENT in a later frame: the split carries forward", SSE,
     sse(START_1H, *TEXT, delta(cache_creation_input_tokens=100), STOP), GOOD_COST),
    ("zero split, zero total", JSON, usage_json(0, split(0, 0)), (20 + 60) / 1e6),
], ids=lambda x: x if isinstance(x, str) and len(x) < 90 else "")
def test_a_consistent_split_is_complete_with_its_exact_cost(why, ctype, body, cost):
    r = charge(body, ctype)
    assert (r.usage_status, r.basis, r.uncertain_usd) == ("COMPLETE", "MEASURED", 0.0), (why, r.usage_problem)
    assert r.charged_usd == pytest.approx(cost), why
    assert r.usage_protocol == G.PROTOCOL.version


# ============================================================================================ protocol versioning
def test_the_stricter_protocol_is_versioned_and_old_records_are_distinguishable():
    assert G.PROTOCOL.version == "anthropic-messages/2023-06-01/asmh-cp33-1"
    assert OLD_PROTOCOL in G.SUPERSEDED_PROTOCOLS and G.PROTOCOL.version not in G.SUPERSEDED_PROTOCOLS
    assert charge(GOOD).usage_protocol != OLD_PROTOCOL


# =============================================================== full path: B's RoutedGateway + reservation registry
def test_routed_gateway_and_registry_book_the_reclassified_stream_at_the_maximum(tmp_path):
    gov = ledger_file(tmp_path / "gov.json", entry("r:ttl", CAP))
    p = Provider(RECLASSIFIED)
    g = gateway("r:ttl", gov, p)
    assert g.handle("/v1/messages", {}, req())[0] == 200 and len(p.calls) == 1
    r = g.records[-1]
    assert (r.usage_status, r.basis) == ("INVALID", "MAXIMUM"), r.usage_problem
    assert r.charged_usd == pytest.approx(WORST, abs=1e-12)
    acct = RR.account("r:ttl")
    assert acct["settled_usd"] == pytest.approx(WORST) and acct["inflight"] == {}
    assert acct["uncertain_calls"] == 1 and acct["measured_usd"] == 0


def test_routed_gateway_and_registry_settle_a_consistent_split_measured(tmp_path):
    gov = ledger_file(tmp_path / "gov.json", entry("r:ttl-ok", CAP))
    p = Provider(GOOD)
    g = gateway("r:ttl-ok", gov, p)
    assert g.handle("/v1/messages", {}, req())[0] == 200
    r = g.records[-1]
    assert (r.usage_status, r.basis) == ("COMPLETE", "MEASURED") and r.charged_usd == pytest.approx(GOOD_COST)
    acct = RR.account("r:ttl-ok")
    assert acct["measured_usd"] == pytest.approx(GOOD_COST) and acct["uncertain_calls"] == 0


def test_routed_gateway_and_registry_charge_a_cut_split_stream_at_the_dearest_tier(tmp_path):
    gov = ledger_file(tmp_path / "gov.json", entry("r:ttl-cut", CAP))
    p = Provider(sse(start_cc(BIG, split(BIG, 0)), *TEXT))
    g = gateway("r:ttl-cut", gov, p)
    assert g.handle("/v1/messages", {}, req())[0] == 200
    dearest = (20 + BIG * 2.0 + 5.0) / 1e6
    r = g.records[-1]
    assert r.usage_status == "INCOMPLETE" and r.charged_usd == pytest.approx(dearest)
    acct = RR.account("r:ttl-cut")
    assert acct["settled_usd"] == pytest.approx(dearest)
    assert acct["overrun_events"][-1]["charged_usd"] == pytest.approx(dearest) and acct["blocked"]
