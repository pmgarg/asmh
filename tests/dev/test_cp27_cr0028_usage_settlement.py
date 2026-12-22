"""CR-0028 (owner decision 2026-12-21 11:07:41 UTC, decision card CP26-04, option A "Settled cost in usage record"):
the K5 usage record (schema_version 1.0.0-draft.4, normative overlay governance/change-requests/
CR-0028.usage-record-settlement.overlay.json, runtime copy asmh/core/overlays/, byte-identical) carries a REQUIRED
`settlement` object and the per-tier cache-write split; `cost_usd` IS the amount the model gateway settled (the amount
A's budget ledger settles); `estimated_cost_usd` (profile pricing) is informative only. Reconciliation is exact per
call: each record against its OWN ledger reservation (settlement.ledger_reservation_ref: maximum, actual and token
count to 1e-9 USD / exactly), plus the 1% aggregate. A record that cannot be reconciled, a ledger settlement with no
record, an open or recovered reservation, an uncertain (MAXIMUM-basis) or overrun charge, an aggregate settlement not
recorded, a superseded protocol, a draft.3 record (migrated as settlement.basis UNRECORDED, never qualified) or a
call the producer could not record (record:usage_gap) is reported and blocks paid-run authorization.

Checkpoint 27 interim (commit 7645e0d: record:usage_settlement beside a K5 record that could not carry it) is replaced
by the one artifact; its exact per-call rule is this CR's acceptance check (tests/dev/test_cp27_k5_settlement_
reconciliation.py keeps passing on the stronger semantics).

Trust anchor: (1) the gateway's own UsageRecord of each call (written in-process by B's ModelGateway.handle, with the
price-table digest; the ledger reservation id set by B's RoutedGateway right after A's ledger settled it), turned into
the K5 record write-once by the usage producer (actor asmh-usage-recorder) in A's hash-chained store; (2) A's budget
ledger reservation record (record:budget_reservation, an INDEPENDENT writer of the same charge and token count);
(3) the pinned profile (ModelProfiles, digest-pinned; the K5 record pins its digest). Who can write them: the composed
plane's services through the store's engine (never the agent in its sandbox). Probes: ABSENT, EMPTY, OLDER COPY,
ALTERED TOGETHER WITH ITS OWN METADATA, ALTERNATE PATH/ROOT (below). Residual (class level, named): a writer holding
the whole store can rewrite a record and its ledger reservation consistently (CP22-03); the price-table digest is
recorded for the owner-held reconciliation against the provider's usage report, not re-derived here.

Synthetic prices only (USD 1 / 5 per MTok); offline scripted upstreams; no provider call, no key, no spend."""
from __future__ import annotations

import copy
import dataclasses
import json
from pathlib import Path

import pytest

from asmh.api import usage as U
from asmh.api.api import RunUsageRecorder, cost_report, reconcile_run, usage_records_of
from asmh.core.api import PolicyDenied, ReadView, ValidationError, thaw
from asmh.router.api import ModelProfiles, validate_profile
from asmh.security.api import ModelRoute, RoutedGateway, RunRequirements
from asmh.security.gateway import GatewayConfig, Price, actual_usd
from tests.dev.test_cp27_k5_settlement_reconciliation import (MODEL, PROFILE_REF, ROUTE, Up, _paid_build,
                                                              _plane_world, body, plane_profiles, profile_doc, usage,
                                                              world)
from tests.dev.test_model_routes import LEDGER, RUN as LEDGER_RUN
from tests.dev.test_task_run_machines import PRJ, store  # noqa: F401 (fixture)

pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")

ROOT = Path(__file__).resolve().parents[2]
OVERLAY = "CR-0028.usage-record-settlement.overlay.json"
LONG = Price(1.0, 5.0, 2.0, 10.0, 100)                  # synthetic long-context tier above 100 input tokens
LONG_ROUTE = ModelRoute("public", GatewayConfig("api.anthropic.com", {MODEL: LONG}, 10.0, lambda: "not-a-key"),
                        frozenset({"SOURCE_CODE"}), "US", True, 30)
NEXT = "run_01JF0000000000000000000NXT"


def forward(w, ctl, run, calls, *, route=ROUTE, recorder=None, feed=None, profiles=None):
    """Each (request, answer) through B's RoutedGateway reserving and settling on A's ledger; the gateway's records of
    the call are handed to the usage producer as the Pi adapter hands them (`feed` may replace or drop them)."""
    up = Up([a for _, a in calls])
    g = RoutedGateway(LEDGER_RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (route,), LEDGER, {"public": up},
                      run_budget=ctl, run_id=run)
    rec = recorder or RunUsageRecorder(w.eng, profiles or ModelProfiles({PROFILE_REF: profile_doc()}))
    for i, (b, _) in enumerate(calls):
        n = len(g.gateway.records)
        g.handle("/v1/messages", {}, b)
        new = list(g.gateway.records[n:])
        if feed is not None:
            new = feed(i, new)
        if new:
            rec(run, new)
    return g, rec


def records(w, run):
    with w.store.read() as u:
        return usage_records_of(ReadView(u), run)


def reservations(w, run):
    with w.store.read() as u:
        return {p.entity_id: thaw(p.data) for p in u.projections.list("record:budget_reservation")
                if p.data.get("run_id") == run and p.data.get("purpose") == "model"}


def reconcile(w, run):
    with w.store.read() as u:
        return reconcile_run(ReadView(u), run, profiles=plane_profiles())


def paid_problems(w):
    with w.store.read() as u:
        return U.paid_accounting_problems(ReadView(u), profiles=plane_profiles())


def ledger_spend(w, run):
    with w.store.read() as u:
        return U.ledger_model_spend(ReadView(u), run)


# ---------------------------------------------------------------------------------- the record IS the settlement
def test_reviewer_probe_the_k5_record_of_a_1h_write_costs_the_settled_amount(store):  # noqa: F811
    """Reviewer probe (synthetic USD 1/MTok): 1,000,000 tokens written at the 1h tier. The gateway settles USD 2.0 for
    the write; the K5 record's cost_usd is that settled amount (before: the profile figure 1.25), it says which tier
    (input_cache_write_1h) and the profile figure is kept as informative estimated_cost_usd."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(ttl="1h", text="x" * 1_000_000, max_tokens=10), usage(inp=0, out=1, w1=1_000_000))])
    recs, settled = records(w, run), ledger_spend(w, run)
    assert len(recs) == 1 and settled == pytest.approx(2.0 + 5e-6, abs=1e-12)
    r = recs[0]
    # AT-FR-EV-11: NEGATIVE the K5 cost of a 1h-tier write is never the profile figure (before: 1.25 vs 2.0)
    assert r["cost_usd"] == pytest.approx(settled, abs=1e-12), (r["cost_usd"], settled)
    assert r["schema_version"] == "1.0.0-draft.4" and r["settlement"]["basis"] == "MEASURED"
    assert r["settlement"]["charged_usd"] == r["cost_usd"] and r["estimated_cost_usd"] == pytest.approx(1.25 + 5e-6)
    assert (r["tokens"]["input_cache_write_1h"], r["tokens"]["input_cache_write_5m"],
            r["tokens"]["input_cache_write_unsplit"]) == (1_000_000, 0, 0)
    rc = reconcile(w, run)
    # AT-FR-EV-11: POSITIVE a measured 1h-tier call reconciles exactly with its own ledger reservation
    assert rc.ok, rc.problems


def test_a_long_context_call_costs_the_long_tier(store):  # noqa: F811
    """A prompt above the price's long-context threshold is settled at the long rates; the K5 cost is that amount
    (before: the profile's base rates, 50% under) and the record pins the price-table digest that settled it."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(text="y" * 300), usage(inp=300, out=10))], route=LONG_ROUTE)
    recs = records(w, run)
    want = actual_usd({"input_tokens": 300, "output_tokens": 10}, LONG)
    assert want == pytest.approx((300 * 2.0 + 10 * 10.0) / 1e6)
    assert len(recs) == 1 and recs[0]["cost_usd"] == pytest.approx(want, abs=1e-15), recs  # before: base rates
    assert recs[0]["estimated_cost_usd"] == pytest.approx((300 * 1.0 + 10 * 5.0) / 1e6)
    assert recs[0]["settlement"]["pricing"]["price_table_digest"].startswith("sha256:")
    assert reconcile(w, run).ok


def test_every_reserved_call_has_one_k5_record_even_at_the_maximum(store):  # noqa: F811
    """An incomplete answer is booked at its reserved maximum (basis MAXIMUM, uncertain > 0). It now has its K5 record
    (before: none - the call's cost existed only outside K5) carrying the uncertainty, and the uncertain charge is
    reported: the run does not reconcile clean and no paid run is authorized while it stands."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage()), (body(), (200, "application/json", b'{"type": "message"}'))])
    recs = records(w, run)
    # AT-FR-EV-11: NEGATIVE one record per reserved call: a maximum-basis call is never left out of the K5 records
    assert len(recs) == 2, [r["call_id"] for r in recs]
    s = recs[1]["settlement"]
    assert s["basis"] == "MAXIMUM" and s["usage_status"] != "COMPLETE" and s["uncertain_usd"] > 0
    assert recs[1]["cost_usd"] == s["charged_usd"] == pytest.approx(s["reserved_usd"])
    assert sum(r["cost_usd"] for r in recs) == pytest.approx(ledger_spend(w, run), abs=1e-12)
    rc = reconcile(w, run)
    assert not rc.ok and any("MAXIMUM" in p and "uncertain" in p for p in rc.problems), rc.problems
    assert any("uncertain" in p for p in paid_problems(w))


def _legacy_record(run, task, cost):
    """A record as the draft.3 producer stored it (no settlement, one cache-write field, profile figure)."""
    return {"artifact_type": "UsageRecord", "schema_version": "1.0.0-draft.3", "project_id": PRJ, "version": 1,
            "created_at": "2026-12-20T09:00:00.000Z", "produced_by": {"principal": dict(U.USAGE_ACTOR),
                                                                       "run_id": run, "task_id": task},
            "call_id": f"{run}/1", "run_id": run, "task_id": task, "component": "C11", "role": "builder",
            "purpose": "MAIN_TURN", "model": {"provider": "anthropic", "model_id": MODEL,
                                              "model_version": "synthetic-1"},
            "tokens": {"input_uncached": 20, "input_cache_read": 0, "input_cache_write": 0, "output": 12,
                       "reasoning": 0},
            "input_breakdown": {"system_prompt": 0, "tool_schemas": 0, "task_and_spec": 0, "repeated_context": 0,
                                "new_tool_output": 0, "other": 20},
            "cost_usd": cost, "account": "PROJECT", "ts": "2026-12-20T09:00:00.000Z", "profile_ref": PROFILE_REF}


def _legacy_settlement(run, cost, reserved):
    """The interim's record:usage_settlement of the same call (as commit 7645e0d wrote it)."""
    return {"call_id": f"{run}/1", "run_id": run, "project_id": PRJ, "account": "PROJECT", "model": MODEL,
            "status": 200, "usage_protocol": U._protocol_version(), "usage_status": "COMPLETE", "basis": "MEASURED",
            "reserved_usd": reserved, "charged_usd": cost, "uncertain_usd": 0.0, "over_reservation": False,
            "settlement_problem": "", "representable": True, "problems": [], "k5_record": None, "k5_cost_usd": cost,
            "profile_ref": PROFILE_REF, "profile_digest": None, "pricing": None,
            "tokens": {"input_tokens": 20, "output_tokens": 12, "cache_creation_input_tokens": 0,
                       "cache_read_input_tokens": 0, "ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}}


def test_a_legacy_record_without_a_settlement_is_unrecorded_and_never_reconciles(store):  # noqa: F811
    """Migration: a development record written before CR-0028 (draft.3, with the interim's separate settlement record
    beside it) is read as settlement.basis UNRECORDED: never qualified, never reconciled clean, blocks paid runs.
    Before: the pair reconciled `ok` (the old reader took the draft.3 cost with its side record)."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())], feed=lambda i, r: [])          # the ledger settled, nothing recorded
    (rid, res), = reservations(w, run).items()
    cost, task = res["actual"]["cost_usd"], res["task_id"]
    w.eng.put_record(U.USAGE_RECORD, "art_01JF00000000000000000000A1", _legacy_record(run, task, cost),
                     project_id=PRJ, actor=U.USAGE_ACTOR, idempotency_key="legacy-usage")
    w.eng.put_record("usage_settlement", "art_01JF00000000000000000000A2",
                     _legacy_settlement(run, cost, res["maximum"]["cost_usd"]), project_id=PRJ, actor=U.USAGE_ACTOR,
                     idempotency_key="legacy-settlement")
    rc = reconcile(w, run)
    # AT-FR-EV-11: NEGATIVE a record without a gateway settlement is never authoritative (migrated UNRECORDED)
    assert not rc.ok, "a draft.3 record reconciled clean"
    assert any("UNRECORDED" in p for p in rc.problems), rc.problems
    recs = records(w, run)
    assert len(recs) == 1 and recs[0]["settlement"]["basis"] == "UNRECORDED"
    assert recs[0]["settlement"]["ledger_reservation_ref"] == rid and recs[0]["schema_version"] == "1.0.0-draft.4"
    assert U.k5_usage_schemas().is_valid(U.SCHEMA, recs[0])
    rep = cost_report(recs, profiles=plane_profiles())
    assert rep["ok"] is False and any("UNRECORDED" in p for p in rep["problems"])
    assert any("UNRECORDED" in p for p in paid_problems(w))


# ------------------------------------------------------------------------------------- paid-run authorization
def test_a_paid_run_is_authorized_after_a_measured_1h_run_and_refused_after_an_uncertain_charge(tmp_path):
    """Composed (ControlPlane.model_gateway_for): a run whose 1h-tier write is now carried exactly by its K5 record
    no longer blocks the next paid run (before: refused [ACCOUNTING] - the interim could not represent the tier); a run
    with a maximum-basis (uncertain) charge still blocks it."""
    p, w, run = _plane_world()
    forward(w, p.cp.budget, run, [(body(ttl="1h"), usage(w1=1000)), (body(ttl="5m"), usage(w5=100))])
    w.put("execution_run", run, "COMPLETED", {})
    # AT-FR-CP-07: POSITIVE every call reconciles exactly: the plane composes the next paid gateway
    assert _paid_build(p, tmp_path)({"run_id": NEXT}).paid()
    q, w2, run2 = _plane_world()
    forward(w2, q.cp.budget, run2, [(body(), (200, "application/json", b'{"type": "message"}'))])
    w2.put("execution_run", run2, "COMPLETED", {})
    # AT-FR-CP-07: NEGATIVE an uncertain (maximum-basis) charge blocks paid-run authorization
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\].*uncertain"):
        _paid_build(q, tmp_path)({"run_id": NEXT})


def test_a_paid_run_is_refused_while_a_call_could_not_be_recorded_even_in_flight(tmp_path):
    """A gateway figure the producer cannot carry (a non-finite charge) leaves a durable record:usage_gap naming why;
    the plane refuses paid gateways at once (the run is still RUNNING), not only after the run ended."""
    p, w, run = _plane_world()
    forward(w, p.cp.budget, run, [(body(), usage())],
            feed=lambda i, r: [dataclasses.replace(r[0], charged_usd=float("nan"))])
    assert records(w, run) == []
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\].*charged_usd"):
        _paid_build(p, tmp_path)({"run_id": NEXT})


# ------------------------------------------------------------------------------------------ the overlay schema
def _good():
    w = {"artifact_type": "UsageRecord", "schema_version": "1.0.0-draft.4", "project_id": PRJ, "version": 1,
         "created_at": "2026-12-21T09:00:00.000Z", "produced_by": {"principal": dict(U.USAGE_ACTOR)},
         "call_id": "run_01JF0000000000000000000001/1", "component": "C11", "role": "builder", "purpose": "MAIN_TURN",
         "model": {"provider": "anthropic", "model_id": MODEL, "model_version": "synthetic-1"},
         "tokens": {"input_uncached": 20, "input_cache_read": 0, "input_cache_write": 1000, "output": 12,
                    "reasoning": 0, "input_cache_write_5m": 0, "input_cache_write_1h": 1000,
                    "input_cache_write_unsplit": 0},
         "input_breakdown": {"system_prompt": 0, "tool_schemas": 0, "task_and_spec": 0, "repeated_context": 0,
                             "new_tool_output": 0, "other": 1020},
         "cost_usd": 0.00208, "estimated_cost_usd": 0.00133, "account": "PROJECT", "ts": "2026-12-21T09:00:00.000Z",
         "settlement": {"basis": "MEASURED", "usage_status": "COMPLETE", "usage_protocol": U._protocol_version(),
                        "reserved_usd": 0.4, "charged_usd": 0.00208, "uncertain_usd": 0.0, "over_reservation": False,
                        "aggregate_settlement_recorded": True,
                        "pricing": {"profile_ref": PROFILE_REF, "profile_digest": validate_profile(profile_doc()),
                                    "price_table_digest": "sha256:" + "b" * 64},
                        "ledger_reservation_ref": "art_01JF0000000000000000000RES"}}
    return w


def _without(d, path):
    d = copy.deepcopy(d)
    *head, last = path.split("/")
    cur = d
    for k in head:
        cur = cur[k]
    del cur[last]
    return d


def _with(d, path, value):
    d = copy.deepcopy(d)
    *head, last = path.split("/")
    cur = d
    for k in head:
        cur = cur[k]
    cur[last] = value
    return d


def test_overlay_schema_accepts_a_settled_record_and_the_frozen_schema_does_not():
    s = U.k5_usage_schemas()
    s.validate(U.SCHEMA, _good())                                    # AT-FR-EV-11: POSITIVE the draft.4 example
    for basis in ("MAXIMUM", "UNRECORDED"):
        assert s.is_valid(U.SCHEMA, _with(_good(), "settlement/basis", basis))
    assert not s.is_valid(U.FROZEN_SCHEMA, _good())                  # the frozen draft.3 schema has no settlement
    assert U.SCHEMA != U.FROZEN_SCHEMA and s.schema(U.FROZEN_SCHEMA) == U.k5().schema(U.FROZEN_SCHEMA)


@pytest.mark.parametrize("change", [
    ("del", "settlement"), ("del", "estimated_cost_usd"), ("del", "tokens/input_cache_write_5m"),
    ("del", "tokens/input_cache_write_1h"), ("del", "tokens/input_cache_write_unsplit"),
    ("set", "tokens/input_cache_write_1h", -1), ("set", "settlement/basis", "ESTIMATED"),
    ("set", "settlement/usage_status", "PARTIAL"), ("set", "settlement/usage_protocol", ""),
    ("set", "settlement/reserved_usd", -0.1), ("set", "settlement/charged_usd", "0.1"),
    ("set", "settlement/uncertain_usd", -1), ("set", "settlement/over_reservation", "no"),
    ("set", "settlement/aggregate_settlement_recorded", 1), ("set", "settlement/pricing/profile_ref", "p1"),
    ("del", "settlement/pricing/price_table_digest"), ("set", "settlement/pricing/extra", "x"),
    ("set", "settlement/ledger_reservation_ref", "reservation-1"), ("del", "settlement/ledger_reservation_ref"),
    ("set", "settlement/extra", 1), ("set", "estimated_cost_usd", -1), ("set", "schema_version", "1.0.0-draft.3"),
])
def test_overlay_schema_refuses_each_malformed_new_field(change):
    bad = _without(_good(), change[1]) if change[0] == "del" else _with(_good(), change[1], change[2])
    # AT-FR-EV-11: NEGATIVE each new field is required and typed
    assert not U.k5_usage_schemas().is_valid(U.SCHEMA, bad), change


def test_the_runtime_overlay_is_the_approved_overlay_and_the_cr_record_names_it():
    assert (ROOT / "governance/change-requests" / OVERLAY).read_bytes() == \
        (ROOT / "asmh/core/overlays" / OVERLAY).read_bytes()
    text = (ROOT / "governance/change-requests/CR-0028.md").read_text(encoding="utf-8")
    assert text.splitlines()[0].startswith("# CR-0028 ") and "(APPROVED)" in text.splitlines()[0]
    assert OVERLAY in text and "2026-12-21 11:07:41 UTC" in text
    assert json.loads((ROOT / "asmh/schemas/k5/artifacts/usage-record.schema.json").read_text())[
        "properties"]["schema_version"] == {"const": "1.0.0-draft.3"}               # frozen copy untouched


def test_the_overlay_applies_only_to_the_frozen_base_it_names():
    from asmh.schemas.overlays import apply_schema_patch, read_core_overlay
    ov, base = read_core_overlay(OVERLAY), U.k5().schema(U.FROZEN_SCHEMA)
    derived = apply_schema_patch(base, ov)
    assert derived["properties"]["schema_version"] == {"const": "1.0.0-draft.4"} and base == U.k5().schema(U.FROZEN_SCHEMA)
    drift = copy.deepcopy(base)
    drift["properties"]["cost_usd"]["minimum"] = -1                 # the frozen text the overlay replaces has moved
    with pytest.raises(ValidationError, match="cost_usd"):
        apply_schema_patch(drift, ov)
    with pytest.raises(ValidationError):
        apply_schema_patch(_with(base, "properties/schema_version", {"const": "1.0.0-draft.2"}), ov)
    with pytest.raises(ValidationError):                            # an add may never overwrite a frozen member
        apply_schema_patch(base, {**ov, "operations": ov["operations"] + [
            {"op": "add", "path": "/properties/account", "value": {}}]})
    with pytest.raises(ValidationError):
        apply_schema_patch(base, {**ov, "operations": [{"op": "remove", "path": "/properties/account"}]})


# --------------------------------------------------------------------------- record rules JSON Schema cannot say
def test_a_record_whose_cost_is_not_its_settlement_is_refused_and_reported():
    """cost_usd == settlement.charged_usd and the tiers sum to input_cache_write, exactly: the builder refuses, and a
    stored record that breaks either is reported (record_problems)."""
    bad_cost = _with(_good(), "cost_usd", 0.00133)                  # the profile figure in the cost field
    assert U.k5_usage_schemas().is_valid(U.SCHEMA, bad_cost)        # JSON Schema cannot compare fields ...
    # AT-FR-EV-11: NEGATIVE ... the record rule can: a cost that is not the settled amount
    assert any("settled" in p for p in U.record_problems(bad_cost, profiles=plane_profiles()))
    bad_split = _with(_good(), "tokens/input_cache_write_5m", 1)
    assert any("tier" in p for p in U.record_problems(bad_split, profiles=plane_profiles()))
    assert U.record_problems(_good(), profiles=plane_profiles()) == []
    prof = profile_doc()
    st = _good()["settlement"]
    st = {**st, "pricing": {**st["pricing"], "profile_digest": "sha256:" + "a" * 64}}   # not this profile's digest
    tokens = {"input_uncached": 20, "input_cache_read": 0, "input_cache_write": 1000, "output": 12, "reasoning": 0,
              "input_cache_write_5m": 0, "input_cache_write_1h": 1000, "input_cache_write_unsplit": 0}
    kw = dict(project_id=PRJ, call_id="run_01JF0000000000000000000001/1", component="C11", role="builder",
              purpose="MAIN_TURN", account="PROJECT", principal=U.USAGE_ACTOR, profile=prof, tokens=tokens,
              breakdown=U.input_breakdown(1020), ts="2026-12-21T09:00:00.000Z")
    with pytest.raises(ValidationError, match="profile_digest"):    # the pinned profile is the one that priced it
        U.usage_record(**kw, settlement=st)
    from asmh.router.api import validate_profile
    st = {**st, "pricing": {**st["pricing"], "profile_digest": validate_profile(prof)}}
    rec = U.usage_record(**kw, settlement=st)
    assert rec["cost_usd"] == st["charged_usd"] and rec["estimated_cost_usd"] == pytest.approx(0.00133)
    with pytest.raises(ValidationError, match="tier"):
        U.usage_record(**{**kw, "tokens": {**tokens, "input_cache_write_5m": 5}}, settlement=st)
    with pytest.raises(ValidationError):                            # no settlement: never a record
        U.usage_record(**kw, settlement=None)


def test_an_overrun_and_an_unrecorded_aggregate_settlement_are_carried_and_reported(store):  # noqa: F811
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(ttl="5m", max_tokens=100), usage(w5=1_000_000)), (body(), usage())],
            feed=lambda i, r: r if i == 0 else [dataclasses.replace(r[0], settlement_problem="registry refused")])
    recs = records(w, run)
    assert recs[0]["settlement"]["over_reservation"] is True and recs[0]["cost_usd"] > recs[0]["settlement"]["reserved_usd"]
    assert recs[1]["settlement"]["aggregate_settlement_recorded"] is False
    rc = reconcile(w, run)
    assert not rc.ok and any("above its reservation" in p for p in rc.problems), rc.problems
    assert any("aggregate account" in p for p in rc.problems), rc.problems


def test_the_record_token_count_is_the_ledger_token_count(store):  # noqa: F811
    """The ledger books the provider-reported token count; a record whose tokens do not add up to it (rewritten by
    the recorder's identity, cost unchanged) is refused."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())], feed=lambda i, r: [dataclasses.replace(r[0], output_tokens=999)])
    rc = reconcile(w, run)
    assert not rc.ok and any("tokens" in p and "ledger" in p for p in rc.problems), rc.problems


# ------------------------------------------------------------------------------------------- consumers
def test_reports_and_the_suite_audit_read_the_settled_cost(store):  # noqa: F811
    from asmh.evals.suite_audit import ledger_section
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage()), (body(ttl="1h"), usage(w1=1000)), (body(ttl="5m"), usage(w5=400))])
    settled = ledger_spend(w, run)
    with w.store.read() as u:
        v = ReadView(u)
        rep = U.run_cost_report(v, [run], profiles=plane_profiles())
        sec = ledger_section(v, PRJ, [run], profiles=plane_profiles())
        sets = U.settlements_of(v, run)
    recs = records(w, run)
    assert rep["ok"] and rep["cost_basis"] == "GATEWAY_SETTLEMENT", rep["problems"]
    assert rep["total_cost_usd"] == pytest.approx(settled, abs=1e-12)
    assert rep["estimated_total_cost_usd"] == pytest.approx(sum(r["estimated_cost_usd"] for r in recs))
    assert rep["total_cost_usd"] - rep["estimated_total_cost_usd"] == pytest.approx(1000 * 0.75 / 1e6, abs=1e-12)
    alone = cost_report(recs, profiles=plane_profiles())            # the records alone are authoritative now
    assert alone["ok"] and alone["total_cost_usd"] == rep["total_cost_usd"]
    assert sec["ok"] and sec["usage_usd"] == pytest.approx(settled, abs=1e-12), sec
    assert [s["call_id"] for s in sets] == [r["call_id"] for r in recs] and all(
        s["charged_usd"] == r["cost_usd"] for s, r in zip(sets, recs))


# ------------------------------------------------------------------------------------------- trust-anchor probes
def _projection(w, run):
    with w.store.read() as u:
        return [p for p in u.projections.list(f"record:{U.USAGE_RECORD}") if p.data.get("run_id") == run]


def _rewrite(w, p, data):
    w.eng.put_record(U.USAGE_RECORD, p.entity_id, data, project_id=PRJ, actor=U.USAGE_ACTOR,
                     idempotency_key=f"probe-rewrite-{p.version}", expected_version=p.version)


def test_probe_absent_record(store):  # noqa: F811
    """ABSENT: the producer is never handed the second call: its ledger settlement has no usage record."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage()), (body(), usage())], feed=lambda i, r: r if i == 0 else [])
    rc = reconcile(w, run)
    assert not rc.ok and any("has no usage record" in p for p in rc.problems), rc.problems


def test_probe_empty_record(store):  # noqa: F811
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())])
    _rewrite(w, _projection(w, run)[0], {"run_id": run})
    rc = reconcile(w, run)
    assert not rc.ok and any("rewritten" in x for x in rc.problems) and any("no usage record" in x
                                                                           for x in rc.problems), rc.problems


def test_probe_older_copy_rollback(store):  # noqa: F811
    """OLDER COPY: the record rolled back to a draft.3 copy at the profile figure, and to a copy settled under the
    superseded protocol with the 1h write reclassified to the cheaper tier: refused either way."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(ttl="1h"), usage(w1=1000))])
    p = _projection(w, run)[0]
    cur = thaw(p.data)
    old = {k: v for k, v in cur.items() if k not in ("settlement", "estimated_cost_usd")}
    old.update(schema_version="1.0.0-draft.3", cost_usd=cur["estimated_cost_usd"],
               tokens={k: cur["tokens"][k] for k in U.TOKEN_KEYS})
    _rewrite(w, p, old)
    rc = reconcile(w, run)
    assert not rc.ok and any("rewritten" in x for x in rc.problems), rc.problems
    p = _projection(w, run)[0]
    older = dict(cur, tokens={**cur["tokens"], "input_cache_write_5m": 1000, "input_cache_write_1h": 0},
                 settlement={**cur["settlement"], "usage_protocol": "anthropic-messages/2023-06-01/asmh-cp24"})
    _rewrite(w, p, older)
    rc = reconcile(w, run)
    assert not rc.ok and any("superseded" in x for x in rc.problems), rc.problems


def test_probe_altered_together_with_its_own_metadata(store):  # noqa: F811
    """ALTERED TOGETHER WITH ITS OWN METADATA: a version-1 record by the producer's identity whose cost, settlement,
    tier split and estimate all agree with each other at the 5m (1.25x) figure, bound to the call's real ledger
    reservation. The ledger's own record of the gateway's charge (an independent writer) says 2.0x: refused."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(ttl="1h"), usage(w1=1000))], feed=lambda i, r: [])
    (rid, res), = reservations(w, run).items()
    k5_cost = (20 + 1000 * 1.25 + 12 * 5.0) / 1e6
    forged = _good()
    forged.update(project_id=PRJ, call_id=f"{run}/1", run_id=run, task_id=res["task_id"], cost_usd=k5_cost,
                  estimated_cost_usd=k5_cost, produced_by={"principal": dict(U.USAGE_ACTOR), "run_id": run,
                                                           "task_id": res["task_id"]})
    forged["tokens"].update(input_cache_write_5m=1000, input_cache_write_1h=0)
    forged["settlement"].update(charged_usd=k5_cost, reserved_usd=res["maximum"]["cost_usd"],
                                ledger_reservation_ref=rid)
    assert U.record_problems(forged, profiles=plane_profiles()) == []  # consistent with itself
    w.eng.put_record(U.USAGE_RECORD, "art_01JF00000000000000000000F1", forged, project_id=PRJ, actor=U.USAGE_ACTOR,
                     idempotency_key="probe-forge")
    rc = reconcile(w, run)
    assert not rc.ok and any("ledger" in x and "actual" in x for x in rc.problems), rc.problems


def test_probe_alternate_root_reservation_of_another_run(store):  # noqa: F811
    """ALTERNATE PATH/ROOT: a record of this run bound to another run's ledger reservation (the same figures), and a
    record moved under another run: neither counts, both are named."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())])
    p = _projection(w, run)[0]
    other = "run_01JF0000000000000000000ZZZ"
    w.eng.put_record("budget_reservation", "art_01JF0000000000000000000RZZ",
                     {**reservations(w, run)[thaw(p.data)["settlement"]["ledger_reservation_ref"]],
                       "run_id": other}, project_id=PRJ, actor={"id": "probe", "kind": "service"},
                     idempotency_key="probe-other-reservation")
    cur = thaw(p.data)
    _rewrite(w, p, dict(cur, settlement={**cur["settlement"], "ledger_reservation_ref": "art_01JF0000000000000000000RZZ"}))
    rc = reconcile(w, run)
    assert not rc.ok and any("misbound" in x for x in rc.problems), rc.problems
    w.eng.put_record(U.USAGE_RECORD, "art_01JF00000000000000000000F2", dict(cur, run_id=other), project_id=PRJ,
                     actor=U.USAGE_ACTOR, idempotency_key="probe-moved")
    assert any("not a call of run" in x for x in paid_problems(w)), paid_problems(w)


def test_two_records_may_not_claim_one_reservation(store):  # noqa: F811
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())])
    cur = thaw(_projection(w, run)[0].data)
    w.eng.put_record(U.USAGE_RECORD, "art_01JF00000000000000000000F3", dict(cur, call_id=f"{run}/2"), project_id=PRJ,
                     actor=U.USAGE_ACTOR, idempotency_key="probe-double")
    rc = reconcile(w, run)
    assert not rc.ok and any("second usage record" in x for x in rc.problems), rc.problems
