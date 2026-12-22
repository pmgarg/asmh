"""Checkpoint 27, finding CP26-04 (P1 pre-paid/accounting; also CP21-05, CP22-01, CP23-03): the model gateway settles
cache writes per TTL tier (5m at 1.25x, 1h at 2.0x the input rate: asmh.security.gateway.actual_usd), but the K5
usage record (asmh/schemas/k5/artifacts/usage-record.schema.json, frozen on phase 1 branches) has ONE cache-write
token field and its cost is priced from the pinned profile's ONE `cache_write_per_mtok` (asmh.api.usage
call_cost_usd; asmh.router.profiles.gateway_pricing sets it at 1.25x). The reviewer's probe, synthetic USD 1/MTok:
1,000,000 tokens written at the 1h tier -> gateway USD 2.0, call_cost_usd USD 1.25 (37.5% under). The 1% aggregate
reconciliation (usage.reconcile) caught only drift above 1%: a 1h write inside a larger run passed silently, and
every report computed from the K5 records (cost_report, the eval-suite audit's ledger section) showed the profile
figure, not the settled amount.

The fail-closed interim (no K5 schema or contract change; the schema change is the CR draft
/mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp27/CR-DRAFT-cp27-k5-usage-settlement.md):
* the AUTHORITATIVE cost of a call is the gateway's settled amount (charged_usd), the figure A's budget ledger
  settles (B's RoutedGateway); every forwarded call's settlement (amount, reservation, basis, protocol, TTL tier
  split, uncertainty, account, pinned profile digest) is persisted by the usage producer as
  record:usage_settlement, beside the K5 record it cannot be carried in;
* reconcile_run checks every call EXACTLY (1e-9 USD): settlement against its own ledger reservation (maximum and
  actual), against the K5 record's tokens and cost, and fails on anything the K5 record cannot represent (a 1h tier,
  a maximum-basis or uncertain charge, an overrun, an aggregate settlement not recorded, a malformed or rewritten
  settlement, a superseded protocol, an open or recovered reservation);
* reports (cost_report with settlements, run_cost_report, the eval-suite audit) use the settled amount and say when
  the K5 figure differs;
* ControlPlane.model_gateway_for refuses to compose a PAID run's gateway while any settlement on the plane is
  unreconcilable (paid-run authorization blocked: `[ACCOUNTING]`).

Trust anchor of the new check: (1) the gateway's own UsageRecord of each call (written in-process by B's
ModelGateway.handle, never by the runtime or the agent), persisted write-once by the usage producer (actor
asmh-usage-recorder) in A's hash-chained store; (2) A's budget ledger reservation record (record:budget_reservation,
written by the ledger with the gateway's charge: an INDEPENDENT writer of the same figure); (3) the pinned profile
(ModelProfiles, digest-pinned). Who can write them: the composed plane's services through the store's engine (the
agent in its sandbox cannot). Probes below: ABSENT, EMPTY, OLDER COPY (rollback), ALTERED TOGETHER WITH ITS OWN
METADATA, ALTERNATE PATH/ROOT. Residual (class level, named, not corrected): a writer holding the whole store can
rewrite BOTH the settlement and the ledger record consistently (CP22-03 whole-store rollback / external anchor).

CR-0028 (approved 2026-12-21 11:07:41 UTC, option A): the K5 usage record (draft.4 overlay) now CARRIES the settlement
and its cost_usd IS the settled amount, so the interim's side record (record:usage_settlement) is no longer written and
this file's checks apply to the one artifact (stronger: each record is bound to its OWN ledger reservation by id, not
matched by amount). A 1h-tier write is now represented exactly and reconciles; a maximum-basis (uncertain) charge, an
overrun, an unrecorded aggregate settlement, a superseded protocol, a record without a settlement and a call the
producer could not record still fail and block paid runs. See tests/dev/test_cp27_cr0028_usage_settlement.py.

Synthetic prices only (USD 1 / 5 per MTok); offline scripted upstreams; no provider call, no key, no spend."""
from __future__ import annotations

import dataclasses
import json
import math
from pathlib import Path

import pytest

from asmh.api import usage as U
from asmh.api.api import RunUsageRecorder, cost_report, reconcile_run, usage_records_of
from asmh.core.api import PolicyDenied, ReadView, thaw
from asmh.router.api import ModelProfiles, gateway_pricing, validate_profile
from asmh.sched.api import BudgetControl
from asmh.security.api import RESERVATION_TRIAL, ModelRoute, RoutedGateway, RunRequirements
from asmh.security.gateway import GatewayConfig, Price, actual_usd
from tests.dev.provider_shapes import message_json
from tests.dev.test_model_routes import LEDGER, RUN as LEDGER_RUN
from tests.dev.test_task_run_machines import PRJ, World, store  # noqa: F401 (fixture)

pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")

ROOT = Path(__file__).resolve().parents[2]
MODEL = "claude-haiku-5-5"
PRICE = Price(1.0, 5.0)                                   # synthetic USD per MTok, never a real price list
ROUTE = ModelRoute("public", GatewayConfig("api.anthropic.com", {MODEL: PRICE}, 10.0, lambda: "not-a-key"),
                   frozenset({"SOURCE_CODE"}), "US", True, 30)
PROFILE_REF = "art_01JF0000000000000000000027"
BIG = {"tokens": 10 ** 9, "cost_usd": 50.0, "wall_seconds": 36000}


def plane_profiles():
    """The plane's model-profile store (C05.2): CR-0028 rule 2 readers resolve each record's pinned profile in it."""
    return ModelProfiles({PROFILE_REF: profile_doc()})


def profile_doc(pricing=None):
    d = json.loads((ROOT / "asmh/schemas/examples/artifacts/model-profile/valid-min.json").read_text())
    d.update(provider="anthropic", model_id=MODEL, model_version="synthetic-1",
             pricing=dict(pricing or gateway_pricing(PRICE)))
    validate_profile(d)
    return d


class Up:
    """A scripted model (declares itself unpaid): answers each call with the next provider-shaped usage."""
    paid = False

    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, path, headers, body):
        self.calls.append(body)
        a = self.answers.pop(0)
        if isinstance(a, tuple):
            return a
        return 200, "application/json", message_json(body, a)


def body(ttl=None, text="hello", max_tokens=64000):
    blk = {"type": "text", "text": text}
    if ttl is not None:
        blk["cache_control"] = {"type": "ephemeral", "ttl": ttl}
    return json.dumps({"model": MODEL, "max_tokens": max_tokens,
                       "messages": [{"role": "user", "content": [blk]}]}).encode()


def usage(inp=20, out=12, w5=0, w1=0, split=True):
    u = {"input_tokens": inp, "output_tokens": out, "cache_creation_input_tokens": w5 + w1,
         "cache_read_input_tokens": 0}
    if split:
        u["cache_creation"] = {"ephemeral_5m_input_tokens": w5, "ephemeral_1h_input_tokens": w1}
    return u


def world(store):  # noqa: F811
    w = World(store)
    ctl = BudgetControl(w.eng)
    w.eng.guards.update(ctl.guards())
    w.put("project", PRJ, "IMPLEMENTATION", {"budget": dict(BIG)})
    t = w.task("RUNNING", "RUNNING", lease_token=1, lease_id="x#1", lease_expires=2000.0, budget=dict(BIG),
               role="builder")
    return w, ctl, w.get("task", t).data["current_run_id"]


def forward(w, ctl, run, calls, *, recorder=None, feed=None):
    """Each (request, answer) through B's RoutedGateway reserving and settling on A's ledger, the gateway's records of
    the call handed to the K5 usage producer as the Pi adapter does (`feed` may replace/drop what it is handed)."""
    up = Up([a for _, a in calls])
    g = RoutedGateway(LEDGER_RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (ROUTE,), LEDGER, {"public": up},
                      run_budget=ctl, run_id=run)
    rec = recorder or RunUsageRecorder(w.eng, ModelProfiles({PROFILE_REF: profile_doc()}))
    for i, (b, _) in enumerate(calls):
        n = len(g.gateway.records)
        g.handle("/v1/messages", {}, b)
        new = list(g.gateway.records[n:])
        if feed is not None:
            new = feed(i, new)
        if new:
            rec(run, new)
    return g, rec


def view_of(w):
    return w.store.read()


def reconcile(w, run):
    with w.store.read() as u:
        return reconcile_run(ReadView(u), run, profiles=plane_profiles())


def records_of(w, run):
    with w.store.read() as u:
        return usage_records_of(ReadView(u), run)


def reservations_of(w, run):
    with w.store.read() as u:
        return {p.entity_id: thaw(p.data) for p in u.projections.list("record:budget_reservation")
                if p.data.get("run_id") == run and p.data.get("purpose") == "model"}


def ledger_spend(w, run):
    with w.store.read() as u:
        return U.ledger_model_spend(ReadView(u), run)


# ------------------------------------------------------------------------------------------- the reviewer's probe
def test_reviewer_probe_unit_figures():
    """REPORT_COST 1.25 vs GATEWAY 2.0 (exact extracted functions, synthetic USD 1/MTok): the K5 price cannot carry
    the 1h tier, so the interim may never take call_cost_usd as the call's cost."""
    tokens = {"input_uncached": 0, "input_cache_read": 0, "input_cache_write": 1_000_000, "output": 0, "reasoning": 0}
    gw = actual_usd({"cache_creation_input_tokens": 1_000_000, "ephemeral_1h_input_tokens": 1_000_000}, PRICE)
    k5 = U.call_cost_usd({"pricing": gateway_pricing(PRICE)}, tokens)
    assert (k5, gw) == (1.25, 2.0)                    # the K5 figure is what the record can say, never authoritative


def test_reviewer_probe_end_to_end_report_uses_the_settled_amount(store):  # noqa: F811
    """1,000,000 tokens written at the 1h tier through the composed path. The eval-suite audit's ledger section (an
    existing report) showed USD 1.25 (the K5 figure); it must show the settled USD 2.0. CR-0028: the K5 record now
    carries the tier and the settled amount, so the section reconciles exactly (the profile figure is kept apart as
    the estimate)."""
    from asmh.evals.suite_audit import ledger_section
    w, ctl, run = world(store)
    big = body(ttl="1h", text="x" * 1_000_000, max_tokens=10)
    forward(w, ctl, run, [(big, usage(inp=0, out=1, w1=1_000_000))])
    settled = ledger_spend(w, run)
    assert settled == pytest.approx(2.0 + 5e-6, abs=1e-12)          # the gateway's settlement, on A's ledger
    with w.store.read() as u:
        sec = ledger_section(ReadView(u), PRJ, [run], profiles=plane_profiles())
    assert sec["usage_usd"] == pytest.approx(settled, abs=1e-9), sec    # REPORT 1.25 -> settled 2.0
    assert sec["runs"][run]["estimated_usage_usd"] == pytest.approx(1.25 + 5e-6, abs=1e-9), sec
    rec, = records_of(w, run)
    assert rec["tokens"]["input_cache_write_1h"] == 1_000_000 and rec["cost_usd"] == pytest.approx(settled, abs=1e-12)
    assert sec["ok"] is True, sec["problems"]


# ------------------------------------------------------------------------------------------ no silent drift (< 1%)
def test_a_1h_write_inside_a_larger_run_is_not_silent_drift(store):  # noqa: F811
    """A 1h write of 1,000 tokens (gateway USD 0.00208, K5 USD 0.00133) beside a USD 0.30001 call: the aggregate
    difference is 0.25% (< 1%), so reconcile_run answered ok on the old code. Each call is now exact: CR-0028 records
    the settled 0.00208 itself (each record equals its own ledger reservation), and a record that says the profile
    figure instead - consistent with itself, a drift of 0.25% of the run - is refused by the exact per-call check."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage(inp=10, out=60_000)), (body(ttl="1h"), usage(w1=1000))])
    rc = reconcile(w, run)
    assert rc.ok, rc.problems
    res = reservations_of(w, run)
    for r in records_of(w, run):                                     # exact, call by call, by reservation id
        assert r["cost_usd"] == res[r["settlement"]["ledger_reservation_ref"]]["actual"]["cost_usd"]
    w2, ctl2, run2 = world(store)
    held = []
    rec = RunUsageRecorder(w2.eng, ModelProfiles({PROFILE_REF: profile_doc()}))
    forward(w2, ctl2, run2, [(body(), usage(inp=10, out=60_000)), (body(ttl="1h"), usage(w1=1000))], recorder=rec,
            feed=lambda i, r: r if i == 0 else held.extend(r) or [])
    k5 = rec._record(held[0], call_id=f"{run2}/2", run_id=run2, project_id=PRJ, role="builder",
                     task_id=reservations_of(w2, run2)[held[0].ledger_reservation]["task_id"])
    drift = {**k5, "cost_usd": k5["estimated_cost_usd"],
             "settlement": {**k5["settlement"], "charged_usd": k5["estimated_cost_usd"]}}
    w2.eng.put_record(U.USAGE_RECORD, "art_01JF00000000000000000000D1", drift, project_id=PRJ, actor=U.USAGE_ACTOR,
                      idempotency_key="probe-drift")
    rc = reconcile(w2, run2)
    assert rc.ok is False, rc                                         # old code: ok True (drift within 1%)
    assert rc.by_account["PROJECT"]["relative_diff"] < 0.01           # ... the aggregate alone still hides it
    assert any("is not the ledger's actual" in p for p in rc.problems), rc.problems


def test_a_clean_run_reconciles_exactly_and_reports_the_settled_amount(store):  # noqa: F811
    """POSITIVE: plain and 5m-tier calls (what the K5 record can carry) reconcile exactly; the report totals equal the
    ledger's settled spend; the reservation of each call is matched with its settlement."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage()), (body(ttl="5m"), usage(w5=400)), (body(), usage(out=900))])
    rc = reconcile(w, run)
    assert rc.ok, rc.problems
    with w.store.read() as u:
        v = ReadView(u)
        rep = U.run_cost_report(v, [run], profiles=plane_profiles())
        recs, sets = usage_records_of(v, run), U.settlements_of(v, run)
        assert U.settlement_problems(v, run, profiles=plane_profiles()) == []
        assert U.paid_accounting_problems(v, profiles=plane_profiles()) == []
    assert len(recs) == len(sets) == 3 and rep["ok"] and rep["problems"] == []
    assert rep["total_cost_usd"] == pytest.approx(ledger_spend(w, run), abs=1e-12)
    assert rep["total_cost_usd"] == pytest.approx(sum(s["charged_usd"] for s in sets), abs=1e-12)
    assert all(s["basis"] == "MEASURED" for s in sets) and all(U.record_problems(r, profiles=plane_profiles()) == []
                                                           for r in recs)
    res = reservations_of(w, run)
    assert {s["ledger_reservation_ref"] for s in sets} == set(res)    # one record per reservation, by id


def test_a_report_from_records_without_a_settlement_is_not_authoritative(store):  # noqa: F811
    """CR-0028: a cost report over records that carry their settlement reports the settled amount (the 1h write is
    represented; the profile figure is the estimate, USD 0.00075 lower); a record without a settlement (draft.3) is
    never authoritative: the report says so and is not ok. (Interim: test_a_report_from_k5_records_alone_is_not_
    authoritative, which needed a side record for every report.)"""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(ttl="1h"), usage(w1=1000))])
    with w.store.read() as u:
        v = ReadView(u)
        recs, sets = usage_records_of(v, run), U.settlements_of(v, run)
    settled = cost_report(recs, profiles=plane_profiles())
    assert settled["cost_basis"] == "GATEWAY_SETTLEMENT" and settled["ok"] is True, settled["problems"]
    assert settled["total_cost_usd"] == pytest.approx(sets[0]["charged_usd"], abs=1e-12)
    assert settled["total_cost_usd"] - settled["estimated_total_cost_usd"] == pytest.approx(1000 * 0.75 / 1e6,
                                                                                            abs=1e-12)
    legacy = {k: v for k, v in recs[0].items() if k not in ("settlement", "estimated_cost_usd")}
    legacy.update(schema_version="1.0.0-draft.3", cost_usd=recs[0]["estimated_cost_usd"],
                  tokens={k: recs[0]["tokens"][k] for k in U.TOKEN_KEYS})
    alone = cost_report([legacy], profiles=plane_profiles())
    assert alone["ok"] is False and any("no gateway settlement" in p for p in alone["problems"]), alone


# ------------------------------------------------------------------------- reservation vs settlement end to end
def test_an_over_reserved_maximum_settlement_fails_reconciliation(store):  # noqa: F811
    """An incomplete answer is booked at the reserved maximum (basis MAXIMUM, uncertain > 0): the K5 record has no
    field for it, no K5 record exists for the call, and the reconciliation says so (never silently matched)."""
    w, ctl, run = world(store)
    bad = (200, "application/json", b'{"type": "message"}')
    forward(w, ctl, run, [(body(), usage()), (body(), bad)])
    rc = reconcile(w, run)
    assert not rc.ok and any("MAXIMUM" in p for p in rc.problems), rc.problems
    with w.store.read() as u:
        sets = U.settlements_of(ReadView(u), run)
    assert [s["basis"] for s in sets] == ["MEASURED", "MAXIMUM"] and sets[1]["uncertain_usd"] > 0
    assert sum(s["charged_usd"] for s in sets) == pytest.approx(ledger_spend(w, run), abs=1e-12)


def test_a_settlement_above_its_reservation_fails_reconciliation(store):  # noqa: F811
    """The provider reports far more than the request could carry (an overrun: charged above the reserved maximum).
    The charge is booked (never hidden) and the reconciliation names the overrun."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(ttl="5m", max_tokens=100), usage(w5=1_000_000))])
    rc = reconcile(w, run)
    assert not rc.ok and any("above its reservation" in p for p in rc.problems), rc.problems


@pytest.mark.parametrize("field,value", [("charged_usd", float("nan")), ("charged_usd", -1.0),
                                         ("charged_usd", True), ("charged_usd", "2.0"), ("reserved_usd", None),
                                         ("ephemeral_1h_input_tokens", -5), ("basis", ""),
                                         ("usage_protocol", "anthropic-messages/2023-06-01/asmh-cp24"),
                                         ("settlement_problem", "aggregate settlement not recorded (OSError)")])
def test_a_malformed_or_unrecorded_gateway_settlement_fails_reconciliation(store, field, value):  # noqa: F811
    """What the producer is handed is checked, never trusted: a malformed figure, a superseded protocol, or an
    aggregate settlement the reservation account could not record makes the reconciliation fail."""
    w, ctl, run = world(store)

    def tamper(i, recs):
        return [dataclasses.replace(recs[0], **{field: value})]
    forward(w, ctl, run, [(body(), usage())], feed=tamper)
    rc = reconcile(w, run)
    named = {"usage_protocol": "usage protocol", "settlement_problem": "aggregate account",
             "ephemeral_1h_input_tokens": "ephemeral_1h"}.get(field, field)
    assert not rc.ok and any(named in p for p in rc.problems), (field, value, rc.problems)


def test_an_open_or_recovered_reservation_fails_reconciliation(store):  # noqa: F811
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())])
    ctl.ledger.reserve(run, {"tokens": 10, "cost_usd": 0.01, "wall_seconds": 1}, purpose="model",
                       idempotency_key="in-flight")
    rc = reconcile(w, run)
    assert not rc.ok and any("open" in p for p in rc.problems), rc.problems
    ctl.ledger.settle_orphans()
    rc = reconcile(w, run)
    assert not rc.ok and any("on recovery has no usage record" in p for p in rc.problems), rc.problems


# ------------------------------------------------------------------------------------------- trust-anchor probes
def _settlement_projection(w, run):
    """CR-0028: the call's settlement is in its K5 usage record (record:usage_record), the one artifact."""
    with w.store.read() as u:
        return [p for p in u.projections.list(f"record:{U.USAGE_RECORD}") if p.data.get("run_id") == run]


def _rewrite(w, p, data):
    w.eng.put_record(U.USAGE_RECORD, p.entity_id, data, project_id=PRJ, actor=U.USAGE_ACTOR,
                     idempotency_key="probe-rewrite", expected_version=p.version)


def test_probe_absent_settlement(store):  # noqa: F811
    """ABSENT: the producer is never handed the second call (the record is missing): its ledger settlement has no
    gateway settlement; reconciliation fails."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage()), (body(), usage())], feed=lambda i, r: r if i == 0 else [])
    rc = reconcile(w, run)
    assert not rc.ok and any("has no usage record" in p for p in rc.problems), rc.problems


def test_probe_empty_settlement(store):  # noqa: F811
    """EMPTY: the call's settlement record rewritten to an empty body bound to the run."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())])
    p = _settlement_projection(w, run)[0]
    _rewrite(w, p, {"run_id": run})
    rc = reconcile(w, run)
    assert not rc.ok and any("malformed" in x or "rewritten" in x for x in rc.problems), rc.problems


def test_probe_older_copy_rollback(store):  # noqa: F811
    """OLDER COPY: the settlement rolled back to what an earlier, laxer protocol (asmh-cp24) settled - the 1h write
    reclassified to the cheaper 5m tier - as a second version of the record."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(ttl="1h"), usage(w1=1000))])
    p = _settlement_projection(w, run)[0]
    old = thaw(p.data)
    old["settlement"] = {**old["settlement"], "usage_protocol": "anthropic-messages/2023-06-01/asmh-cp24"}
    old["tokens"] = {**old["tokens"], "input_cache_write_5m": 1000, "input_cache_write_1h": 0}
    _rewrite(w, p, old)
    rc = reconcile(w, run)
    assert not rc.ok and any("rewritten" in x for x in rc.problems) and any("superseded" in x or "protocol" in x
                                                                           for x in rc.problems), rc.problems


def test_probe_altered_together_with_its_own_metadata(store):  # noqa: F811
    """ALTERED TOGETHER WITH ITS OWN METADATA: a settlement written (version 1, by the producer's identity) whose
    amount, tier split, K5 cost and representability flag all agree with each other at the K5 figure USD 1.25-per-MTok
    rate. The ledger's own record of the gateway's charge (an independent writer) still says 2.0x: refused."""
    w, ctl, run = world(store)
    held = []
    rec = RunUsageRecorder(w.eng, ModelProfiles({PROFILE_REF: profile_doc()}))
    forward(w, ctl, run, [(body(ttl="1h"), usage(w1=1000))], recorder=rec,
            feed=lambda i, r: held.extend(r) or [])                                     # producer handed nothing
    k5 = rec._record(held[0], call_id=f"{run}/1", run_id=run, project_id=PRJ, role="builder",
                     task_id=reservations_of(w, run)[held[0].ledger_reservation]["task_id"])
    k5_cost = (20 + 1000 * 1.25 + 12 * 5.0) / 1e6
    forged = {**k5, "cost_usd": k5_cost, "estimated_cost_usd": k5_cost,
              "tokens": {**k5["tokens"], "input_cache_write_5m": 1000, "input_cache_write_1h": 0},
              "settlement": {**k5["settlement"], "charged_usd": k5_cost}}
    assert U.record_problems(forged, profiles=plane_profiles()) == []  # consistent with its own metadata
    w.eng.put_record(U.USAGE_RECORD, "art_01JF00000000000000000000F1", forged, project_id=PRJ,
                     actor=U.USAGE_ACTOR, idempotency_key="probe-forge")
    rc = reconcile(w, run)
    assert not rc.ok and any("ledger" in x for x in rc.problems), rc.problems


def test_probe_altered_price_input_with_its_own_digest(store):  # noqa: F811
    """ALTERED price input: a profile pinned (with its own digest) at cache_write_per_mtok 2.0. CR-0028: the profile
    prices only the informative estimate; the record's cost is still the gateway's settlement and its tier split
    says WHICH tier, and the record pins the altered profile's digest (so the price input is visible). A record that
    claims the profile figure as its cost while its estimate differs is refused."""
    w, ctl, run = world(store)
    dear_doc = profile_doc({**gateway_pricing(PRICE), "cache_write_per_mtok": 2.0})
    dear = ModelProfiles({PROFILE_REF: dear_doc})
    forward(w, ctl, run, [(body(ttl="5m"), usage(w5=1000))], recorder=RunUsageRecorder(w.eng, dear))
    rec, = records_of(w, run)
    assert rec["settlement"]["pricing"]["profile_digest"] == validate_profile(dear_doc)
    assert rec["cost_usd"] == pytest.approx(ledger_spend(w, run), abs=1e-12)          # 5m at 1.25x: settled
    assert rec["estimated_cost_usd"] > rec["cost_usd"]                                # the altered estimate
    bad = {**rec, "cost_usd": rec["estimated_cost_usd"]}
    assert any("not the settled amount" in x for x in U.record_problems(bad))


def test_probe_alternate_root_settlement_of_another_run(store):  # noqa: F811
    """ALTERNATE PATH/ROOT: the call's settlement recorded under another run (another root): it does not count for
    this run (its ledger reservation is unmatched) and the plane-wide check names the misbound record."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())])
    p = _settlement_projection(w, run)[0]
    moved = dict(thaw(p.data), run_id="run_01JF0000000000000000000ZZZ")
    w.eng.put_record(U.USAGE_RECORD, "art_01JF00000000000000000000F2", moved, project_id=PRJ,
                     actor=U.USAGE_ACTOR, idempotency_key="probe-moved")
    _rewrite(w, p, {**thaw(p.data), "run_id": "run_01JF0000000000000000000ZZZ"})
    rc = reconcile(w, run)
    assert not rc.ok and any("has no usage record" in x for x in rc.problems), rc.problems
    with w.store.read() as u:
        probs = U.paid_accounting_problems(ReadView(u), profiles=plane_profiles())
    assert any("call id" in x for x in probs), probs


# ---------------------------------------------------------------------------------- paid-run authorization blocked
def _plane_world():
    from asmh.core.api import InMemoryStateStore
    from tests.dev.test_integration_flow import Platform
    p = Platform(InMemoryStateStore())
    p.cp.model_profiles = plane_profiles()          # the store A's runtime path composes (PiTrial.bind(profiles=))
    w = World.__new__(World)
    w.store, w.eng = p.store, p.eng
    w.put("project", PRJ, "IMPLEMENTATION", {"budget": dict(BIG)})
    t = w.task("RUNNING", "RUNNING", lease_token=1, lease_id="x#1", lease_expires=2000.0, budget=dict(BIG),
               role="builder")
    return p, w, w.get("task", t).data["current_run_id"]


def _paid_build(p, tmp_path):
    from tests.dev.test_cp21_cold_review_2_trial import ledger, paid_route, t
    d = ledger(t("r:cp27", 0.5))
    path = tmp_path / "gov-ledger.json"
    path.write_text(json.dumps(d))
    return p.cp.model_gateway_for(ledger_run="r:cp27", ledger=d, routes=(paid_route(0.5),), transports={},
                                  requirements_of=lambda r: RunRequirements(frozenset({"SOURCE_CODE"})),
                                  ledger_path=path, reservation_purpose=RESERVATION_TRIAL)


def test_a_paid_run_is_not_authorized_after_an_unrepresentable_settlement(tmp_path):
    """CR-0028: a 1h write is now represented exactly and no longer blocks the next paid run. What a record still
    cannot represent - a gateway charge that is not a finite number - leaves a usage gap: the plane composes no PAID
    gateway for any further run (`[ACCOUNTING]`), before any credential, ledger or network."""
    p, w, run = _plane_world()
    forward(w, p.cp.budget, run, [(body(ttl="1h"), usage(w1=1000))])
    w.put("execution_run", run, "COMPLETED", {})
    build = _paid_build(p, tmp_path)
    assert build({"run_id": "run_01JF0000000000000000000NXT"}).paid()
    q, w2, run2 = _plane_world()
    forward(w2, q.cp.budget, run2, [(body(ttl="1h"), usage(w1=1000))],
            feed=lambda i, r: [dataclasses.replace(r[0], charged_usd=float("inf"))])
    w2.put("execution_run", run2, "COMPLETED", {})
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\]"):        # old code: composed a paid gateway
        _paid_build(q, tmp_path)({"run_id": "run_01JF0000000000000000000NXT"})


def test_a_paid_run_is_authorized_after_a_clean_run_and_refused_when_its_settlement_is_absent(tmp_path):
    """POSITIVE: after a run whose settlements all reconcile, the paid gateway is composed. ABSENT at the
    authorization boundary: an ended run whose ledger spend has no gateway settlement blocks it."""
    p, w, run = _plane_world()
    forward(w, p.cp.budget, run, [(body(), usage()), (body(ttl="5m"), usage(w5=100))])
    w.put("execution_run", run, "COMPLETED", {})
    build = _paid_build(p, tmp_path)
    assert build({"run_id": "run_01JF0000000000000000000NXT"}).paid()
    q, w2, run2 = _plane_world()
    forward(w2, q.cp.budget, run2, [(body(), usage())], feed=lambda i, r: [])
    w2.put("execution_run", run2, "COMPLETED", {})
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\].*has no usage record"):
        _paid_build(q, tmp_path)({"run_id": "run_01JF0000000000000000000NXT"})


def test_settlement_figures_are_never_nan_in_the_store(store):  # noqa: F811
    """A non-finite figure handed by the producer's caller never becomes a usage record (JSON never carries NaN): the
    producer writes a usage gap naming the figure, so a later reader sees malformed, never a number."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())],
            feed=lambda i, r: [dataclasses.replace(r[0], charged_usd=float("nan"))])
    assert _settlement_projection(w, run) == []
    with w.store.read() as u:
        gaps = [p.data for p in u.projections.list(f"record:{U.GAP_RECORD}") if p.data.get("run_id") == run]
    assert len(gaps) == 1 and "charged_usd" in gaps[0]["reason"]
    assert not any(isinstance(v, float) and math.isnan(v) for v in gaps[0].values())
