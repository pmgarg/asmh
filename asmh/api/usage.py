"""Usage records and per-component cost report (S1.14.4; FR-EV-11; FR-CP-07; LLD C17.4 as amended by CR-0028; P02 §6
and App C.1).

Every model call the gateway reserved for yields one K5 `artifacts/usage-record` (schema_version 1.0.0-draft.4, the
CR-0028 overlay of the frozen draft.3 schema: asmh.schemas.overlays, normative copy beside governance/change-requests/
CR-0028.md): who spent (component, role, purpose, run, task), on what model, the token split (uncached input, cache
read, cache write with its TTL tiers 5m / 1h / unsplit, output, reasoning), where the input tokens sat in the prompt,
and the call's SETTLEMENT. CR-0028 (owner decision 2026-12-21 11:07:41 UTC, option A "Settled cost in usage
record"): `cost_usd` IS the amount the model gateway settled (the amount A's budget ledger settles, C02.5); the record
carries the settlement (basis, usage status, pinned provider protocol, reserved and charged amounts, uncertainty,
overrun, whether the reservation's aggregate account recorded it, pinned pricing - profile and price-table digests -
and the ledger reservation it settled); `estimated_cost_usd` (the tokens at the pinned profile pricing) is
informative only and never used for budgets or reports. Accounts PROJECT, EVALUATION and OPTIMISATION stay separate.

Reconciliation is exact per call (`settlement_problems`): each record against its OWN ledger reservation
(settlement.ledger_reservation_ref: maximum, actual and token count within EXACT_USD / exactly, the same run), and the
1% aggregate (`reconcile`) stays as a second check. A record that cannot be reconciled, a ledger settlement with no
record, an open or recovered reservation, an uncertain (MAXIMUM-basis) or overrun charge, an aggregate settlement not
recorded, a superseded protocol, a draft.3 record (migrated as settlement.basis UNRECORDED, never qualified) or a call
the producer could not record (`record:usage_gap`) is reported (`ok` False) and blocks paid-run authorization
(`paid_accounting_problems`, checked by ControlPlane.model_gateway_for) until resolved by the owner (CR-0074: a signed
USAGE_RESOLUTION for an uncertain or overrun charge; no such charge is tolerated without it). Every reader
also checks CR-0028 rule 2 (checkpoint 27 cold review 2): the record's pinned `settlement.pricing.profile_ref` resolves
in the plane's model-profile store (C05.2, the `profiles=` argument; ControlPlane.model_profiles) to the profile whose
digest is `profile_digest` and whose pricing of the tokens is `estimated_cost_usd`; a record whose profile cannot be
resolved (no store, unknown ref) is reported (fail closed).

The checkpoint 27 interim (a separate `record:usage_settlement` beside a K5 record that could not carry it) is no
longer written: its exact per-call rule is this CR's acceptance check, applied to the one artifact.
"""
from __future__ import annotations

import json
import math
import re
import threading
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.interfaces import ValidationError, canonical_json, record_digest
from asmh.router.api import validate_profile
from asmh.schemas import k5
from asmh.schemas.overlays import k5_with_overlays

FROZEN_SCHEMA = "artifacts/usage-record.schema.json"              # draft.3, frozen K5 copy
SCHEMA = "artifacts/usage-record.cr-0028.schema.json"            # draft.4, the CR-0028 overlay
SCHEMA_VERSION, LEGACY_SCHEMA_VERSION = "1.0.0-draft.4", "1.0.0-draft.3"
TOKEN_KEYS = ("input_uncached", "input_cache_read", "input_cache_write", "output", "reasoning")
TIER_KEYS = ("input_cache_write_5m", "input_cache_write_1h", "input_cache_write_unsplit")
POSITIONS = ("system_prompt", "tool_schemas", "task_and_spec", "repeated_context", "new_tool_output")
ACCOUNTS = ("PROJECT", "EVALUATION", "OPTIMISATION")
USAGE_STATUSES = ("COMPLETE", "INCOMPLETE", "INVALID", "ERROR", "UNSUPPORTED", "TRANSPORT_ERROR")
RECONCILE_TOLERANCE = 0.01
# one call is reconciled EXACTLY with its own ledger reservation, never within a relative tolerance a small tier
# difference could hide in (checkpoint 27 CP26-04)
EXACT_USD = 1e-9
UNRECORDED = "UNRECORDED"
GAP_RECORD = "usage_gap"                  # a reserved call the producer could not record, and why (write-once)
SETTLEMENT_RECORD = "usage_settlement"    # the pre-CR interim's side record (legacy; no longer written)
# CR-0074 (owner decision 15, 2026-12-26): a call no complete usage proves (a lost answer, or one that cannot be measured) stays booked at
# its maximum and stops every further paid call and run of the plane until the owner resolves it with a signed USAGE_RESOLUTION
# (asmh.sched.owner_operations). None is tolerated without it. A charge above its reservation (CR-0028: "an uncertain or overrun charge ...
# until resolved by the owner") is held, shown to him and resolved in the same way: one signature for the charge, whatever is wrong with it.
UNCERTAIN = "settled at the reserved MAXIMUM or unmeasured"
OVERRUN = "settled above its reservation"
AGGREGATE = "the reservation's aggregate account did not record this settlement"
OWNER_RESOLVES = (UNCERTAIN, OVERRUN, AGGREGATE)     # the record problems one USAGE_RESOLUTION settles; every other one it does not
RESOLUTION = "USAGE_RESOLUTION"
TERMINAL_RUN_STATES = ("REJECTED", "CANCELLED", "COMPLETED", "FAILED", "EXPIRED", "SUPERSEDED")
_ID = re.compile(r"^[a-z]{3}_[0-9A-HJKMNP-TV-Z]{26}\Z")


def k5_usage_schemas() -> Any:
    """The K5 schema set with the approved overlays (the CR-0028 usage-record schema under SCHEMA)."""
    return k5_with_overlays()


def _count(name: str, v: Any) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ValidationError(f"{name} must be a non-negative integer")
    return v


def call_cost_usd(profile: Mapping[str, Any], tokens: Mapping[str, int]) -> float:
    """The profile-priced ESTIMATE of one call (C05.2: the profile's cache_write_per_mtok is the 5-minute tier; the
    1-hour and long-context tiers are priced by the gateway's price table). Reasoning tokens are billed at the output
    price. CR-0028: informative only (`estimated_cost_usd`); the cost of a call is its settlement."""
    p = profile["pricing"]
    t = {k: _count(f"tokens.{k}", tokens.get(k)) for k in TOKEN_KEYS}
    return (t["input_uncached"] * p["input_per_mtok"] + t["input_cache_read"] * p["cached_input_per_mtok"]
            + t["input_cache_write"] * p["cache_write_per_mtok"]
            + (t["output"] + t["reasoning"]) * p["output_per_mtok"]) / 1e6


def input_breakdown(total_input: int, **positions: int) -> dict[str, int]:
    """Input tokens by prompt position (P02 App C.1). Unattributed tokens go to `other`; positions that add up to
    more than the provider-reported input are an error (an estimate may not invent tokens)."""
    unknown = set(positions) - set(POSITIONS)
    if unknown:
        raise ValidationError(f"unknown input positions {sorted(unknown)}")
    _count("total_input", total_input)
    out = {k: _count(k, positions.get(k, 0)) for k in POSITIONS}
    rest = total_input - sum(out.values())
    if rest < 0:
        raise ValidationError(f"input positions sum to {sum(out.values())} > reported input {total_input}")
    out["other"] = rest
    return out


def _tokens(tokens: Mapping[str, int]) -> dict[str, int]:
    """The draft.4 token split. Without the tier keys, every cache-write token is `input_cache_write_unsplit`."""
    keys = set(tokens)
    if keys != set(TOKEN_KEYS) and keys != set(TOKEN_KEYS) | set(TIER_KEYS):
        raise ValidationError(f"tokens must have exactly {list(TOKEN_KEYS)} (and, split by tier, {list(TIER_KEYS)})")
    out = {k: _count(f"tokens.{k}", tokens[k]) for k in tokens}
    if keys == set(TOKEN_KEYS):
        out.update(input_cache_write_5m=0, input_cache_write_1h=0, input_cache_write_unsplit=out["input_cache_write"])
    return {k: out[k] for k in (*TOKEN_KEYS, *TIER_KEYS)}


def _plain(v: Any, what: str) -> Any:
    try:
        return json.loads(json.dumps(v, allow_nan=False))
    except (TypeError, ValueError) as e:
        raise ValidationError(f"{what} is not plain JSON (a non-finite number or an object): {e}") from e


def usage_record(*, project_id: str, call_id: str, component: str, role: str, purpose: str, account: str,
                 principal: Mapping[str, Any], profile: Mapping[str, Any], tokens: Mapping[str, int],
                 breakdown: Mapping[str, int], ts: str, settlement: Mapping[str, Any],
                 run_id: str | None = None, task_id: str | None = None, version: int = 1) -> dict[str, Any]:
    """Build and validate one draft.4 usage record (CR-0028). The model comes from the pinned profile, the cost IS
    the settlement's charged amount, the profile figure is `estimated_cost_usd`. Refused (ValidationError): no
    settlement, a settlement whose pinned profile digest is not this profile's, a record that breaks the schema or a
    record rule JSON Schema cannot state (structural_problems)."""
    digest = validate_profile(profile)
    if not isinstance(settlement, Mapping):
        raise ValidationError("a usage record carries the gateway's settlement of its call (CR-0028): none given")
    toks = _tokens(tokens)
    total_in = sum(toks[k] for k in TOKEN_KEYS[:3])
    if sum(breakdown.values()) != total_in:
        raise ValidationError(f"input breakdown sums to {sum(breakdown.values())}, reported input is {total_in}")
    st = _plain(dict(settlement), "the settlement")
    pin = (st.get("pricing") or {}).get("profile_digest") if isinstance(st.get("pricing"), Mapping) else None
    if pin != digest:
        raise ValidationError(f"settlement.pricing.profile_digest {pin!r} is not the digest of the profile that "
                              f"priced the record ({digest})")
    produced = {"principal": dict(principal)}
    rec: dict[str, Any] = {
        "artifact_type": "UsageRecord", "schema_version": SCHEMA_VERSION, "project_id": project_id,
        "version": version, "created_at": ts, "produced_by": produced, "call_id": call_id,
        "component": component, "role": role, "purpose": purpose,
        "model": {k: profile[k] for k in ("provider", "model_id", "model_version")},
        "tokens": toks, "input_breakdown": dict(breakdown),
        "cost_usd": st.get("charged_usd"), "estimated_cost_usd": round(call_cost_usd(profile, toks), 9),
        "account": account, "ts": ts, "settlement": st}
    for k, v in (("run_id", run_id), ("task_id", task_id)):
        if v is not None:
            rec[k] = v
            produced[k] = v
    issues = k5_usage_schemas().issues(SCHEMA, rec)
    if issues:
        raise ValidationError(f"usage record invalid: {[i.as_dict() for i in issues[:3]]}")
    ref = (st.get("pricing") or {}).get("profile_ref")
    bad = structural_problems(rec, profiles=lambda r: profile if r == ref else None)
    if bad:
        raise ValidationError(f"usage record invalid: {'; '.join(bad)}")
    return rec


def resolve_profile(profiles: Any, ref: Any) -> Mapping[str, Any] | None:
    """The model profile ``ref`` names in the plane's model-profile store (LLD C05.2: asmh.router.api.ModelProfiles,
    or any port ref -> K5 profile; a Mapping ref -> profile is accepted too); None when there is no store, the ref is
    not text or the store does not hold it."""
    if profiles is None or not isinstance(ref, str) or not ref:
        return None
    try:
        doc = profiles.get(ref) if isinstance(profiles, Mapping) else profiles(ref) if callable(profiles) else None
    except (ValidationError, KeyError, LookupError):
        return None
    return doc if isinstance(doc, Mapping) else None


def pricing_problems(rec: Mapping[str, Any], profiles: Any) -> list[str]:
    """CR-0028 rule 2 for a reader (checkpoint 27 cold review 2): ``settlement.pricing.profile_ref`` resolves in the
    plane's model-profile store ``profiles`` (fail closed when it does not: no store, an unknown ref, a document that
    is no valid K5 profile) and that profile is the one that priced the record: its digest is
    ``pricing.profile_digest``, its (provider, model id, version) is the record's model and its pricing of the record's
    tokens is ``estimated_cost_usd`` (to 1e-9 USD). A migrated draft.3 record (basis UNRECORDED, digests read
    UNRECORDED by the CR's migration rule) is reported as UNRECORDED instead.

    Trust anchor: the store the PLANE composes (C05.2, profile ref -> digest-pinned K5 profile; written by whoever
    composes the plane, never by the record's writer); the record's own digest is never trusted for itself."""
    st = rec["settlement"]
    if st["basis"] == UNRECORDED:
        return []
    ref, pin = st["pricing"]["profile_ref"], st["pricing"]["profile_digest"]
    doc = resolve_profile(profiles, ref)
    if doc is None:
        return [f"settlement.pricing.profile_ref {str(ref)[:80]!r} does not resolve in the plane's model-profile store"
                + (" (none composed)" if profiles is None else "") + ": the profile that priced the record cannot "
                "be checked (CR-0028 rule 2, fail closed)"]
    try:
        digest = validate_profile(doc)
        est = round(call_cost_usd(doc, rec["tokens"]), 9)
    except (ValidationError, KeyError, TypeError) as e:
        return [f"model profile {ref} of the plane's store cannot price the record: {str(e)[:160]}"]
    out = []
    if pin != digest:
        out.append(f"settlement.pricing.profile_digest {str(pin)[:80]} is not the digest {digest} of the plane's "
                   f"profile {ref} (the record was priced by another profile)")
    model = {k: doc.get(k) for k in ("provider", "model_id", "model_version")}
    if {k: (rec.get("model") or {}).get(k) for k in model} != model:
        out.append(f"model {dict(rec.get('model') or {})} is not the model of the pinned profile {ref} {model}")
    if abs(float(rec["estimated_cost_usd"]) - est) > EXACT_USD:
        out.append(f"estimated_cost_usd {rec['estimated_cost_usd']} USD is not the pinned profile {ref}'s pricing of "
                   f"the record's tokens ({est} USD)")
    return out


def structural_problems(rec: Mapping[str, Any], *, profiles: Any = None) -> list[str]:
    """The CR-0028 record rules JSON Schema cannot state, on a schema-valid draft.4 record: cost_usd IS
    settlement.charged_usd; the cache-write tiers sum to input_cache_write; a MEASURED settlement is COMPLETE usage
    with no uncertainty; settlement.pricing.profile_digest is the digest of the profile that priced
    estimated_cost_usd, resolved from the plane's model-profile store ``profiles`` (pricing_problems; no store or an
    unknown ref: reported, fail closed)."""
    out: list[str] = []
    st, t = rec["settlement"], rec["tokens"]
    if abs(rec["cost_usd"] - st["charged_usd"]) > EXACT_USD:
        out.append(f"cost_usd {rec['cost_usd']} USD is not the settled amount settlement.charged_usd "
                   f"{st['charged_usd']} USD (CR-0028: the cost IS the settlement)")
    tiers = sum(t[k] for k in TIER_KEYS)
    if tiers != t["input_cache_write"]:
        out.append(f"cache-write tiers 5m {t['input_cache_write_5m']} + 1h {t['input_cache_write_1h']} + unsplit "
                   f"{t['input_cache_write_unsplit']} = {tiers} are not input_cache_write {t['input_cache_write']}")
    if st["basis"] == "MEASURED" and (st["usage_status"] != "COMPLETE" or st["uncertain_usd"] != 0):
        out.append(f"a MEASURED settlement with usage {st['usage_status']!r} and uncertain {st['uncertain_usd']} USD "
                   f"(measured means complete usage, nothing uncertain)")
    return out + pricing_problems(rec, profiles)


def _protocol_version() -> str:
    from asmh.security.api import USAGE_PROTOCOL_VERSION
    return USAGE_PROTOCOL_VERSION


def _overrun(st: Mapping[str, Any]) -> bool:
    return bool(st.get("over_reservation")) or float(st.get("charged_usd") or 0) > float(st.get("reserved_usd") or 0) + EXACT_USD


def _for_the_owner(st: Mapping[str, Any]) -> bool:
    """A gateway settlement only the owner can accept: not measured, above what was reserved, or not written to the reservation's account
    (FR-04-1). A migrated record has no settlement."""
    return st.get("basis") == "MAXIMUM" or st.get("basis") == "MEASURED" and (_overrun(st) or st.get("aggregate_settlement_recorded") is False)


def record_problems(rec: Mapping[str, Any], *, profiles: Any = None) -> list[str]:
    """Why one usage record is not a clean, reconcilable settlement on its own (before its ledger reservation is
    read); [] when it is. Schema issues first; then the record rules (structural_problems, the pinned profile resolved
    from the plane's model-profile store ``profiles``: none or unknown is a problem); then what C17.4 (CR-0028)
    reports and blocks paid runs on: a record without a gateway settlement (UNRECORDED), a superseded or unknown
    protocol, an uncertain (MAXIMUM-basis) charge, an overrun, an aggregate settlement not recorded."""
    issues = k5_usage_schemas().issues(SCHEMA, rec)
    if issues:
        return [f"not a valid {SCHEMA_VERSION} usage record: " + "; ".join(f"{i.pointer or '/'} {i.message[:120]}"
                                                                         for i in issues[:3])]
    out = structural_problems(rec, profiles=profiles)
    st = rec["settlement"]
    if st["basis"] == UNRECORDED:
        out.append("settlement basis UNRECORDED: a record migrated from schema 1.0.0-draft.3 without a gateway "
                   "settlement (never qualified evidence; its cost is the old profile figure, not a settled amount)")
        return out
    proto = st["usage_protocol"]
    if proto != _protocol_version():
        from asmh.security.api import SUPERSEDED_USAGE_PROTOCOLS
        why = SUPERSEDED_USAGE_PROTOCOLS.get(proto)
        out.append(f"settled under usage protocol {proto!r}, " + (f"superseded ({why[:120]})" if why else "unknown")
                   + f", not the pinned {_protocol_version()!r}")
    if st["basis"] != "MEASURED" or st["usage_status"] != "COMPLETE" or st["uncertain_usd"] > 0:
        out.append(f"{UNCERTAIN} (basis {st['basis']}, usage {st['usage_status']}): "
                   f"an uncertain charge of {st['uncertain_usd']} USD that no complete usage proves")
    if _overrun(st):
        out.append(f"{OVERRUN} (charged {st['charged_usd']} > reserved {st['reserved_usd']} USD): "
                   f"an overrun of the pre-execution cap")
    if not st["aggregate_settlement_recorded"]:
        out.append(f"{AGGREGATE}: held at its maximum there, unlike the ledger")
    return list(dict.fromkeys(out))


def migrate_usage_record(old: Mapping[str, Any], *, profile_ref: str, ledger_reservation_ref: str,
                         reserved_usd: float | None = None) -> dict[str, Any]:
    """CR-0028 migration of a development record written under schema 1.0.0-draft.3: the same call as a draft.4
    record whose settlement.basis is UNRECORDED (never qualified). Its cost stays the old profile figure (also the
    estimate), all of it uncertain; every cache-write token is unsplit; the protocol and digests are UNRECORDED;
    usage_status COMPLETE (the draft.3 producer recorded only answers with complete usage); the aggregate settlement
    is not known to be recorded. `profile_ref` is the profile the old producer priced it with, `ledger_reservation_ref`
    the run's ledger reservation that settled the same amount (the caller binds it; never invented)."""
    if not isinstance(profile_ref, str) or not profile_ref:
        raise ValidationError(f"no pinned profile_ref ({str(profile_ref)[:40]!r}): a draft.3 record that names no "
                              "profile it was priced with is not migratable (CR-0028 item 5)")
    body = {k: v for k, v in dict(old).items() if k != "profile_ref"}
    if body.get("schema_version") != LEGACY_SCHEMA_VERSION:
        raise ValidationError(f"only a {LEGACY_SCHEMA_VERSION} usage record is migrated")
    issues = k5().issues(FROZEN_SCHEMA, body)
    if issues:
        raise ValidationError(f"not a valid {LEGACY_SCHEMA_VERSION} usage record: {[i.as_dict() for i in issues[:2]]}")
    rec = _plain(body, "the record")
    cost = float(rec["cost_usd"])
    rec["schema_version"] = SCHEMA_VERSION
    rec["tokens"] = _tokens(rec["tokens"])
    rec["estimated_cost_usd"] = cost
    rec["settlement"] = {"basis": UNRECORDED, "usage_status": "COMPLETE", "usage_protocol": UNRECORDED,
                         "reserved_usd": float(reserved_usd if reserved_usd is not None else cost),
                         "charged_usd": cost, "uncertain_usd": cost, "over_reservation": False,
                         "aggregate_settlement_recorded": False,
                         "pricing": {"profile_ref": profile_ref, "profile_digest": UNRECORDED,
                                     "price_table_digest": UNRECORDED},
                         "ledger_reservation_ref": ledger_reservation_ref}
    issues = k5_usage_schemas().issues(SCHEMA, rec)
    if issues:
        raise ValidationError(f"migrated usage record invalid: {[i.as_dict() for i in issues[:2]]}")
    return rec


def _records(records: Iterable[Mapping[str, Any]]) -> tuple[list[Mapping[str, Any]], list[str]]:
    """Validated records (draft.4; a draft.3 record is accepted only to be reported as UNRECORDED) and the problems
    of the records that carry no settlement."""
    out, problems = [], []
    for r in records:
        if isinstance(r, Mapping) and r.get("schema_version") == LEGACY_SCHEMA_VERSION:
            issues = k5().issues(FROZEN_SCHEMA, {k: v for k, v in r.items() if k != "profile_ref"})
            if issues:
                raise ValidationError(f"usage record {r.get('call_id')!r} invalid: {issues[:3]}")
            problems.append(f"call {r['call_id']}: a {LEGACY_SCHEMA_VERSION} record carries no gateway settlement "
                            f"(UNRECORDED: its cost is a profile figure, not a settled amount)")
        else:
            issues = k5_usage_schemas().issues(SCHEMA, r)
            if issues:
                raise ValidationError(f"usage record {r.get('call_id') if isinstance(r, Mapping) else r!r} "
                                      f"invalid: {issues[:3]}")
            if r["settlement"]["basis"] == UNRECORDED:
                problems.append(f"call {r['call_id']}: settlement basis UNRECORDED (not a settled amount)")
        out.append(r)
    ids = [r["call_id"] for r in out]
    if len(ids) != len(set(ids)):
        raise ValidationError("duplicate call_id in usage records (a call is counted once)")
    return out, problems


@dataclass(frozen=True)
class Reconciliation:
    ok: bool
    by_account: dict[str, dict[str, float]]
    problems: tuple[str, ...]


def reconcile(records: Iterable[Mapping[str, Any]], ledger_spent_usd: Mapping[str, float], *,
              tolerance: float = RECONCILE_TOLERANCE) -> Reconciliation:
    """The aggregate check: usage-record cost (the settled amounts) against the budget ledger's settled spend, per
    account, within `tolerance` (relative to the ledger figure; an account with zero ledger spend must have zero
    usage). An account with usage but no ledger figure, a ledger figure with no usage, or a record that carries no
    gateway settlement is a problem, never silently zero. The exact per-call check is `settlement_problems`."""
    recs, problems = _records(records)
    used: dict[str, float] = {}
    for r in recs:
        used[r["account"]] = used.get(r["account"], 0.0) + r["cost_usd"]
    rows = {}
    for acct in sorted(set(used) | set(ledger_spent_usd)):
        if acct not in ACCOUNTS:
            problems.append(f"{acct}: unknown account")
            continue
        if acct not in ledger_spent_usd:
            problems.append(f"{acct}: usage {used[acct]:.6f} USD has no ledger figure")
            continue
        led = ledger_spent_usd[acct]
        if not isinstance(led, (int, float)) or isinstance(led, bool) or math.isnan(led) or led < 0:
            problems.append(f"{acct}: ledger figure is not a non-negative number")
            continue
        u = used.get(acct, 0.0)
        rel = abs(u - led) / led if led else (0.0 if u == 0 else math.inf)
        rows[acct] = {"usage_usd": u, "ledger_usd": float(led), "relative_diff": rel}
        if rel > tolerance:
            problems.insert(0, f"{acct}: usage {u:.6f} vs ledger {led:.6f} USD differs by {rel:.2%} "
                               f"(> {tolerance:.0%})")
    return Reconciliation(not problems, rows, tuple(problems))


def cost_report(records: Iterable[Mapping[str, Any]], *, profiles: Any = None) -> dict[str, Any]:
    """Per-component cost report (FR-EV-11): cost and tokens by component, role, purpose and account, and the share
    of input tokens per prompt position (where the repeated-context cost of a long run shows up). CR-0028: every cost
    figure is the record's settled `cost_usd` (`cost_basis` GATEWAY_SETTLEMENT); the profile estimate is kept apart
    (`estimated_*`). Every record that is not a clean settlement (record_problems: UNRECORDED, uncertain, overrun,
    aggregate not recorded, superseded protocol, a pinned profile the plane's store ``profiles`` does not price it
    with or cannot resolve) is a problem and the report is not `ok`."""
    recs, problems = _records(records)
    dims = ("component", "role", "purpose", "account")
    rep: dict[str, Any] = {d: {} for d in dims}
    positions = {k: 0 for k in (*POSITIONS, "other")}
    tokens = {k: 0 for k in (*TOKEN_KEYS, *TIER_KEYS)}
    for r in recs:
        est = r.get("estimated_cost_usd", r["cost_usd"])
        if r.get("schema_version") == SCHEMA_VERSION:
            problems += [f"call {r['call_id']}: {x}" for x in record_problems(r, profiles=profiles)]
        for d in dims:
            row = rep[d].setdefault(r[d], {"calls": 0, "cost_usd": 0.0, "estimated_cost_usd": 0.0, "input_tokens": 0,
                                           "output_tokens": 0})
            row["calls"] += 1
            row["cost_usd"] += r["cost_usd"]
            row["estimated_cost_usd"] += est
            row["input_tokens"] += sum(r["tokens"][k] for k in TOKEN_KEYS[:3])
            row["output_tokens"] += r["tokens"]["output"] + r["tokens"]["reasoning"]
        for k in positions:
            positions[k] += r["input_breakdown"][k]
        for k in tokens:
            tokens[k] += r["tokens"].get(k, r["tokens"]["input_cache_write"] if k == "input_cache_write_unsplit" else 0)
    total_in = sum(positions.values())
    rep["input_position_share"] = {k: (v / total_in if total_in else 0.0) for k, v in positions.items()}
    rep["tokens"] = tokens
    rep["cost_basis"] = "GATEWAY_SETTLEMENT"
    rep["total_cost_usd"] = sum(r["cost_usd"] for r in recs)
    rep["estimated_total_cost_usd"] = sum(r.get("estimated_cost_usd", r["cost_usd"]) for r in recs)
    rep["problems"] = list(dict.fromkeys(problems))
    rep["ok"] = not rep["problems"]
    rep["calls"] = len(recs)
    rep["records_digest"] = record_digest({"call_ids": sorted(r["call_id"] for r in recs)})
    return rep


def pareto_frontier(points: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Cost-success frontier: points `{config, cost_usd, success}` not dominated by another point (no more cost and
    at least as much success, strictly better in one). Sorted by cost."""
    pts = []
    for p in points:
        c, s = p.get("cost_usd"), p.get("success")
        if not all(isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) for x in (c, s)):
            raise ValidationError(f"point {p.get('config')!r} needs finite cost_usd and success")
        if c < 0 or not 0 <= s <= 1:
            raise ValidationError(f"point {p.get('config')!r}: cost must be >= 0 and success in [0, 1]")
        pts.append(dict(p))
    front = [p for p in pts if not any(
        q is not p and q["cost_usd"] <= p["cost_usd"] and q["success"] >= p["success"]
        and (q["cost_usd"] < p["cost_usd"] or q["success"] > p["success"]) for q in pts)]
    return sorted(front, key=lambda p: (p["cost_usd"], -p["success"], canonical_json(p)))


# ------------------------------------------------------------------- production producer (S1.14.4 composed)
USAGE_RECORD = "usage_record"
USAGE_ACTOR = {"id": "asmh-usage-recorder", "kind": "service"}
RUN_COMPONENT = "C11"            # LLD-C11 coding workers and runtime adapters: every agent run's model calls
RESERVATION_RECORD = "budget_reservation"     # A's budget ledger (asmh.core.budget RESERVATION)


_WRITING = threading.Lock()                   # one writer of usage records at a time: no second record of a call or a reservation


def _named_reservations(view: Any) -> set[str]:
    return {(p.data.get("settlement") or {}).get("ledger_reservation_ref") for p in view.projections(f"record:{USAGE_RECORD}")}


def record_unproven_charges(engine: Any, profiles: Any, project_id: str, *, clock: Any = None) -> list[str]:
    """FR-04-1 (CR-0074 clauses 3 to 5, CR-0094 clause 5): a model charge the budget ledger booked without a usage record (the process ended
    during the call, or the record could not be written) gets its record: basis MAXIMUM, usage TRANSPORT_ERROR, the amount the ledger
    booked, all of it uncertain, no tokens. It is then held, shown to the owner and resolved like any other charge without proof; before, it
    stopped every later paid run and nobody was asked. Returns the records written.

    Trusted: the ledger's reservation (written by the control plane alone) and the model the runtime adapter recorded before the run's first
    call. A call that can still report itself is left alone: its reservation is open, or its run is live and was not recovered. A charge
    whose model or profile is unknown is not recorded: ValidationError names it, and paid runs stay refused."""
    from asmh.core.api import ReadView, new_id
    out, unknown = [], []
    with _WRITING:
        with engine.store.read() as u:
            view = ReadView(u)
            named = _named_reservations(view)
            todo = [r for r in view.projections(f"record:{RESERVATION_RECORD}") if r.data.get("purpose") == "model"
                    and r.data.get("project_id") == project_id and r.data.get("state") == "SETTLED" and r.entity_id not in named
                    and (r.data.get("recovered") or getattr(view.projection("execution_run", str(r.data.get("run_id"))), "state", None)
                         in TERMINAL_RUN_STATES)]
            tasks = {r.entity_id: view.projection("task", str(r.data.get("task_id"))) for r in todo}
            models = {r.entity_id: ((getattr(view.projection("record:run_model", str(r.data.get("run_id"))), "data", None) or {})
                                    .get("provenance") or {}).get("model_id") for r in todo}
            last = {run: max([_call_number(p.data.get("call_id"), run) for kind in (USAGE_RECORD, GAP_RECORD, SETTLEMENT_RECORD)
                              for p in view.projections(f"record:{kind}")], default=0) for run in {str(r.data.get("run_id")) for r in todo}}
        for r in sorted(todo, key=lambda r: r.entity_id):
            run, model = str(r.data["run_id"]), models[r.entity_id]
            found = profiles.for_model(model) if profiles is not None and model else None
            if found is None or tasks[r.entity_id] is None:
                unknown.append(f"{r.entity_id} of run {run} (model {model!r})")
                continue
            last[run] += 1
            charged, reserved = (float(r.data[k]["cost_usd"]) for k in ("actual", "maximum"))
            now = clock.dt() if clock is not None else None
            rec = usage_record(
                project_id=project_id, call_id=f"{run}/{last[run]}", component=RUN_COMPONENT, role=tasks[r.entity_id].data.get("role"),
                purpose="MAIN_TURN", account="PROJECT", principal=USAGE_ACTOR, profile=found[1], tokens={k: 0 for k in TOKEN_KEYS},
                breakdown=input_breakdown(0), ts=_stamp(now), run_id=run, task_id=tasks[r.entity_id].entity_id,
                settlement={"basis": "MAXIMUM", "usage_status": "TRANSPORT_ERROR", "usage_protocol": _protocol_version(), "reserved_usd": reserved,
                            "charged_usd": charged, "uncertain_usd": charged, "over_reservation": charged > reserved + EXACT_USD,
                            "aggregate_settlement_recorded": True, "ledger_reservation_ref": r.entity_id,
                            "pricing": {"profile_ref": found[0], "profile_digest": validate_profile(found[1]), "price_table_digest": UNRECORDED}})
            rid = new_id("art")
            engine.put_record(USAGE_RECORD, rid, rec, project_id=project_id, actor=USAGE_ACTOR, idempotency_key=f"usage:{rec['call_id']}")
            out.append(rid)
    if unknown:
        raise ValidationError(f"model charge(s) without a usage record, and no pinned model profile to record them with: {'; '.join(unknown[:5])}")
    return out


class RunUsageRecorder:
    """Produces one draft.4 K5 usage record per model call an agent run made through its model gateway, on the
    production path: the runtime adapter hands over the gateway's records of the calls it just forwarded (B's
    RoutedGateway `gateway.records`, each settled on A's ledger before it is handed over), and every call the gateway
    reserved for - measured, booked at its maximum, failed in transport - becomes `record:usage_record` (write-once)
    carrying the gateway's settlement: cost = the settled amount, the TTL tier split, basis, protocol, reservation,
    uncertainty, overrun, aggregate settlement, the pinned profile (ref + digest) and price table (digest), and the
    ledger reservation it settled. Never a number the runtime supplies: every gateway figure is checked.

    A reserved call that cannot be recorded (a figure that is not a finite non-negative number, an unknown basis or
    status, no ledger reservation, no pinned profile) gets a write-once `record:usage_gap` naming why (and an entry
    in `gaps`): its ledger settlement then has no usage record, the run does not reconcile and no paid run is
    authorized while it stands. A call refused before anything was reserved spent nothing and gets no record (`gaps`
    notes it).

    Phase 1 limits: input positions are not attributed (all input is `other`); every call is purpose MAIN_TURN (a
    runtime-internal compaction call is not told apart); reasoning tokens are inside the provider's output count."""

    def __init__(self, engine: Any, profiles: Any, *, account: str = "PROJECT", clock: Any = None):
        if account not in ACCOUNTS:
            raise ValidationError(f"unknown account {account!r}")
        self.engine, self.profiles, self.account = engine, profiles, account
        self.clock = clock
        self.gaps: dict[str, list[str]] = {}

    def __call__(self, run_id: str, calls: Sequence[Any]) -> list[str]:
        with _WRITING:
            return self._write(run_id, calls)

    def _write(self, run_id: str, calls: Sequence[Any]) -> list[str]:
        from asmh.core.api import ReadView, new_id, thaw
        with self.engine.store.read() as u:
            named = _named_reservations(ReadView(u))
            run = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
            seen = [p for kind in (USAGE_RECORD, GAP_RECORD, SETTLEMENT_RECORD)
                    for p in u.projections.list(f"record:{kind}") if p.data.get("run_id") == run_id]
        if run is None or task is None:
            raise ValidationError(f"run {run_id}: no committed run and task to record usage for")
        td, pid = thaw(task.data), run.data.get("project_id")
        out, n = [], max([_call_number(p.data.get("call_id"), run_id) for p in seen], default=0)
        for c in calls:
            n += 1
            call_id = f"{run_id}/{n}"
            if not _reserved_for(c):          # refused before anything was reserved: no spend, nothing to settle
                self.gaps.setdefault(run_id, []).append(
                    f"{call_id}: status {getattr(c, 'status', None)}, refused before anything was reserved "
                    f"(nothing spent, no usage record)")
                continue
            if getattr(c, "ledger_reservation", None) in named:      # its run had ended: the charge was recorded without its proof
                self.gaps.setdefault(run_id, []).append(f"{call_id}: reservation {c.ledger_reservation} has its usage record already")
                continue
            try:
                rec = self._record(c, call_id=call_id, run_id=run_id, project_id=pid, role=td.get("role"),
                                   task_id=task.entity_id)
            except ValidationError as e:
                why = str(e)[:1000]
                self.gaps.setdefault(run_id, []).append(f"{call_id}: {why}")
                self.engine.put_record(GAP_RECORD, new_id("art"), {
                    "call_id": call_id, "run_id": run_id, "project_id": pid, "task_id": task.entity_id,
                    "model": str(getattr(c, "model", ""))[:200], "reason": why,
                    "ledger_reservation": str(getattr(c, "ledger_reservation", "") or "")[:64]},
                    project_id=pid, actor=USAGE_ACTOR, idempotency_key=f"usage-gap:{call_id}")
                continue
            k5_id = new_id("art")
            self.engine.put_record(USAGE_RECORD, k5_id, rec, project_id=pid, actor=USAGE_ACTOR,
                                   idempotency_key=f"usage:{call_id}")
            out.append(k5_id)
        return out

    def _record(self, c: Any, *, call_id: str, run_id: str, project_id: str, role: Any,
                task_id: str) -> dict[str, Any]:
        """The draft.4 record of one reserved call from the gateway's record of it; ValidationError naming every
        figure that cannot be carried."""
        from asmh.security.api import SETTLED_AT_MAXIMUM, SETTLED_MEASURED
        problems: list[str] = []

        def num(name: str) -> float:
            v = getattr(c, name, None)
            out = _finite(v)
            if out is None:
                problems.append(f"{name} {str(v)[:40]!r} is not a finite non-negative number (malformed gateway record)")
            return out or 0.0

        def cnt(name: str) -> int:
            v = getattr(c, name, None)
            out = _count_of(v)
            if out is None:
                problems.append(f"{name} {str(v)[:40]!r} is not a non-negative integer (malformed gateway record)")
            return out or 0

        def text(name: str, allowed: Sequence[str] | None = None) -> str:
            v = getattr(c, name, None)
            if not isinstance(v, str) or not v or (allowed is not None and v not in allowed):
                problems.append(f"{name} {str(v)[:60]!r} is not " + (f"one of {list(allowed)}" if allowed else
                                                                      "a non-empty text") + " (malformed gateway record)")
                return ""
            return v

        model = getattr(c, "model", None)
        found = self.profiles.for_model(model) if self.profiles is not None else None
        if found is None:
            problems.append(f"no model profile for {model!r}: no pinned pricing to record the call with")
        reserved, charged, uncertain = num("reserved_usd"), num("charged_usd"), num("uncertain_usd")
        t = {k: cnt(k) for k in ("input_tokens", "output_tokens", "cache_creation_input_tokens",
                                 "cache_read_input_tokens", "ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens")}
        over = getattr(c, "over_reservation", None)
        if not isinstance(over, bool):
            problems.append(f"over_reservation {str(over)[:40]!r} is not a boolean (malformed gateway record)")
        basis = text("basis", (SETTLED_MEASURED, SETTLED_AT_MAXIMUM))
        status = text("usage_status", USAGE_STATUSES)
        protocol = text("usage_protocol")
        price = text("price_table_digest")
        aggregate = getattr(c, "settlement_problem", None)
        if not isinstance(aggregate, str):
            problems.append(f"settlement_problem {str(aggregate)[:40]!r} is not text (malformed gateway record)")
        ref = getattr(c, "ledger_reservation", None)
        if not (isinstance(ref, str) and _ID.match(ref)):
            problems.append(f"ledger_reservation {str(ref)[:60]!r}: the call was not settled on A's budget ledger "
                            f"(no reservation to reconcile it with)")
        unsplit = t["cache_creation_input_tokens"] - t["ephemeral_5m_input_tokens"] - t["ephemeral_1h_input_tokens"]
        if unsplit < 0:
            problems.append(f"malformed gateway record: TTL tiers {t['ephemeral_5m_input_tokens']} + "
                            f"{t['ephemeral_1h_input_tokens']} exceed the cache-write total "
                            f"{t['cache_creation_input_tokens']}")
        if problems:
            raise ValidationError("; ".join(dict.fromkeys(problems)))
        digest = getattr(self.profiles, "digest", None)
        pdig = digest(found[0]) if callable(digest) else None
        settlement = {"basis": basis, "usage_status": status, "usage_protocol": protocol, "reserved_usd": reserved,
                      "charged_usd": charged, "uncertain_usd": uncertain, "over_reservation": over,
                      "aggregate_settlement_recorded": not aggregate,
                      "pricing": {"profile_ref": found[0], "profile_digest": pdig or validate_profile(found[1]),
                                  "price_table_digest": price},
                      "ledger_reservation_ref": ref}
        tokens = {"input_uncached": t["input_tokens"], "input_cache_read": t["cache_read_input_tokens"],
                  "input_cache_write": t["cache_creation_input_tokens"], "output": t["output_tokens"], "reasoning": 0,
                  "input_cache_write_5m": t["ephemeral_5m_input_tokens"],
                  "input_cache_write_1h": t["ephemeral_1h_input_tokens"], "input_cache_write_unsplit": unsplit}
        return usage_record(project_id=project_id, call_id=call_id, component=RUN_COMPONENT, role=role,
                            purpose="MAIN_TURN", account=self.account, principal=USAGE_ACTOR, profile=found[1],
                            tokens=tokens, breakdown=input_breakdown(sum(tokens[k] for k in TOKEN_KEYS[:3])),
                            ts=self._now(), run_id=run_id, task_id=task_id, settlement=settlement)

    def _now(self) -> str:
        return _stamp(self.clock() if self.clock is not None else None)


def _stamp(now: Any) -> str:
    from datetime import datetime, timezone
    now = now or datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _call_number(call_id: Any, run_id: str) -> int:
    head, _, tail = str(call_id).rpartition("/")
    return int(tail) if head == run_id and tail.isdigit() else 0


def _finite(v: Any) -> float | None:
    """A finite non-negative number (never a bool, a string, NaN or an infinity), else None."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
        return None
    return float(v)


def _count_of(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _reserved_for(call: Any) -> bool:
    """The gateway reserved (or charged, or cannot say) for this call: it has a settlement to record. A refusal
    before anything was reserved (reserved 0, charged 0) has none."""
    r, c = getattr(call, "reserved_usd", None), getattr(call, "charged_usd", None)
    return not (_finite(r) == 0.0 and _finite(c) == 0.0)


# ------------------------------------------------------------------------------- reading and reconciling
def _binding_problems(d: Mapping[str, Any]) -> list[str]:
    """A usage record names a call of its own run."""
    rid, cid = d.get("run_id"), d.get("call_id")
    if not isinstance(rid, str) or not rid.startswith("run_"):
        return [f"malformed: run id {str(rid)[:60]!r}"]
    if not _call_number(cid, rid):
        return [f"call id {str(cid)[:80]!r} is not a call of run {rid!r} (misbound: another run's record)"]
    return []


def _load(p: Any, profiles: Any = None) -> tuple[dict[str, Any] | None, dict[str, Any] | None, list[str]]:
    """(draft.4 record | None, draft.3 body to migrate | None, problems) of one stored usage record."""
    from asmh.core.api import thaw
    d = thaw(p.data)
    probs: list[str] = []
    if p.version != 1:
        probs.append(f"rewritten (version {p.version}): a usage record is written once by the usage producer")
    probs += _binding_problems(d)
    if d.get("schema_version") == LEGACY_SCHEMA_VERSION:
        issues = k5().issues(FROZEN_SCHEMA, {k: v for k, v in d.items() if k != "profile_ref"})
        if issues:
            probs.append(f"not a valid {LEGACY_SCHEMA_VERSION} usage record: {issues[0].message[:120]}")
            return None, None, probs
        probs.append("settlement basis UNRECORDED: a record written under schema 1.0.0-draft.3 carries no gateway "
                     "settlement (migrated, never qualified; its cost is the old profile figure)")
        return None, d, probs
    rp = record_problems(d, profiles=profiles)
    if rp and rp[0].startswith("not a valid"):
        return None, None, probs + rp[:1]
    return d, None, probs + rp


def _run_state(view: Any, run_id: str, profiles: Any = None
               ) -> tuple[list[tuple[Any, dict[str, Any] | None, list[str]]], dict[str, Any]]:
    """Every stored usage record of the run (in call order) with its draft.4 form (a draft.3 record migrated as
    UNRECORDED, bound to the unclaimed SETTLED ledger reservation of the run that settled the same amount) and its
    problems; and the plane's model ledger reservations by id."""
    projs = sorted((p for p in view.projections(f"record:{USAGE_RECORD}") if p.data.get("run_id") == run_id),
                   key=lambda p: (_call_number(p.data.get("call_id"), run_id), p.entity_id))
    ledger = {r.entity_id: r for r in view.projections(f"record:{RESERVATION_RECORD}")
              if r.data.get("purpose") == "model"}
    loaded = [(p, *_load(p, profiles)) for p in projs]
    claimed = {rec["settlement"]["ledger_reservation_ref"] for _, rec, _, _ in loaded if rec is not None}

    def actual(r: Any) -> float | None:
        return _finite((r.data.get("actual") or {}).get("cost_usd"))

    out = []
    for p, rec, legacy, probs in loaded:
        if legacy is not None:
            cost = _finite(legacy.get("cost_usd"))
            hit = next((rid for rid, r in sorted(ledger.items()) if rid not in claimed
                        and r.data.get("run_id") == run_id and r.data.get("state") == "SETTLED" and cost is not None
                        and actual(r) is not None and abs(actual(r) - cost) <= EXACT_USD), None)
            try:
                if hit is None:
                    raise ValidationError("no SETTLED ledger reservation of the run settled its cost")
                rec = migrate_usage_record(legacy, profile_ref=legacy.get("profile_ref"),
                                           ledger_reservation_ref=hit,
                                           reserved_usd=_finite((ledger[hit].data.get("maximum") or {}).get("cost_usd")))
                claimed.add(hit)
            except ValidationError as e:
                probs = probs + [f"the {LEGACY_SCHEMA_VERSION} record cannot be migrated: {str(e)[:200]}"]
        out.append((p, rec, probs))
    return out, ledger


def usage_records_of(view: Any, run_id: str) -> list[dict[str, Any]]:
    """The draft.4 K5 usage records of a run, in call order (a draft.3 record migrated as UNRECORDED). A stored record
    that is not a valid usage record, or a second record of the same call, is left out here and named by
    settlement_problems (which fails the run)."""
    entries, _ = _run_state(view, run_id)
    out, calls = [], set()
    for _, rec, _ in entries:
        if rec is not None and rec["call_id"] not in calls:
            calls.add(rec["call_id"])
            out.append(rec)
    return out


def settlements_of(view: Any, run_id: str) -> list[dict[str, Any]]:
    """The settlements the run's usage records carry (a view, not a second artifact), in call order."""
    return [{"call_id": r["call_id"], "run_id": r.get("run_id"), "account": r["account"], **r["settlement"]}
            for r in usage_records_of(view, run_id)]


def _ledger_problems(rec: Mapping[str, Any], res: Any, run_id: str) -> list[str]:
    """One record's settlement against the ledger reservation it names (A's record, an independent writer)."""
    st = rec["settlement"]
    ref = st["ledger_reservation_ref"]
    if res is None:
        return [f"names ledger reservation {ref}, which does not exist (no ledger settlement backs the record)"]
    d = res.data
    if d.get("run_id") != run_id:
        return [f"misbound: ledger reservation {ref} belongs to run {d.get('run_id')!r}, not {run_id!r}"]
    if d.get("state") == "RESERVED":
        return [f"ledger reservation {ref} is open (in flight or lost): its settlement is unknown"]
    if d.get("state") != "SETTLED":
        return [f"ledger reservation {ref} is {d.get('state')}: nothing was settled for a recorded call"]
    out = []
    if d.get("recovered") and st["basis"] != "MAXIMUM":      # a record at the maximum names the charge without proof itself
        out.append(f"ledger reservation {ref} was charged at its maximum on restart recovery, not by the gateway")
    mx, act = (_finite((d.get(k) or {}).get("cost_usd")) for k in ("maximum", "actual"))
    if mx is None or abs(mx - st["reserved_usd"]) > EXACT_USD:
        out.append(f"reserved {st['reserved_usd']} USD is not the ledger reservation's maximum {mx} USD")
    if act is None or abs(act - st["charged_usd"]) > EXACT_USD:
        out.append(f"settled {st['charged_usd']} USD is not the ledger's actual {act} USD (the ledger's own record of "
                   f"the gateway's charge)")
    t = rec["tokens"]
    want = sum(t[k] for k in ("input_uncached", "input_cache_read", "input_cache_write", "output")) \
        if st["basis"] == "MEASURED" else (d.get("maximum") or {}).get("tokens")
    got = (d.get("actual") or {}).get("tokens")
    if got != want and st["pricing"]["price_table_digest"] != UNRECORDED:      # that one (record_unproven_charges) claims no tokens
        out.append(f"tokens {want} are not the ledger's settled token count {got}")
    return out


def resolution_problem(view: Any, project_id: str, target: Mapping[str, Any]) -> str | None:
    """Why the owner cannot resolve the usage record ``target`` names ({usage_record, digest, reason}), or None: one valid
    record of the project, with that content, whose charge was not measured or lies above its reservation."""
    if set(target) != {"usage_record", "digest", "reason"} or not str(target.get("reason") or "").strip():
        return "a usage resolution names exactly its usage_record, that record's digest and the reason"
    p = view.projection(f"record:{USAGE_RECORD}", str(target["usage_record"]))
    if p is None or p.data.get("project_id") != project_id:
        return f"project {project_id} has no usage record {str(target['usage_record'])[:60]!r}"
    if record_digest(_body(p)) != target["digest"]:
        return f"usage record {p.entity_id} has other content than the one signed for"
    if not _for_the_owner(p.data.get("settlement") or {}):
        return f"usage record {p.entity_id} is a measured, recorded charge within its reservation: there is nothing to resolve"
    return None


def _body(p: Any) -> dict[str, Any]:
    from asmh.core.api import thaw
    return thaw(p.data)


def owner_resolved(view: Any) -> set[str]:
    """The usage records whose charge the owner accepted with a signed USAGE_RESOLUTION; the record is still the one signed for."""
    signed = {o.data["target"]["usage_record"]: o.data["target"]["digest"] for o in view.projections("record:owner_operation")
              if o.data.get("capability") == RESOLUTION}
    return {p.entity_id for p in view.projections(f"record:{USAGE_RECORD}")
            if p.entity_id in signed and record_digest(_body(p)) == signed[p.entity_id]}


def uncertain_charges(view: Any) -> list[dict[str, Any]]:
    """The charges nobody can prove or that exceed their reservation, not resolved by the owner: while there is one, no paid call or run
    is authorized.
    Each with what the owner's USAGE_RESOLUTION names (the record and its digest) and what he needs to judge it."""
    done, out = owner_resolved(view), []
    for p in view.projections(f"record:{USAGE_RECORD}"):
        st = p.data.get("settlement") or {}
        if _for_the_owner(st) and p.entity_id not in done:
            out.append({"usage_record": p.entity_id, "digest": record_digest(_body(p)), "project": p.data.get("project_id"),
                        "call": p.data.get("call_id"), "run": p.data.get("run_id"), "reserved_usd": st.get("reserved_usd"),
                        "charged_usd": st.get("charged_usd"),
                        "problem": st.get("usage_status"), "over_reservation": _overrun(st),
                        "aggregate_settlement_recorded": st.get("aggregate_settlement_recorded")})
    return out


def settlement_problems(view: Any, run_id: str, *, profiles: Any = None, accepted: Iterable[str] = ()) -> list[str]:
    """CR-0028 acceptance check (the checkpoint 27 interim's exact rule on the one artifact): the run's calls
    reconciled EXACTLY end to end. Each stored usage record (write-once, bound to this run, a valid draft.4 record)
    with its record problems, against the ledger reservation it names (same run, SETTLED, not recovered, maximum and
    actual within EXACT_USD, the token count); one record per call and per reservation; every model reservation of
    the run settled and named by a record; every usage gap of the run; each record's pinned profile resolved from the
    plane's model-profile store ``profiles`` (CR-0028 rule 2). [] only when every call reconciles exactly. ``accepted``: the
    records whose accepted charge is not named (paid_accounting_problems; a report names every one)."""
    entries, ledger = _run_state(view, run_id, profiles)
    out: list[str] = []
    calls: dict[str, str] = {}
    refs: dict[str, str] = {}
    for p, rec, probs in entries:
        cid = str(p.data.get("call_id"))
        if cid in calls:
            out.append(f"call {cid}: a second usage record for the same call ({p.entity_id}; first {calls[cid]})")
        calls.setdefault(cid, p.entity_id)
        out += [f"call {cid}: {x}" for x in probs if not (p.entity_id in accepted and x.startswith(OWNER_RESOLVES))]
        if rec is None:
            continue
        ref = rec["settlement"]["ledger_reservation_ref"]
        if ref in refs:
            out.append(f"call {cid}: a second usage record for ledger reservation {ref} (already named by call "
                       f"{refs[ref]})")
            continue
        refs[ref] = cid
        if rec["settlement"]["basis"] != UNRECORDED:
            out += [f"call {cid}: {x}" for x in _ledger_problems(rec, ledger.get(ref), run_id)]
    for rid, r in sorted(ledger.items()):
        d = r.data
        if d.get("run_id") != run_id or rid in refs:
            continue
        if d.get("state") == "RESERVED":
            out.append(f"ledger reservation {rid} is open (in flight or lost): its settlement is unknown")
        elif d.get("state") == "SETTLED":
            out.append(f"ledger reservation {rid} settled {(d.get('actual') or {}).get('cost_usd')} USD (maximum "
                       f"{(d.get('maximum') or {}).get('cost_usd')}){' on recovery' if d.get('recovered') else ''} "
                       f"has no usage record")
    for g in view.projections(f"record:{GAP_RECORD}"):
        if g.data.get("run_id") == run_id and g.data.get("ledger_reservation") not in refs:
            out.append(f"call {g.data.get('call_id')}: not recorded by the usage producer: "
                       f"{str(g.data.get('reason'))[:300]}")
    return list(dict.fromkeys(out))


def paid_accounting_problems(view: Any, *, profiles: Any = None) -> list[str]:
    """What blocks the authorization of a PAID run on this plane (ControlPlane.model_gateway_for refuses to compose a
    paid gateway while this is not empty; CR-0028 C17.4): every usage record on the plane that is rewritten, misbound,
    not a valid draft.4 record or not a clean settlement (UNRECORDED, uncertain, overrun, aggregate not recorded,
    superseded protocol), every usage gap, and every ENDED run whose calls do not reconcile exactly
    (settlement_problems; a run still in flight is checked record by record). CR-0074: a charge the owner resolved stays booked
    as it is and blocks nothing."""
    out: list[str] = []
    accepted = owner_resolved(view)
    runs: set[str] = set()
    for p in view.projections(f"record:{USAGE_RECORD}"):
        _, _, probs = _load(p, profiles)
        for x in probs:
            if x.startswith(OWNER_RESOLVES):
                if p.entity_id in accepted:
                    continue
                x += f"; the owner resolves it with a signed {RESOLUTION} for digest {record_digest(_body(p))}"
            out.append(f"usage record {p.entity_id} (call {str(p.data.get('call_id'))[:80]}): {x}")
        if isinstance(p.data.get("run_id"), str):
            runs.add(p.data["run_id"])
    named = _named_reservations(view)
    for g in view.projections(f"record:{GAP_RECORD}"):
        if g.data.get("ledger_reservation") in named:                    # recorded since at what the ledger booked, for the owner to resolve
            continue
        out.append(f"call {g.data.get('call_id')}: not recorded by the usage producer: {str(g.data.get('reason'))[:300]}")
        if isinstance(g.data.get("run_id"), str):
            runs.add(g.data["run_id"])
    for r in view.projections(f"record:{RESERVATION_RECORD}"):
        if r.data.get("purpose") == "model" and isinstance(r.data.get("run_id"), str):
            runs.add(r.data["run_id"])
    ended = {r.entity_id for r in view.projections("execution_run") if r.state in TERMINAL_RUN_STATES}
    for run in sorted(runs & ended):
        out += [f"run {run}: {x}" for x in settlement_problems(view, run, profiles=profiles, accepted=accepted)]
    return list(dict.fromkeys(out))


def run_cost_report(view: Any, run_ids: Iterable[str], *, profiles: Any = None) -> dict[str, Any]:
    """The cost report of runs (their records' settled amounts), failing (`ok` False) with every reconciliation
    problem of each run (settlement_problems; ``profiles``: the plane's model-profile store)."""
    runs = sorted(set(run_ids))
    rep = cost_report([r for run in runs for r in usage_records_of(view, run)], profiles=profiles)
    rep["problems"] = list(dict.fromkeys(rep["problems"] + [f"run {run}: {x}" for run in runs
                                                             for x in settlement_problems(view, run,
                                                                                          profiles=profiles)]))
    rep["ok"] = not rep["problems"]
    rep["runs"] = runs
    return rep


def ledger_model_spend(view: Any, run_id: str) -> float:
    """The budget ledger's settled model spend of a run (A's record:budget_reservation, purpose model, SETTLED)."""
    return sum(float((p.data.get("actual") or {}).get("cost_usd") or 0)
               for p in view.projections(f"record:{RESERVATION_RECORD}")
               if p.data.get("run_id") == run_id and p.data.get("purpose") == "model"
               and p.data.get("state") == "SETTLED")


def reconcile_run(view: Any, run_id: str, *, account: str = "PROJECT",
                  tolerance: float = RECONCILE_TOLERANCE, profiles: Any = None,
                  accepted: Iterable[str] = ()) -> Reconciliation:
    """AT-FR-EV-11 / AT-FR-CP-07 on a real run: the run's usage records (their settled amounts) against the ledger's
    settled model spend within 1%, AND every call exactly (settlement_problems), every record on `account`. The
    account row's `settled_usd` is the records' settled total. ``accepted``: as in settlement_problems."""
    recs = usage_records_of(view, run_id)
    rc = reconcile(recs, {account: ledger_model_spend(view, run_id)}, tolerance=tolerance)
    extra = [f"run {run_id} {x}" for x in settlement_problems(view, run_id, profiles=profiles, accepted=accepted)]
    extra += [f"run {run_id} call {r['call_id']}: account {r['account']!r} is not {account!r}"
              for r in recs if r["account"] != account]
    rows = {k: dict(v) for k, v in rc.by_account.items()}
    if account in rows:
        rows[account]["settled_usd"] = sum(r["cost_usd"] for r in recs)
    problems = tuple(dict.fromkeys(tuple(rc.problems) + tuple(extra)))
    return Reconciliation(rc.ok and not extra, rows, problems)
