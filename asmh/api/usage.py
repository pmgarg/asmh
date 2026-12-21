"""Usage records and per-component cost report (S1.14.4; FR-EV-11; LLD C17.4; P02 §6 and App C.1).

Every model call yields one K5 `artifacts/usage-record`: who spent (component, role, purpose, run, task), on what
model, the token split (uncached input, cache read, cache write, output, reasoning), and where the input tokens sat
in the prompt (system prompt, tool schemas, task and spec, repeated context, new tool output, other). Cost always
comes from the pinned model profile pricing, never from a number the caller supplies. Accounts PROJECT, EVALUATION
and OPTIMISATION stay separate (C02.5: optimisation and evaluation spend is booked to the evaluation side so cost
per verified project includes it).

`reconcile` checks the records against the budget ledger's settled spend per account (acceptance: within 1%);
`cost_report` gives cost per component, role, purpose and account; `pareto_frontier` gives the cost-success
frontier used in evaluation reports.

Checkpoint 27 CP26-04 (fail-closed interim; the K5 schema change is a CR draft, not effective): the K5 usage record
has ONE cache-write token field priced at the profile's ONE `cache_write_per_mtok`, while B's gateway settles cache
writes per TTL tier (5m 1.25x, 1h 2.0x the input rate), books an incomplete answer at its reserved maximum (with an
uncertainty) and may settle above the reservation. So the K5 `cost_usd` is NOT the cost of a call: the AUTHORITATIVE
cost for budgets and reports is the gateway's settled amount (the figure A's budget ledger settles). The production
producer (RunUsageRecorder) persists every forwarded call's settlement as `record:usage_settlement` (write-once,
beside the K5 record that cannot carry it: amount, reservation, basis, protocol, TTL split, uncertainty, account,
pinned profile digest); `settlement_problems` reconciles each call EXACTLY (EXACT_USD) with its own ledger
reservation and its K5 record and fails on anything the K5 record cannot represent; `reconcile_run`, `cost_report`
(with settlements), `run_cost_report` and the eval-suite audit use it, and `paid_accounting_problems` is what the
control plane checks before it composes a PAID run's gateway (paid-run authorization blocked while it is not empty).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.interfaces import ValidationError, canonical_json, record_digest
from asmh.router.api import validate_profile
from asmh.schemas import k5

SCHEMA = "artifacts/usage-record.schema.json"
TOKEN_KEYS = ("input_uncached", "input_cache_read", "input_cache_write", "output", "reasoning")
POSITIONS = ("system_prompt", "tool_schemas", "task_and_spec", "repeated_context", "new_tool_output")
ACCOUNTS = ("PROJECT", "EVALUATION", "OPTIMISATION")
RECONCILE_TOLERANCE = 0.01
# checkpoint 27 CP26-04: one call's settlement is reconciled EXACTLY (to the K5 record's 9-decimal rounding), never
# within a relative tolerance a small tier difference could hide in
EXACT_USD = 1e-9
SETTLEMENT_RECORD = "usage_settlement"
SETTLEMENT_TOKENS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
                     "ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens")
TERMINAL_RUN_STATES = ("REJECTED", "CANCELLED", "COMPLETED", "FAILED", "EXPIRED", "SUPERSEDED")


def _count(name: str, v: Any) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ValidationError(f"{name} must be a non-negative integer")
    return v


def call_cost_usd(profile: Mapping[str, Any], tokens: Mapping[str, int]) -> float:
    """Cost of one call from the profile pricing. Reasoning tokens are billed at the output price; adapters
    report them apart from visible output so the two are never counted twice."""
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


def usage_record(*, project_id: str, call_id: str, component: str, role: str, purpose: str, account: str,
                 principal: Mapping[str, Any], profile: Mapping[str, Any], tokens: Mapping[str, int],
                 breakdown: Mapping[str, int], ts: str, run_id: str | None = None, task_id: str | None = None,
                 version: int = 1) -> dict[str, Any]:
    """Build and validate one usage record. The model comes from the profile, the cost from its pricing."""
    validate_profile(profile)
    total_in = sum(_count(f"tokens.{k}", tokens.get(k)) for k in TOKEN_KEYS[:3])
    if set(tokens) != set(TOKEN_KEYS):
        raise ValidationError(f"tokens must have exactly {list(TOKEN_KEYS)}")
    if sum(breakdown.values()) != total_in:
        raise ValidationError(f"input breakdown sums to {sum(breakdown.values())}, reported input is {total_in}")
    produced = {"principal": dict(principal)}
    rec: dict[str, Any] = {
        "artifact_type": "UsageRecord", "schema_version": "1.0.0-draft.3", "project_id": project_id,
        "version": version, "created_at": ts, "produced_by": produced, "call_id": call_id,
        "component": component, "role": role, "purpose": purpose,
        "model": {k: profile[k] for k in ("provider", "model_id", "model_version")},
        "tokens": {k: tokens[k] for k in TOKEN_KEYS}, "input_breakdown": dict(breakdown),
        "cost_usd": round(call_cost_usd(profile, tokens), 9), "account": account, "ts": ts}
    for k, v in (("run_id", run_id), ("task_id", task_id)):
        if v is not None:
            rec[k] = v
            produced[k] = v
    issues = k5().issues(SCHEMA, rec)
    if issues:
        raise ValidationError(f"usage record invalid: {issues[:3]}")
    return rec


def _records(records: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    out = []
    for r in records:
        issues = k5().issues(SCHEMA, r)
        if issues:
            raise ValidationError(f"usage record {r.get('call_id')!r} invalid: {issues[:3]}")
        out.append(r)
    ids = [r["call_id"] for r in out]
    if len(ids) != len(set(ids)):
        raise ValidationError("duplicate call_id in usage records (a call is counted once)")
    return out


@dataclass(frozen=True)
class Reconciliation:
    ok: bool
    by_account: dict[str, dict[str, float]]
    problems: tuple[str, ...]


def reconcile(records: Iterable[Mapping[str, Any]], ledger_spent_usd: Mapping[str, float], *,
              tolerance: float = RECONCILE_TOLERANCE) -> Reconciliation:
    """Compare usage-record cost with the budget ledger's settled spend, per account. Each account must agree within
    `tolerance` (relative to the ledger figure; an account with zero ledger spend must have zero usage). An account
    that has usage but no ledger figure, or a ledger figure with no usage, is a problem, never silently zero."""
    recs = _records(records)
    used: dict[str, float] = {}
    for r in recs:
        used[r["account"]] = used.get(r["account"], 0.0) + r["cost_usd"]
    problems, rows = [], {}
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
            problems.append(f"{acct}: usage {u:.6f} vs ledger {led:.6f} USD differs by {rel:.2%} "
                            f"(> {tolerance:.0%})")
    return Reconciliation(not problems, rows, tuple(problems))


def cost_report(records: Iterable[Mapping[str, Any]], *,
                settlements: Iterable[Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """Per-component cost report (FR-EV-11): cost and tokens by component, role, purpose and account, and the share
    of input tokens per prompt position (where the repeated-context cost of a long run shows up).

    Checkpoint 27 CP26-04: with `settlements` (the calls' gateway settlements, `settlements_of`) every cost figure is
    the SETTLED amount (`cost_basis` GATEWAY_SETTLEMENT; a settled call with no K5 record, e.g. one booked at its
    maximum, counts in `total_cost_usd` as `unattributed_settled_usd`), the K5 figure stays in `k5_*`, and every call
    the K5 record cannot represent exactly is a problem (`ok` False). Without them the figures are the K5 profile
    pricing (`cost_basis` K5_PROFILE_PRICING), which is never authoritative: `ok` is False and the problem says why."""
    recs = _records(records)
    sets: dict[str, Mapping[str, Any]] = {}
    problems: list[str] = []
    if settlements is not None:
        for s in settlements:
            cid = s.get("call_id") if isinstance(s, Mapping) else None
            if not isinstance(cid, str) or cid in sets:
                problems.append(f"settlement {cid!r}: missing or duplicate call id")
                continue
            sets[cid] = s
    dims = ("component", "role", "purpose", "account")
    rep: dict[str, Any] = {d: {} for d in dims}
    positions = {k: 0 for k in (*POSITIONS, "other")}
    tokens = {k: 0 for k in TOKEN_KEYS}
    for r in recs:
        cost = r["cost_usd"]
        if settlements is not None:
            s = sets.get(r["call_id"])
            charged = _finite(s.get("charged_usd")) if s is not None else None
            if s is None:
                problems.append(f"call {r['call_id']}: K5 usage record without a gateway settlement (its cost is the "
                                f"profile figure, not a settled amount)")
            elif charged is None:
                problems.append(f"call {r['call_id']}: settlement amount is malformed")
            else:
                cost = charged
        for d in dims:
            row = rep[d].setdefault(r[d], {"calls": 0, "cost_usd": 0.0, "k5_cost_usd": 0.0, "input_tokens": 0,
                                           "output_tokens": 0})
            row["calls"] += 1
            row["cost_usd"] += cost
            row["k5_cost_usd"] += r["cost_usd"]
            row["input_tokens"] += sum(r["tokens"][k] for k in TOKEN_KEYS[:3])
            row["output_tokens"] += r["tokens"]["output"] + r["tokens"]["reasoning"]
        for k in positions:
            positions[k] += r["input_breakdown"][k]
        for k in tokens:
            tokens[k] += r["tokens"][k]
    total_in = sum(positions.values())
    rep["input_position_share"] = {k: (v / total_in if total_in else 0.0) for k, v in positions.items()}
    rep["tokens"] = tokens
    rep["k5_total_cost_usd"] = sum(r["cost_usd"] for r in recs)
    if settlements is None:
        rep["cost_basis"] = "K5_PROFILE_PRICING"
        rep["total_cost_usd"] = rep["k5_total_cost_usd"]
        problems.append("no gateway settlements given: the K5 usage records' cost is the profile pricing over one "
                        "cache-write field (no TTL tier, no maximum-basis charge or uncertainty), not the settled "
                        "amount (checkpoint 27 CP26-04): not authoritative")
    else:
        k5_calls = {r["call_id"] for r in recs}
        by_call = {r["call_id"]: r for r in recs}
        for cid, s in sets.items():
            problems += [f"call {cid}: {x}" for x in _settlement_record_problems(s, by_call.get(cid))]
        rep["cost_basis"] = "GATEWAY_SETTLEMENT"
        rep["unattributed_settled_usd"] = sum(_finite(s.get("charged_usd")) or 0.0
                                              for c, s in sets.items() if c not in k5_calls)
        rep["total_cost_usd"] = sum(_finite(s.get("charged_usd")) or 0.0 for s in sets.values()) + \
            sum(r["cost_usd"] for r in recs if r["call_id"] not in sets)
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


class RunUsageRecorder:
    """Produces one K5 usage record per model call an agent run made through its model gateway, on the production
    path: the runtime adapter hands over the gateway's records of the calls it just forwarded (B's RoutedGateway
    `gateway.records`: provider-reported input / cache / output tokens), and each answered call with reported usage
    becomes `record:usage_record`, priced from the pinned model profile (`profiles.for_model`), never from a number
    the runtime supplies. A call without reported usage, or a model with no profile, gets no record and is listed in
    `gaps`: `reconcile_run` then shows the ledger spend it cannot account for (never silently zero).

    Phase 1 limits: input positions are not attributed (all input is `other`); every call is purpose MAIN_TURN (a
    runtime-internal compaction call is not told apart); reasoning tokens are inside the provider's output count.

    Checkpoint 27 CP26-04: every call the gateway reserved for (forwarded, booked at its maximum, failed in transport,
    or malformed) also gets its gateway settlement persisted, write-once, as `record:usage_settlement` (settlement_of:
    the settled amount, the reservation, basis, protocol, TTL split, uncertainty, account, the pinned profile and its
    digest, the K5 record and figure, whether the K5 record can represent it and why not). A gateway figure that is
    not a finite non-negative number is stored as null with the problem named (never taken as a number)."""

    def __init__(self, engine: Any, profiles: Any, *, account: str = "PROJECT", clock: Any = None):
        if account not in ACCOUNTS:
            raise ValidationError(f"unknown account {account!r}")
        self.engine, self.profiles, self.account = engine, profiles, account
        self.clock = clock
        self.gaps: dict[str, list[str]] = {}

    def __call__(self, run_id: str, calls: Sequence[Any]) -> list[str]:
        from asmh.core.api import new_id, thaw
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
            seen = [p for kind in (USAGE_RECORD, SETTLEMENT_RECORD)
                    for p in u.projections.list(f"record:{kind}") if p.data.get("run_id") == run_id]
        if run is None or task is None:
            raise ValidationError(f"run {run_id}: no committed run and task to record usage for")
        td, pid = thaw(task.data), run.data.get("project_id")
        out, n = [], max([_call_number(p.data.get("call_id"), run_id) for p in seen], default=0)
        for c in calls:
            n += 1
            call_id = f"{run_id}/{n}"
            k5_id, k5_cost, found = None, None, None
            if getattr(c, "status", None) != 200 or not getattr(c, "usage_reported", False):
                self.gaps.setdefault(run_id, []).append(f"{call_id}: status {getattr(c, 'status', None)}, usage "
                                                        f"{'reported' if getattr(c, 'usage_reported', False) else 'not reported'}")
            else:
                found = self.profiles.for_model(getattr(c, "model", None)) if self.profiles is not None else None
                if found is None:
                    self.gaps.setdefault(run_id, []).append(
                        f"{call_id}: no model profile for {getattr(c, 'model', None)!r}")
                else:
                    tokens = {"input_uncached": int(c.input_tokens), "input_cache_read": int(c.cache_read_input_tokens),
                              "input_cache_write": int(c.cache_creation_input_tokens),
                              "output": int(c.output_tokens), "reasoning": 0}
                    ts = self._now()
                    rec = usage_record(project_id=pid, call_id=call_id, component=RUN_COMPONENT,
                                       role=td.get("role"), purpose="MAIN_TURN", account=self.account,
                                       principal=USAGE_ACTOR, profile=found[1], tokens=tokens,
                                       breakdown=input_breakdown(sum(tokens[k] for k in TOKEN_KEYS[:3])), ts=ts,
                                       run_id=run_id, task_id=task.entity_id)
                    k5_id, k5_cost = new_id("art"), rec["cost_usd"]
                    self.engine.put_record(USAGE_RECORD, k5_id, {**rec, "profile_ref": found[0]}, project_id=pid,
                                           actor=USAGE_ACTOR, idempotency_key=f"usage:{call_id}")
                    out.append(k5_id)
            if not _reserved_for(c):
                continue                      # refused before anything was reserved: no spend, nothing to settle
            if found is None and self.profiles is not None:
                found = self.profiles.for_model(getattr(c, "model", None))
            digest = getattr(self.profiles, "digest", None)
            st = settlement_of(c, call_id=call_id, run_id=run_id, project_id=pid, task_id=task.entity_id,
                               account=self.account, profile_ref=found[0] if found else None,
                               profile_digest=digest(found[0]) if found and callable(digest) else None,
                               pricing=(found[1] or {}).get("pricing") if found else None,
                               k5_record=k5_id, k5_cost_usd=k5_cost)
            self.engine.put_record(SETTLEMENT_RECORD, new_id("art"), st, project_id=pid, actor=USAGE_ACTOR,
                                   idempotency_key=f"settlement:{call_id}")
        return out

    def _now(self) -> str:
        from datetime import datetime, timezone
        now = self.clock() if self.clock is not None else datetime.now(timezone.utc)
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
    """The gateway reserved (or charged, or cannot say) for this call: it has a settlement to reconcile. A refusal
    before anything was reserved (reserved 0, charged 0) has none."""
    r, c = getattr(call, "reserved_usd", None), getattr(call, "charged_usd", None)
    return not (_finite(r) == 0.0 and _finite(c) == 0.0)


def _protocol_version() -> str:
    from asmh.security.api import USAGE_PROTOCOL_VERSION
    return USAGE_PROTOCOL_VERSION


def settlement_of(call: Any, *, call_id: str, run_id: str, project_id: str, task_id: str | None, account: str,
                  profile_ref: str | None, profile_digest: str | None, pricing: Mapping[str, Any] | None,
                  k5_record: str | None, k5_cost_usd: float | None) -> dict[str, Any]:
    """Checkpoint 27 CP26-04: the gateway's settlement of one call (B's UsageRecord as ModelGateway.handle wrote it),
    as the usage producer persists it. Every figure is checked, never trusted: one that is not a finite non-negative
    number (or count) is stored as null and named in `problems`. `representable` says whether the call's K5 usage
    record can carry this settlement exactly (`representation_problems`)."""
    problems: list[str] = []

    def num(name: str) -> float | None:
        v = getattr(call, name, None)
        out = _finite(v)
        if out is None:
            problems.append(f"{name} {str(v)[:40]!r} is not a finite non-negative number (malformed gateway record)")
        return out

    def cnt(name: str) -> int | None:
        v = getattr(call, name, None)
        out = _count_of(v)
        if out is None:
            problems.append(f"{name} {str(v)[:40]!r} is not a non-negative integer (malformed gateway record)")
        return out

    def text(name: str) -> str:
        v = getattr(call, name, None)
        if not isinstance(v, str):
            problems.append(f"{name} {str(v)[:40]!r} is not text (malformed gateway record)")
            return ""
        return v[:500]

    status = getattr(call, "status", None)
    over = getattr(call, "over_reservation", None)
    if not isinstance(over, bool):
        problems.append(f"over_reservation {str(over)[:40]!r} is not a boolean (malformed gateway record)")
    st = {"call_id": call_id, "run_id": run_id, "project_id": project_id, "account": account,
          "model": str(getattr(call, "model", ""))[:200],
          "status": status if isinstance(status, int) and not isinstance(status, bool) else None,
          "usage_protocol": text("usage_protocol"), "usage_status": text("usage_status"), "basis": text("basis"),
          "reserved_usd": num("reserved_usd"), "charged_usd": num("charged_usd"),
          "uncertain_usd": num("uncertain_usd"), "over_reservation": over if isinstance(over, bool) else None,
          "settlement_problem": text("settlement_problem"),
          "tokens": {k: cnt(k) for k in SETTLEMENT_TOKENS},
          "profile_ref": profile_ref, "profile_digest": profile_digest,
          "pricing": dict(pricing) if isinstance(pricing, Mapping) else None,
          "k5_record": k5_record, "k5_cost_usd": k5_cost_usd}
    if task_id is not None:
        st["task_id"] = task_id
    if profile_ref is None:
        problems.append(f"no pinned model profile for {st['model']!r}: no K5 figure and no pricing version")
    st["problems"] = list(problems)
    st["representable"] = not representation_problems(st)
    return st


def representation_problems(s: Mapping[str, Any]) -> list[str]:
    """Why the K5 usage record (one cache-write field, cost at the profile's one cache_write_per_mtok, no basis, no
    uncertainty, no reservation) cannot represent this settlement EXACTLY; [] when it can. Recomputed from the
    settlement's own figures (the stored `representable` flag is never read)."""
    out = [str(x) for x in (s.get("problems") or [])] if isinstance(s.get("problems"), list) \
        else ["settlement problems list is malformed"]
    for k in ("call_id", "run_id", "account", "model", "usage_protocol", "usage_status", "basis"):
        if not isinstance(s.get(k), str) or not s.get(k):
            out.append(f"malformed settlement: {k} missing or empty")
    reserved, charged = _finite(s.get("reserved_usd")), _finite(s.get("charged_usd"))
    uncertain = _finite(s.get("uncertain_usd"))
    for k, v in (("reserved_usd", reserved), ("charged_usd", charged), ("uncertain_usd", uncertain)):
        if v is None:
            out.append(f"malformed settlement: {k} is not a finite non-negative number")
    toks = s.get("tokens") if isinstance(s.get("tokens"), Mapping) else {}
    t = {k: _count_of(toks.get(k)) for k in SETTLEMENT_TOKENS}
    for k, v in t.items():
        if v is None:
            out.append(f"malformed settlement: tokens.{k} is not a non-negative integer")
    proto = s.get("usage_protocol")
    if isinstance(proto, str) and proto and proto != _protocol_version():
        from asmh.security.api import SUPERSEDED_USAGE_PROTOCOLS
        why = SUPERSEDED_USAGE_PROTOCOLS.get(proto)
        out.append(f"settled under usage protocol {proto!r}, " + (f"superseded ({why[:120]})" if why else "unknown")
                   + f", not the pinned {_protocol_version()!r}")
    from asmh.security.api import SETTLED_MEASURED, USAGE_COMPLETE
    if s.get("basis") != SETTLED_MEASURED or s.get("usage_status") != USAGE_COMPLETE:
        out.append(f"settled at the reserved MAXIMUM or unmeasured (basis {s.get('basis')!r}, usage "
                   f"{s.get('usage_status')!r}, uncertain {uncertain} USD): the K5 usage record has no field for a "
                   f"maximum-basis charge or its uncertainty")
    elif uncertain:
        out.append(f"uncertain {uncertain} USD on a measured settlement: the K5 usage record cannot carry it")
    if s.get("over_reservation") is not False or (reserved is not None and charged is not None
                                                   and charged > reserved + EXACT_USD):
        out.append(f"settled above its reservation (charged {charged} > reserved {reserved} USD, or the overrun flag "
                   f"is not false): an overrun of the pre-execution cap")
    if s.get("settlement_problem"):
        out.append(f"the reservation's aggregate account did not record this settlement "
                   f"({str(s.get('settlement_problem'))[:200]}): held at its maximum there, unlike the ledger")
    w5, w1, total = t["ephemeral_5m_input_tokens"], t["ephemeral_1h_input_tokens"], t["cache_creation_input_tokens"]
    if None not in (w5, w1, total) and w5 + w1 > total:
        out.append(f"malformed settlement: TTL tiers {w5} + {w1} exceed the cache-write total {total}")
    if w1:
        out.append(f"{w1} cache-write tokens settled at the 1h tier (2.0x the input rate): the K5 usage record cannot "
                   f"represent the tier (one input_cache_write field priced at the profile's cache_write_per_mtok; "
                   f"CR needed, checkpoint 27 CP26-04)")
    return list(dict.fromkeys(out))


def _settlement_record_problems(s: Mapping[str, Any], k5: Mapping[str, Any] | None) -> list[str]:
    """One settlement against what the K5 usage record of its call says (tokens, account, cost exactly)."""
    out = representation_problems(s)
    from asmh.security.api import SETTLED_MEASURED
    if s.get("basis") != SETTLED_MEASURED:
        if k5 is not None:
            out.append("a K5 usage record exists for a call not settled on measured usage")
        return out
    if k5 is None:
        out.append("no K5 usage record for this measured call")
        return out
    toks = s.get("tokens") if isinstance(s.get("tokens"), Mapping) else {}
    want = {"input_uncached": toks.get("input_tokens"), "input_cache_read": toks.get("cache_read_input_tokens"),
            "input_cache_write": toks.get("cache_creation_input_tokens"), "output": toks.get("output_tokens")}
    got = {k: (k5.get("tokens") or {}).get(k) for k in want}
    if got != want:
        out.append(f"the K5 record's tokens {got} are not the settled usage {want}")
    if k5.get("account") != s.get("account"):
        out.append(f"the K5 record's account {k5.get('account')!r} is not the settlement's {s.get('account')!r}")
    charged, k5c = _finite(s.get("charged_usd")), _finite(k5.get("cost_usd"))
    if charged is not None and (k5c is None or abs(k5c - charged) > EXACT_USD):
        out.append(f"the K5 record's cost {k5c} USD is not the settled {charged} USD (difference "
                   f"{(charged - (k5c or 0.0)):.9f}): the K5 figure cannot represent the settlement")
    return out


def _settlement_projections(view: Any) -> list[Any]:
    return list(view.projections(f"record:{SETTLEMENT_RECORD}"))


def settlements_of(view: Any, run_id: str) -> list[dict[str, Any]]:
    """The gateway settlements of a run (record:usage_settlement), in call order."""
    from asmh.core.api import thaw
    recs = [thaw(p.data) for p in _settlement_projections(view) if p.data.get("run_id") == run_id]
    return sorted(recs, key=lambda r: (_call_number(r.get("call_id"), run_id), str(r.get("call_id"))))


def _binding_problems(p: Any) -> list[str]:
    """A settlement record is write-once and names a call of its own run."""
    d, out = p.data, []
    if p.version != 1:
        out.append(f"rewritten (version {p.version}): a settlement is written once by the usage producer")
    rid, cid = d.get("run_id"), d.get("call_id")
    if not isinstance(rid, str) or not rid.startswith("run_"):
        out.append(f"malformed settlement: run id {str(rid)[:60]!r}")
    elif not _call_number(cid, rid):
        out.append(f"call id {str(cid)[:80]!r} is not a call of run {rid!r} (misbound: another run's settlement)")
    return out


def settlement_problems(view: Any, run_id: str) -> list[str]:
    """Checkpoint 27 CP26-04: the run's calls reconciled EXACTLY end to end - each gateway settlement (write-once,
    bound to this run) against what the K5 usage record can represent and its K5 record, and against its OWN ledger
    reservation (A's record:budget_reservation, purpose model: the reserved maximum and the settled actual, matched
    one to one within EXACT_USD). An open reservation (in flight or lost), a recovered one (charged at its maximum on
    restart), a ledger settlement with no gateway settlement, a settlement no ledger reservation matches, a duplicate
    call, or a K5 record with no settlement is a problem. [] only when every call reconciles exactly."""
    from asmh.core.api import thaw
    out: list[str] = []
    projs = [p for p in _settlement_projections(view) if p.data.get("run_id") == run_id]
    k5 = {r["call_id"]: r for r in usage_records_of(view, run_id)}
    calls: set[str] = set()
    pending: list[tuple[str, float | None, float | None]] = []
    for p in sorted(projs, key=lambda p: (_call_number(p.data.get("call_id"), run_id), p.entity_id)):
        s = thaw(p.data)
        cid = str(s.get("call_id"))
        if cid in calls:
            out.append(f"call {cid}: a second settlement for the same call ({p.entity_id})")
            continue
        calls.add(cid)
        out += [f"call {cid}: {x}" for x in _binding_problems(p) + _settlement_record_problems(s, k5.get(cid))]
        pending.append((cid, _finite(s.get("reserved_usd")), _finite(s.get("charged_usd"))))
    for cid in sorted(set(k5) - calls):
        out.append(f"call {cid}: K5 usage record with no gateway settlement")
    ledger = []
    for r in view.projections(f"record:{RESERVATION_RECORD}"):
        d = r.data
        if d.get("run_id") != run_id or d.get("purpose") != "model":
            continue
        if d.get("state") == "RESERVED":
            out.append(f"ledger reservation {r.entity_id} is open (in flight or lost): its settlement is unknown")
        elif d.get("state") == "SETTLED":
            ledger.append((r.entity_id, _finite((d.get("maximum") or {}).get("cost_usd")),
                           _finite((d.get("actual") or {}).get("cost_usd")), bool(d.get("recovered"))))
    for cid, reserved, charged in pending:
        hit = next((x for x in ledger if reserved is not None and charged is not None and x[1] is not None
                    and x[2] is not None and abs(x[1] - reserved) <= EXACT_USD and abs(x[2] - charged) <= EXACT_USD),
                   None)
        if hit is None:
            out.append(f"call {cid}: settlement charged {charged} USD (reserved {reserved}) matches no ledger "
                       f"reservation of the run")
        else:
            ledger.remove(hit)
    for rid, mx, act, recovered in ledger:
        out.append(f"ledger reservation {rid} settled {act} USD (maximum {mx}){' on recovery' if recovered else ''} "
                   f"has no gateway settlement")
    return list(dict.fromkeys(out))


def paid_accounting_problems(view: Any) -> list[str]:
    """Checkpoint 27 CP26-04: what blocks the authorization of a PAID run on this plane (ControlPlane.model_gateway_for
    refuses to compose a paid gateway while this is not empty): every settlement record that is misbound, rewritten
    or cannot be represented by its K5 usage record, and every ENDED run whose calls do not reconcile exactly
    (settlement_problems; a run still in flight is checked only record by record)."""
    from asmh.core.api import thaw
    out: list[str] = []
    runs: set[str] = set()
    for p in _settlement_projections(view):
        s = thaw(p.data)
        out += [f"settlement {p.entity_id}: {x}" for x in _binding_problems(p) + representation_problems(s)]
        if isinstance(s.get("run_id"), str):
            runs.add(s["run_id"])
    for r in view.projections(f"record:{RESERVATION_RECORD}"):
        if r.data.get("purpose") == "model" and isinstance(r.data.get("run_id"), str):
            runs.add(r.data["run_id"])
    ended = {r.entity_id for r in view.projections("execution_run") if r.state in TERMINAL_RUN_STATES}
    for run in sorted(runs & ended):
        out += [f"run {run}: {x}" for x in settlement_problems(view, run)]
    return list(dict.fromkeys(out))


def run_cost_report(view: Any, run_ids: Iterable[str]) -> dict[str, Any]:
    """The cost report of runs at their SETTLED amounts (cost_report with the runs' settlements), failing (`ok` False)
    with every reconciliation problem of each run (settlement_problems)."""
    runs = sorted(set(run_ids))
    recs = [r for run in runs for r in usage_records_of(view, run)]
    sets = [s for run in runs for s in settlements_of(view, run)]
    rep = cost_report(recs, settlements=sets)
    rep["problems"] = list(dict.fromkeys(rep["problems"] + [f"run {run}: {x}" for run in runs
                                                             for x in settlement_problems(view, run)]))
    rep["ok"] = not rep["problems"]
    rep["runs"] = runs
    return rep


def usage_records_of(view: Any, run_id: str) -> list[dict[str, Any]]:
    """The K5 usage records of a run (record:usage_record), in call order."""
    from asmh.core.api import thaw
    recs = [{k: v for k, v in thaw(p.data).items() if k != "profile_ref"}
            for p in view.projections(f"record:{USAGE_RECORD}") if p.data.get("run_id") == run_id]
    return sorted(recs, key=lambda r: int(str(r["call_id"]).rsplit("/", 1)[-1]))


def ledger_model_spend(view: Any, run_id: str) -> float:
    """The budget ledger's settled model spend of a run (A's record:budget_reservation, purpose model, SETTLED)."""
    return sum(float((p.data.get("actual") or {}).get("cost_usd") or 0)
               for p in view.projections(f"record:{RESERVATION_RECORD}")
               if p.data.get("run_id") == run_id and p.data.get("purpose") == "model"
               and p.data.get("state") == "SETTLED")


def reconcile_run(view: Any, run_id: str, *, account: str = "PROJECT",
                  tolerance: float = RECONCILE_TOLERANCE) -> Reconciliation:
    """AT-FR-EV-11 on a real run: the run's usage records against the ledger's settled model spend, within 1%; and
    (checkpoint 27 CP26-04) every call exactly: settlement_problems (a drift the 1% aggregate could hide, a tier, a
    maximum-basis charge or an overrun the K5 record cannot represent, a missing or misbound settlement). The
    account row's `settled_usd` is the authoritative figure (the gateway's settled amounts)."""
    rc = reconcile(usage_records_of(view, run_id), {account: ledger_model_spend(view, run_id)},
                   tolerance=tolerance)
    sets = settlements_of(view, run_id)
    extra = [f"run {run_id} {x}" for x in settlement_problems(view, run_id)]
    extra += [f"run {run_id} call {s.get('call_id')}: settlement account {s.get('account')!r} is not {account!r}"
              for s in sets if s.get("account") != account]
    rows = {k: dict(v) for k, v in rc.by_account.items()}
    if account in rows:
        rows[account]["settled_usd"] = sum(_finite(s.get("charged_usd")) or 0.0 for s in sets)
    return Reconciliation(rc.ok and not extra, rows, tuple(rc.problems) + tuple(extra))
