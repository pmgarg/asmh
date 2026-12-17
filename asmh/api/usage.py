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


def cost_report(records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Per-component cost report (FR-EV-11): cost and tokens by component, role, purpose and account, and the share
    of input tokens per prompt position (where the repeated-context cost of a long run shows up)."""
    recs = _records(records)
    dims = ("component", "role", "purpose", "account")
    rep: dict[str, Any] = {d: {} for d in dims}
    positions = {k: 0 for k in (*POSITIONS, "other")}
    tokens = {k: 0 for k in TOKEN_KEYS}
    for r in recs:
        for d in dims:
            row = rep[d].setdefault(r[d], {"calls": 0, "cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0})
            row["calls"] += 1
            row["cost_usd"] += r["cost_usd"]
            row["input_tokens"] += sum(r["tokens"][k] for k in TOKEN_KEYS[:3])
            row["output_tokens"] += r["tokens"]["output"] + r["tokens"]["reasoning"]
        for k in positions:
            positions[k] += r["input_breakdown"][k]
        for k in tokens:
            tokens[k] += r["tokens"][k]
    total_in = sum(positions.values())
    rep["input_position_share"] = {k: (v / total_in if total_in else 0.0) for k, v in positions.items()}
    rep["tokens"] = tokens
    rep["total_cost_usd"] = sum(r["cost_usd"] for r in recs)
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
    runtime-internal compaction call is not told apart); reasoning tokens are inside the provider's output count."""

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
            seen = [p for p in u.projections.list(f"record:{USAGE_RECORD}") if p.data.get("run_id") == run_id]
        if run is None or task is None:
            raise ValidationError(f"run {run_id}: no committed run and task to record usage for")
        td, pid = thaw(task.data), run.data.get("project_id")
        out, n = [], len(seen)
        for c in calls:
            n += 1
            call_id = f"{run_id}/{n}"
            if getattr(c, "status", None) != 200 or not getattr(c, "usage_reported", False):
                self.gaps.setdefault(run_id, []).append(f"{call_id}: status {getattr(c, 'status', None)}, usage "
                                                        f"{'reported' if getattr(c, 'usage_reported', False) else 'not reported'}")
                continue
            found = self.profiles.for_model(getattr(c, "model", None)) if self.profiles is not None else None
            if found is None:
                self.gaps.setdefault(run_id, []).append(f"{call_id}: no model profile for {getattr(c, 'model', None)!r}")
                continue
            tokens = {"input_uncached": int(c.input_tokens), "input_cache_read": int(c.cache_read_input_tokens),
                      "input_cache_write": int(c.cache_creation_input_tokens), "output": int(c.output_tokens),
                      "reasoning": 0}
            ts = self._now()
            rec = usage_record(project_id=pid, call_id=call_id, component=RUN_COMPONENT, role=td.get("role"),
                               purpose="MAIN_TURN", account=self.account, principal=USAGE_ACTOR,
                               profile=found[1], tokens=tokens,
                               breakdown=input_breakdown(sum(tokens[k] for k in TOKEN_KEYS[:3])), ts=ts,
                               run_id=run_id, task_id=task.entity_id)
            rid = new_id("art")
            self.engine.put_record(USAGE_RECORD, rid, {**rec, "profile_ref": found[0]}, project_id=pid,
                                   actor=USAGE_ACTOR, idempotency_key=f"usage:{call_id}")
            out.append(rid)
        return out

    def _now(self) -> str:
        from datetime import datetime, timezone
        now = self.clock() if self.clock is not None else datetime.now(timezone.utc)
        return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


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
    """AT-FR-EV-11 on a real run: the run's usage records against the ledger's settled model spend, within 1%."""
    return reconcile(usage_records_of(view, run_id), {account: ledger_model_spend(view, run_id)},
                     tolerance=tolerance)
