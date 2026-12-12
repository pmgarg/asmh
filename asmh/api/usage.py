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
