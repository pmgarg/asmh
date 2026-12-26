"""CP33-IR07 (FR-CP-07, FR-EV-11, CR-0036): one reconciliation of a trial's money, in the trial report.

Three figures that must never be confused, and every call behind them:
* provider: what the provider-facing gateways of this generation settled (real money; none in a scripted run);
* synthetic: the usage records of runs answered by the scripted double. Their USD are notional: the double's token counts at the
  pinned profile's prices, counted against the project's budget as a real model's would be, never paid to anyone;
* budget: the project's budget account, which must equal the sum of all settled usage records, call by call.
An uncertain settlement (booked at its reserved maximum) stays in the report and is a problem; nothing is left out or excused."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

EXACT_USD = 1e-6
SYNTHETIC, PROVIDER = "TEST_DOUBLE", "PROVIDER"


def call_row(rec: Mapping[str, Any], run_id: str, source: str) -> dict[str, Any]:
    st, tok = rec["settlement"], rec["tokens"]
    return {"run": run_id, "call": rec["call_id"], "source": source,
            "in": sum(tok[k] for k in ("input_uncached", "input_cache_read", "input_cache_write")), "out": tok["output"] + tok["reasoning"],
            "usage": st["usage_status"], "basis": st["basis"], "reserved_usd": st["reserved_usd"],
            "charged_usd": st["charged_usd"], "uncertain_usd": st["uncertain_usd"]}


def accounting(records: Mapping[str, Iterable[Mapping[str, Any]]], provenance: Mapping[str, str], *,
               budget_account_usd: float, gateway_calls: Iterable[Mapping[str, Any]] = (),
               usage_problems: Iterable[str] = (), probe_usd: float | None = 0.0) -> dict[str, Any]:
    """``records``: the usage records of every run of the project; ``provenance``: the recorded model source of each run;
    ``gateway_calls``: the calls the provider-facing gateways of this generation settled ({"usd"});
    ``probe_usd``: what this generation's protocol probe cost, the only provider call outside a run. None for a resumed generation,
    whose usage records also hold the earlier generations' calls: its gateways and the records are then not comparable."""
    calls = [call_row(rec, run, str(provenance.get(run) or "UNRECORDED")) for run in sorted(records) for rec in records[run]]
    gw = [float(c.get("usd") or 0.0) for c in gateway_calls]
    out: dict[str, Any] = {"calls": calls}
    for name, source in (("synthetic", SYNTHETIC), ("provider_runs", PROVIDER)):
        mine = [c for c in calls if c["source"] == source]
        out[name] = {"calls": len(mine), "usd": round(sum(c["charged_usd"] for c in mine), 6), "real_money": source == PROVIDER,
                     "uncertain_calls": sum(c["uncertain_usd"] > 0 for c in mine)}
    out["provider"] = {"calls": len(gw), "usd": round(sum(gw), 6), "real_money": True}
    settled = sum(c["charged_usd"] for c in calls)
    out["budget"] = {"usage_records_usd": round(settled, 6), "account_usd": round(float(budget_account_usd), 6)}
    problems = list(usage_problems)
    problems += [f"call {c['call']}: {c['usage']} usage settled on basis {c['basis']}, {c['uncertain_usd']} USD uncertain"
                 for c in calls if c["usage"] != "COMPLETE" or c["basis"] != "MEASURED" or c["uncertain_usd"] > 0]
    problems += [f"call {c['call']}: the model behind its run is {c['source']}, neither {PROVIDER} nor {SYNTHETIC}"
                 for c in calls if c["source"] not in (PROVIDER, SYNTHETIC)]
    if abs(settled - float(budget_account_usd)) > EXACT_USD:
        problems.append(f"the usage records add up to {settled:.6f} USD, the project's budget account holds {budget_account_usd:.6f} USD")
    if gw and not out["provider_runs"]["calls"] and out["synthetic"]["calls"]:
        problems.append(f"a scripted run made {len(gw)} provider calls")
    paid_runs = sum(c["charged_usd"] for c in calls if c["source"] == PROVIDER)
    if probe_usd is not None and gw and abs(sum(gw) - probe_usd - paid_runs) > EXACT_USD * (len(gw) + 1):
        problems.append(f"the provider was paid {sum(gw):.6f} USD; the runs' records hold {paid_runs:.6f} and the probe {probe_usd:.6f} USD")
    out["problems"] = list(dict.fromkeys(problems))
    out["ok"] = not out["problems"]
    return out
