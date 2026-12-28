"""CP33-IR07 (FR-CP-07, FR-EV-11, CR-0036): one reconciliation of a trial's money, in the trial report.

Three figures that must never be confused, and every call behind them:
* provider: what the provider-facing gateways settled (real money; none in a scripted run), in this generation and in the earlier
  ones. A trial that waits for a person is resumed, and its usage records hold the calls of every generation: the comparison is
  of the whole trial, never skipped;
* synthetic: the usage records of runs answered by the scripted double. Their USD are notional: the double's token counts at the
  pinned profile's prices, counted against the project's budget as a real model's would be, never paid to anyone;
* budget: the project's budget account, which must equal the sum of all settled usage records, call by call.
An uncertain settlement (booked at its reserved maximum) stays in the report and is a problem until the owner accepted that amount
with a signed USAGE_RESOLUTION, which the report names; nothing is left out."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

EXACT_USD = 1e-6
# owner decision 22 of 2026-12-27 (E2E-09): said in every trial report, so that no run is read as evidence for this requirement
CONTEXT_MANAGEMENT = {"FR-CX-02": "NOT MET", "deferred_to": "the first complete paid run of phase 2, then the owner's decision (CR-0102)",
                      "why": "the agent runtime summarises its own history; the plane's context guard and archived compaction are built and "
                             "switched off"}
SYNTHETIC, PROVIDER = "TEST_DOUBLE", "PROVIDER"


def call_row(rec: Mapping[str, Any], run_id: str, source: str) -> dict[str, Any]:
    st, tok = rec["settlement"], rec["tokens"]
    return {"run": run_id, "call": rec["call_id"], "source": source,
            "in": sum(tok[k] for k in ("input_uncached", "input_cache_read", "input_cache_write")), "out": tok["output"] + tok["reasoning"],
            "usage": st["usage_status"], "basis": st["basis"], "reserved_usd": st["reserved_usd"],
            "charged_usd": st["charged_usd"], "uncertain_usd": st["uncertain_usd"]}


def accounting(records: Mapping[str, Iterable[Mapping[str, Any]]], provenance: Mapping[str, str], *,
               budget_account_usd: float, gateway_calls: Iterable[Mapping[str, Any]] = (),
               usage_problems: Iterable[str] = (), probe_usd: float = 0.0, earlier: Mapping[str, Any] | None = None,
               accepted_by_owner: Iterable[str] = ()) -> dict[str, Any]:
    """``records``: the usage records of every run of the project; ``provenance``: the recorded model source of each run;
    ``gateway_calls``: the calls the provider-facing gateways of this generation settled ({"usd"});
    ``probe_usd``: what this generation's protocol probe cost, the only provider call outside a run;
    ``earlier``: the same figures of the trial's earlier generations (`earlier_generations`), None for a first one;
    ``accepted_by_owner``: the call ids whose uncertain charge the owner accepted."""
    accepted = set(accepted_by_owner)
    calls = [call_row(rec, run, str(provenance.get(run) or "UNRECORDED")) for run in sorted(records) for rec in records[run]]
    gw = [float(c.get("usd") or 0.0) for c in gateway_calls]
    out: dict[str, Any] = {"calls": calls}
    for name, source in (("synthetic", SYNTHETIC), ("provider_runs", PROVIDER)):
        mine = [c for c in calls if c["source"] == source]
        out[name] = {"calls": len(mine), "usd": round(sum(c["charged_usd"] for c in mine), 6), "real_money": source == PROVIDER,
                     "uncertain_calls": sum(c["uncertain_usd"] > 0 for c in mine)}
    out["provider"] = {"calls": len(gw), "usd": round(sum(gw), 6), "probe_usd": round(probe_usd, 6), "real_money": True}
    before = earlier or {"calls": 0, "usd": 0.0, "probe_usd": 0.0, "problems": []}
    out["earlier"] = dict(before)
    out["trial"] = {"calls": before["calls"] + len(gw), "usd": round(before["usd"] + sum(gw), 6),
                    "probe_usd": round(before["probe_usd"] + probe_usd, 6)}
    out["accepted_by_owner"] = sorted(c["call"] for c in calls if c["call"] in accepted)
    settled = sum(c["charged_usd"] for c in calls)
    out["budget"] = {"usage_records_usd": round(settled, 6), "account_usd": round(float(budget_account_usd), 6)}
    problems = list(usage_problems) + list(before["problems"])
    problems += [f"call {c['call']}: {c['usage']} usage settled on basis {c['basis']}, {c['uncertain_usd']} USD uncertain"
                 for c in calls if c["call"] not in accepted
                 and (c["usage"] != "COMPLETE" or c["basis"] != "MEASURED" or c["uncertain_usd"] > 0)]
    problems += [f"call {c['call']}: the model behind its run is {c['source']}, neither {PROVIDER} nor {SYNTHETIC}"
                 for c in calls if c["source"] not in (PROVIDER, SYNTHETIC)]
    if abs(settled - float(budget_account_usd)) > EXACT_USD:
        problems.append(f"the usage records add up to {settled:.6f} USD, the project's budget account holds {budget_account_usd:.6f} USD")
    paid = out["trial"]
    if paid["calls"] and not out["provider_runs"]["calls"] and out["synthetic"]["calls"]:
        problems.append(f"a scripted run made {paid['calls']} provider calls")
    paid_runs = sum(c["charged_usd"] for c in calls if c["source"] == PROVIDER)
    if abs(paid["usd"] - paid["probe_usd"] - paid_runs) > EXACT_USD * (paid["calls"] + 1):
        problems.append(f"the provider was paid {paid['usd']:.6f} USD; the runs' records hold {paid_runs:.6f} and the probes "
                        f"{paid['probe_usd']:.6f} USD")
    out["problems"] = list(dict.fromkeys(problems))
    out["ok"] = not out["problems"]
    return out


def provider_total(report: Mapping[str, Any], earlier: Mapping[str, Any] | None) -> dict[str, Any]:
    """What a generation keeps for the next one: the provider's calls and money of the trial up to its end. Read from the gateways'
    own settled calls, so a generation whose plane never came up keeps its figures too. `upper_usd` also holds the calls that were still
    under way, `uncertain_usd` is the part of it that was booked at the highest price because the end of the call is not known."""
    before = earlier or {"calls": 0, "usd": 0.0, "probe_usd": 0.0}
    gw = [float(c.get("usd") or 0.0) for c in report.get("calls") or ()]
    upper = max(float(report.get("charged_upper_usd") or 0.0), sum(gw))        # a report without the figure: at least what was settled
    return {"calls": before["calls"] + len(gw), "usd": round(before["usd"] + sum(gw), 6),
            "upper_usd": round(before.get("upper_usd", before["usd"]) + upper, 6),
            "uncertain_usd": round(before.get("uncertain_usd", 0.0) + float(report.get("charged_uncertain_usd") or 0.0), 6),
            "probe_usd": round(before["probe_usd"] + float((report.get("protocol_probe") or {}).get("usd") or 0.0), 6)}


def earlier_figures(earlier: Mapping[str, Any] | None) -> dict[str, Any]:
    """What the trial booked before this generation, as :func:`provider_total` counts it."""
    return provider_total({}, earlier)


def earlier_generations(meta: Mapping[str, Any]) -> dict[str, Any] | None:
    """The provider figures the trial's identity record kept for its earlier generations, None in the first one. A generation that
    was lost, or that ended before these figures were kept, is a problem: its provider money is not known call by call."""
    history = meta.get("history") or ()
    if not history:
        return None
    kept = (meta.get("carried") or {}).get("provider")
    lost = [h.get("generation") for h in history if h.get("ended") == "LOST"]
    problems = [f"generation {g} was lost: what the provider charged in it is not known call by call" for g in lost]
    if kept is None and len(lost) < len(history):
        problems.append("the earlier generations kept no figure of what the provider charged")
    return {"calls": 0, "usd": 0.0, "probe_usd": 0.0, **(kept or {}), "problems": problems}
