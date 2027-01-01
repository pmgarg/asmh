#!/usr/bin/env python3
"""FR-EV-04 reconciliation (phase 0 exit review): every metric of the catalogue marked phase0_baseline: true, recovered
from the RETAINED execution records only (no model call, no new trial, nothing estimated).

Sources (descriptive, CR-0006; each keeps its own environment digest and is never pooled with another):
  R1 candidates/cr-0006-baseline/report.json   run 48878798478, 11 tasks x 4 configurations x 5 trials (original grading)
  R2 candidates/review-05/regrade-report.json   run 48933278735, isolated regrade of R1's 7 single-step tasks, no spend
  R3 candidates/review-05/multistep-report.json run 48933288088, corrected multi-step executor, 4 multi-step tasks
  R4 (optional) --usage JSON from tools/usage_summary.py over the runner's retained gateway usage logs

Each metric gets a status: RECOVERED (value from a source), NONE_BY_CONSTRUCTION (the measured pipeline has no such
event, so the observed value is 0), PENDING_USAGE_LOGS (recoverable from the retained host-side usage logs, not yet
read), UNAVAILABLE (no retained record measures it; a deferral to S1.15.2 needs owner approval).

  fr_ev04_reconcile.py [--usage usage-48878798478.json ...] --out DIR
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from pathlib import Path
from statistics import fmean

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "R1": ("candidates/cr-0006-baseline/report.json", "48878798478", "CR-0006 baseline, original grading"),
    "R2": ("candidates/review-05/regrade-report.json", "48933278735", "isolated regrade of R1 single-step tasks"),
    "R3": ("candidates/review-05/multistep-report.json", "48933288088", "corrected multi-step executor"),
}
UNAVAILABLE_WHY = {
    "agent.constraint_adherence_strict": "the phase 0 corpus has no constraint records (C06.3 constraint checking is a later-phase component); hidden tests are not a substitute",
    "agent.constraint_adherence_ccr": "as agent.constraint_adherence_strict",
    "product.nfr_targets_met": "no phase 0 task states NFR targets and no NFR measurement ran",
    "product.security_defects": "no security scan ran in the baseline pipeline",
    "product.architecture_violations": "compiled architecture checks do not exist before phase 2; none ran",
}
ZERO_WHY = {
    "delivery.human_review_time": "the baseline pipeline has no human review step; no human time was spent in any trial",
    "delivery.interventions": "the baseline pipeline has no human intervention point; no trial was touched by a person",
}


def _load(rel: str) -> dict:
    """A retained report whose content is still what its own digest says (P0B-10)."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from asmh.evals.api import verify_report_digest
    rep = json.loads((ROOT / rel).read_text())
    if not verify_report_digest(rep):
        raise SystemExit(f"refused: {rel} is not the report its report_digest names (altered)")
    return rep


def _usage(path: Path) -> dict:
    """A usage summary (tools/usage_summary.py) that is what its digest says, of the source report it names."""
    u = json.loads(path.read_text())
    if u.get("digest") != "sha256:" + hashlib.sha256(json.dumps({k: v for k, v in u.items() if k != "digest"}, sort_keys=True).encode()).hexdigest():
        raise SystemExit(f"refused: {path} is not the usage summary its digest names (altered)")
    if u.get("source") not in SOURCES or u.get("report_digest") != _load(SOURCES[u["source"]][0])["report_digest"]:
        raise SystemExit(f"refused: {path} is of another report than source {u.get('source')}")
    return u


def _kinds(task: str) -> dict[str, str]:
    data = tomllib.loads((ROOT / "evals/corpus" / task / "tests/tests.toml").read_text())
    return {t["id"]: t.get("kind", "") for t in data.get("test", [])}


def _detail(t: dict) -> dict:
    d = t.get("detail") or ""
    return json.loads(d) if d.startswith("{") else {}


def _r(x: float | None) -> float | None:
    return None if x is None else round(x, 6)


def per_config(src: dict, fn) -> dict:
    return {c["id"]: fn(c) for c in src["configurations"]}


def compute(usage: list[dict]) -> dict:
    r = {k: _load(v[0]) for k, v in SOURCES.items()}
    kinds = {t: _kinds(t) for s in r.values() for t in s["admissions"]}
    out: dict[str, dict] = {}

    def put(mid, status, values=None, note=""):
        out[mid] = {"status": status, "values": values or {}, "note": note}

    put("agent.task_success", "RECOVERED",
        {k: per_config(s, lambda c: _r(c["mean"])) for k, s in r.items()},
        "mean hidden-test success per configuration; R1 graded before the IR18/IR19 corrections, R2/R3 after")

    def recovery(c):
        ms = c.get("metrics_summary") or {}
        return _r(ms.get("recovered_rate"))
    put("agent.recovery_rate", "RECOVERED", {"R3": per_config(r["R3"], recovery)},
        "multi-step tasks only (a recovery needs a failed step); single-step tasks have no intermediate step")
    put("agent.cost_per_run_usd", "RECOVERED",
        {k: per_config(s, lambda c: _r(c["spend_usd"] / c["n_trials"])) for k, s in (("R1", r["R1"]), ("R3", r["R3"]))},
        "model spend per trial; infrastructure (owner's runner) not metered, human time zero")

    ms = lambda key: (lambda c: _r((c.get("metrics_summary") or {}).get(key)))
    put("multistep.per_step_success", "RECOVERED", {"R3": per_config(r["R3"], ms("per_step_success_rate"))})
    put("multistep.cumulative_regression", "RECOVERED", {"R3": per_config(r["R3"], ms("cumulative_regression_rate"))})
    put("multistep.whole_sequence_success", "RECOVERED",
        {"R3": per_config(r["R3"], ms("strict_sequence_success_rate"))},
        "strict: every step passing at its own time and at the end")

    def proj(key):
        def f(c):
            v = (c.get("metrics_summary") or {}).get(key)
            return v if not isinstance(v, dict) else {"rate": _r(v["rate"]), "applicable": v["applicable"]}
        return f
    for mid, key in (("project.build_success", "BUILD_SUCCESS"), ("project.requirement_coverage", "REQUIREMENT_COVERAGE"),
                     ("project.public_interface_compatibility", "PUBLIC_INTERFACE_COMPATIBILITY"),
                     ("project.repo_integration", "REPO_INTEGRATION"),
                     ("project.complete_product_success", "COMPLETE_PRODUCT_SUCCESS")):
        put(mid, "RECOVERED", {k: per_config(r[k], proj(key)) for k in ("R2", "R3")},
            "R2 = 7 single-step tasks, R3 = 4 multi-step tasks; separate environments, not pooled")

    def final_outcomes(t):
        steps = ((t.get("metrics") or {}).get("per_step_outcomes") or {})
        return steps[max(steps, key=int)] if steps else None

    def hidden_rate(c):
        ok = tot = 0
        for t in c["trials"]:
            fo = final_outcomes(t)
            if fo is None:
                continue
            tot += len(fo)
            ok += sum(1 for v in fo.values() if v == "passed")
        return _r(ok / tot) if tot else None
    put("product.hidden_acceptance_pass_rate", "RECOVERED", {k: per_config(r[k], hidden_rate) for k in ("R2", "R3")},
        "hidden tests passing in the final state over all admitted hidden tests (trials pooled per configuration)")

    def regression(c):
        n = bad = 0
        for t in c["trials"]:
            fo = final_outcomes(t)
            if fo is None:
                continue
            n += 1
            k = kinds[t["task"]]
            seq = (t.get("metrics") or {}).get("sequence") or {}
            p2p_broken = any(v != "passed" and k.get(tid) == "p2p" for tid, v in fo.items())
            bad += bool(p2p_broken or seq.get("cumulative_regression"))
        return _r(bad / n) if n else None
    put("product.regression_rate", "RECOVERED", {k: per_config(r[k], regression) for k in ("R2", "R3")},
        "share of trials whose change breaks a previously passing test: a pass-to-pass test failing in the final "
        "state, or (multi-step) an earlier step's test failing later")

    def cost_per_verified(c):
        ms_ = c.get("metrics_summary") or {}
        cps = ms_.get("COMPLETE_PRODUCT_SUCCESS") or {}
        if cps.get("not_established"):                # V-UC-01: how many are complete is not known, so no cost of one
            return {"spend_usd": _r(c["spend_usd"]), "verified": None, "usd_per_verified": None}
        verified = round((cps.get("rate") or 0) * cps.get("applicable", 0))
        return {"spend_usd": _r(c["spend_usd"]), "verified": verified,
                "usd_per_verified": _r(c["spend_usd"] / verified) if verified else None}
    put("business.cost_per_verified_project_usd", "RECOVERED",
        {k: per_config(r[k], cost_per_verified) for k in ("R2", "R3")},
        "model spend over trials with complete product success (phase 0 has no gates, so complete product success "
        "stands for 'passing all mandatory gates'); human time 0 at USD 75/h; runner infrastructure not metered; "
        "R2 spend is R1's original spend for those trials (the regrade spent nothing)")

    for mid, why in ZERO_WHY.items():
        put(mid, "NONE_BY_CONSTRUCTION", {k: per_config(s, lambda c: 0) for k, s in r.items()}, why)

    def calls(c):
        xs = [sum(s.get("calls", 0) for s in _detail(t).get("samples", [])) for t in c["trials"]]
        return {"per_trial_mean": _r(fmean(xs)), "total": sum(xs)} if xs else None
    put("cost.llm_invocations", "RECOVERED", {k: per_config(r[k], calls) for k in ("R1", "R3")},
        "model calls through the gateway; one component (the agent runtime) in phase 0")
    put("cost.usd_per_component", "RECOVERED",
        {k: per_config(r[k], lambda c: {"agent_runtime": _r(c["spend_usd"])}) for k in ("R1", "R3")},
        "phase 0 baselines have a single model-using component (the agent runtime under test)")

    def retry(c):
        tot = extra = 0.0
        for t in c["trials"]:
            sp = [s.get("spend", 0.0) for s in _detail(t).get("samples", [])]
            tot += sum(sp)
            extra += sum(sp[1:])
        return _r(extra / tot) if tot else None
    put("cost.retry_overhead", "RECOVERED",
        {k: per_config(r[k], retry) for k in ("R1", "R3")},
        "spend on repeated samples (samples after the first) over total spend; refinement and self-review rounds "
        "inside one sample are not separable in the retained records and are counted as first-attempt spend")

    def pareto(src):
        pts = [(c["id"], c["mean"], c["spend_usd"]) for c in src["configurations"]]
        front = [p for p in pts if not any(q[1] >= p[1] and q[2] <= p[2] and (q[1] > p[1] or q[2] < p[2]) for q in pts)]
        return {"points": [{"configuration": i, "success": _r(m), "spend_usd": _r(s)} for i, m, s in pts],
                "frontier": sorted(i for i, _, _ in front)}
    put("cost.pareto_frontier", "RECOVERED", {k: pareto(r[k]) for k in ("R1", "R3")},
        "success against model spend per configuration within one source")

    if usage:
        tok, eff = {}, {}
        for u in usage:
            tok[u["source"]] = {c: v["tokens"] for c, v in u["configurations"].items()}
            eff[u["source"]] = {c: v["cache_efficiency"] for c, v in u["configurations"].items()}
        put("cost.tokens_per_component", "RECOVERED", tok, "from the host-written gateway usage logs (agent runtime)")
        put("cost.cache_efficiency", "RECOVERED", eff, "cache-read tokens over all input tokens")
    else:
        for mid in ("cost.tokens_per_component", "cost.cache_efficiency"):
            put(mid, "PENDING_USAGE_LOGS", {}, "per-call token counts are in the host-written usage.jsonl of each "
                "retained sample on the owner's runner; read with tools/usage_summary.py (no model spend)")
    for mid, why in UNAVAILABLE_WHY.items():
        put(mid, "UNAVAILABLE", {}, why)
    return out


def catalogue_ids() -> list[str]:
    import yaml
    cat = yaml.safe_load((ROOT / "asmh/evals/contracts/metric-catalogue.yaml").read_text())
    return [m["id"] for m in cat["metrics"] if m.get("phase0_baseline")]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--usage", action="append", default=[])
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    usage = [_usage(Path(p)) for p in a.usage]
    res = compute(usage)
    want = catalogue_ids()
    missing, extra = sorted(set(want) - set(res)), sorted(set(res) - set(want))
    if missing or extra:
        print(f"catalogue mismatch: missing {missing}, extra {extra}", file=sys.stderr)
        return 2
    doc = {"requirement": "FR-EV-04", "purpose": "DESCRIPTIVE (CR-0006); sources are never pooled",
           "sources": {k: {"file": v[0], "run": f"https://github.com/pmgarg/asmh/actions/runs/{v[1]}", "what": v[2],
                           "environment_digest": _load(v[0])["environment_digest"],
                           "report_digest": _load(v[0])["report_digest"],
                           # P0EV-01, owner decision 31: candidates/cr-0006-baseline/QUARANTINE.md
                           "grading": _load(v[0]).get("grading") or "in the candidate's process: scores quarantined, descriptive only"}
                       for k, v in SOURCES.items()},
           "metrics": {m: res[m] for m in want}}
    if usage:
        for u in usage:
            doc["sources"][u["source"]]["usage_summary"] = {"run": u["run"], "digest": u["digest"],
                                                            "problems": len(u.get("problems", []))}
    counts: dict[str, int] = {}
    for m in want:
        counts[res[m]["status"]] = counts.get(res[m]["status"], 0) + 1
    doc["summary"] = counts
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "fr-ev-04-reconciliation.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(json.dumps(counts, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
