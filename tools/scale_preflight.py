"""Scale preflight at no model cost (cp21; owner: "our tests only use small requests, so size failures are found in
paid runs"; reviewer: a zero-cost preflight before every paid run). Runs tests/dev/test_cp21_scale_preflight.py:
a 32-requirement project built with the plane's own context builders, every growing stage dispatched to the REAL Pi
runtime container (asmh-pi-runtime image, Docker) with the scripted model, and every size limit on the way (argument
and environment strings, run files, Pi's maxTokens and context window, the model channel, the gateway's request
limit, K1 message limits, the control channel, the first call's reservation against the task budget).

Prints sizes, counts, statuses and reasons only, never a prompt or bundle (this repository's job logs are public),
then one FINDING line per recorded finding. Exit status: pytest's (a size failure stops the paid run); with
--strict, also 1 when any finding is recorded, and 2 unless ASMH_MODEL_ID and ASMH_MODEL_BUDGET_USD are both set
(the paid run's gate: .github/workflows/real-model-trial.yml runs it with --strict before the paid step, fed the
dispatch's model, what this generation may spend, and as ASMH_TRIAL_BUDGET_USD the whole trial's budget: a task has 60% of
that one in every generation, so a resume is measured by it (V-P1B-05). A rest that no longer holds the dearest first call is a
NOTE, not a finding: a trial that only waited for a person needs no agent run.

  python tools/scale_preflight.py [--report PATH] [--strict] [-- PYTEST_ARGS...]
      (ASMH_MODEL_ID and ASMH_MODEL_BUDGET_USD name the paid run's model and budget; defaults claude-haiku-5-5, 10)
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = "tests/dev/test_cp21_scale_preflight.py"


def findings(report: dict) -> list[str]:
    """One line per finding in the report: a limit that cut, mangled or hid something without refusing the run."""
    out = []
    stages = report.get("stages") or {}
    for name, s in sorted(stages.items()):
        if s.get("cut_items"):
            out.append(f"{name}: {s['cut_items']} context item(s) cut at the per-item cap "
                       f"(by kind {json.dumps(s.get('cut_by_kind') or {}, sort_keys=True)})")
        if s.get("python_repr_items"):
            out.append(f"{name}: {s['python_repr_items']} context item(s) show nested data as a Python repr")
        if s.get("gateway_redactions"):
            out.append(f"{name}: the gateway changed the prompt ({s['gateway_redactions']} redaction(s))")
    for name, b in sorted((report.get("boundaries") or {}).items()):
        f = b.get("finding") if isinstance(b, dict) else None
        if f and f != "ok":
            out.append(f"{name}: {f}")
    fc = (report.get("boundaries") or {}).get("first_call_reservation") or {}
    # the DISPATCHED model only (cold review P1-7: with --strict a Haiku dispatch at USD 3 was blocked because Opus
    # would need USD 4.95; the other models' minimum budgets stay in the report's table)
    model, need = fc.get("model"), (fc.get("min_budget_usd_by_model") or {}).get(fc.get("model"))
    if isinstance(need, (int, float)) and isinstance(fc.get("budget_usd"), (int, float)) and need > fc["budget_usd"]:
        out.append(f"first_call_reservation: {model} needs a budget of at least USD {need} at this scale "
                   f"(this run: USD {fc['budget_usd']})")
    return out


def notes(report: dict) -> list[str]:
    """What the person should know about a resume that is not refused for it."""
    fc = (report.get("boundaries") or {}).get("first_call_reservation") or {}
    rest, most = fc.get("allowance_usd"), fc.get("max_usd")
    if rest is None or most is None or most <= rest:
        return []
    return [f"USD {rest} of the trial's budget is left, and the dearest first call of an agent run reserves up to USD {most}: such a run is "
            "refused BUDGET_EXHAUSTED; what needs no agent run goes on"]


def public_summary(report: dict) -> dict:
    """Numbers and statuses only."""
    keep = ("bundle_bytes", "items", "cut_items", "python_repr_items", "prompt_bytes", "config_bytes",
            "prompt_tokens_upper_bound", "first_request_bytes", "first_gateway_bytes", "gateway_max_request_bytes",
            "request_headroom", "gateway_redactions", "max_tokens", "context_window", "model_calls", "run_s",
            "first_call_reservation_usd", "task_budget_usd", "write_factor")
    stages = {k: {f: v[f] for f in keep if f in v} for k, v in sorted((report.get("stages") or {}).items())}
    return {"stages": stages, "boundaries": report.get("boundaries") or {}}


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    extra: list[str] = []
    if "--" in args:
        i = args.index("--")
        args, extra = args[:i], args[i + 1:]
    strict = "--strict" in args
    if strict:
        args.remove("--strict")
    report = None
    if "--report" in args:
        i = args.index("--report")
        report = Path(args[i + 1])
        del args[i:i + 2]
    if args:
        print(f"usage: scale_preflight.py [--report PATH] [--strict] [-- PYTEST_ARGS...] (unknown: {args})")
        return 2
    # cold review P1-7: as the paid run's gate the preflight measures the DISPATCHED model and budget, never the
    # defaults: --strict refuses to run without both named
    unset = [k for k in ("ASMH_MODEL_ID", "ASMH_MODEL_BUDGET_USD") if not os.environ.get(k)]
    if strict and unset:
        print(f"SCALE PREFLIGHT: FAIL: --strict needs the paid run's {' and '.join(unset)} (the dispatch's model and "
              f"budget): no paid run")
        return 2
    if strict and os.environ.get("ASMH_TRIAL_BUDGET_USD"):
        try:
            whole, rest = float(os.environ["ASMH_TRIAL_BUDGET_USD"]), float(os.environ["ASMH_MODEL_BUDGET_USD"])
            wrong = not 0 < rest <= whole < float("inf")
        except ValueError:
            wrong = True
        if wrong:
            print("SCALE PREFLIGHT: FAIL: ASMH_TRIAL_BUDGET_USD is not a budget that holds this generation's ASMH_MODEL_BUDGET_USD: no paid run")
            return 2
    if report is None:
        report = Path(tempfile.mkdtemp(prefix="asmh-scale-")) / "scale-preflight.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.unlink(missing_ok=True)
    env = {**os.environ, "ASMH_SCALE_REPORT": str(report), "PYTHONPATH": str(ROOT)}
    t0 = time.monotonic()
    rc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", MODULE, *extra],
                        cwd=ROOT, env=env).returncode
    took = round(time.monotonic() - t0, 1)
    if not report.is_file():
        print(f"SCALE PREFLIGHT: FAIL: no report written (pytest exit {rc}, {took} s)")
        return rc or 1
    data = json.loads(report.read_text())
    print(json.dumps(public_summary(data), indent=1, sort_keys=True))
    found = findings(data)
    for line in found:
        print(f"FINDING: {line}")
    for line in notes(data):
        print(f"NOTE: {line}")
    if rc != 0:
        print(f"SCALE PREFLIGHT: FAIL: a size boundary failed (pytest exit {rc}, {took} s): no paid run")
        return rc
    if strict and found:
        print(f"SCALE PREFLIGHT: FAIL: {len(found)} finding(s) with --strict ({took} s)")
        return 1
    print(f"SCALE PREFLIGHT: PASS ({took} s, {len(found)} finding(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
