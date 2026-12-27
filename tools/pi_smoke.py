#!/usr/bin/env python3
"""Real-model smoke run of the composed Pi path (S1.6.2; workstream C). Runs ONLY on the self-hosted runner, where
the model key lives (~/.config/asmh/anthropic-api-key, never in the repository or the cloud environment).

It is the composition of tests/dev/test_pi_composed.py with the scripted model replaced by the provider: the build
task is leased by the composed control plane, a real Pi container makes the edit through its harness tools, every
model call goes through B's RoutedGateway (pinned model, aggregate-ledger cover, per-call reservation on A's
BudgetControl, settlement from the provider's usage), and the task must end VERIFYING with calc.py fixed.

  python tools/pi_smoke.py --budget-usd 0.05 --ledger-file PATH [--model claude-haiku-5-5] [--key-file PATH]
      [--ledger-run URL]

--ledger-file (or $ASMH_MODEL_LEDGER) is REQUIRED: the copy of governance/budget/model-spend.json the workflow
fetched from the protected governance/phase1-controls ref to the runner's temp directory (cold review cp21 P1-1,
cold review 3 residual). There is no fallback to the dispatched checkout's ledger, and a path inside the checkout is
refused.

Before dispatch the run must have an OPEN entry in governance/budget/model-spend.json (reserved_usd >= budget),
added by workstream A on a governance branch; the gateway refuses every paid call otherwise (reservation_rules.evaluate
on the governance ledger copy, SMOKE purpose) and claims the reservation for this process in the runner's
consumed-reservation registry before the first call (single use: a second dispatch on it is refused), and
tools/model_budget.py check --reservation is the workflow's own gate. Prints one JSON report; exit 0 only
when the task reached VERIFYING within budget and the run's recorded model provenance is PROVIDER (real model).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# List prices, USD per million tokens (input, output[, long-prompt input, long-prompt output, threshold]); Haiku as
# the phase 0 trials (tools/bench_env.py TRIAL_PRICE), Sonnet/Opus as A's real-model trial harness.
PRICES = {"claude-haiku-5-5": (0.10, 0.50, 0.50, 2.50, 100_000),
          "claude-sonnet-5-5": (2.00, 10.00),
          "claude-opus-5-5": (4.00, 20.00)}
# Cache reads as a fraction of the input rate where it is not the gateway's default 0.1 (provider docs: 5% on
# Sonnet/Opus 5.5). Charged by B's Price.cache_read_factor.
CACHE_READ_FACTORS = {"claude-sonnet-5-5": 0.05, "claude-opus-5-5": 0.05}


def gateway_price(model: str):
    """B's gateway Price for `model`; a non-default cache-read factor needs B's Price.cache_read_factor (refused,
    never silently charged at the default, when the gateway has no such field)."""
    import dataclasses

    from asmh.security.gateway import Price
    extra = {}
    if model in CACHE_READ_FACTORS:
        if "cache_read_factor" not in {f.name for f in dataclasses.fields(Price)}:
            raise SystemExit(f"{model}: this gateway's Price has no cache_read_factor; compose B's change first")
        extra["cache_read_factor"] = CACHE_READ_FACTORS[model]
    return Price(*PRICES[model], **extra)


def ledger_file_problem(path: str | None) -> str | None:
    """Why `path` is not the governance ref's ledger copy this smoke may spend against (None: it may be used): no path
    given (no fallback to the checkout's governance/budget/model-spend.json), a path inside the dispatched checkout,
    or no such file."""
    if not path or not str(path).strip():
        return ("refused: no ledger file: give --ledger-file or ASMH_MODEL_LEDGER (the protected governance ref's "
                "model-spend.json as fetched by the workflow); the checkout's ledger is never used")
    p = Path(path).expanduser()
    if p.resolve().is_relative_to(ROOT.resolve()):
        return ("refused: the ledger file is inside the dispatched checkout; spend is authorised only by the protected "
                "governance ref's copy (fetched to the runner's temp directory)")
    if not p.is_file():
        return "refused: the ledger file does not exist"
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget-usd", type=float, required=True)
    ap.add_argument("--model", default="claude-haiku-5-5")
    ap.add_argument("--key-file", default=str(Path.home() / ".config/asmh/anthropic-api-key"))
    ap.add_argument("--ledger-run", default=None, help="aggregate-ledger run URL (default: this Actions run)")
    # cold review cp21 P1-1 (residual in cold review 3): the authoritative ledger is the governance ref's copy the
    # workflow fetched (pi-smoke.yml passes --ledger-file "$ASMH_MODEL_LEDGER"); never the dispatched checkout's file
    ap.add_argument("--ledger-file", default=os.environ.get("ASMH_MODEL_LEDGER"))
    a = ap.parse_args(argv)
    problem = ledger_file_problem(a.ledger_file)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    if not 0 < a.budget_usd <= 1.0:
        print("budget must be in (0, 1] USD for a smoke run", file=sys.stderr)
        return 2
    if a.model not in PRICES:
        print(f"no pinned price for {a.model}", file=sys.stderr)
        return 2
    # checkpoint 21 re-review CP21-04: before the key is looked at or anything paid is composed, this process's
    # execution identity must be trustworthy (a clean immutable checkout and an interpreter loading nothing outside
    # it, asmh.evals.execution_identity); then no __pycache__ file is read again. The report names the identity.
    from asmh.evals.execution_identity import ExecutionIdentityError, isolate_bytecode, require_trusted
    try:
        harness, interpreter = require_trusted(ROOT)
    except ExecutionIdentityError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    isolate_bytecode()
    # checkpoint 22 FEVALS-05 (owner 2026-12-18): no paid run without a fresh passing $0 replay of the current checks
    # over archived real agent output, of this commit, in this dispatch (tools/replay_checks.py)
    from asmh.evals.replay_gate import ReplayGateError, require_gate_pass
    try:
        # CP23-06: bound to this smoke's reservation (when the dispatch names one), run attempt and governance
        require_gate_pass(repo=ROOT, reservation=a.ledger_run)
    except ReplayGateError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    # V-VA-04 (owner decisions 4 and 21): the owner's own signatures of the protocol and of the data it sends, for this reservation
    from tests.dev.owner_paid_tool import OwnerProtocolRefused, require_owner
    try:
        signed = require_owner("pi_smoke", str(a.ledger_run or ""), budget_usd=a.budget_usd, model=a.model)
    except OwnerProtocolRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    key_file = Path(a.key_file)
    if not key_file.is_file():
        print("model key file missing: the smoke runs only on the self-hosted runner", file=sys.stderr)
        return 2
    ledger_run = a.ledger_run or "{}/{}/actions/runs/{}".format(os.environ.get("GITHUB_SERVER_URL", ""),
                                                                 os.environ.get("GITHUB_REPOSITORY", ""),
                                                                 os.environ.get("GITHUB_RUN_ID", ""))
    ledger = json.loads(Path(a.ledger_file).read_text())

    from asmh.adapters.api import model_provenance_of
    from asmh.core.api import InMemoryStateStore, ReadView, budget_account, thaw
    from asmh.security.gateway import GatewayConfig
    from asmh.security.model_routes import ModelRoute
    from tests.dev import test_pi_composed as T
    from tests.dev.test_integration_flow import Clock, to_implementation

    route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {a.model: gateway_price(a.model)},
                                                  a.budget_usd, lambda: key_file.read_text().strip()),
                       frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "PROJECT_MEMORY"}), "US", True, 30)
    clock, store = Clock(), None
    report: dict = {"model": a.model, "budget_usd": a.budget_usd, "ledger_run": ledger_run, "harness": harness, "owner_signed": signed,
                    "interpreter": {k: v for k, v in interpreter.items() if k != "unexpected"}}
    with tempfile.TemporaryDirectory(prefix="asmh-pi-smoke-") as tmp:
        store = InMemoryStateStore(clock=clock.dt)
        # the gateway re-checks the smoke's exact reservation (SMOKE purpose) in the ledger file before every call
        from asmh.security.api import RESERVATION_SMOKE
        p = T.PiPlatform(store, clock, Path(tmp), None, route=route, ledger=ledger, ledger_run=ledger_run,
                         ledger_path=Path(a.ledger_file), reservation_purpose=RESERVATION_SMOKE)
        gateways, errors = [], []
        build = p.gateway_for
        p.gateway_for = lambda req: gateways.append(_tap(build(req), errors, key_file)) or gateways[-1]
        try:
            _, impl = to_implementation(p, budget=T.BUDGET)
            p.tick()
            run = p.proj("task", impl).data["current_run_id"]
            p.tokens["wl-" + run] = run
            acks, start = [], p.adapter.start

            def recording_start(*args, **kw):          # the adapter's K1 answer, kept for the report
                ack = start(*args, **kw)
                acks.append({k: str(v)[:500] for k, v in dict(ack).items()})
                return ack
            p.adapter.start = recording_start
            p.launcher.launch(run)
            p.cp.dispatcher.drain()
            t0 = time.monotonic()
            # the start may still be in flight (outbox, sandbox, container): wait for the run to leave STARTING first
            for _ in range(60):
                if p.state("execution_run", run) != "STARTING":
                    break
                p.cp.dispatcher.drain()
                time.sleep(5)
            T.wait_for(lambda: p.state("task", impl) != "RUNNING" or not p.adapter.alive(run), timeout=600)
            T.wait_for(lambda: p.state("task", impl) != "RUNNING", timeout=20)
            with p.store.read() as u:
                acc = budget_account(ReadView(u), "run", run)
                provenance = model_provenance_of(ReadView(u), run)    # C6: must be PROVIDER for a real-model run
                outbox = [{"effect": i.effect, "status": str(getattr(i, "status", "")),
                           "error": str(i.last_error)[:1000]} for i in u.outbox.items() if i.last_error]
            recs = [r for g in gateways for r in g.gateway.records]
            report.update(adapter_acks=acks, outbox_errors=outbox, model_provenance=provenance, task_state=p.state("task", impl), run_state=p.state("execution_run", run),
                          wall_s=round(time.monotonic() - t0, 1),
                          calc_fixed=(p.wt / "calc.py").read_text() == "def add(a, b):\n    return a + b\n",
                          model_calls=len(recs), charged_usd=round(sum(r.charged_usd for r in recs), 6),
                          statuses=[r.status for r in recs],
                          run_account={k: thaw(v) for k, v in (acc or {}).items() if k in ("spent", "reserved")},
                          monitor_audit=thaw(p.proj("task", impl).data.get("monitor_audit") or []),
                          provider_errors=errors,
                          trajectory=[{"seq": e["seq"], "kind": e["kind"], "value": e["value"][:200]}
                                      for e in p.trajectory.events(run)])   # tool + path/command, never content
        finally:
            p.close()
            store.close()
    print(json.dumps(report, indent=1, default=str))
    ok = (report.get("task_state") == "VERIFYING" and report.get("charged_usd", 1e9) <= a.budget_usd
          and (report.get("model_provenance") or {}).get("model_source") == "PROVIDER")
    return 0 if ok else 1


def _tap(routed, errors: list, key_file: Path):
    """Keep the provider's answer to any failed call (status >= 400): its error type and message, cut to 1,000
    characters, with the credential redacted if it ever appeared. Request bodies are never printed."""
    from asmh.security.api import PinnedHTTPS
    gw = routed.gateway
    inner = gw.transport
    if not isinstance(inner, PinnedHTTPS):           # never tap (or relabel) anything but the provider transport
        raise SystemExit("smoke: the composed gateway does not forward to the provider (no PinnedHTTPS transport)")

    class Tapped(PinnedHTTPS):
        """The same pinned provider transport (same host, port, egress policy, TLS context), so the run's recorded
        model provenance stays PROVIDER; it only also keeps failed calls' provider errors."""
        def __call__(self, path, headers, body):
            status, ctype, rbody = super().__call__(path, headers, body)
            if status >= 400:
                text = rbody[:4000].decode("utf-8", errors="replace")
                try:
                    err = json.loads(text).get("error") or {}
                    text = json.dumps({"type": err.get("type"), "message": err.get("message")})
                except (ValueError, AttributeError):
                    pass
                key = key_file.read_text().strip()
                if key:
                    text = text.replace(key, "[REDACTED]")
                errors.append({"status": status, "path": path, "error": text[:1000]})
            return status, ctype, rbody

    tapped = Tapped.__new__(Tapped)
    tapped.__dict__.update(inner.__dict__)
    gw.transport = tapped
    return routed


if __name__ == "__main__":
    raise SystemExit(main())
