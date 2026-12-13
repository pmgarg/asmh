#!/usr/bin/env python3
"""Real-model smoke run of the composed Pi path (S1.6.2; workstream C). Runs ONLY on the self-hosted runner, where
the model key lives (~/.config/asmh/anthropic-api-key, never in the repository or the cloud environment).

It is the composition of tests/dev/test_pi_composed.py with the scripted model replaced by the provider: the build
task is leased by the composed control plane, a real Pi container makes the edit through its harness tools, every
model call goes through B's RoutedGateway (pinned model, aggregate-ledger cover, per-call reservation on A's
BudgetControl, settlement from the provider's usage), and the task must end VERIFYING with calc.py fixed.

  python tools/pi_smoke.py --budget-usd 0.05 [--model claude-haiku-5-5] [--key-file PATH] [--ledger-run URL]
  python tools/pi_smoke.py --budget-usd 0.50 --flow greenfield [--request TEXT]   (four pre-build stages)

Before dispatch the run must have an OPEN entry in governance/budget/model-spend.json (reserved_usd >= budget),
added by workstream A on a governance branch; the gateway refuses to start otherwise (aggregate_cover), and
tools/model_budget.py check --usd <budget> is the workflow's own first step. Prints one JSON report; exit 0 only
when the task reached VERIFYING within budget.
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

# Claude Haiku 5.5 rates as used by the phase 0 trials (tools/bench_env.py TRIAL_PRICE), USD per million tokens.
PRICES = {"claude-haiku-5-5": (0.10, 0.50, 0.50, 2.50, 100_000)}
GREENFIELD_REQUEST = ("Build a small expense approval HTTP API. Employees submit expenses (amount, currency, "
                      "description); their manager approves or rejects each pending expense; every decision is "
                      "recorded in an audit log; finance can export approved expenses as CSV.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget-usd", type=float, required=True)
    ap.add_argument("--model", default="claude-haiku-5-5")
    ap.add_argument("--key-file", default=str(Path.home() / ".config/asmh/anthropic-api-key"))
    ap.add_argument("--ledger-run", default=None, help="aggregate-ledger run URL (default: this Actions run)")
    ap.add_argument("--ledger-file", default=str(ROOT / "governance/budget/model-spend.json"))
    ap.add_argument("--flow", choices=("build", "greenfield"), default="build",
                    help="build: one IMPLEMENTATION task fixes calc.py; greenfield: a request taken through "
                         "DISCOVERY, ELICITATION, DESIGN and PLANNING by proposals (tests/dev/greenfield.py)")
    ap.add_argument("--request", default=GREENFIELD_REQUEST, help="greenfield: the accepted project request text")
    a = ap.parse_args(argv)
    if not 0 < a.budget_usd <= 1.0:
        print("budget must be in (0, 1] USD for a smoke run", file=sys.stderr)
        return 2
    if a.model not in PRICES:
        print(f"no pinned price for {a.model}", file=sys.stderr)
        return 2
    key_file = Path(a.key_file)
    if not key_file.is_file():
        print("model key file missing: the smoke runs only on the self-hosted runner", file=sys.stderr)
        return 2
    ledger_run = a.ledger_run or "{}/{}/actions/runs/{}".format(os.environ.get("GITHUB_SERVER_URL", ""),
                                                                 os.environ.get("GITHUB_REPOSITORY", ""),
                                                                 os.environ.get("GITHUB_RUN_ID", ""))
    ledger = json.loads(Path(a.ledger_file).read_text())

    from asmh.core.api import InMemoryStateStore, ReadView, budget_account, thaw
    from asmh.security.gateway import GatewayConfig, Price
    from asmh.security.model_routes import ModelRoute
    from tests.dev import test_pi_composed as T
    from tests.dev.test_integration_flow import Clock, to_implementation

    per_run = a.budget_usd / (4 if a.flow == "greenfield" else 1)     # each run's gateway cap: the sum stays in budget
    route = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {a.model: Price(*PRICES[a.model])},
                                                  per_run, lambda: key_file.read_text().strip()),
                       frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "PROJECT_MEMORY"}), "US", True, 30)
    clock, store = Clock(), None
    report: dict = {"model": a.model, "budget_usd": a.budget_usd, "ledger_run": ledger_run, "flow": a.flow}
    if a.flow == "greenfield":
        return _greenfield(a, route, ledger, ledger_run, key_file, report)
    with tempfile.TemporaryDirectory(prefix="asmh-pi-smoke-") as tmp:
        store = InMemoryStateStore(clock=clock.dt)
        p = T.PiPlatform(store, clock, Path(tmp), None, route=route, ledger=ledger, ledger_run=ledger_run)
        gateways, errors = [], []
        build = p.gateway_for
        p.gateway_for = lambda req: gateways.append(_tap(build(req), errors, key_file)) or gateways[-1]
        try:
            _, impl = to_implementation(p, budget=T.BUDGET)
            p.tick()
            run = p.proj("task", impl).data["current_run_id"]
            p.tokens["wl-" + run] = run
            p.launcher.launch(run)
            p.cp.dispatcher.drain()
            t0 = time.monotonic()
            T.wait_for(lambda: p.state("task", impl) != "RUNNING" or not p.adapter.alive(run), timeout=600)
            T.wait_for(lambda: p.state("task", impl) != "RUNNING", timeout=20)
            with p.store.read() as u:
                acc = budget_account(ReadView(u), "run", run)
            recs = [r for g in gateways for r in g.gateway.records]
            report.update(task_state=p.state("task", impl), run_state=p.state("execution_run", run),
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
    ok = report.get("task_state") == "VERIFYING" and report.get("charged_usd", 1e9) <= a.budget_usd
    return 0 if ok else 1


def _greenfield(a, route, ledger, ledger_run, key_file: Path, report: dict) -> int:
    """The four pre-build stages with the real model (tests/dev/greenfield.py: what the driver stands in for is
    listed in its report). Exit 0 only when every stage's run completed, every stage committed at least one ACCEPTED
    proposal, the project reached IMPLEMENTATION with at least one admitted IMPLEMENTATION task, within budget."""
    from asmh.core.api import InMemoryStateStore
    from tests.dev import greenfield as G
    from tests.dev.test_integration_flow import Clock

    clock = Clock()
    with tempfile.TemporaryDirectory(prefix="asmh-pi-greenfield-") as tmp:
        store = InMemoryStateStore(clock=clock.dt)
        p = G.platform(store, clock, Path(tmp), None, route=route, ledger=ledger, ledger_run=ledger_run)
        gateways, errors = [], []
        build = p.gateway_for
        p.gateway_for = lambda req: gateways.append(_tap(build(req), errors, key_file)) or gateways[-1]
        try:
            # each planning task runs under the project budget (A's planning_task.create): a Pi conversation resends
            # its history, so tokens are the binding dimension; dollars stay bounded by each run's gateway cap
            flow = G.flow(p, a.request, timeout=600,
                          budget={"tokens": 1_500_000, "cost_usd": a.budget_usd, "wall_seconds": 3600})
            recs = [r for g in gateways for r in g.gateway.records]
            report.update(flow, model_calls=len(recs), charged_usd=round(sum(r.charged_usd for r in recs), 6),
                          statuses=[r.status for r in recs], provider_errors=errors,
                          stand_ins=G.__doc__.split("Between stages", 1)[1].split("Used by", 1)[0].strip())
        finally:
            p.close()
            store.close()
    print(json.dumps(report, indent=1, default=str))
    stages = report.get("stages") or []
    ok = (len(stages) == len(G.STAGES) and "stopped" not in report
          and all(s["run_state"] == "COMPLETED" and any(x["status"] == "ACCEPTED" for x in s["acks"]) for s in stages)
          and report.get("project_state") == "IMPLEMENTATION"
          and any(t["kind"] == "IMPLEMENTATION" for t in report.get("tasks") or ())
          and report.get("charged_usd", 1e9) <= a.budget_usd)
    return 0 if ok else 1


def _tap(routed, errors: list, key_file: Path):
    """Keep the provider's answer to any failed call (status >= 400): its error type and message, cut to 1,000
    characters, with the credential redacted if it ever appeared. Request bodies are never printed."""
    gw = routed.gateway
    inner = gw.transport

    def transport(path, headers, body):
        status, ctype, rbody = inner(path, headers, body)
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
    gw.transport = transport
    return routed


if __name__ == "__main__":
    raise SystemExit(main())
