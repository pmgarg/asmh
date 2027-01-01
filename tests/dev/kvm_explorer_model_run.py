"""S2.8.1 development run of the model-driven exploratory policy on the REAL sample product (named kvm_*.py so the CI suite never
collects it; the real-model dispatch workflow runs it by path on the owner's runner).

Question it answers: with the deterministic sweep first and the model choosing the adaptive actions, does the model policy find
the seeded defects (in particular the non-ASCII input crash, which the sweep alone misses) and raise no confirmed finding on the
clean product, within a small budget?

Every model call goes through one budgeted gateway on the owner's ledger reservation (tests/dev/paid_gateway.py: pinned model, settlement
from the provider's usage) shared by all seven runs, so the budget is the total. The key is the broker service's where one is set up,
otherwise read from the runner's key file at call time; it never enters the repository, the logs or a command line.
DEVELOPMENT evidence only: no preregistration, no held-out grading.

Needs Docker and the runner image (tools/build_runner_image.sh).

  ASMH_MODEL_BUDGET_USD=<usd> ASMH_LEDGER_RUN=<reservation> ASMH_MODEL_LEDGER=<file> \\
  [ASMH_MODEL_ID=claude-haiku-5-5] [ASMH_KVM_REPORT=<out.json>] \\
  [ASMH_MODEL_KEY_FILE=~/.config/asmh/anthropic-api-key] python -m pytest -q -p no:cacheprovider tests/dev/kvm_explorer_model_run.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from asmh.verify.explorer_job import ExplorationJob, ModelPolicy, job_inputs
from asmh.verify.product_runtime import ProductSandbox, run_lifecycle
from tests.dev.kvm_real_model_trial import MODEL_ID
from tests.dev.owner_paid_tool import owner_signed_run
from tests.dev.paid_gateway import paid_gateway

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_explorer_job import REAL_EXPECT, real_snapshot  # noqa: E402
from test_product_runtime import SERVICES  # noqa: E402
from test_product_validation import real_manifest  # noqa: E402

MAX_CALLS_PER_RUN = 12


def test_model_policy_explores_the_real_product_within_budget(tmp_path):
    budget = float(os.environ["ASMH_MODEL_BUDGET_USD"])
    assert 0 < budget <= 5.0, "a development run stays under the owner's USD 5 no-approval limit"
    # owner decisions 4 and 21: the protocol and the data, signed for exactly this run
    protocol, _signed = owner_signed_run("kvm_explorer_model_run", os.environ["ASMH_LEDGER_RUN"], budget_usd=budget, model=MODEL_ID)
    with paid_gateway(protocol) as gw:
        report = explore(gw, budget, tmp_path)
    assert report["model_calls"] > 0, report
    assert report["charged_usd"] <= budget, report["charged_usd"]
    assert unmeasured(report) == [], unmeasured(report)                                    # DEC28-14: before any count of false alarms
    assert report["runs"]["clean"]["findings"] == [], report["runs"]["clean"]              # no confirmed false alarm


def unmeasured(report: dict) -> list[str]:
    """Why the runs of a report say nothing about the explorer (FR-VR-34, FR-EV-21). "No finding" on the clean product counts only when that product
    started healthy, the exploration ran to its end and the model chose its actions; a product with a seeded defect was measured when
    the exploration of it ran. A run that is absent, broke off or never started is named, not read as a result."""
    out = []
    for name in ("clean", *REAL_EXPECT):
        r = report["runs"].get(name) or {"error": "never run"}
        if r.get("error"):
            out.append(f"{name}: {r['error']}")
        elif bad := sorted(f"{k} {v}" for k, v in (r["lifecycle"] or {"HEALTH": "never asked"}).items() if v != "PASS") or r["findings"] is None:
            out.append(f"{name}: the product did not start healthy: {bad}")
        elif name == "clean" and (r["incomplete"] or not r["complete"]):
            out.append(f"{name}: the exploration did not complete: {r['incomplete']}")
        elif not (used := r["model_usage"] or {}).get("calls") or used.get("fell_back"):
            out.append(f"{name}: the model did not choose the actions: {used}")
    return out


def explore(gw, budget: float, tmp_path: Path) -> dict:
    report_path = Path(os.environ.get("ASMH_KVM_REPORT", tmp_path / "explorer-model-run.json"))
    report: dict = {"format": "asmh-explorer-model-run/1", "commit": os.environ.get("GITHUB_SHA"), "model": MODEL_ID,
                    "budget_usd": budget, "ledger_run": os.environ["ASMH_LEDGER_RUN"],
                    "evidence_class": "DEVELOPMENT (not qualified)", "runs": {}}
    m = real_manifest()
    try:
        for variant in [None, *REAL_EXPECT]:
            name = variant or "clean"
            work = Path(tempfile.mkdtemp(prefix="asmh-xm-"))
            try:
                pol = ModelPolicy(gw.handle, model=MODEL_ID, max_calls=MAX_CALLS_PER_RUN)
                with ProductSandbox(real_snapshot(work, variant), m, SERVICES, packaged=True) as sb:
                    life = run_lifecycle(sb.act, m)
                    r = ExplorationJob(sb.act, job_inputs(m), policy=pol).run() if life.get("HEALTH") == "PASS" else None
                report["runs"][name] = {
                    "lifecycle": life, "complete": r and r["complete"], "incomplete": r and r["incomplete"],
                    "findings": r and [(f["class"], f["where"], f["source"]) for f in r["findings"]],         # None: never explored
                    "unconfirmed_model_hypotheses": sum(1 for u in (r or {}).get("unconfirmed", []) if u.get("source") == "model"),
                    "expected_found": bool(variant is None or REAL_EXPECT[variant] & {f["class"] for f in (r or {}).get("findings", [])}),
                    "found_by_model_actions": sorted({f["class"] for f in (r or {}).get("findings", []) if f["source"] in ("adaptive", "model")}),
                    "adaptive_actions": r and r["adaptive_actions"], "model_usage": r and r["model_usage"]}
            except Exception as e:                              # a run that cannot start is reported, the others still run
                report["runs"][name] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
    finally:
        recs = gw.records
        report.update(model_calls=len(recs), charged_usd=round(sum(r.charged_usd for r in recs), 6),
                      refused=sum(1 for r in recs if r.refused), statuses=sorted({str(r.status) for r in recs}))
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=1, sort_keys=True, default=str))
    return report
