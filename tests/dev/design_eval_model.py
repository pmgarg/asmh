"""S2.4.1, S2.4.2: the phase 2 design evaluation set with a REAL model as the designer. A PAID run, never collected by default and never
started by the implementation. The one command, by the owner or with the owner's budget, is a dispatch on the runner that holds the key:

    gh workflow run real-model-trial.yml --ref <branch> -f test=tests/dev/kvm_rm_design_eval.py \\
        -f ledger_run=<open reservation> -f budget_usd=<USD, at most 10> -f model=<model id>

The workflow sets ASMH_MODEL_BUDGET_USD, ASMH_LEDGER_RUN, ASMH_MODEL_LEDGER and ASMH_MODEL_ID; without a budget, a reservation and the
ledger this file refuses before anything is read or sent (`paid_run`). Every call goes through the budgeted gateway every paid run uses
(asmh.security.model_routes.RoutedGateway): the reservation is read again and the call's worst case is held before it is forwarded; a call
that does not fit ends the run. At most 3 calls for a case's design and 3 for its plan; ASMH_DESIGN_EVAL_CASES=id,id takes fewer cases, and
a report of fewer cases than the set does not pass.

The folder ASMH_DESIGN_EVAL_OUT (default: beside ASMH_KVM_REPORT) keeps observations.json after every case and the report, which
can be made again without a model: ``python -m asmh.arch.design_eval score evals/design/phase2-dev <folder>/observations.json``."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Mapping

from asmh.arch.design_eval import load_set, score_set
from asmh.core.api import PolicyDenied
from tests.dev.design_eval_world import SET, ModelDesigner, run_case

MAX_USD = 10.0                    # the owner's approval for one development run (2026-12-15)
MAX_TOKENS = 16_000


def paid_run(env: Mapping[str, str]) -> dict[str, Any]:
    """What the run may spend and on which reservation; PolicyDenied when any of it is missing or not usable."""
    try:
        budget = float(env.get("ASMH_MODEL_BUDGET_USD") or "")
    except ValueError:
        budget = 0.0
    if not 0 < budget <= MAX_USD:                         # NaN fails both comparisons
        raise PolicyDenied(f"refused: a run with a model needs ASMH_MODEL_BUDGET_USD above 0 and at most {MAX_USD:g}; nothing was sent")
    missing = [k for k in ("ASMH_LEDGER_RUN", "ASMH_MODEL_LEDGER") if not env.get(k)]
    if missing:
        raise PolicyDenied(f"refused: a run with a model needs {' and '.join(missing)} (an open reservation of the budget ledger); nothing was sent")
    return {"budget_usd": budget, "reservation": env["ASMH_LEDGER_RUN"], "ledger": Path(env["ASMH_MODEL_LEDGER"])}


class Completion:
    """``complete(prompt) -> text`` over the budgeted gateway. Any answer but 200 (the budget is used up, a refusal, an outage) ends the
    run: it is no answer of the designer."""

    def __init__(self, run: Mapping[str, Any], key_file: Path, transport: Any = None):
        from asmh.security.api import RESERVATION_TRIAL
        from asmh.security.gateway import GatewayConfig, Price
        from asmh.security.model_routes import ModelRoute, RoutedGateway, RunRequirements
        from tests.dev.kvm_real_model_trial import CACHE_READ, MODEL_ID, PRICES
        cache = {"cache_read_factor": CACHE_READ[MODEL_ID]} if MODEL_ID in CACHE_READ else {}
        config = GatewayConfig("api.anthropic.com", {MODEL_ID: Price(*PRICES[MODEL_ID], **cache)}, run["budget_usd"], lambda: key_file.read_text().strip())
        self.model = MODEL_ID
        self.gateway = RoutedGateway(run["reservation"], RunRequirements(frozenset({"SPEC", "SOURCE_CODE"})), (
            ModelRoute("anthropic", config, frozenset({"SPEC", "SOURCE_CODE"}), "US", True, 30),), {},
            {} if transport is None else {"anthropic": transport}, ledger_path=run["ledger"], reservation_purpose=RESERVATION_TRIAL)

    def __call__(self, prompt: str) -> str:
        body = {"model": self.model, "max_tokens": MAX_TOKENS, "messages": [{"role": "user", "content": prompt}]}
        status, _type, raw = self.gateway.handle("/v1/messages", {"content-type": "application/json"}, json.dumps(body).encode())
        if status != 200:
            raise RuntimeError(f"the model gateway answered {status}: {raw[:300]!r}")
        return "".join(b.get("text", "") for b in json.loads(raw).get("content") or () if b.get("type") == "text")

    def spent(self) -> dict[str, Any]:
        rows = self.gateway.records
        return {"model": self.model, "calls": len(rows), "charged_usd": round(sum(r.charged_usd for r in rows), 6),
                "input_tokens": sum(r.input_tokens for r in rows), "output_tokens": sum(r.output_tokens for r in rows)}


def evaluate(complete: Any, out: Path, work: Path, registry: Any, cases: str = "") -> dict[str, Any]:
    """Every chosen case with the model as the designer; the observations are kept after each, so that a stopped run loses no paid answer."""
    out.mkdir(parents=True, exist_ok=True)
    eval_set = load_set(SET)
    seen: list[dict[str, Any]] = []
    try:
        for cid in [c for c in cases.split(",") if c] or sorted(eval_set["cases"]):
            seen.append(run_case(eval_set["cases"][cid], ModelDesigner(complete), work / cid, registry))
            (out / "observations.json").write_text(json.dumps(seen, indent=1))
    finally:
        report = {**score_set(eval_set, seen), "observed": [o["case"] for o in seen], "spend": complete.spent()}
        (out / "report.json").write_text(json.dumps(report, indent=1))
    return report


def test_the_set_with_the_configured_model(tmp_path, base_registry):
    run = paid_run(os.environ)
    key_file = Path(os.environ.get("ASMH_MODEL_KEY_FILE", Path.home() / ".config/asmh/anthropic-api-key"))
    assert key_file.is_file(), "the model key lives only on the self-hosted runner"
    kept = os.environ.get("ASMH_KVM_REPORT")
    out = Path(os.environ.get("ASMH_DESIGN_EVAL_OUT") or (Path(kept).parent / "design-eval" if kept else tmp_path / "out"))
    try:
        report = evaluate(Completion(run, key_file), out, tmp_path / "w", base_registry, os.environ.get("ASMH_DESIGN_EVAL_CASES", ""))
    finally:
        if kept and (out / "report.json").is_file():      # the workflow prints this file, also of a run that broke off
            Path(kept).write_text((out / "report.json").read_text())
    assert report["passed"], json.dumps(report["cases"], indent=1)
