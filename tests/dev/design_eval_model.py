"""S2.4.1, S2.4.2: the phase 2 design evaluation set with a REAL model as the designer. A PAID run, never collected by default and never
started by the implementation. The one command, by the owner or with the owner's budget, is a dispatch on the runner that holds the key:

    gh workflow run real-model-trial.yml --ref <branch> -f test=tests/dev/kvm_rm_design_eval.py \\
        -f ledger_run=<open reservation> -f budget_usd=<USD, at most 10> -f model=<model id>

Before anything is sent the owner signs twice (owner decisions EV2-09 and 21; review finding V-TB-04): the evaluation protocol for this
reservation (tools/reviewer_cli.py protocol-review --scope <ledger_run>, merged to the governance ref), and, while the run waits, the
admission of the set's data at its exact digest (tools/owner_round.py on the run's state directory).

The workflow sets ASMH_MODEL_BUDGET_USD, ASMH_LEDGER_RUN, ASMH_MODEL_LEDGER and ASMH_MODEL_ID; without a budget, a reservation and the
ledger this file refuses before anything is read or sent (`paid_run`). Every call goes through the budgeted gateway every paid run uses
(asmh.security.model_routes.RoutedGateway): the reservation is read again and the call's worst case is held before it is forwarded; a call
that does not fit ends the run. At most 3 calls for a case's design and 3 for its plan; ASMH_DESIGN_EVAL_CASES=id,id takes fewer cases, and
a report of fewer cases than the set does not pass.

The folder `design-eval` in the reservation's state directory on the runner (or ASMH_DESIGN_EVAL_OUT) outlives the job. It keeps every answer
as it comes (answers.jsonl), observations.json after every case, and the report, which can be made again without a model:
``python -m asmh.arch.design_eval score evals/design/phase2-dev <folder>/observations.json``. A run that broke off is finished by the same
command on a new reservation: it takes over the finished cases of earlier runs of the same set, model and commit, and pays for the others
only. The case that was under way is asked again (at most 5 answers): its answers name ids of a project that is gone."""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping

from asmh.arch.design_eval import load_set, score_set
from asmh.core.api import InMemoryStateStore, PolicyDenied, new_id
from asmh.evals.review_files import write_text_atomic
from tests.dev import owner_admission
from tests.dev import test_integration_flow as F
from tests.dev.design_eval_world import SET, ModelDesigner, run_case
from tests.dev.paid_gateway import paid_gateway

MAX_USD = 10.0                    # the owner's approval for one development run (2026-12-15)
MAX_TOKENS = 16_000
CLASSES = frozenset({"SPEC", "SOURCE_CODE"})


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
    """``complete(prompt) -> text`` over the budgeted gateway. A provider that is busy or away for a moment is asked again, each time as a call
    of its own inside the reservation. Any other answer but 200 (the budget is used up, a refusal, an outage that lasts) ends the run: it is no
    answer of the designer."""
    WAITS_S = (5.0, 20.0, 60.0)

    def __init__(self, gateway: Any):
        from tests.dev.kvm_real_model_trial import MODEL_ID
        self.model, self.gateway = MODEL_ID, gateway

    def __call__(self, prompt: str) -> str:
        body = {"model": self.model, "max_tokens": MAX_TOKENS, "messages": [{"role": "user", "content": prompt}]}
        for wait in (*self.WAITS_S, None):
            status, _type, raw = self.gateway.handle("/v1/messages", {"content-type": "application/json"}, json.dumps(body).encode())
            if wait is None or b"budget_exhausted" in raw or not (status == 429 or status >= 500):
                break
            time.sleep(wait)
        if status != 200:
            raise RuntimeError(f"the model gateway answered {status}: {raw[:300]!r}")
        return "".join(b.get("text", "") for b in json.loads(raw).get("content") or () if b.get("type") == "text")

    def spent(self) -> dict[str, Any]:
        rows = self.gateway.records
        return {"model": self.model, "calls": len(rows), "charged_usd": round(sum(r.charged_usd for r in rows), 6),
                "input_tokens": sum(r.input_tokens for r in rows), "output_tokens": sum(r.output_tokens for r in rows)}


def owner_admits(protocol: Any, trust: Any, state: Path, wait: float) -> str:
    """The owner's signature that this set's texts may go to the provider, on a project of the run's own. Returns the project's id.
    Every case is played on a throwaway plane in memory; this one admission, bound to the set's digest, is what the paid run rests on."""
    if why := protocol.problems(trust):
        raise PolicyDenied("refused: " + "; ".join(why) + "; nothing was sent", issues=why)
    people = owner_admission.owners(trust, state / "review")
    if not people:
        raise PolicyDenied("refused: no active owner in the governance register can admit the set's data; nothing was sent")
    eval_set, project = load_set(SET), new_id("prj")
    p = F.Platform(InMemoryStateStore(), F.Clock(), **owner_admission.plane_kw(trust, people))
    try:
        owner_admission.admit(p.cp, project, state, people, what=f"the synthetic requests and files of the design evaluation set {eval_set['id']}, version "
                              f"{eval_set['version']}, {eval_set['digest']}", source="evals/design/phase2-dev", protocol=protocol.protocol,
                              trial_id="design-eval", arm="F", wait=wait)
        if why := p.cp.data_admission_problems(project):
            raise PolicyDenied("refused: " + "; ".join(why) + "; nothing was sent", issues=why)
    finally:
        p.store.close()
    return project


def finished_before(root: Path, same: Mapping[str, str]) -> dict[str, dict[str, Any]]:
    """The cases that earlier runs of the `same` set, model and commit finished, by the runner's kept folders (one per reservation)."""
    found: dict[str, dict[str, Any]] = {}
    for of in sorted(root.glob("*/design-eval/of.json")):
        try:
            if json.loads(of.read_text()) == same:
                found |= {o["case"]: o for o in json.loads((of.parent / "observations.json").read_text())}
        except (OSError, ValueError) as e:                 # cut off while it was written: that run's cases are asked again
            print(f"not taken over: {of.parent}: {e}", flush=True)
    return found


def evaluate(complete: Any, out: Path, work: Path, registry: Any, cases: str = "", before: Mapping[str, dict[str, Any]] | None = None,
             of: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Every chosen case with the model as the designer, but for those finished `before`. Each answer and each finished case is kept at once."""
    out.mkdir(parents=True, exist_ok=True)
    eval_set, before = load_set(SET), before or {}
    chosen = [c for c in cases.split(",") if c] or sorted(eval_set["cases"])
    seen = [before[c] for c in chosen if c in before]

    def kept(prompt: str) -> str:
        text = complete(prompt)
        with open(out / "answers.jsonl", "a") as fh:
            fh.write(json.dumps({"case": cid, "prompt": prompt, "answer": text}) + "\n")
        return text
    try:
        (out / "of.json").unlink(missing_ok=True)          # never this name over another run's observations
        write_text_atomic(out / "observations.json", json.dumps(seen, indent=1))
        write_text_atomic(out / "of.json", json.dumps(of or {}))
        for cid in [c for c in chosen if c not in before]:
            seen.append(run_case(eval_set["cases"][cid], ModelDesigner(kept), work / cid, registry))
            write_text_atomic(out / "observations.json", json.dumps(seen, indent=1))
    finally:
        report = {**score_set(eval_set, seen), "observed": [o["case"] for o in seen], "spend": complete.spent(),
                  "taken_over": [o["case"] for o in seen if o["case"] in before]}
        (out / "report.json").write_text(json.dumps(report, indent=1))
    return report


def test_the_set_with_the_configured_model(tmp_path, base_registry):
    from asmh.evals.reviewers import ReviewerTrust
    from tests.dev import kvm_real_model_trial as K
    from tests.dev import protected_composition as PC
    from tests.dev.owner_protocol import PaidRun, owner_signed_protocol
    run = paid_run(os.environ)
    # EV2-09, CR-0098: signed for exactly this run, or nothing is opened
    cases = os.environ.get("ASMH_DESIGN_EVAL_CASES", "")
    protocol = owner_signed_protocol(PaidRun(K.base_reservation(run["reservation"]), run["budget_usd"], "tests/dev/design_eval_model.py", K.MODEL_ID,
                                             {"cases": "+".join(c for c in cases.split(",") if c) or "all"}))        # a comma parts the owner's line
    PC.with_deployed_keys(K.require_protected_runner)
    kept, state = os.environ.get("ASMH_KVM_REPORT"), K.run_state(run["reservation"])
    out = Path(os.environ.get("ASMH_DESIGN_EVAL_OUT") or state / "design-eval")
    of = {"set": load_set(SET)["digest"], "model": K.MODEL_ID,
          "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=SET, check=True, capture_output=True, text=True).stdout.strip()}
    before = finished_before(state.parent, of)
    try:
        with paid_gateway(protocol, classes=CLASSES) as g:      # no way to the provider: nobody is asked to sign
            owner_admits(protocol, ReviewerTrust(K._governance_register()), state, owner_admission.wait_s())
            report = evaluate(Completion(g), out, tmp_path / "w", base_registry, cases, before, of)
    finally:
        if kept and (out / "report.json").is_file():      # the workflow prints this file, also of a run that broke off
            Path(kept).write_text((out / "report.json").read_text())
    assert report["passed"], json.dumps(report["cases"], indent=1)
