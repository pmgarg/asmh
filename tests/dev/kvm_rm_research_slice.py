"""S2.7.6: the research-to-code slice with a real model, on the owner's KVM runner only (named kvm_*.py: never collected by the
suite). It has NOT been run. The harness is tests/dev/research_slice.py; the environment is that of kvm_real_model_trial.py plus

  ASMH_BASELINE_LEDGER_RUN=<reservation>   the standalone baseline's own reservation (purpose BENCHMARK), of the same amount
  [ASMH_SLICE_ARCHIVE=~/asmh-slice-archive]

  python -m pytest -q -s -p no:cacheprovider tests/dev/kvm_research_slice.py

Both arms may each spend up to ASMH_MODEL_BUDGET_USD, so a slice costs at most twice that. A paid baseline is refused before
anything is spent while no qualified microVM session isolation exists for comparison arms
(asmh.evals.arm_runner.MICROVM_SESSION_GAP). The person decides on the runner with signed files: requirement review and
stakeholder map, claim check (`reviewer_cli.py claim-check`), source review; at the end `reviewer_cli.py slice-review`."""
from __future__ import annotations

import json
import os
from pathlib import Path

from tests.dev import kvm_real_model_trial as K            # first: checks the process's execution identity
from tests.dev import research_slice as S
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_pi_composed import pi_image  # noqa: F401


def test_the_research_to_code_slice(producer, verifier, policy_trust, signed_base, monkeypatch, pi_image):  # noqa: F811
    from asmh.evals import protected_roots
    from asmh.evals.arm_runner import ModelConfiguration, NamespaceIsolation
    from asmh.evals.replay_gate import require_gate_pass
    from asmh.security.api import RunRequirements
    run = os.environ["ASMH_LEDGER_RUN"]
    require_gate_pass(repo=K.ROOT, reservation=run)
    budget = float(os.environ["ASMH_MODEL_BUDGET_USD"])
    assert 0 < budget <= 10.0, "a development run stays within the owner's USD 10 per-run approval (2026-12-15 14:02 UTC)"
    key = Path(os.environ.get("ASMH_MODEL_KEY_FILE", Path.home() / ".config/asmh/anthropic-api-key"))
    assert key.is_file(), "the model key lives only on the self-hosted runner"
    artefacts, rootfs = Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_TRIAL_ROOTFS"])
    K._governance_register()

    def controls(root: Path) -> dict:
        real = K._real_model(budget, os.environ["ASMH_BASELINE_LEDGER_RUN"], key, [])
        roots = {"format": "asmh-protected-roots/1", "roots": [{"purpose": p, "path": str(root / "protected" / p)}
                                                               for p in protected_roots.PURPOSES]}
        for r in roots["roots"]:
            Path(r["path"]).mkdir(parents=True)
        return dict(routes=(real["route"],), ledger=real["ledger"], ledger_run=real["ledger_run"], ledger_path=real["ledger_path"], transports={},
                    requirements=RunRequirements(frozenset({"SOURCE_CODE"})), isolation=NamespaceIsolation(root / "iso"), protected_roots=roots,
                    secret_paths=(str(key.parent),), model=ModelConfiguration(K.MODEL_ID, 32000, "profile:research-slice"))
    archive, rep = S.drive(
        ledger_run=run, budget=budget, state=K.run_state(run), provenance="PROVIDER", research=S.settings(),
        archive_root=Path(os.environ.get("ASMH_SLICE_ARCHIVE") or Path.home() / "asmh-slice-archive"), baseline_controls=controls,
        plane=lambda allowance, trial_budget, gateways: {"pi": True, "microvm": {"artefacts": artefacts, "rootfs": rootfs},
                                                         "real_model": K._real_model(allowance, run, key, gateways, limits_budget=trial_budget)},
        policy_bundle=(policy_trust, signed_base), monkeypatch=monkeypatch, producer=producer, verifier=verifier, carry_of=K._pi_carry,
        environment=lambda variant: K._environment(variant, artefacts, rootfs, pi_image), process={"github_run": os.environ.get("GITHUB_RUN_ID")})
    print(json.dumps({"archive": str(archive), "outcome": rep["outcome"], "resumable": rep["resumable"], "slice": rep.get("slice"),
                      "open": S.SA.slice_problems(archive) if archive else None}, indent=1, default=str))
