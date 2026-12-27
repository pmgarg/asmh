"""S2.7.6: the research-to-code slice with a real model, on the owner's KVM runner only (named kvm_*.py: never collected by the
suite; dispatched with .github/workflows/real-model-trial.yml, input `test` = this file). It has NOT been run. The harness is
tests/dev/research_slice.py; the environment is that of kvm_real_model_trial.py plus [ASMH_SLICE_ARCHIVE], where the finished
slice is archived for its review (default `slices` beside the trial's kept state). The archive holds what the protected stores keep sealed,
opened, so it must be on the runner's encrypted storage; the run is refused before anything is spent where it is not.

Money: two OPEN reservations of the governance ledger, both checked before anything is spent. The dispatch's own
(`ledger_run`, purpose naming real-model-trial.yml) carries the full run; `<ledger_run>-baseline` (purpose naming "benchmark",
workstream A or EXIT, reserved_usd at least the dispatch budget) carries the standalone baseline. Each arm may spend up to the
dispatch budget, so a slice costs at most twice that. A continuation `<ledger_run>-resume-<N>` uses the same baseline
reservation: the baseline runs once, after the full run has ended for good.

A job that ended after the full run and before the baseline (cancelled, killed, or with too little of its 180 minutes left) is completed by a
dispatch on `<ledger_run>-baseline` itself with the full run's budget: the baseline and the archive, nothing else. A baseline whose process
ended in the middle counts as wholly spent; the next is `<ledger_run>-baseline-2`. The workflow's gate asks that the reservation dispatched
names real-model-trial.yml in its purpose, beside "benchmark".

The owner's signatures before anything is spent: the evaluation protocol for BOTH reservations in one review (tools/reviewer_cli.py
protocol-review --scope <ledger_run> --scope <ledger_run>-baseline), merged to the governance ref; then, while the run waits, the data
admission of the baseline's project and that of the full run's (tools/owner_round.py brings both).

Baseline sessions run in one Firecracker microVM each, on the same runtime, image and pinned artefacts as the full run's
builders (asmh.evals.arm_isolation); its spend is in the slice's report (`slice.cost_usd.baseline`) for the ledger.

The person decides with signed files, each named with its command in the job log: stakeholder map and requirement review
(REQUIREMENT REVIEW lines), claim check (CLAIM CHECK), tier 1 tests, design mapping and other approvals (APPROVAL REVIEW),
source review; at the end `python tools/reviewer_cli.py slice-review --archive <dir>`."""
from __future__ import annotations

import json
import os
import time
from dataclasses import replace
from pathlib import Path

from tests.dev import kvm_real_model_trial as K            # first: checks the process's execution identity
from asmh.core.api import workdirs
from tests.dev import owner_admission
from tests.dev import protected_composition as PC
from tests.dev import research_slice as S
from tests.dev.paid_gateway import key_places, provider_key
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_pi_composed import pi_image  # noqa: F401

PROGRAM = "tests/dev/kvm_rm_research_slice.py"            # what the owner signs as the program; the attended file names itself


STARTED, JOB_S = time.monotonic(), (180 - 15) * 60.0       # the job's limit in the workflow, less what comes before and after this process


def time_left() -> float:
    return JOB_S - (time.monotonic() - STARTED)


def signed_runs(run: str, budget: float, program: str) -> tuple:
    """What the owner signed the protocol for: both arms, or the baseline that is run alone (tests/dev/research_slice.pair)."""
    from tests.dev.owner_protocol import PaidRun
    paid = PaidRun(S.trial_of(run), budget, program, K.MODEL_ID)
    return tuple(replace(paid, reservation=r) for r in dict.fromkeys((run if run == S.baseline_run(run) else paid.reservation, S.baseline_run(run))))


def baseline_controls(*, ledger_run: str, key: Path | None, runtime, image: str, protocol=None):
    """Baseline(controls=...): the provider's route on the baseline's own reservation, and one sandbox per session made by
    `runtime(recorder)` from `image`. `key` None: through the broker service, under the owner's signed `protocol`, once the full run has
    given its session back."""
    from asmh.evals import protected_roots
    from asmh.evals.arm_isolation import MicrovmSessionIsolation
    from asmh.evals.arm_runner import ModelConfiguration
    from asmh.security.api import IsolationRecorder, RunRequirements

    def controls(root: Path, cp, budget: float) -> dict:
        real = K._real_model(budget, S.baseline_run(ledger_run), key, [], protocol=protocol, later=True,
                              before=None if ledger_run == S.baseline_run(ledger_run) else (S.trial_of(ledger_run), budget))
        roots = {"format": "asmh-protected-roots/1", "roots": [{"purpose": p, "path": str(root / "protected" / p)}
                                                               for p in protected_roots.PURPOSES]}
        for r in roots["roots"]:
            Path(r["path"]).mkdir(parents=True)
        return dict(routes=(real["route"],), ledger=real["ledger"], ledger_run=real["ledger_run"], ledger_path=real["ledger_path"],
                    transports=real["transports"], requirements=RunRequirements(frozenset({"SOURCE_CODE"})),
                    isolation=MicrovmSessionIsolation(runtime(IsolationRecorder(cp.engine)), image, root / "iso"),
                    protected_roots=roots, secret_paths=key_places(key),
                    model=ModelConfiguration(K.MODEL_ID, 32000, "profile:research-slice"))
    return controls


def baseline_owner(protocol, register, producer) -> S.BaselineOwner:
    """The owner's part of the paid baseline: as the full run's, never a synthetic key and never without data protection."""
    def protect(plane, project: str, ends: list):
        zone = None
        if PC.zones_deployed():                                    # its wrapping keys lie with the signer service (owner choice A)
            zone = PC.SignerZone(project=project, operations=PC.operations_project())
            ends.append(zone.close)
        return K._data_protection({}, plane, producer, required=True, keys=zone and zone.keys)
    return S.BaselineOwner(protocol, register, protect=protect, wait_s=owner_admission.wait_s())


def test_the_research_to_code_slice(producer, verifier, monkeypatch, pi_image):  # noqa: F811
    from asmh.evals.replay_gate import require_gate_pass
    from asmh.evals.reviewers import ReviewerTrust
    from asmh.security.api import MicrovmRuntime
    from tests.dev.acceptance_run import refuse_recorded_suite
    from tests.dev.owner_policy import owner_signed_policy
    from tests.dev.owner_protocol import owner_signed_protocol
    run = os.environ["ASMH_LEDGER_RUN"]
    require_gate_pass(repo=K.ROOT, reservation=run)
    refuse_recorded_suite(S.trial_of(run))                 # its QA is the development stand-in
    budget = float(os.environ["ASMH_MODEL_BUDGET_USD"])
    assert 0 < budget <= 10.0, "a development run stays within the owner's USD 10 per-run approval (2026-12-15 14:02 UTC)"
    key = provider_key()                                           # None: the broker service has it
    artefacts, rootfs = Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_TRIAL_ROOTFS"])
    register = ReviewerTrust(K._governance_register())
    owner_trust, owner_bundle, activation = owner_signed_policy()          # never the synthetic development keys; refused before spending
    paid, *also = signed_runs(run, K.whole_budget(run, budget), PROGRAM)
    protocol = owner_signed_protocol(paid, also=tuple(also))               # EV2-09, CR-0098: signed for both arms
    PC.with_deployed_keys(K.require_protected_runner)
    K.require_product_vm(artefacts, rootfs)
    vms = str(workdirs.make("vms", short=True))                      # short: the VMs' sockets must fit an AF_UNIX path
    archive, rep = S.drive(
        ledger_run=run, budget=budget, state=K.run_state(S.trial_of(run)), time_left=time_left, provenance="PROVIDER", research=S.settings(),
        archive_root=Path(os.environ.get("ASMH_SLICE_ARCHIVE") or K.run_state(S.trial_of(run)).parent / "slices"),
        baseline_controls=baseline_controls(ledger_run=run, key=key, image=pi_image, protocol=protocol,
                                            runtime=lambda rec: MicrovmRuntime(artefacts, vms, recorder=rec)),
        baseline_python="python3",
        plane=lambda allowance, trial_budget, gateways: {"pi": True, "microvm": {"artefacts": artefacts, "rootfs": rootfs},
                                                         "real_model": K._real_model(allowance, run, key, gateways, limits_budget=trial_budget, protocol=protocol)},
        policy_bundle=(owner_trust, owner_bundle), policy_activation=activation, protocol=protocol,
        baseline_owner=baseline_owner(protocol, register, producer),
        monkeypatch=monkeypatch, producer=producer, verifier=verifier, carry_of=K._pi_carry,
        environment=lambda variant: K._environment(variant, artefacts, rootfs, pi_image), process={"github_run": os.environ.get("GITHUB_RUN_ID")},
        anchor_witness=K.owner_checkpointed_anchor_problems)                                       # CR-0070: every paid resume
    out = {"archive": str(archive), "outcome": rep["outcome"], "resumable": rep["resumable"], "slice": rep.get("slice"), "baseline_left": rep.get("baseline_left"),
           "open": S.SA.slice_problems(archive) if archive else None}
    print(json.dumps(out, indent=1, default=str))
    if os.environ.get("ASMH_KVM_REPORT"):
        Path(os.environ["ASMH_KVM_REPORT"]).write_text(json.dumps({**out, "report": rep}, indent=1, default=str))
    assert K.microvm_problems(rep) == [], K.microvm_problems(rep)          # CP33-IR01: one by one, the finished product included
    if (arm := rep.get("baseline")) is not None:                    # an unfinished slice is a pause; a baseline that failed is a red job
        assert arm["result"] != "INFRASTRUCTURE_FAILURE", rep["baseline_left"]
        assert S.broker_problems(arm) == []
