"""S2.7.4: one paired DEVELOPMENT run of the draft task S2-T2 on simdjson with a real model, on the owner's KVM runner only (never
collected by the suite; dispatched with .github/workflows/real-model-trial.yml, input `test` = this file). It has NOT been run.
What it is not: slice evidence (tests/dev/slice2_pair.py says why; the task is a draft, one trial per arm, public criteria only).

Money: as kvm_rm_research_slice.py, two OPEN reservations: the dispatch's own (real-model-trial.yml) for the full run and
`<ledger_run>-baseline` (purpose "benchmark") for the baseline, each at least the dispatch budget. At most twice the budget is spent.
A pair that was cut off after the full run goes on as that file says. The owner's signatures (protocol for both reservations, one data admission per arm) and the archive's place are that file's too.

Isolation: the agents of both arms run in Firecracker microVMs on the same image. The C++ build and tests of the verifier, and the
development grader, run in containers (asmh.verify.native_verify has no microVM path), so the trial's evidence class stays below
qualification whatever the outcome.

The images the workflow does not build (C++ agent, C++ toolchains, C++ verifier, ABI analyzer) are built here before anything is
spent, from their own build scripts; the pinned simdjson commit is fetched once, named by its hash. The person decides with signed
files, each printed with its command (REQUIREMENT REVIEW, APPROVAL REVIEW, source review): among them the first API baseline of the
library, which only an architect can accept."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from tests.dev import kvm_real_model_trial as K            # first: checks the process's execution identity
from asmh.core.api import workdirs
from tests.dev import slice2_pair as P
from tests.dev.kvm_rm_research_slice import baseline_controls, baseline_owner, signed_runs, time_left
from tests.dev.paid_gateway import provider_key
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_pi_composed import pi_image  # noqa: F401

TASK = "S2-T2-compatible-api-extension"
PROGRAM = "tests/dev/kvm_rm_slice2_t2.py"                 # what the owner signs as the program; the attended file names itself
IMAGES = {P.NATIVE_IMAGE: "asmh/verify/images/cxx-verifier/build.sh", "asmh-abi-analyzer:dev": "asmh/verify/images/abi/build.sh",
          P.AGENT_IMAGE: "tools/build_pi_cxx_image.sh"}


def build_images() -> None:
    for tag, script in IMAGES.items():
        if subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode:
            subprocess.run(["bash", str(K.ROOT / script)], check=True, timeout=1800)


def test_the_paired_simdjson_extension_task(producer, verifier, monkeypatch, pi_image):  # noqa: F811
    from asmh.evals.replay_gate import require_gate_pass
    from asmh.evals.reviewers import ReviewerTrust
    from asmh.security.api import MicrovmRuntime
    from tests.dev import protected_composition as PC
    from tests.dev.acceptance_run import refuse_recorded_suite
    from tests.dev.owner_policy import owner_signed_policy
    from tests.dev.owner_protocol import owner_signed_protocol
    run = os.environ["ASMH_LEDGER_RUN"]
    require_gate_pass(repo=K.ROOT, reservation=run)
    refuse_recorded_suite(P.S.trial_of(run))                 # its QA is the development stand-in
    budget = float(os.environ["ASMH_MODEL_BUDGET_USD"])
    assert 0 < budget <= 10.0, "a development run stays within the owner's USD 10 per-run approval (2026-12-15 14:02 UTC)"
    key = provider_key()                                           # None: the broker service has it
    artefacts, rootfs = Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_TRIAL_ROOTFS"])
    register = ReviewerTrust(K._governance_register())
    owner_trust, owner_bundle, activation = owner_signed_policy()          # never the synthetic development keys; refused before spending
    paid, *also = signed_runs(run, K.whole_budget(run, budget), PROGRAM)
    protocol = owner_signed_protocol(paid, also=tuple(also))               # EV2-09, CR-0098: signed for both arms
    PC.with_deployed_keys(K.require_protected_runner)
    build_images()
    K.require_product_vm(artefacts, rootfs)
    P.source()
    vms = str(workdirs.make("vms", short=True))                      # short: the VMs' sockets must fit an AF_UNIX path
    archive, rep = P.drive(
        TASK, ledger_run=run, budget=budget, state=K.run_state(P.S.trial_of(run)), time_left=time_left, baseline_python="python3",
        archive_root=Path(os.environ.get("ASMH_SLICE_ARCHIVE") or K.run_state(P.S.trial_of(run)).parent / "slices"),
        baseline_controls=baseline_controls(ledger_run=run, key=key, image=P.AGENT_IMAGE, protocol=protocol,
                                            runtime=lambda rec: MicrovmRuntime(artefacts, vms, recorder=rec)),
        plane=lambda allowance, trial_budget, gateways: {
            "pi": True, "microvm": {"artefacts": artefacts, "rootfs": rootfs, "image": P.AGENT_IMAGE},
            "real_model": K._real_model(allowance, run, key, gateways, limits_budget=trial_budget, protocol=protocol)},
        policy_bundle=(owner_trust, owner_bundle), policy_activation=activation, protocol=protocol,
        baseline_owner=baseline_owner(protocol, register, producer),
        monkeypatch=monkeypatch, producer=producer, verifier=verifier, carry_of=K._pi_carry,
        environment=lambda variant: K._environment(variant, artefacts, rootfs, P.AGENT_IMAGE), process={"github_run": os.environ.get("GITHUB_RUN_ID")},
        anchor_witness=K.owner_checkpointed_anchor_problems)                                       # CR-0070: every paid resume
    out = {"archive": str(archive), "outcome": rep["outcome"], "resumable": rep["resumable"], "slice": rep.get("slice"), "baseline_left": rep.get("baseline_left")}
    print(json.dumps(out, indent=1, default=str))
    if os.environ.get("ASMH_KVM_REPORT"):
        Path(os.environ["ASMH_KVM_REPORT"]).write_text(json.dumps({**out, "report": rep}, indent=1, default=str))
    assert K.microvm_problems(rep) == [], K.microvm_problems(rep)          # CP33-IR01: one by one, the finished product included
    if (arm := rep.get("baseline")) is not None:                    # an unfinished slice is a pause; a baseline that failed is a red job
        assert arm["result"] != "INFRASTRUCTURE_FAILURE", rep["baseline_left"]
        assert P.S.broker_problems(arm) == []
