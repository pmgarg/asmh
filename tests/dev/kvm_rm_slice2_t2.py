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
spent, from their own build scripts, and so are the two rootfs in which the repository's own commands are tried (S2.1.1); the pinned simdjson commit is fetched once, named by its hash. The person decides with signed
files, each printed with its command (REQUIREMENT REVIEW, APPROVAL REVIEW, source review): among them the first API baseline of the
library, which only an architect can accept."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from tests.dev import kvm_real_model_trial as K            # first: checks the process's execution identity
from asmh.core.api import workdirs
from asmh.sched.phase2_repo import INDEX_RECORD, INTAKE
from asmh.verify.discovery_toolchains import ROOTFS_ENV
from tests.dev import slice2_pair as P
from tests.dev.kvm_rm_research_slice import baseline_controls, baseline_owner, signed_runs, time_left
from tests.dev.paid_gateway import provider_key
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_pi_composed import pi_image  # noqa: F401

TASK = "S2-T2-compatible-api-extension"
PROGRAM = "tests/dev/kvm_rm_slice2_t2.py"                 # what the owner signs as the program; the attended file names itself
IMAGES = {P.NATIVE_IMAGE: "asmh/verify/images/cxx-verifier/build.sh", "asmh-abi-analyzer:dev": "asmh/verify/images/abi/build.sh",
          P.AGENT_IMAGE: "tools/build_pi_cxx_image.sh"}


def content_id(tag: str) -> str | None:
    r = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", tag], capture_output=True, text=True)
    return r.stdout.strip() or None if r.returncode == 0 else None


def build_images() -> dict[str, str]:
    """Each image built from this commit's script, and its content id. A tag that is already there says nothing about what it holds, so nothing
    is taken over: an unchanged image comes out of Docker's cache (DEC28-16, FR-EV-17)."""
    ids = {}
    for tag, script in IMAGES.items():
        subprocess.run(["bash", str(K.ROOT / script)], check=True, timeout=1800)
        assert (made := content_id(tag)), f"{script} left no image {tag}"
        ids[tag] = made
    return ids


def discovery_rootfs(out: Path, monkeypatch) -> None:
    """The rootfs of both toolchains the plane tries the repository's own commands in, built from this commit's scripts after `build_images`.
    Without them every discovered command is REFUSED and the run is no evidence of S2.1.1 (FR-17-8)."""
    for kind, (env, script) in ROOTFS_ENV.items():
        subprocess.run(["bash", str(K.ROOT / script), str(out)], check=True, timeout=1800)
        made = out / ("repo-rootfs.ext4" if kind == "python" else "repo-cxx-rootfs.ext4")
        assert made.is_file(), f"{script} left no {made.name}"
        monkeypatch.setenv(env, str(made))


def tried_commands(records: dict) -> tuple[list[dict], list[str]]:
    """(the repository's own commands as the run recorded them, why they are no evidence of S2.1.1): each install, build and test command of
    the repository the project started on was run in a microVM, whatever came of it. One that failed there was tried; a REFUSED one was not."""
    index = [r["data"] for r in records.get(f"record:{INDEX_RECORD}") or () if r["data"].get("baseline") == INTAKE]
    rows = [{"kind": c["kind"], "argv": c["argv"], "status": c["status"], "isolation": (c.get("evidence") or {}).get("isolation"),
             "reason": (c.get("evidence") or {}).get("reason")}
            for d in index for c in (d.get("discovery") or {}).get("commands") or () if c["kind"] in ("INSTALL", "BUILD", "TEST")]
    bad = [f"{r['kind']} {' '.join(r['argv'])}: {r['status']} {r['reason'] or ''}".strip() for r in rows
           if r["status"] not in ("VALIDATED", "FAILED") or r["isolation"] != "MICROVM"]
    return rows, bad if rows else ["the run recorded no command of the repository it started on"]


def moved(ids: dict[str, str]) -> list[str]:
    """Tags that no longer name the image this run built: another job on the machine built under the same name meanwhile."""
    return [f"{tag}: built {made}, now {now}" for tag, made in ids.items() if (now := content_id(tag)) != made]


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
    images = build_images()
    agent = images[P.AGENT_IMAGE]                                         # by its content: both arms run in exactly this image
    K.require_product_vm(artefacts, rootfs)
    discovery_rootfs(rootfs.parent, monkeypatch)
    P.source()
    vms = str(workdirs.make("vms", short=True))                      # short: the VMs' sockets must fit an AF_UNIX path
    archive, rep = P.drive(
        TASK, ledger_run=run, budget=budget, state=K.run_state(P.S.trial_of(run)), time_left=time_left, baseline_python="python3",
        archive_root=Path(os.environ.get("ASMH_SLICE_ARCHIVE") or K.run_state(P.S.trial_of(run)).parent / "slices"),
        baseline_controls=baseline_controls(ledger_run=run, key=key, image=agent, protocol=protocol,
                                            runtime=lambda rec: MicrovmRuntime(artefacts, vms, recorder=rec)),
        plane=lambda allowance, trial_budget, gateways: {
            "pi": True, "microvm": {"artefacts": artefacts, "rootfs": rootfs, "image": agent},
            "real_model": K._real_model(allowance, run, key, gateways, limits_budget=trial_budget, protocol=protocol)},
        policy_bundle=(owner_trust, owner_bundle), policy_activation=activation, protocol=protocol,
        baseline_owner=baseline_owner(protocol, register, producer),
        monkeypatch=monkeypatch, producer=producer, verifier=verifier, carry_of=K._pi_carry,
        environment=lambda variant: K._environment(variant, artefacts, rootfs, agent), process={"github_run": os.environ.get("GITHUB_RUN_ID")},
        anchor_witness=K.owner_checkpointed_anchor_problems)                                       # CR-0070: every paid resume
    out = {"archive": str(archive), "outcome": rep["outcome"], "resumable": rep["resumable"], "slice": rep.get("slice"), "baseline_left": rep.get("baseline_left"),
           "images": images, "images_moved": moved(images)}
    if archive is not None:
        out["repository_commands"], out["repository_commands_not_tried"] = tried_commands(json.loads((archive / "full" / "records.json").read_bytes()))
    print(json.dumps(out, indent=1, default=str))
    if os.environ.get("ASMH_KVM_REPORT"):
        Path(os.environ["ASMH_KVM_REPORT"]).write_text(json.dumps({**out, "report": rep}, indent=1, default=str))
    assert out["images_moved"] == [], "the verifier of one arm may not be the other's"
    assert out.get("repository_commands_not_tried", []) == [], out["repository_commands_not_tried"]        # no evidence of S2.1.1
    assert K.microvm_problems(rep) == [], K.microvm_problems(rep)          # CP33-IR01: one by one, the finished product included
    if (arm := rep.get("baseline")) is not None:                    # an unfinished slice is a pause; a baseline that failed is a red job
        assert arm["result"] != "INFRASTRUCTURE_FAILURE", rep["baseline_left"]
        assert P.S.broker_problems(arm) == []
