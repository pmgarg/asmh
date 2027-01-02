"""Independent decision on the phase 1 exit packet (2026-12-25), "E05 protected composition": ONE targeted protected
FREE run that supplies the actual current production composition and genuine review and control records, not another
broad greenfield/brownfield repeat (the eight E05 scenarios of tests/dev/kvm_eval_trial.py stay the flow evidence).

Dispatched through .github/workflows/real-model-trial.yml with `test: tests/dev/kvm_real_protected_e05.py` on the
paid runner, so every protected step of a paid dispatch runs before it, unchanged: the governance ledger, reviewer
register and archive chain checkpoints from the protected governance ref, the interpreter pin, the execution gate,
the reservation and allowance checks, the $0 replay gate (require_gate_pass again below) and the strict scale
preflight. The generation is then driven by the paid trial's OWN driver (kvm_real_model_trial.drive_trial):

- the OWNER-SIGNED base policy bundle, verified against the governance ref's policy signers' register
  (tests/dev/owner_policy.py), never the synthetic development keys;
- the runner's real data protection ($ASMH_DATA_PROTECTION_CONFIG, the owner's encrypted volumes and custodian key,
  asmh.evals.deployment.compose_data_protection): it must HOLD, a missing piece fails the run;
- the owner's requirement review channel and source review port (packets on the runner, signatures verified against
  the governance register): the project waits for the owner's signed reviews (SUSPENDED_AWAITING_HUMAN), and each
  continuation is a `<reservation>-resume-<N>` dispatch with its own owner-signed archive checkpoint;
- the CR-0070 rollback witness on every resume (kvm_real_model_trial.owner_checkpointed_anchor_problems);
- the source-provenance guard on every protected-branch move (merges=True), C's Pi runtime and D's verification
  executor in Firecracker microVMs;
- the evidence signed by the deployed signer zone, whose limits, with those of the secret broker and the egress proxy, are shown on
  the runner before the trial opens (tests/dev/protected_composition.py). The verifier's qualification is stated, not required.

The differences from a paid generation: no provider route is composed, and what the agents submit is a script. The
agents are the scripted model double on Pi (tests/dev/test_integration_flow.PiRuntime with real_model=None), behind no
gateway and with no model key, so the run spends nothing; their requirements, design, tests and product are the ones of
tests/dev/protected_run_product.py, written by the builder so that a person can review them honestly (nobody is asked to
pass a text to finish the run: a refused requirement or source ends it without an E05 pass, as the double cannot
rework). The report labels the model TEST_DOUBLE and a provider call fails the run.

Independent review CP33-IR04: the task and the acceptance checks are the independent reviewer's rehearsal suite, read from the
owner's file on the runner (tests/dev/acceptance_run.py), and the QA person signs the runtime manifest over it during the run and a
verdict after it, exactly as in the paid E07 trial; no development QA stand-in takes part."""
from __future__ import annotations

import json
import os
import platform
from pathlib import Path

from tests.dev import kvm_real_model_trial as K   # first: its execution identity gate runs at import on the runner
from tests.dev import protected_run_product
from tests.dev.acceptance_run import acceptance_for, open_needs
from tests.dev.protected_composition import evidence_problems, protected_prechecks, with_deployed_keys
from asmh.core.api import thaw
from asmh.evals import trial_resume as TR
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's fixtures)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)

ROOT = K.ROOT
SCRIPTED_MODEL = "scripted-double"
# owner card 2026-12-25 13:43 UTC "Yes, wait up to 60 min": the generation waits for the owner's signed requirement and
# source reviews while it is alive (imported on the runner as the run's OWNER-STEPS say), instead of ending
# AWAITING_HUMAN at the first one, so no checkpoint, resume reservation or merge is needed per review. If the wait is
# used up the generation suspends as before (a resume then continues it). Durable: counted over all generations.
HUMAN_WAIT_S = 5400.0
# the stop and the resume this run has to show: its first generation waits only this long for a review (the signed data admission
# comes before it, with a wait of its own), so it stops at one the owner leaves open, and the later one still has most of the time
FIRST_WAIT_S = 600.0
POLL_S = 10.0       # every poll uses one of the trial's 1500 rounds: the whole wall time stays well below it
# the machine's own part: one protected test per criterion (E2E-04), each run against five null candidates in its own microVM
CONDUCTOR_OPTS = {**K.CONDUCTOR_OPTS, "wall_limit_s": 3000.0 + HUMAN_WAIT_S, "human_wait_s": HUMAN_WAIT_S,
                  "first_process_wait_s": FIRST_WAIT_S, "poll_s": POLL_S}


def _environment(variant: str, artefacts: Path, rootfs: Path, pi_image: str, acceptance) -> TR.Environment:  # noqa: F811
    """The paid trial's environment identity (kvm_real_model_trial._environment) with the scripted double as the model:
    a resume under a provider model, or a different runtime, is refused by trial_resume like any other change."""
    image_id = rootfs.parent / "image-id.txt"
    runtime = {"pi_image": {"name": pi_image, "id": K._pi_image_id(pi_image)},
               "firecracker": TR.file_sha256(artefacts / "firecracker"),
               "guest_kernel": TR.file_sha256(artefacts / "vmlinux"),
               "trial_rootfs": TR.file_sha256(rootfs),
               "trial_rootfs_image": image_id.read_text().strip() if image_id.is_file() else None,
               "python": platform.python_version()}
    return K.execution_environment(model_id=SCRIPTED_MODEL, runtime=runtime,
                                   config={"request_variant": variant, "rounds": K.TRIAL_ROUNDS,
                                           "conductor_opts": CONDUCTOR_OPTS, "price": None, "cache_read": None,
                                           "pi": True, "merges": True, "persistent": True, "protected_free_run": True,
                                           **K.qa_config(acceptance)})


def e05_gate(report: dict) -> str:
    """INTERMEDIATE (the generation waits for what the owner must sign, named in the report) or TERMINAL PASS (DONE, a
    verified increment, the owner's source review decided it); AssertionError for every other end."""
    outcome = report.get("outcome")
    assert not report.get("resume_blocked"), ("this generation was not ended in order", report.get("resume_blocked"))      # FR-18-2
    waiting = {k: len(v) for k, v in open_needs(report).items() if v}
    if outcome == "AWAITING_HUMAN":
        assert waiting, ("a human wait names what the owner must sign", report.get("requirement_review"),
                         report.get("source_review"))
        return f"INTERMEDIATE: awaiting a person ({', '.join(f'{k} {n}' for k, n in waiting.items())}); not an E05 terminal pass"
    assert outcome == "DONE", (outcome, report.get("final_state"), report.get("blockers"), report.get("exception"))
    assert (report.get("evidence_classes") or {}).get("FUNCTIONAL_SDLC"), report.get("evidence_classes")
    assert (report.get("source_review") or {}).get("decided"), ("no owner source review decision", report.get("source_review"))
    qa = report.get("acceptance") or {}
    assert qa.get("verdict_packet") and qa.get("verdict_packet_problems") == [], ("the QA person has nothing to sign a verdict on", qa)
    assert (qa.get("manifest") or {}).get("signer"), ("no manifest signed by the QA person", qa.get("manifest"))
    assert evidence_problems(report) == [], evidence_problems(report)            # owner decisions 5 and 12 (2026-12-27)
    qualified = (report.get("verifier_qualification") or {}).get("in_force") is True
    return ("TERMINAL PASS: DONE with a verified increment, the owner's source review decisions and the QA person's signed manifest; "
            + ("the verifier is qualified (FR-VR-19)" if qualified else "the verifier is NOT qualified (FR-VR-19): no qualified result"))


def test_one_protected_free_trial_in_microvms(producer, verifier, policy_trust, signed_base, tmp_path,  # noqa: F811
                                              pi_image, monkeypatch):
    from asmh.evals.replay_gate import require_gate_pass
    from tests.dev.owner_policy import owner_signed_policy
    from tests.dev.owner_protocol import PaidRun, owner_signed_protocol
    require_gate_pass(repo=ROOT, reservation=os.environ.get("ASMH_LEDGER_RUN"))
    budget = float(os.environ["ASMH_MODEL_BUDGET_USD"])
    ledger_run = os.environ["ASMH_LEDGER_RUN"]
    assert 0 < budget <= 10.0, "a development run stays within the owner's USD 10 per-run approval"
    artefacts, rootfs = Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_TRIAL_ROOTFS"])
    K._governance_register()        # no governance reviewer register, no trial (refused before the trial opens)
    owner_trust, owner_bundle, activation = owner_signed_policy()
    # owner decision 4, CR-0098: signed for exactly this run
    whole = K.whole_budget(ledger_run, budget)
    protocol = owner_signed_protocol(PaidRun(K.base_reservation(ledger_run), whole, "tests/dev/kvm_real_protected_e05.py",
                                             settings={"request": K.request_variant()}))
    acceptance = acceptance_for(K.base_reservation(ledger_run))     # CP33-IR04: no recorded suite and file, no run
    with_deployed_keys(K.require_protected_runner)     # USD 0, before the trial opens: a refusal here uses no reservation
    K.require_product_vm(artefacts, rootfs)
    prechecks = protected_prechecks(reservation=K.base_reservation(ledger_run), budget_usd=whole, allowance_usd=budget,
                                    prices=K.model_prices(), protocol=protocol)

    content = protected_run_product.compose(monkeypatch)

    def plane(allowance: float, trial_budget: float, gateways: list) -> dict:
        # no `real_model`: no provider route, gateway or key is composed; the scripted double answers on Pi
        return {"pi": True, "microvm": {"artefacts": artefacts, "rootfs": rootfs}, **content}

    report_path = Path(os.environ.get("ASMH_KVM_REPORT", tmp_path / "real-model-trial.json"))
    report = K.drive_trial(ledger_run=ledger_run, budget=budget, state=K.run_state(ledger_run),
                           report_path=report_path,
                           producer=producer, verifier=verifier, policy_bundle=(owner_trust, owner_bundle),
                           monkeypatch=monkeypatch,
                           environment=lambda variant: _environment(variant, artefacts, rootfs, pi_image, acceptance),
                           plane=plane, carry_of=K._pi_carry,
                           process={"github_run": os.environ.get("GITHUB_RUN_ID")}, policy_activation=activation,
                           anchor_witness=K.owner_checkpointed_anchor_problems, data_protection_required=True,
                           conductor_opts=CONDUCTOR_OPTS, acceptance=acceptance, protocol=protocol,
                           prechecks=prechecks)
    # phase 1 review of 5438de11, P1 (E05): a generation that waits for the owner's signed review is a legitimate
    # INTERMEDIATE step, never an E05 pass; only a DONE generation with a verified increment and the owner's genuine
    # source review decisions is the TERMINAL pass. Anything else (stalled, blocked, limits, crashed) fails here.
    report["e05_gate"] = e05_gate(report)
    report_path.write_text(json.dumps(report, indent=1, sort_keys=True, default=str))
    print(f"E05 GATE: {report['e05_gate']}", flush=True)
    print(f"START COMMANDS IN THE SIGNED QA MANIFEST: {json.dumps((report.get('acceptance') or {}).get('start_commands'), sort_keys=True)}", flush=True)
    if report["e05_gate"].startswith("TERMINAL PASS"):
        qa = report["acceptance"]
        starts = qa.get("start_commands") or {}
        assert starts.get("missing") == [] and starts.get("manifest") == qa["manifest"]["digest"], (
            "the manifest that the QA person signed does not hold the three start commands", starts)
    assert report["model_calls"] == 0 and report["charged_usd"] == 0, (report["model_calls"], report["charged_usd"])
    assert "PROVIDER" not in set(report.get("model_provenance", {}).values()), report.get("model_provenance")
    # CP33-IR07: every scripted call is measured, and calls, notional usage and the budget account agree exactly
    assert report["accounting"]["ok"] and report["accounting"]["synthetic"]["calls"] > 0, report["accounting"]["problems"]
    assert report["policy_activation"]["digest"] == activation["digest"], report.get("policy_activation")
    assert report["data_protection"]["holds"], report["data_protection"]
    assert report.get("requirement_review", {}).get("dir"), report.get("requirement_review")
    assert report.get("source_review", {}).get("dir"), report.get("source_review")
    assert K.microvm_problems(report) == [], K.microvm_problems(report)
    thaw(report)
