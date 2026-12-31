"""Everything a protected run asks before it opens (tests/dev/kvm_real_protected_e05.py), asked in one free job: no trial, no model, no
provider key, USD 0. A run ends at its first refusal, so the next one is seen only after another start; here each is asked on its own
and all of them are said at the end. Dispatch real-model-trial.yml with this file on a reservation of a free run, before the owner is asked to sign.

``ASMH_START_CHECKS_FOR`` (default: the dispatched reservation) names the run whose signed records are looked for. A check that waits for the owner's
signature for exactly this commit is said as WAITS FOR THE OWNER and does not fail the job; every other refusal does. The answers are
names, paths and refusals; nothing of a suite or a key is printed. It is a look, never evidence: the run asks everything again itself."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from tests.dev import kvm_real_model_trial as K   # first: its execution identity gate runs at import on the runner
from tests.dev import protected_composition as PC
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)

PROGRAM = "tests/dev/kvm_real_protected_e05.py"
CANDIDATE = "2a6588d8cb833b31465fd522fe088bdf83989238"      # this commit differs from it in this file and in kvm_real_e07_start_checks.py only: a look beside the frozen candidate


def candidate_checkout() -> Path:
    """The frozen candidate itself, in a folder of its own."""
    import subprocess
    import tempfile
    to = Path(tempfile.mkdtemp(prefix="candidate-")) / "src"

    def git(*a):
        subprocess.run(["git", *a], check=True, capture_output=True, timeout=120)
    git("init", "-q", str(to))
    url = subprocess.run(["git", "-C", str(K.ROOT), "remote", "get-url", "origin"], check=True, capture_output=True, text=True, timeout=30).stdout.strip()
    git("-C", str(to), "fetch", "-q", "--depth=1", url, CANDIDATE)
    git("-C", str(to), "checkout", "-q", "--detach", "FETCH_HEAD")
    return to


def checks(reservation: str, allowance: float, identity_keys, program: str = PROGRAM, model: str = "none",
           independent_suite: bool = True) -> list[tuple]:  # noqa: F811
    """`program`, `model`: what the owner's protocol is signed for. `independent_suite` False: a run whose QA is not an independent suite; it is asked
    that none is recorded for its reservation, and not for the two proofs that only a run with a suite needs."""
    from asmh.evals.replay_gate import require_gate_pass
    from tests.dev import data_protection_drill
    from tests.dev.acceptance_run import acceptance_for, verifier_qualification
    from asmh.core.api import thaw
    from asmh.evals.api import load_protocol, protocol_digest
    from tests.dev.owner_policy import owner_signed_policy, protected_register
    from tests.dev.owner_protocol import REGISTER_PATH, PaidRun, owner_signed_protocol, review_path
    base = K.base_reservation(reservation)
    whole = K.whole_budget(reservation, allowance)
    kept: dict = {}

    def _no_suite():
        raise NotImplementedError("asked only in phase 2's line")

    def protocol():
        # the broker is asked with the record as it is, also when it was signed for another commit: the services check it for their own
        kept["record"] = json.loads(protected_register(K.ROOT, review_path(protocol_digest(thaw(load_protocol())), base)))
        # the run's own question, asked of the candidate's files and commit, which this checkout is not
        owner_signed_protocol(PaidRun(base, whole, program, model, settings={"request": K.request_variant()}), root=candidate_checkout(),
                              record=json.dumps(kept["record"]).encode(), register=protected_register(K.ROOT, REGISTER_PATH))

    def commit():
        import subprocess
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=K.ROOT, capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    suite = ("the acceptance suite and its record", lambda: acceptance_for(base) and None) if independent_suite else \
        ("no independent suite recorded for this run", _no_suite)
    asked = [
        ("the replay gate", lambda: require_gate_pass(repo=K.ROOT, reservation=os.environ.get("ASMH_LEDGER_RUN"))),
        ("the reviewers' register", K._governance_register),
        ("the owner's signed policy", lambda: owner_signed_policy() and None),
        ("the owner's signed protocol", protocol),
        suite,
        ("data protection of the runner", lambda: PC.with_deployed_keys(K.require_protected_runner)),
        ("a product in its microVM", lambda: K.require_product_vm(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ["ASMH_TRIAL_ROOTFS"]))),
        ("signer, controller and broker", lambda: PC.require_zones(reservation=base, budget_usd=whole, allowance_usd=allowance, prices=K.model_prices(),
                                                                  protocol_review=kept.get("record"))),
        ("where the controller runs candidates", lambda: PC.ServiceExecutor().identity() and None),
        ("the verifier's qualification", lambda: verifier_qualification(PC.ServiceExecutor())),
        ("the role sandboxes for this commit", lambda: PC.require_sandbox_proof(CANDIDATE)),
        ("the security boundaries", PC.demonstrate_boundaries),
        ("the data protection drill", lambda: data_protection_drill.run(identity_keys, checkout=K.ROOT)),
    ]
    return asked if independent_suite else [c for c in asked if c[0] not in ("the verifier's qualification", "the role sandboxes for this commit")]


def ask(todo: list[tuple], say=print) -> dict[str, str]:
    """name -> 'ok ...', 'WAITS FOR THE OWNER ...' or 'REFUSED ...'. One refusal never hides the next."""
    from tests.dev.owner_policy import OwnerPolicyRefused
    out = {}
    for name, check in todo:
        began = time.monotonic()
        try:
            said = check()
            out[name] = "ok" + ("" if said is None else f": {json.dumps(said, sort_keys=True, default=str)[:1500]}")
        except OwnerPolicyRefused as e:
            out[name] = f"WAITS FOR THE OWNER: {str(e)[:1500]}"
        except (Exception, SystemExit) as e:  # noqa: BLE001 - every refusal is said, whatever its kind
            out[name] = f"REFUSED: {type(e).__name__}: {str(e)[:1500]}"
        say(f"START CHECK {name} ({time.monotonic() - began:.0f} s): {out[name]}")
    return out


def look(todo: list[tuple], capfd) -> None:
    def say(text):
        with capfd.disabled():
            print(text, flush=True)
    said = ask(todo, say)
    if os.environ.get("ASMH_KVM_REPORT"):
        Path(os.environ["ASMH_KVM_REPORT"]).write_text(json.dumps({"start_checks": said}, indent=1, sort_keys=True), encoding="utf-8")
    refused = {n: s for n, s in said.items() if s.startswith("REFUSED")}
    assert not refused, sorted(refused)


def test_everything_a_protected_run_asks_before_it_opens(pi_image, identity_keys, capfd):  # noqa: F811
    run = os.environ.get("ASMH_START_CHECKS_FOR") or os.environ["ASMH_LEDGER_RUN"]
    look(checks(run, float(os.environ["ASMH_MODEL_BUDGET_USD"]), identity_keys), capfd)
