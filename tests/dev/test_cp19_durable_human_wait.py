"""Checkpoint 19 review CP19-01: a trial that waits for a person survives the end of its process.

The trial runs on the persistent plane (SQLite state store, B's evidence stores, D's persistent protected store, the
product repository and the work tree; the synthetic development keys in the same state directory). It reaches the
human source review (CR-0017); nobody answers, the conductor ends AWAITING_HUMAN (not a final outcome) and the
PROCESS EXITS. Later the person signs (synthetic key in a test register; never the owner's). A NEW PROCESS composes a
fresh plane on the same files, runs C02.7 recovery, reads the signed decision against the packet it derives again from
committed state, and drives the SAME project on: merge, traceability and system verification run and the trial
reaches DONE. Nothing restarts: one project, no new agent run, the same task attempts and rework counts, the same
budget accounts, and the conductor's limits and round count continue from the committed record:trial_limits.
No model spend: the scripted model stands in for the provider (tests/dev/cp19_resume_drill.py)."""
import json
import os
import subprocess
import sys
from pathlib import Path

from asmh.evals.reviewers import INDEPENDENT_VERIFIER, REGISTER_FORMAT, _provision_ssh, load_credential
import pytest

from tests.dev.cp19_resume_drill import merge_invariant_problems
from tests.dev.test_integration_flow import needs_grader
from tests.dev.test_source_review import _signed

ROOT = Path(__file__).resolve().parents[2]



def _phase(state: Path, test: str, *, pi: bool = False) -> dict:
    env = {**os.environ, "ASMH_DRILL_STATE": str(state), "ASMH_DEV_KEY_ROOT": str(state / "keys"),
           "PYTHONPATH": str(ROOT), "ASMH_DRILL_PI": "1" if pi else "0"}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        f"tests/dev/cp19_resume_drill.py::{test}"], cwd=ROOT, env=env, capture_output=True,
                       text=True, timeout=1500)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    return json.loads((state / f"result-{test.split('_', 1)[1]}.json").read_text())


def _state(tmp_path: Path, *identities: str) -> tuple[Path, dict]:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    creds, entries = {}, []
    for ident in identities:
        f = tmp_path / f"{ident}.json"                 # the person's key stays outside the trial's state
        entries.append(_provision_ssh(f, ident, INDEPENDENT_VERIFIER, now=None, passphrase=""))
        creds[ident] = load_credential(f)
    # only the first identity is registered; any other is a stranger to the register
    (state / "reviewers.json").write_text(json.dumps({"format": REGISTER_FORMAT, "entries": entries[:1]}))
    return state, creds


def _sign_open_packets(state: Path, cred) -> list[str]:
    signed = []
    for pf in (state / "reviews").glob("**/packet.json"):
        f = pf.with_name("decision.json")
        if not f.exists():
            f.write_text(json.dumps(_signed(cred, packet=json.loads(pf.read_text()), notes="synthetic test reviewer")))
            signed.append(pf.parent.name)
    return signed


@needs_grader
@pytest.mark.parametrize("pi", [False, True], ids=["scripted-agents", "pi-runtime"])
def test_a_trial_waiting_for_the_source_review_resumes_in_a_new_process_after_the_decision(tmp_path, pi):
    """`pi-runtime`: every agent task on C's real Pi runtime (containers, B's budgeted gateway; the scripted model is
    the only double), carried exactly as the real-model trial carries itself (tests/dev/kvm_real_model_trial.py)."""
    state, creds = _state(tmp_path, "owner-test-verifier")
    # 1. the trial reaches the human review and waits; 2. its process exits
    a = _phase(state, "test_start", pi=pi)
    assert a["outcome"] == "AWAITING_HUMAN" and not a["errors"], a
    assert a["waiting"] and set(a["judged"]) == {"OPEN"} and a["baselines"] == 0 and a["merges"] == 0, a
    # checkpoint 29: the Pi runtime's build started in its own checkout of baseline 0 (CR-0010), recorded before it
    assert a["intake_baselines"] == (1 if pi else 0), a
    assert a["limits"]["outcome"] is None and a["limits"]["rounds"] > 0, a["limits"]   # not final: resumable
    # 3. later, the person signs the packets that are on disk
    assert _sign_open_packets(state, creds["owner-test-verifier"])
    # 4. a new process restores the plane from the same files and resumes the same trial
    b = _phase(state, "test_resume", pi=pi)
    assert b["chain_ok"] and not b["read_only"] and b["chain_verifies"], b
    assert not b["errors"], b["errors"]
    # 6. merge, traceability and system verification ran: DONE with every completion fact
    assert b["outcome"] == "DONE" and not b["completion"], (b["outcome"], b["completion"])
    assert b["decided"] and not b["refused"]
    assert set(b["judged"]) == {"DECIDED"} and set(b["decided_by"]) == {"owner-test-verifier"}, b
    # checkpoint 28 (CI run 51006703182): a builder candidate replaced BEFORE the wait (a tool call that missed the K1
    # permission window is a fail-closed DENY; tests/dev/test_cp28_resume_superseded_candidate.py) leaves its request
    # SUPERSEDED (task retried) or REFUSED (merge tree failed, back to planning): exactly one request merged, of its
    # task's current candidate, every other one closed for its stated reason, none made or refused after the decision
    assert not merge_invariant_problems(a, b), merge_invariant_problems(a, b)
    assert b["merge_requests"].count("MERGED") == 1 and b["merges"] == 1 and b["baselines"] >= 1, b
    # 5. nothing restarted: same project, no new agent run, attempts, rework and budget accounts carried on
    assert b["project"] == a["project"] and b["projects"] == a["projects"] == [a["project"]]
    assert b["runs"] == a["runs"] > 0, "no agent ran again after the decision"
    assert {t: v[2] for t, v in b["tasks"].items() if t in a["tasks"]} == {t: v[2] for t, v in a["tasks"].items()}
    assert b["rework"] == a["rework"] and set(b["budget_accounts"]) >= set(a["budget_accounts"])
    assert b["limits"]["max_rounds"] == a["limits"]["max_rounds"] and b["limits"]["interrupted"] == a["limits"]["interrupted"]
    assert b["limits"]["rounds"] > a["limits"]["rounds"] and b["limits"]["outcome"] == "DONE", b["limits"]


@needs_grader
def test_a_decision_by_an_unregistered_key_is_refused_by_the_new_process_and_the_trial_keeps_waiting(tmp_path):
    """Negative: the restored plane applies the same refusal as the original process would: the review stays OPEN,
    nothing merges, refused.txt names why, and the trial still waits (resumable again)."""
    state, creds = _state(tmp_path, "owner-test-verifier", "not-registered")
    a = _phase(state, "test_start")
    assert a["outcome"] == "AWAITING_HUMAN", a
    assert _sign_open_packets(state, creds["not-registered"])
    b = _phase(state, "test_resume")
    assert b["outcome"] == "AWAITING_HUMAN" and not b["decided"], b
    assert b["refused"] and "not registered" in b["refused"][0]["reason"], b["refused"]
    assert set(b["judged"]) == {"OPEN"} and b["merges"] == 0 and b["baselines"] == 0, b
    assert list((state / "reviews").glob("**/refused.txt"))
    assert b["runs"] == a["runs"] and b["limits"]["outcome"] is None
