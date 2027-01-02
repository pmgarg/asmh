"""Internal review CORE-01 and CORE-02 (a): what a resume needs is kept first, whatever else fails while a generation ends.

Through the real-model trial's own driver (kvm_real_model_trial.drive_trial, tests/dev/cp21_trial_drive_drill.py), one process
per generation, scripted double, $0. A resume of a witnessed trial needs two things of the generation before it: the identity
record with its carried state, and the archive inventory's entry of the log anchor as the store has it now (CR-0070). Before the
fix a failed diagnostics reader or archive write left a record that said "resumable" with no entry, and a signal left neither
project nor carry nor entry.

What the check trusts: the runner's MACed archive inventory and the log anchor with its witness, both read back; never what the
driver reports about its own write."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.evals import run_archive as RA
from asmh.evals import trial_resume as TR
from tests.dev.test_cp23_archive_roots import owner  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader

ROOT = Path(__file__).resolve().parents[2]
BASE = "rm-drill-stop"


def drill(state: Path, run: str, fault: str, *, owner_witness: bool = False) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("ASMH_LEDGER_RUN", "ASMH_DEV_KEY_ROOT")}
    env.update(ASMH_DRILL_STATE=str(state), ASMH_DEV_KEY_ROOT=str(state / "keys"), PYTHONPATH=str(ROOT),
               ASMH_DRILL_LEDGER_RUN=run, ASMH_DRILL_BUDGET_USD="5.0", ASMH_DRILL_FAULT="none" if fault == "kill-early" else fault,
               ASMH_DRILL_KILL_AFTER_COMMITS="3" if fault == "kill-early" else "", GITHUB_RUN_ID=run,
               ASMH_DRILL_ARCHIVE_WITNESS=os.environ["ASMH_RUN_ARCHIVE_WITNESS"],
               ASMH_DRILL_OWNER_WITNESS="1" if owner_witness else "")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "tests/dev/cp21_trial_drive_drill.py::test_generation"], cwd=ROOT, env=env, capture_output=True,
                       text=True, timeout=900)
    if fault.startswith("kill"):
        assert r.returncode == 86, r.stdout[-3000:] + r.stderr[-1000:]
        return {}
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-1000:]
    return json.loads((state.parent / f"result-{run}.json").read_text())


@pytest.fixture
def runner(tmp_path, monkeypatch):
    """A runner of its own: the archive, its seal key and inventory, the state key, the reviewer register."""
    from asmh.evals.reviewers import INDEPENDENT_VERIFIER, REGISTER_FORMAT, _provision_ssh
    root = tmp_path / "runner"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("ASMH_RUN_ARCHIVE", str(root / "archive"))
    monkeypatch.setenv("ASMH_RUN_ARCHIVE_WITNESS", str(root / "archive-witness.json"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(root / "config"))
    monkeypatch.setenv("HOME", str(root / "home"))
    (root / "home").mkdir(mode=0o700)
    entry = _provision_ssh(tmp_path / "reviewer.json", "owner-test-verifier", INDEPENDENT_VERIFIER, now=None, passphrase="")
    (root / "reviewers.json").write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))
    return root


def entry_problems(state: Path) -> list[str]:
    anchor = TR.log_anchor_of(state, BASE)
    return TR.anchor_rollback_problems(RA.log_anchor_summary(anchor), RA.recorded_log_anchor(anchor.store_id))


@needs_grader
@pytest.mark.parametrize("fault", ["none", "diag", "archive-once"])
def test_a_failed_report_or_one_failed_write_does_not_cost_the_resume(runner, fault):
    g0 = drill(runner / "st", BASE, fault)
    r = g0["report"]
    assert g0["error"] is None and r["outcome"] == "AWAITING_HUMAN" and r["resumable"] is True and not r["resume_blocked"], g0
    assert bool(r["plane_report_error"]) == (fault == "diag")
    assert entry_problems(runner / "st") == []
    g1 = drill(runner / "st", f"{BASE}-resume-1", "none")
    assert g1["error"] is None and g1["report"]["outcome"] == "AWAITING_HUMAN", g1
    # SW4-07: the synthetic owner key exists only in the first process; before the fix the next one could verify no admission,
    # and every model call of a resumed trial was refused
    assert [g["report"]["data_admission"]["problems"] for g in (g0, g1)] == [[], []]
    assert g1["report"]["data_admission"]["attested_by"] == g0["report"]["data_admission"]["attested_by"]
    assert g1["report"]["data_admission"]["key"].startswith("SYNTHETIC")


@needs_grader
def test_a_generation_whose_entry_cannot_be_written_says_so_and_fails_the_job(runner):
    g0 = drill(runner / "st", BASE, "archive")
    r = g0["report"]
    assert r["resumable"] is False and "No space left" in r["resume_blocked"], r
    assert "cannot be resumed" in g0["error"]                   # drive_trial raised: the job is red
    assert g0["record"]["status"] == TR.SUSPENDED and g0["record"]["carry"]       # the kept state itself is whole
    assert entry_problems(runner / "st")[0].startswith("NO_CHECKPOINTED_ANCHOR")


@needs_grader
@pytest.mark.parametrize("fault", ["sigint", "sigterm"])
def test_a_signal_ends_the_generation_in_order_and_it_resumes(runner, fault):
    g0 = drill(runner / "st", BASE, fault)
    rec = g0["record"]
    assert "KeyboardInterrupt" in g0["error"] and rec["status"] == TR.STOPPED, g0
    assert rec["project_id"] and TR.resumable(rec) and g0["report"]["resumable"] is True
    assert g0["report"]["tasks"], "the report still shows the plane"
    assert entry_problems(runner / "st") == []
    g1 = drill(runner / "st", f"{BASE}-resume-1", "none")
    assert g1["error"] is None and g1["record"]["project_id"] == rec["project_id"], g1
    assert g1["report"]["outcome"] in ("AWAITING_HUMAN", "DONE"), g1["report"]


@needs_grader
def test_a_killed_first_generation_leaves_an_attributable_trial(runner):
    """The kill itself still needs the owner's word before a witnessed resume (CR-0070 clause 4); the project and the carried
    state are no longer lost with it."""
    drill(runner / "st", BASE, "kill")
    rec = TR.read_record(runner / "st")
    assert rec["status"] == TR.RUNNING and rec["project_id"] and rec["carry"]["project_id"] == rec["project_id"], rec
    assert rec["process"]["allowance_usd"] == 5.0 and rec["charged_usd"] == 0.0        # a resume charges the loss in full
    assert entry_problems(runner / "st")[0].startswith("NO_CHECKPOINTED_ANCHOR")       # clause 4 unchanged


@needs_grader
def test_a_killed_generation_stays_charged_and_only_an_owner_checkpointed_one_continues(runner, owner):  # noqa: F811
    """Owner decision 20 of 2026-12-27: recovery of a killed, unarchived generation stays off until phase 2; its expenditure is not
    erased and nothing continues it. The normal protected recovery, from a generation the owner checkpointed, works (CR-0070)."""
    st, archive = runner / "st", runner / "archive"

    def refused(run: str, why: str) -> None:
        before = (st / "trial.db").read_bytes(), TR.read_record(st)
        g = drill(st, run, "none", owner_witness=True)
        assert why in (g["error"] or ""), g
        assert not (runner / f"plane-composed-{run}").exists(), "no plane, so no model route, was composed"
        assert ((st / "trial.db").read_bytes(), TR.read_record(st)) == before, "a refusal changes neither the store nor the charge"

    assert drill(st, BASE, "none")["error"] is None
    refused(f"{BASE}-resume-1", "CHECKPOINT")                          # an orderly end is not enough: the owner has signed nothing
    owner.adopt(archive)
    owner.checkpoint(archive)
    drill(st, f"{BASE}-resume-1", "kill-early", owner_witness=True)    # the protected recovery starts, and is killed
    rec = TR.read_record(st)
    assert rec["status"] == TR.RUNNING and rec["process"]["generation"] == 1, rec
    held = rec["process"]["allowance_usd"]
    assert held == 5.0 - rec["charged_usd"]                            # nobody knows its spend: all of it counts as spent
    refused(f"{BASE}-resume-2", "ANCHOR_UNARCHIVED")
    owner.checkpoint(archive)                                          # the owner's next checkpoint cannot vouch for what no archive holds
    refused(f"{BASE}-resume-2", "ANCHOR_UNARCHIVED")
    g = drill(st, f"{BASE}-resume-2", "none")                          # even past the witness, no allowance is left to spend
    assert "budget" in (g["error"] or "") and not (runner / f"plane-composed-{BASE}-resume-2").exists(), g


@needs_grader
def test_an_owner_checkpointed_generation_is_recovered_and_ends_in_order(runner, owner):  # noqa: F811
    st, archive = runner / "st", runner / "archive"
    g0 = drill(st, BASE, "sigterm")                                    # a cancelled job, not a killed one
    assert g0["record"]["status"] == TR.STOPPED
    owner.adopt(archive)
    owner.checkpoint(archive)
    g1 = drill(st, f"{BASE}-resume-1", "none", owner_witness=True)
    assert g1["error"] is None and g1["record"]["project_id"] == g0["record"]["project_id"], g1
    assert g1["report"]["charged_usd_cumulative"] >= (g0["report"]["charged_usd"] or 0)


def test_the_first_carry_is_kept_once_and_only_for_the_running_trial(tmp_path, monkeypatch):
    from tests.dev.test_cp20_trial_identity import PRJ, RES, carry_bytes, env
    monkeypatch.setenv("ASMH_TRIAL_STATE_KEY_FILE", str(tmp_path / "cred" / "trial-state-key"))
    (tmp_path / "cred").mkdir(mode=0o700)
    d = tmp_path / "s"
    TR.begin(d, reservation=RES, env=env(), budget_usd=5.0, process={"ledger_run": RES})
    with pytest.raises(TR.TrialStateError, match="keeps its first"):
        TR.keep_first_carry(d, reservation="another", project_id=PRJ, carry_bytes=carry_bytes())
    rec = TR.keep_first_carry(d, reservation=RES, project_id=PRJ, carry_bytes=carry_bytes(clock=1))
    first = rec["carry"]
    assert rec["status"] == TR.RUNNING and (d / first["file"]).read_bytes() == carry_bytes(clock=1)
    assert TR.keep_first_carry(d, reservation=RES, project_id=PRJ, carry_bytes=carry_bytes(clock=2))["carry"] == first
    fin = TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=1.0, project_id=PRJ, carry_bytes=carry_bytes(clock=3))
    assert fin["carry"]["file"] != first["file"] and not (d / first["file"]).exists() and TR.resumable(fin)
    with pytest.raises(TR.TrialStateError, match="only the RUNNING"):
        TR.keep_first_carry(d, reservation=RES, project_id=PRJ, carry_bytes=carry_bytes())
