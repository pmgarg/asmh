"""The free cancellation drill (owner decision 30 of 2026-12-27; CORE-02): one generation of a scripted trial through the paid driver,
to be cancelled while it verifies a candidate. No model, no key, USD 0. The drill itself is tests/dev/cp21_trial_drive_drill.py.

Two ways to start it:

* **tests/dev/test_ir_cancellation.py** sets ASMH_DRILL_* and sends the runner's signals itself. ASMH_DRILL_PRIVATE=1 runs the trial
  through the private launcher, as E07 is run; otherwise the trial is the step's own process, as every other trial.
* **The workflow real-model-trial.yml, dispatched twice** with this file, on a reservation of a free run. It sets none of these, so the
  drill keeps a state, keys, archive and register of its own in the runner's state root, never those of a trial. The first job starts
  the trial privately and says CANCEL THIS JOB NOW when a verification's container runs, which it holds for HOLD_S; cancel the job on
  GitHub then. The second job judges what the first one left (:func:`running_or_kept`, less what was there before), resumes the trial and removes all.
  A first job nobody cancels fails, and so does the second one after it.

What the second job trusts: the process table, Docker's list, the trial record and archive entry under this drill's own keys. Anyone
with the runner's account could write these; the drill answers what a cancelled job does, it is no evidence about a trial."""
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest

from asmh.core.workdirs import remove_tree
from asmh.evals.trial_resume import IDENTITY_FILE, KEY_ENV

BASE, SPENT, HOLD_S = "cancel-drill", 0.25, 900
OPENING = "CANCEL THIS JOB NOW: a container of the trial's verification runs"


def root() -> Path:
    from asmh.evals import trial_resume as TR
    return TR.state_dir_of(BASE)


def settings(at: Path, run: str, *, cancel: bool) -> dict[str, str]:
    # its own trial-state key too: the log anchor's witness lies beside it, and one left behind rightly refuses the next drill's new store
    return {"ASMH_DRILL_STATE": str(at / "st"), KEY_ENV: str(at / "trial-key/key"), "ASMH_DEV_KEY_ROOT": str(at / "st/keys"), "XDG_CONFIG_HOME": str(at / "config"),
            "ASMH_RUN_ARCHIVE": str(at / "archive"), "ASMH_DRILL_ARCHIVE_WITNESS": str(at / "archive-witness.json"),
            "ASMH_RUN_ARCHIVE_WITNESS": str(at / "archive-witness.json"), "ASMH_DRILL_LEDGER_RUN": run, "ASMH_DRILL_BUDGET_USD": "5.0",
            "ASMH_DRILL_FAULT": "cancel" if cancel else "none", "ASMH_DRILL_SPEND_USD": str(SPENT) if cancel else "0",
            "ASMH_DRILL_HOLD_S": str(HOLD_S) if cancel else "0"}


def running_or_kept(at: Path) -> list[str]:
    """What a job may leave behind on this runner, which one job at a time uses (the workflow's concurrency group)."""
    from tests.dev.test_ir_cancellation import docker
    out = [f"container {n}" for n in docker("ps", "-a", "--filter", "name=asmh-v", "--format", "{{.Names}}")]
    out += [f"network {n}" for n in docker("network", "ls", "--filter", "name=asmh-v", "--format", "{{.Name}}")]
    out += [f"volume {n}" for n in docker("volume", "ls", "--filter", "name=asmh-v", "-q")]
    for p in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            words = p.read_bytes().split(b"\0")
        except OSError:
            continue
        if Path(os.fsdecode(words[0])).name in ("opa", "firecracker") or any(os.fsencode(at) in w for w in words):
            out.append(f"process {p.parent.name}: {b' '.join(words)[:200].decode(errors='replace')}")
    return sorted(out)


if "ASMH_DRILL_STATE" not in os.environ:
    @pytest.fixture
    def say(capfd):
        def now(text: str) -> None:
            with capfd.disabled():
                print(text, flush=True)
        return now

    def test_the_first_job_is_cancelled_and_the_second_one_judges_it(monkeypatch, say):
        at = root()
        if (at / "began.json").exists() and not ((at / "st" / IDENTITY_FILE).exists() and (at / "holding").exists()):
            job = json.loads((at / "began.json").read_text())["job"]           # its trial never came to its container (runs 52462369724, 52466218341)
            say(f"the drill of job {job} held no container: there is nothing to judge; it begins anew. The end of its private log:\n{log_of(job)}")
            assert remove_tree(at), at
        if (at / "began.json").exists():
            _judge(at, monkeypatch, say)
        else:
            _begin(at, monkeypatch, say)

    def log_of(job: str, chars: int = 6000) -> str:
        """The end of the drill's own private log, which holds no secret: a scripted trial on a made-up request."""
        from tests.dev.acceptance_run import private_dir
        try:
            return (private_dir() / "runs" / f"run-{job}-1" / "log.txt").read_text(encoding="utf-8", errors="replace")[-chars:]
        except OSError as e:
            return f"not there ({type(e).__name__})"

    def _begin(at: Path, monkeypatch, say) -> None:
        from asmh.evals.reviewers import INDEPENDENT_VERIFIER, REGISTER_FORMAT, _provision_ssh
        from tests.dev.acceptance_run import run_private
        at.mkdir(mode=0o700, parents=True)
        entry = _provision_ssh(at / "reviewer.json", "owner-test-verifier", INDEPENDENT_VERIFIER, now=None, passphrase="")
        (at / "reviewers.json").write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))
        (at / "began.json").write_text(json.dumps({"job": os.environ.get("GITHUB_RUN_ID"), "before": running_or_kept(at)}))
        for k, v in settings(at, BASE, cancel=True).items():
            monkeypatch.setenv(k, v)
        _bootstrap(at)

        def watch():
            while not (at / "holding").exists():
                time.sleep(0.5)
            say(OPENING)
        threading.Thread(target=watch, daemon=True).start()
        done = run_private(Path(__file__).resolve(), "cp21_trial_drive_drill.py")
        say(f"the end of the drill's private log:\n{log_of(os.environ.get('GITHUB_RUN_ID') or 'local')}")
        if not (at / "holding").exists():                      # else this job was cancelled, and the next one judges what it left
            assert remove_tree(at), at
        raise AssertionError(f"nobody cancelled this job while it held its container; the trial ended by itself: {done['exit']}")

    def _bootstrap(at: Path) -> None:
        """The drill's own archive begins as a runner's does, signed by an owner of the drill's own. A trial under the runner's data
        protection writes only the entry of its log anchor there, which never starts an archive (run 52465109031 had none for that reason)."""
        from asmh.evals import run_archive as RA
        from tests.dev.test_cp23_archive_roots import owner_authority_for
        with pytest.MonkeyPatch.context() as own:                  # its register is not the trial's
            owner = owner_authority_for(at, own)
            RA.first_bootstrap(at / "archive", authorization=owner.sign(RA.owner_op_request("first_bootstrap", at / "archive")), trust=owner.trust)

    def _judge(at: Path, monkeypatch, say) -> None:
        from asmh.evals import trial_resume as TR
        for k, v in settings(at, f"{BASE}-resume-1", cancel=False).items():
            monkeypatch.setenv(k, v)
        from tests.dev import test_ir_core_stop_resume as S
        began, rec = json.loads((at / "began.json").read_text()), TR.read_record(at / "st")
        left = sorted(set(running_or_kept(at)) - set(began["before"]))              # an earlier killed job's are not this one's
        monkeypatch.setattr(S, "BASE", BASE)
        facts = {"left": left, "held_a_container": (at / "holding").exists(), "status": rec["status"], "charged_usd": rec["charged_usd"],
                 "resumable": TR.resumable(rec), "archive_problems": S.entry_problems(at / "st"),
                 "cancelled_job": began["job"]}
        say(f"CANCELLED JOB: {json.dumps(facts, sort_keys=True)}")
        try:
            assert facts["held_a_container"] and left == [] and rec["status"] == TR.STOPPED and rec["charged_usd"] == SPENT, facts
            assert facts["resumable"] and facts["archive_problems"] == [], facts
            g1 = S.drill(at / "st", f"{BASE}-resume-1", "none")
            assert g1["error"] is None and g1["record"]["project_id"] == rec["project_id"], g1
            assert g1["report"]["charged_usd_cumulative"] == SPENT, g1["report"]
            say("CANCELLED JOB: resumed; PASS")
        finally:
            for name in (x.split()[1] for x in left if x.startswith("container ")):
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
            assert remove_tree(at), at                         # the next drill begins anew, also after a failed one; frozen candidates too
elif os.environ.get("ASMH_DRILL_PRIVATE") == "1":
    from tests.dev.acceptance_run import run_private

    def test_the_trial_runs_privately():
        done = run_private(Path(__file__).resolve(), "cp21_trial_drive_drill.py")
        assert done["exit"] == 0, "the private trial did not pass; its log and report are on the runner"
else:
    from tests.dev.cp21_trial_drive_drill import producer, signer, test_generation, verifier  # noqa: F401 (fixtures)
