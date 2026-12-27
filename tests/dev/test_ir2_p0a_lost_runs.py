"""Internal review P0A-01, P0A-03, P0A-05 (FR-EV-03, FR-EV-12, S0.3.4, S0.3.5, S0.3.7, LLD C17.3): one attempt that hangs, empties its
folder or closes a file costs its own score and no other trial; a fault of the host is no score of the agent; a finished paid trial is
never lost; what did not finish counts in the success rates. Fake VM session, no model."""
import json
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import ValidationError
from asmh.evals.runner import GRADING, TrialResult, metrics_summary, run_comparison
from asmh.evals.trial_journal import TrialJournal
from asmh.security.gateway import Price
from tests.dev.test_eval_runner import ENV, RATES, VERIFIER, Table, sealed_registry, spec
from tests.dev.test_grader_isolation import needs_grader
from tests.dev.test_pipeline_baseline import pb

be = pb.be
needs_ext4 = pytest.mark.skipif(not shutil.which("mkfs.ext4") or not shutil.which("debugfs"), reason="needs e2fsprogs")
T = "md-table-injection"


def _drive(at, seed, size="32M"):
    """The seed as a drive. What it closes against its owner is closed on the drive by debugfs, as a guest did it: mkfs, run by an
    ordinary user, reads no such file."""
    at.parent.mkdir(parents=True, exist_ok=True)
    at.unlink(missing_ok=True)
    closed = {}

    def look(d):
        for p in d.iterdir():
            mode, folder = p.lstat().st_mode, p.is_dir()
            if not p.is_symlink() and mode & (0o500 if folder else 0o400) != (0o500 if folder else 0o400):
                closed[p] = mode
                p.chmod(0o700)
            if folder and not p.is_symlink():
                look(p)
    look(seed)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(at), size], check=True)
    if closed:
        ask = "".join(f"sif /{p.relative_to(seed)} mode 0{mode:o}\n" for p, mode in closed.items())
        subprocess.run(["debugfs", "-w", "-f", "-", str(at)], input=ask, text=True, capture_output=True, check=True)
    return at


# ---------------------------------------------------------------- P0A-03: a copy out of the drive is whole or an error
@needs_ext4
def test_the_task_folder_is_taken_whole_or_not_at_all(tmp_path, monkeypatch):
    seed = tmp_path / "seed"
    (seed / "task/in").mkdir(parents=True)
    (seed / "task/in/big.bin").write_bytes(b"z" * 3_000_000)
    (seed / "task/link").symlink_to("in")
    drive = _drive(tmp_path / "w.ext4", seed)
    (tmp_path / "out/snap").mkdir(parents=True)
    (tmp_path / "out/snap/old").write_text("of an earlier start")
    assert be.take_tree(drive, "/task", tmp_path / "out/snap") is True
    assert sorted(p.name for p in (tmp_path / "out/snap").rglob("*")) == ["big.bin", "in", "link"]
    assert (tmp_path / "out/snap/in/big.bin").stat().st_size == 3_000_000 and (tmp_path / "out/snap/link").is_symlink()
    assert be.take_tree(drive, "/nothere", tmp_path / "none") is False and not (tmp_path / "none").exists()
    assert be.take_tree(drive, "/task/link", tmp_path / "none") is False                       # a link in its place is no folder
    real = subprocess.run

    def small():                                                                               # as a full disk: a write that fails
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (1_000_000, 1_000_000))
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: real(*a, **{**k, "preexec_fn": small}))
    with pytest.raises(ValidationError):
        be.take_tree(drive, "/task", tmp_path / "part")


@needs_ext4
def test_a_file_on_a_drive_that_cannot_be_read_is_an_error_and_one_that_is_not_there_is_empty(tmp_path):
    (tmp_path / "seed").mkdir()
    (tmp_path / "seed/said").write_text("hello")
    drive = _drive(tmp_path / "w.ext4", tmp_path / "seed", "8M")
    assert be._debugfs_cat(drive, "/said") == "hello" and be._debugfs_cat(drive, "/no") == be._debugfs_cat(drive, "/no/x") == ""
    (tmp_path / "bad").write_bytes(b"\0" * 5000)
    with pytest.raises(ValidationError, match="could not be read"):
        be._debugfs_cat(tmp_path / "bad", "/said")


@needs_ext4
def test_a_log_that_claims_more_than_any_log_is_a_fault_of_its_trial_and_never_in_memory(tmp_path):
    """FR-16-2: a file of holes costs the guest nothing on its drive and was read whole."""
    (tmp_path / "seed").mkdir()
    with open(tmp_path / "seed/agent.log", "wb") as f:
        f.truncate(20 << 30)
    drive = _drive(tmp_path / "w.ext4", tmp_path / "seed", "8M")
    code = ("import resource, sys; sys.path[:0] = ['.', 'tools']; import bench_env, pipeline_baseline as pb\n"
            "resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))\n"
            "try: bench_env._debugfs_cat(sys.argv[1], '/agent.log')\n"
            "except pb.HOST_FAULTS as e: print('of this trial:', e)")
    r = subprocess.run([sys.executable, "-c", code, str(drive)], capture_output=True, text=True, timeout=120, cwd=Path(__file__).resolve().parents[2])
    assert "of this trial: /agent.log of the drive w.ext4 is longer than" in r.stdout, r.stderr[-500:]


@needs_ext4
def test_what_an_agent_closed_is_read_by_the_controller_and_by_nobody_else(tmp_path):
    seed = tmp_path / "seed"
    (seed / "task/shut").mkdir(parents=True)
    for name, mode in {"shut/a.py": 0o644, "none.py": 0o000, "own.py": 0o600, "run.sh": 0o700, "all.py": 0o644}.items():
        (seed / "task" / name).write_text("x = 1\n")
        (seed / "task" / name).chmod(mode)
    (seed / "task/shut").chmod(0o000)
    assert be.take_tree(_drive(tmp_path / "w.ext4", seed, "8M"), "/task", tmp_path / "snap")
    mode = {p.name: oct(p.stat().st_mode & 0o777) for p in (tmp_path / "snap").rglob("*")}
    assert mode == {"shut": "0o700", "a.py": "0o644", "none.py": "0o600", "own.py": "0o644", "run.sh": "0o755", "all.py": "0o644"}
    if os.getuid() == 0:                       # the controller is an ordinary user on the runner
        shutil.chown(tmp_path / "snap", 65534)
        subprocess.run(["chown", "-R", "65534", str(tmp_path / "snap")], check=True)
    assert pb._tree_digest(tmp_path / "snap").startswith("sha256:")


def test_a_name_that_is_no_text_does_not_end_the_run(tmp_path):
    (tmp_path / "a").mkdir()
    with open(os.fsencode(tmp_path / "a") + b"/\xff.py", "w") as f:
        f.write("x")
    os.symlink(b"\xfe", os.fsencode(tmp_path / "a") + b"/l")
    assert pb._tree_digest(tmp_path / "a") != pb._tree_digest(tmp_path)


# ---------------------------------------------------------------- P0A-01: what one attempt can do to the run
def _executor(tmp_path, monkeypatch, does=lambda at, task: None, vm=lambda at: {}, out="out", spend=0.0, parallel=1):
    """The executor with a session that writes the guest's drive after `does`; grading and selection count the snapshots' files."""
    def session(artefacts, rootfs, sd, slot, seed, gateway, timeout_s, workspace_size="2G"):
        at = "/".join(sd.relative_to(tmp_path / out).parts)
        calls.append(at)
        if spend:
            sd.parent.mkdir(parents=True, exist_ok=True)
            with open(sd.parent / "usage.jsonl", "a") as f:
                f.write(json.dumps({"charged_usd": spend}) + "\n")
            gateway.records.append(SimpleNamespace(charged_usd=spend, refused=""))
        does(at, seed / "task")
        return {"workspace": _drive(sd / "workspace.ext4", seed), "environment_digest": ENV, "host_ip": "x",
                "vm": {"exit": 0, "timed_out": False, "seconds": 1, **vm(at)}}

    calls = []
    monkeypatch.setattr(pb, "require_grader", lambda: {"grader": "test"})
    monkeypatch.setattr(pb, "visible_score", lambda snap, task, start: int((snap / "seen").read_text()) if (snap / "seen").exists() else 0)

    def grade(task, snaps, start, admitted):
        good = 1 in snaps and not (snaps[1] / "bad").exists()
        return {t: "passed" if good else "missing" if 1 not in snaps else "failed" for t in admitted}, {
            "sequence": {"strict_sequence_success": good, "final_state_success": good, "recovered": False, "per_step_success_rate": float(good),
                         "cumulative_regression_rate": 0.0, "cumulative_regression": []},
            "project": {"REQUIREMENT_COVERAGE": float(good), "BUILD_SUCCESS": good, "PUBLIC_INTERFACE_COMPATIBILITY": None,
                        "REPO_INTEGRATION": None, "COMPLETE_PRODUCT_SUCCESS": good, "required_obligations": ["BUILD_SUCCESS"]}}
    monkeypatch.setattr(pb, "grade_attempt", grade)
    ex = pb.VmExecutor(tmp_path, tmp_path, tmp_path / out, "m", Price(1.0, 5.0), "anthropic", tmp_path / "cache", session=session,
                       parallel=parallel)
    ex.calls = calls
    return ex


def _compare(ex, **kw):
    s, verifier = pb.build_spec([T], "m", 1.0, 5, "api.anthropic.com", pb.environment_digest(ENV, ex.grader))
    rep = run_comparison(s, ex, verifier, **kw)
    return rep, {(c["id"], t["trial"]): t for c in rep["configurations"] for t in c["trials"]}


def _full_disk(*a):
    raise OSError(28, "No space left on device")


@needs_ext4
@pytest.mark.parametrize("how,status,outcome", [("hangs", "OK", "timeout"), ("removes its folder", "OK", "missing"),
                                                ("puts a file in its place", "OK", "missing"), ("closes a file", "OK", "passed"),
                                                ("the disk is full", "INFRA_FAILURE", None), ("the drive is broken", "INFRA_FAILURE", None)])
def test_one_attempt_costs_its_own_score_and_no_other_trial(tmp_path, monkeypatch, real_policy_register, how, status, outcome):
    at_ = f"plain_agent/{T}/trial-2/sample-1/step-1"

    def does(at, task):
        if at != at_:
            return
        if how in ("removes its folder", "puts a file in its place"):
            shutil.rmtree(task)
        if how == "puts a file in its place":
            task.write_text("")
        if how == "closes a file":
            (task / "closed.py").write_text("x")
            (task / "closed.py").chmod(0)
        if how == "the disk is full":
            _full_disk()

    real = be.take_tree
    monkeypatch.setattr(be, "take_tree", lambda image, src, dest: real(
        *((tmp_path / "nothing.ext4") if how == "the drive is broken" and at_ in str(image) else image, src, dest)[:3]))
    ex = _executor(tmp_path, monkeypatch, does, lambda at: {"timed_out": at == at_ and how == "hangs"}, spend=0.001)
    rep, trials = _compare(ex, journal=tmp_path / "out/trials.jsonl")
    assert rep["status"] == "COMPLETE" and len(trials) == 20
    t = trials["plain_agent", 2]
    assert t["status"] == status and t["spend_usd"] == 0.001 and set(t["outcomes"].values()) == ({outcome} if outcome else set())
    assert json.loads(t["detail"])["samples"][0]["spend"] == 0.001 and ("why" in json.loads(t["detail"])) is (status != "OK")
    assert [k for k, x in trials.items() if x["score"] != 1.0] == ([] if outcome == "passed" else [("plain_agent", 2)])


@needs_ext4
def test_a_hanging_sample_hides_none_of_the_others(tmp_path, monkeypatch, real_policy_register):
    def does(at, task):
        (task / "seen").write_text("9" if "sample-1" in at else "3")
        if "sample-1" in at:
            (task / "bad").write_text("")

    def vm(at):                                            # trial 1: the first of two hangs; trial 2: both; trial 3: neither
        return {"timed_out": "trial-1/sample-1" in at or "trial-2/" in at} if at.startswith("best_of_n") else {}
    rep, trials = _compare(_executor(tmp_path, monkeypatch, does, vm))
    assert rep["status"] == "COMPLETE"
    assert trials["best_of_n", 1]["score"] == 1.0 and trials["best_of_n", 1]["metrics"]["selected_sample"] == 2
    assert set(trials["best_of_n", 2]["outcomes"].values()) == {"timeout"} and trials["best_of_n", 2]["score"] == 0.0
    assert trials["best_of_n", 3]["score"] == 0.0 and trials["best_of_n", 3]["metrics"]["selected_sample"] == 1    # best by what is visible
    # V-P0-03: the real task has no visible test of its own, and only the arm that chooses is named for it
    assert trials["best_of_n", 1]["metrics"]["choice"] == {"samples": 2, "visible_tests": 0} and "choice" not in trials["plain_agent", 1]["metrics"]
    assert {c["id"]: c.get("no_choice") for c in rep["configurations"] if c["id"] in ("plain_agent", "best_of_n")} == {
        "plain_agent": None, "best_of_n": sorted(rep["tasks"])}


@needs_ext4
def test_a_provider_key_in_the_guests_output_still_stops_the_run(tmp_path, monkeypatch, real_policy_register):
    ex = _executor(tmp_path, monkeypatch)
    monkeypatch.setattr(ex, "_steps", lambda *a: (True, None))
    with pytest.raises(RuntimeError, match="provider key"):
        _compare(ex)


def test_a_folder_name_the_copy_cannot_take_is_refused_before_anything_is_paid(tmp_path, monkeypatch):
    with pytest.raises(SystemExit, match="plain path"):
        _executor(tmp_path, monkeypatch, out="my run")


@needs_grader
@needs_ext4
def test_an_emptied_attempt_is_graded_as_nothing_done(tmp_path):
    task = pb.load_task(pb.ROOT / "evals/corpus/notes-saas")
    outcomes, m = pb.grade_attempt(task, {}, tmp_path, tuple(t.id for t in task.tests))
    assert set(outcomes.values()) == {"missing"} and m["project"]["COMPLETE_PRODUCT_SUCCESS"] is False
    assert m["project"]["BUILD_SUCCESS"] is False and m["project"]["PUBLIC_INTERFACE_COMPATIBILITY"] is False


# ---------------------------------------------------------------- P0A-01: a finished trial is never lost
class Stops(Table):
    """The run is lost at one trial, the first time."""
    def __init__(self, at=None, **kw):
        super().__init__(RATES, **kw)
        self.at = at

    def run(self, c, task, trial, budget, admitted):
        if (c.id, task, trial) == self.at:
            raise ConnectionError("the host went away")
        return super().run(c, task, trial, budget, admitted)


def test_a_run_goes_on_where_it_was_lost_with_the_same_report(tmp_path):
    j, whole = tmp_path / "trials.jsonl", Table(RATES)
    want = run_comparison(spec(), whole, VERIFIER)
    first, second = Stops(("bon", "task-03", 2)), Stops()
    with pytest.raises(ConnectionError):
        run_comparison(spec(), first, VERIFIER, journal=j)
    got = run_comparison(spec(), second, VERIFIER, journal=j)
    assert got == want and first.calls + second.calls == whole.calls
    third = Stops()
    assert run_comparison(spec(), third, VERIFIER, journal=j) == want and third.calls == []


@pytest.mark.parametrize("parallel", [1, 3])
def test_a_cut_off_last_line_costs_only_its_own_trial(tmp_path, parallel):
    j = tmp_path / "trials.jsonl"
    want = run_comparison(spec(), Table(RATES), VERIFIER, journal=j, parallel=parallel)
    lines = j.read_bytes().splitlines(keepends=True)
    j.write_bytes(b"".join(lines[:101]) + lines[101][:40])
    again = Table(RATES)
    assert run_comparison(spec(), again, VERIFIER, journal=j, parallel=parallel) == want and len(again.calls) == 240 - 100
    assert len(j.read_bytes().splitlines()) == 241


def test_a_rule_broken_before_the_run_was_lost_stays_broken(tmp_path):
    class Dear(Table):
        def run(self, c, task, trial, budget, admitted):
            r = super().run(c, task, trial, budget, admitted)
            return TrialResult(r.outcomes, 5.0, environment_digest=ENV, grading=GRADING) if (task, trial) == ("task-01", 1) else r
    j = tmp_path / "trials.jsonl"
    assert run_comparison(spec(), Dear(RATES), VERIFIER, journal=j)["status"] == "INVALID"
    again = Table(RATES)
    assert run_comparison(spec(), again, VERIFIER, journal=j)["status"] == "INVALID" and again.calls == []


@pytest.mark.parametrize("how", ["changed", "dropped", "moved", "another comparison", "no journal", "in use"])
def test_a_journal_that_is_not_this_runs_is_refused(tmp_path, how):
    """The trust-anchor cases ALTERED WITH ITS METADATA, OLDER COPY in the middle and ALTERNATE PATH; ABSENT and EMPTY start a new run."""
    j, s = tmp_path / "trials.jsonl", spec()
    j.write_bytes(b"")
    run_comparison(s, Table(RATES), VERIFIER, journal=j)
    lines = j.read_bytes().splitlines(keepends=True)
    if how == "changed":
        lines[7] = lines[7].replace(b'"failed"', b'"passed"') if b'"failed"' in lines[7] else lines[7].replace(b'"passed"', b'"failed"')
    elif how == "dropped":
        del lines[7]
    elif how == "moved":
        lines[7], lines[8] = lines[8], lines[7]
    elif how == "another comparison":
        s = spec(environment_digest="sha256:" + "1" * 64)
    elif how == "no journal":
        lines = [b"{}\n"]
    j.write_bytes(b"".join(lines))
    held = None
    if how == "in use":
        body = {"any": 1}
        j.unlink()
        held = TrialJournal(j, body)
    ex = Table(RATES)
    with pytest.raises(ValidationError, match={"another comparison": "another comparison", "in use": "another process",
                                               "no journal": "not a line"}.get(how, "changed or not in its place")):
        run_comparison(s, ex, VERIFIER, journal=j)
    assert ex.calls == [] and (held is None or held.close() is None)


def test_a_write_that_fails_ends_the_run_and_leaves_a_journal_that_can_go_on(tmp_path, monkeypatch):
    j, real, n = tmp_path / "trials.jsonl", os.fsync, []

    def full(fd):
        n.append(fd)
        if len(n) == 30:
            raise OSError(28, "No space left on device")
        real(fd)
    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(OSError, match="No space"):
        run_comparison(spec(), Table(RATES), VERIFIER, journal=j, parallel=3)
    assert run_comparison(spec(), Table(RATES), VERIFIER, journal=j)["status"] == "COMPLETE"


def test_a_sealed_comparison_has_no_journal(tmp_path):
    s = spec(purpose="ACCEPTANCE")
    reg, cred = sealed_registry(s.tasks)
    ex = Table(RATES)
    with pytest.raises(ValidationError, match="run once"):
        run_comparison(s, ex, VERIFIER, sets=reg, set_credential=cred, journal=tmp_path / "j")
    assert ex.calls == [] and run_comparison(s, ex, VERIFIER, sets=reg, set_credential=cred)["status"] == "COMPLETE"


def test_a_trial_lost_before_it_had_an_environment_does_not_make_the_comparison_invalid():
    class Lost(Table):
        def __init__(self, status):
            super().__init__(RATES)
            self.status = status

        def run(self, c, task, trial, budget, admitted):
            r = super().run(c, task, trial, budget, admitted)
            return r if (c.id, task, trial) != ("plain", "task-01", 1) else TrialResult(
                {t: "passed" for t in admitted}, 0.1, self.status, "", None, grading=GRADING)
    lost, ok = (run_comparison(spec(), Lost(s), VERIFIER) for s in ("INFRA_FAILURE", "OK"))
    assert lost["status"] == "COMPLETE" and lost["configurations"][1]["infra_failures"] == 1
    assert ok["status"] == "INVALID" and ok["environment_violations"]


@needs_ext4
def test_a_paid_trial_that_was_interrupted_is_not_paid_again(tmp_path, monkeypatch, real_policy_register):
    """The baseline itself: the run dies in trial 3 after a model call. Started again it runs the rest; trial 3 is lost with what it cost."""
    j, at_ = tmp_path / "out/trials.jsonl", f"plain_agent/{T}/trial-3/sample-1/step-1"

    def does(at, task):
        if at == at_:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        _compare(_executor(tmp_path, monkeypatch, does, spend=0.001), journal=pb.resumed(tmp_path / "out"))
    ex = _executor(tmp_path, monkeypatch, spend=0.001)
    rep, trials = _compare(ex, journal=pb.resumed(tmp_path / "out"))
    t = trials["plain_agent", 3]
    assert rep["status"] == "COMPLETE" and t["status"] == "INFRA_FAILURE" and t["spend_usd"] == 0.001 and "interrupted" in t["detail"]
    assert not [c for c in ex.calls if re.search(r"plain_agent/.*/trial-[123]/", c)] and len(ex.calls) == 17 + 5       # best-of-N: two each
    with open(tmp_path / f"out/plain_agent/{T}/trial-4/sample-1/usage.jsonl", "a") as f:
        f.write('{"charged_')                              # cut off: what the call cost is not known, so the whole reservation is
    lost = ex._lost(SimpleNamespace(id="plain_agent"), T, 4, 0.05)
    assert lost.spend_usd == 0.05 and ex._lost(SimpleNamespace(id="plain_agent"), T, 9, 0.05) is None
    (tmp_path / "out/starts.jsonl").unlink()               # nothing says what was begun: paid trials are not used unseen
    with pytest.raises(SystemExit, match="new --out folder"):
        _executor(tmp_path, monkeypatch)
    assert j.is_file() and pb.resumed(tmp_path / "fresh") == tmp_path / "fresh/trials.jsonl"


def test_the_usage_summary_names_a_trial_it_cannot_read(tmp_path):
    import usage_summary as us
    log = tmp_path / "plain/t/trial-1/sample-1/usage.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text('{"charged_usd": 0.5}\n')

    def problems(detail, status="OK"):
        return us.summarise(tmp_path, {"configurations": [{"id": "plain", "trials": [
            {"task": "t", "trial": 1, "status": status, "spend_usd": 0.5, "detail": detail}]}]})["problems"]
    named = json.dumps({"samples": [{"calls": 1, "spend": 0.5}]})
    assert problems(named) == []
    assert any("does not name its samples" in p for p in problems("VM wall clock exceeded"))
    assert any("does not name its samples" in p for p in problems(named[:30]))
    assert any("sample-1: a usage log the report does not name" in p for p in problems('{"samples": []}'))
    log.write_text('{"charged_usd": 0.5}\n{"charg')
    assert any("cut off" in p for p in problems(named))


# ---------------------------------------------------------------- P0A-05: what did not finish did not succeed
def _m(good, interface=None, required=()):
    return {"sequence": {**{k: good for k in ("strict_sequence_success", "final_state_success", "recovered")}, "per_step_success_rate": float(good),
                         "cumulative_regression_rate": 0.5, "cumulative_regression": []},
            "project": {"REQUIREMENT_COVERAGE": float(good), "BUILD_SUCCESS": good, "PUBLIC_INTERFACE_COMPATIBILITY": interface,
                        "REPO_INTEGRATION": None, "COMPLETE_PRODUCT_SUCCESS": good, "required_obligations": list(required)}}


def test_trials_that_did_not_finish_count_in_the_success_rates():
    lost = {"task": "a", "metrics": None}
    arm = [{"task": "a", "metrics": _m(True, True)}, *[lost] * 4]
    s = metrics_summary(arm)
    assert (s["n_trials"], s["n_trials_with_metrics"]) == (5, 1)
    assert s["strict_sequence_success_rate"] == s["per_step_success_rate"] == s["REQUIREMENT_COVERAGE"] == 0.2
    assert s["COMPLETE_PRODUCT_SUCCESS"] == s["PUBLIC_INTERFACE_COMPATIBILITY"] == {"rate": 0.2, "applicable": 5}
    assert s["REPO_INTEGRATION"] == {"rate": None, "applicable": 0} and s["cumulative_regression_rate"] == 0.5
    whole = metrics_summary([{"task": "a", "metrics": _m(True, True)}] * 5)
    assert whole["strict_sequence_success_rate"] == 1.0 and whole["COMPLETE_PRODUCT_SUCCESS"] == {"rate": 1.0, "applicable": 5}
    nothing = metrics_summary([lost] * 5, arm)                              # an arm that never finished is shown, with zeros
    assert nothing["final_state_success_rate"] == 0.0 and nothing["COMPLETE_PRODUCT_SUCCESS"] == {"rate": 0.0, "applicable": 5}
    assert nothing["cumulative_regression_rate"] is None and metrics_summary([lost] * 5) is None


def test_an_obligation_that_was_not_established_has_no_rate_and_one_of_another_task_does_not_apply():
    s = metrics_summary([{"task": "a", "metrics": _m(True, None, ["PUBLIC_INTERFACE_COMPATIBILITY"])},
                         {"task": "a", "metrics": _m(True, True, ["PUBLIC_INTERFACE_COMPATIBILITY"])}, {"task": "b", "metrics": _m(True)}])
    assert s["PUBLIC_INTERFACE_COMPATIBILITY"] == {"rate": None, "applicable": 2, "not_established": 1}      # V-UC-01: not a failure either


def test_the_rate_of_the_tasks_without_an_original_repository_stands_apart():
    """V-WC-02: a brownfield task that nothing can establish takes the rate of all tasks away, not that of the others."""
    from asmh.evals.api import render_markdown

    def of(tasks):
        return [{"task": t, "metrics": m} for t, m in tasks]
    green = of([(f"g{i}", _m(i < 4)) for i in range(5)])
    unknown = _m(True, None, ["REPO_INTEGRATION"])
    unknown["project"] |= {"PUBLIC_INTERFACE_COMPATIBILITY": True, "REPO_INTEGRATION": None, "COMPLETE_PRODUCT_SUCCESS": None}
    s = metrics_summary([*green, *of([("b", unknown)])])["COMPLETE_PRODUCT_SUCCESS"]
    assert s == {"rate": None, "applicable": 6, "not_established": 1, "without_original_repository": {"rate": 0.8, "applicable": 5}}
    lost = metrics_summary([*green[1:], {"task": "g0", "metrics": None}, *of([("b", unknown)])], [*green, *of([("b", unknown)])])
    assert lost["COMPLETE_PRODUCT_SUCCESS"]["without_original_repository"] == {"rate": 0.6, "applicable": 5}       # g0 did not finish
    assert metrics_summary(green)["COMPLETE_PRODUCT_SUCCESS"] == {"rate": 0.8, "applicable": 5}
    # V-XC-04: an arm that broke every repository has a rate over all tasks, 5 of 6 below it, and is better on the others: both are shown
    broken = _m(False, None, ["REPO_INTEGRATION"])
    broken["project"] |= {"PUBLIC_INTERFACE_COMPATIBILITY": True, "REPO_INTEGRATION": False}
    bad = [*of([(f"g{i}", _m(True)) for i in range(5)]), *of([("b", broken)])]
    both = [*green, *of([("b", unknown)]), *bad]
    assert metrics_summary(bad, both)["COMPLETE_PRODUCT_SUCCESS"] == {
        "rate": pytest.approx(5 / 6), "applicable": 6, "without_original_repository": {"rate": 1.0, "applicable": 5}}
    assert "without_original_repository" not in metrics_summary(bad, bad)["COMPLETE_PRODUCT_SUCCESS"]       # everything is established

    class Mixed(Table):
        def run(self, c, task, trial, budget, admitted):
            r = super().run(c, task, trial, budget, admitted)
            return TrialResult(r.outcomes, 0.1, environment_digest=ENV, metrics=unknown if task == "task-01" else _m(True), grading=GRADING)
    assert "not established (5 of 60); 1.00 (55) on the tasks without an original repository |" in render_markdown(
        run_comparison(spec(), Mixed(RATES), VERIFIER))


def test_the_report_shows_every_arm_and_how_many_trials_were_measured():
    from asmh.evals.api import render_markdown

    class Half(Table):
        def run(self, c, task, trial, budget, admitted):
            r = super().run(c, task, trial, budget, admitted)
            if c.id == "plain" and trial > 1:
                return TrialResult({}, 0.0, "INFRA_FAILURE", "", ENV)
            return TrialResult(r.outcomes, 0.1, environment_digest=ENV, metrics=_m(True), grading=GRADING)
    text = render_markdown(run_comparison(spec(), Half(RATES), VERIFIER))
    assert "| plain | 12 of 60 | 0.20 |" in text and "| asmh | 60 of 60 | 1.00 |" in text
