"""V-VC-01, V-VC-03, V-VC-05 (FR-EV-03, FR-EV-12, S0.3.7): the paid baseline started again after its process died, with the real paid gateway
and reservation registry in two processes (tests/dev/paid_baseline_process.py). A reservation belongs to the process that died: the same command is refused before a
trial, a new reservation goes on, and the report holds all the money. Trust anchors of `starts.jsonl` (tools/baseline_folder.py): ABSENT,
EMPTY, ALTERED settings, a record that was cut off."""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied
from asmh.evals.validity import GraderUnavailable
from tests.dev.test_ir2_p0a_lost_runs import _compare, _executor
from tests.dev.test_pipeline_baseline import pb

T = "md-table-injection"
needs_ext4 = pytest.mark.skipif(not shutil.which("mkfs.ext4") or not shutil.which("debugfs"), reason="needs e2fsprogs")
DRIVER = Path(__file__).with_name("paid_baseline_process.py")


def start(work, reservation, **how):
    work.mkdir(parents=True, exist_ok=True)
    p = subprocess.run([sys.executable, str(DRIVER), json.dumps({"work": str(work), "reservation": reservation, **how})],
                       capture_output=True, text=True, timeout=300)
    line = next((x for x in p.stdout.splitlines() if x.startswith("RESULT ")), None)
    return p.returncode, p.stderr, json.loads(line[7:]) if line else None


def calls(work):
    return len((work / "provider.log").read_text().splitlines())


@needs_ext4
@pytest.mark.parametrize("when", ["during the call", "after the call"])
def test_the_same_command_is_refused_and_a_new_reservation_goes_on_with_every_dollar_in_the_report(tmp_path, when):
    code, _, _ = start(tmp_path, "r:one", die=[f"plain_agent/{T}/trial-3", when])
    assert code == 9 and calls(tmp_path) == 3
    journal = (tmp_path / "out/trials.jsonl").read_bytes()
    code, said, _ = start(tmp_path, "r:one")
    assert code == 1 and "[CONSUMED]" in said and "NEW reservation" in said and "--continue-run" in said
    assert calls(tmp_path) == 3 and (tmp_path / "out/trials.jsonl").read_bytes() == journal          # nothing was graded or kept
    code, said, got = start(tmp_path, "r:two")
    assert code == 0, said
    lost = got["trials"].pop("plain_agent/3")
    assert got["status"] == "COMPLETE" and {(t["status"], t["score"]) for t in got["trials"].values()} == {("OK", 1.0)}
    assert lost["status"] == "INFRA_FAILURE" and "interrupted" in lost["detail"] and ("in flight" in lost["detail"]) is (when == "during the call")
    held = sum(a["settled_usd"] + sum(a["inflight"].values()) for a in got["held"].values())
    assert calls(tmp_path) == 3 + 17 + 5                                                            # best-of-N makes two
    assert got["money"]["in_trials_usd"] == pytest.approx(held, abs=1e-5) and got["money"]["not_in_a_trial_usd"] == pytest.approx(0, abs=1e-5)
    assert got["money"]["starts"] == 2 and set(got["money"]["reservations_usd"]) == {"r:one", "r:two"}
    # EMPTY and ABSENT: paid trials that nothing names are not used unseen
    for damage in (lambda f: f.write_text(""), lambda f: f.unlink()):
        damage(tmp_path / "out/starts.jsonl")
        code, said, _ = start(tmp_path, "r:three")
        assert code == 1 and "new --out folder" in said and calls(tmp_path) == 25


@needs_ext4
def test_a_leaked_key_stops_every_start_until_it_is_replaced_and_the_report_names_it(tmp_path):
    at = f"plain_agent/{T}/trial-2"
    code, said, _ = start(tmp_path, "r:one", key="first-key-0123456789", leak=at)
    assert code == 1 and "provider key" in said
    record = (tmp_path / "out/starts.jsonl").read_text()
    assert "first-key" not in record and at in record
    code, said, _ = start(tmp_path, "r:two", key="first-key-0123456789")
    assert code == 1 and "replace the key first" in said and at in said
    code, said, _ = start(tmp_path, "r:two", key="another-key-0123456789", price=[2.0, 5.0])
    assert code == 1 and "other settings (price)" in said
    code, said, got = start(tmp_path, "r:two", key="another-key-0123456789")          # the refusals claimed no reservation
    assert code == 0, said
    t = got["trials"]["plain_agent/2"]
    assert t["status"] == "INFRA_FAILURE" and "provider key" in t["detail"] and got["money"]["stopped"] == [
        {"stopped": "the provider key was found in the output of a guest", "trial": at}]


@needs_ext4
@pytest.mark.parametrize("how", ["raised", "recorded"])
def test_a_reservation_that_refuses_in_the_middle_stops_the_run_and_grades_nothing(tmp_path, monkeypatch, real_policy_register, how):
    """The real session asks through `gw.handle`; here the gateway refuses from the third trial on, as the registry or the ledger does."""
    n, watch = [], pb._refusals

    def refuse(*a, **k):
        raise PolicyDenied("[OVERRUN] the reservation has nothing left")
    ex = _executor(tmp_path, monkeypatch, spend=0.001)
    inner = ex.session

    def session(artefacts, rootfs, sd, slot, seed, gw, *a, **k):
        n.append(1)
        if len(n) > 2:
            if how == "recorded":
                gw.records.append(SimpleNamespace(charged_usd=0.0, refused="[LEDGER] the project's cap is reached"))
            else:
                with pytest.raises(PolicyDenied):
                    gw.handle("/v1/messages", {}, b"{}")
        return inner(artefacts, rootfs, sd, slot, seed, gw, *a, **k)
    ex.session = session

    def watched(gw):
        gw.handle = refuse
        return watch(gw)
    monkeypatch.setattr(pb, "_refusals", watched)
    with pytest.raises(SystemExit, match="the reservation refuses the model calls of plain_agent/md-table-injection/trial-3"):
        _compare(ex, journal=pb.resumed(tmp_path / "out"))
    assert len((tmp_path / "out/trials.jsonl").read_text().splitlines()) == 1 + 2


@needs_ext4
def test_a_grader_that_is_away_for_a_moment_ends_no_run_and_one_that_stays_away_does(tmp_path, monkeypatch, real_policy_register):
    ex, away, pauses = _executor(tmp_path, monkeypatch, spend=0.001), [2], []
    graded = pb.grade_attempt

    def grade(*a):
        if away[0]:
            away[0] -= 1
            raise GraderUnavailable("no container engine")
        return graded(*a)
    monkeypatch.setattr(pb, "grade_attempt", grade)
    monkeypatch.setattr(pb, "time", SimpleNamespace(sleep=pauses.append))
    rep, trials = _compare(ex)
    assert rep["status"] == "COMPLETE" and pauses == list(pb.GRADER_PAUSES) and trials["plain_agent", 1]["score"] == 1.0
    ex, away[0] = _executor(tmp_path, monkeypatch, out="out2"), 99
    monkeypatch.setattr(pb, "grade_attempt", grade)                    # `_executor` puts its own grade in place
    with pytest.raises(GraderUnavailable):
        _compare(ex, journal=pb.resumed(tmp_path / "out2"))
    assert away[0] == 99 - 1 - len(pb.GRADER_PAUSES)                   # the run stopped at its first trial


def test_continue_run_takes_only_the_folder_of_an_interrupted_run(tmp_path):
    out = tmp_path / "baseline-200"
    old = tmp_path / "baseline-100"
    old.mkdir()
    for run in ("100", "../baseline-100", "", "100/", "300"):
        with pytest.raises(SystemExit, match="not the folder of an interrupted baseline"):
            pb.continued(out, run)
    (old / "starts.jsonl").write_text("{}\n")
    assert pb.continued(out, "100") == old
    (tmp_path / "baseline-400").symlink_to(old)
    with pytest.raises(SystemExit):
        pb.continued(out, "400")


@needs_ext4
def test_a_record_that_was_cut_off_or_is_none_and_a_second_live_process(tmp_path, monkeypatch, real_policy_register):
    ex = _executor(tmp_path, monkeypatch)
    at = tmp_path / "out/starts.jsonl"
    whole = at.read_bytes()
    ex.folder.close()
    at.write_bytes(whole + b'{"trial": "plain_ag')
    _executor(tmp_path, monkeypatch).folder.close()
    lines = [json.loads(x) for x in at.read_text().splitlines()]
    assert [next(iter(x)) for x in lines] == ["settings", "start", "start"]
    at.write_text("not a record\n")
    with pytest.raises(SystemExit, match="not the record of a baseline"):
        _executor(tmp_path, monkeypatch)
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", lines[0]["settings"]["guest_jobs"])


@pytest.mark.parametrize("said,stops", [
    ("[CONSUMED] reservation 'r' was already claimed by another process", True), ("[REPLAY_GATE] no pass", True),
    ("[OVERRUN] a call cost more", True), ("request names no valid model", False), ("the run's budget is used up [LEDGER]", False)])
def test_only_a_refusal_that_no_later_call_can_escape_stops_the_run(said, stops):
    assert bool(pb._NO_AUTHORITY.match(said)) is stops


def test_the_money_of_a_call_in_flight_is_shared_once_among_the_trials_of_its_start(tmp_path, monkeypatch):
    """Two trials at once were interrupted; the second start wrote one of them down and died too: the third counts only the rest."""
    from asmh.evals.runner import TrialResult
    from asmh.evals.trial_journal import TrialJournal
    folder = pb.BaselineFolder
    monkeypatch.setattr("baseline_folder.reservation_registry.account", lambda r: {"exposure_usd": 0.05 if r == "r:one" else 0.0})

    def begin(r):
        f = folder(tmp_path, {"price": 1}, reservation=r, key=lambda: "k")
        f.begin()
        return f
    first = begin("r:one")
    for n in (1, 2):
        first.trial(f"c/t/trial-{n}")
        log = tmp_path / f"c/t/trial-{n}/sample-1/usage.jsonl"
        log.parent.mkdir(parents=True)
        log.write_text(json.dumps({"charged_usd": 0.01}) + "\n")
    first.close()
    second = begin("r:two")
    lost = [second.lost(f"c/t/trial-{n}", 1.0)["spend"] for n in (1, 2)]
    assert lost == [pytest.approx(0.025)] * 2 and second.lost("c/t/trial-3", 1.0) is None
    j = TrialJournal(tmp_path / "trials.jsonl", {"c": 1})
    j.add(("c", "t", 1), TrialResult({}, lost[0], "INFRA_FAILURE", "", None))
    j.close()
    second.close()
    third = begin("r:three")
    assert third.lost("c/t/trial-2", 1.0)["spend"] == pytest.approx(0.025) and third.lost("c/t/trial-2", 0.02)["spend"] == 0.02
    assert third.account(0.05)["not_in_a_trial_usd"] == 0


def test_the_repositories_are_measured_before_the_reservation_is_claimed(tmp_path, monkeypatch):
    """V-UC-04: a machine that cannot measure the controller's own trees costs nothing."""
    asked = []

    def cannot(task, start, targets):
        asked.append((task.id, bool(targets) and all((start / t).exists() for t in targets)))
        raise GraderUnavailable("too slow")
    monkeypatch.setattr(pb, "measure_original_tests", cannot)
    pb.measure_tasks([T], tmp_path / "cache")                                      # no test of its own at the start: nothing to measure
    assert asked == []
    source = Path(pb.__file__).read_text()
    assert source.index("    measure_tasks(a.tasks, a.cache)\n") < source.index("    ex = VmExecutor(a.artefacts")
    with pytest.raises(GraderUnavailable):
        pb.measure_tasks(["notes-saas", "rate-limiter", "invoice-incident", "colorama-truecolor"], Path("/tmp/asmh-eval-repo-cache"))
    assert len(asked) == 1 and asked[0][1]
