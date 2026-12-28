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
def test_a_key_that_a_calibration_finds_in_a_guests_output_is_written_down_too(tmp_path, monkeypatch, capsys):
    """FR-16-8: only the run did so, and the next command in the folder took the same key."""
    ex = _executor(tmp_path, monkeypatch, spend=0.0)
    sample = ex._sample
    monkeypatch.setattr(ex, "_sample", lambda *a: {**sample(*a), "leaked": True})
    a = SimpleNamespace(tasks=[T], trials=1, model="m", budget_usd=1.0, out=tmp_path / "out")
    assert pb.calibrate(a, None, ex) == 1 and "provider key found" in capsys.readouterr().err
    (line,) = [x for x in ex.folder.lines if "stopped" in x]
    assert line["trial"] == f"calibration/{T}/trial-1" and "unused" not in json.dumps(line)
    ex.folder._file.close()                                         # the process ends
    with pytest.raises(SystemExit, match="replace the key first"):
        _executor(tmp_path, monkeypatch, spend=0.0).start()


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
    assert list(ex.not_run()) == [("plain_agent", T, 3)]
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
    assert list(ex.not_run()) == [("plain_agent", T, 1)]               # and that one is run again (V-ZC-01)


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
    ex.start()
    whole = at.read_bytes()
    ex.folder.close()
    at.write_bytes(whole + b'{"trial": "plain_ag')
    ex = _executor(tmp_path, monkeypatch)
    ex.start()
    ex.folder.close()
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


# ---------------------------------------------------------------- V-XC-01, 02, 03: what is no work of the agent gets no score
def scores(got):
    return sorted({(t["status"], t["score"]) for t in got["trials"].values()})


@needs_ext4
@pytest.mark.parametrize("what", ["key", "credit"])
def test_a_provider_that_refuses_every_call_stops_the_run_and_no_trial_is_lost(tmp_path, what):
    """V-XC-01: the report used to be COMPLETE with sixteen trials at zero."""
    code, said, got = start(tmp_path, "r:one", provider=[5, 99, what])
    assert code == 1 and got is None and calls(tmp_path) == 5
    assert "plain_agent/md-table-injection/trial-5" in said and ("invalid x-api-key" if what == "key" else "credit balance") in said
    assert "the whole one and not what is left of it" in said and "--continue-run" in said
    assert len((tmp_path / "out/trials.jsonl").read_text().splitlines()) == 1 + 4
    code, said, got = start(tmp_path, "r:two")                              # the refused call cost nothing: its trial runs again
    assert code == 0, said
    assert got["status"] == "COMPLETE" and scores(got) == [("OK", 1.0)] and len(got["trials"]) == 20
    assert (tmp_path / f"out/plain_agent/{T}/unanswered-1-trial-5/sample-1/usage.jsonl").is_file()


@needs_ext4
@pytest.mark.parametrize("what", ["busy", "network"])
def test_a_provider_that_is_away_stops_the_run_after_three_trials_in_a_row(tmp_path, what):
    code, said, got = start(tmp_path, "r:one", provider=[5, 99, what])
    assert code == 1 and got is None and calls(tmp_path) == 7 and "3 trials in a row were lost" in said
    kept = [json.loads(x)["result"] for x in (tmp_path / "out/trials.jsonl").read_text().splitlines()[1:]]
    assert [r["status"] for r in kept] == ["OK"] * 4 + ["INFRA_FAILURE"] * 2 and "the provider gave no answer" in kept[-1]["detail"]
    code, said, got = start(tmp_path, "r:two")                              # V-ZC-01: two of the three used to keep their 0 for good
    assert code == 0, said
    assert scores(got) == [("OK", 1.0)] and got["status"] == "COMPLETE" and len(got["trials"]) == 20 and got["lost"] == {}
    money, held = got["money"], sum(a["settled_usd"] + sum(a["inflight"].values()) for a in got["held"].values())
    aside = money["set_aside"]
    # V-WAA-03: beside the score, not only in the account of the money
    assert {c: [x.split(": ")[0] for x in xs] for c, xs in got["again"].items()} == {
        "plain_agent": [f"{T}/trial-5"], "best_of_n": [f"{T}/trial-1", f"{T}/trial-2"]}
    assert "2 earlier attempts at trials of best_of_n are in no score" in got["shown"] and "of sequential_refinement are" not in got["shown"]
    assert [x["trial"] for x in aside] == [f"plain_agent/{T}/trial-5", *(f"best_of_n/{T}/trial-{n}" for n in (1, 2))]
    assert (sum(x["usd"] for x in aside) > 0) is (what == "network")         # a call nobody answered is counted with its maximum
    assert money["not_in_a_trial_usd"] == pytest.approx(sum(x["usd"] for x in aside), abs=1e-5)
    assert money["in_trials_usd"] + money["not_in_a_trial_usd"] == pytest.approx(held, abs=1e-5)
    code, said, again = start(tmp_path, "r:three")                          # the journal says it all: nothing is taken back a second time
    assert code == 0 and again["trials"] == got["trials"] and again["money"]["set_aside"] == aside and again["again"] == got["again"]


@needs_ext4
def test_a_run_that_stopped_twice_and_died_in_between_counts_every_dollar_once(tmp_path):
    """r:one gives up three trials with money; r:two dies in the first of them; r:three gives up again; r:four ends it."""
    first = f"plain_agent/{T}/trial-5"
    assert start(tmp_path, "r:one", provider=[5, 99, "network"])[0] == 1
    assert start(tmp_path, "r:two", die=[first, "during the call"])[0] == 9
    code, said, _ = start(tmp_path, "r:three", provider=[1, 99, "network"])
    assert code == 1 and "3 trials in a row" in said
    code, said, got = start(tmp_path, "r:four")
    assert code == 0, said
    lost = {k: t for k, t in got["trials"].items() if t["status"] != "OK"}
    assert list(lost) == ["plain_agent/5"] and "in flight" in lost["plain_agent/5"]["detail"]      # cut off by a kill: no second try
    money, held = got["money"], sum(a["settled_usd"] + sum(a["inflight"].values()) for a in got["held"].values())
    assert money["in_trials_usd"] + sum(x["usd"] for x in money["set_aside"]) == pytest.approx(held, abs=1e-5)


@needs_ext4
def test_trials_lost_while_the_run_goes_on_keep_their_zero_and_stand_beside_the_score(tmp_path):
    """P08#03 stays: only what ended the run is run again."""
    code, said, got = start(tmp_path, "r:one", provider=[2, 3, "busy"])
    assert code == 0, said
    (config, lost), = got["lost"].items()
    assert config == "plain_agent" and [x.split(": ")[0] for x in lost] == [f"{T}/trial-2", f"{T}/trial-3"] and all("HTTP 529" in x for x in lost)
    assert got["money"]["set_aside"] == [] and got["again"] == {}
    code, said, again = start(tmp_path, "r:two")
    assert code == 0 and again["trials"] == got["trials"] and again["lost"] == got["lost"]


def test_only_a_lost_trial_is_taken_back_and_only_once(tmp_path):
    from asmh.core.api import ValidationError
    from asmh.evals.runner import TrialResult
    from asmh.evals.trial_journal import TrialJournal
    f, lost, good = tmp_path / "trials.jsonl", ("c", "t", 1), ("c", "t", 2)
    j = TrialJournal(f, {"c": 1})
    j.add(lost, TrialResult({}, 0.0, "INFRA_FAILURE", "", None))
    j.add(good, TrialResult({}, 0.0, "OK", "", None))
    with pytest.raises(ValidationError, match="has a result"):
        j.reopen(good, "somebody wants another one")
    size = f.stat().st_size
    j.reopen(lost, "away")
    after = f.stat().st_size
    j.reopen(lost, "away")
    j.close()
    assert after > size and f.stat().st_size == after
    j = TrialJournal(f, {"c": 1})
    assert list(j.done) == [good]
    j.add(lost, TrialResult({}, 0.0, "OK", "", None))
    j.close()
    assert set(TrialJournal(f, {"c": 1}).done) == {lost, good}


def test_what_a_start_gave_up_is_moved_once_and_begins_afresh(tmp_path, monkeypatch):
    """A start that dies between the line and the move writes the same line again; the trial begun again is no longer given up."""
    monkeypatch.setattr("baseline_folder.reservation_registry.account", lambda r: {"exposure_usd": 0.02 if r == "r:one" else 0.0})
    t = "c/t/trial-1"

    def begin(r):
        f = pb.BaselineFolder(tmp_path, {}, reservation=r, key=lambda: "k")
        f.begin()
        return f
    one = begin("r:one")
    one.trial(t)
    log = tmp_path / t / "sample-1/usage.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text(json.dumps({"charged_usd": 0.02}) + "\n")
    one.gave_up([t], "away")
    one.close()
    two = begin("r:two")
    monkeypatch.setattr(Path, "rename", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        two.lost(t, 1.0)
    monkeypatch.undo()
    monkeypatch.setattr("baseline_folder.reservation_registry.account", lambda r: {"exposure_usd": 0.02 if r == "r:one" else 0.0})
    two.close()
    three = begin("r:three")
    assert list(three.not_run()) == [t] and three.lost(t, 1.0) is None and not (tmp_path / t).exists()
    three.trial(t)
    assert three.not_run() == {} and three.account(0.0)["set_aside"] == [{"trial": t, "usd": 0.02, "why": "away"}]
    three.close()
    assert begin("r:four")._shares == {}                                    # the money set aside is no call in flight


@needs_ext4
def test_a_provider_that_is_away_for_a_moment_costs_only_the_trials_it_hit(tmp_path):
    code, said, got = start(tmp_path, "r:one", provider=[2, 3, "busy"])
    assert code == 0, said
    assert sorted(k for k, t in got["trials"].items() if t["status"] == "INFRA_FAILURE") == ["plain_agent/2", "plain_agent/3"]
    code, said, got = start(tmp_path / "own", "r:one", provider=[2, 99, "long"])      # refused for what the agent wrote: its own failure
    assert code == 1 and "no call of the agent got a model answer" in said


@needs_ext4
def test_agents_that_never_reach_the_model_are_no_failures_of_the_agent(tmp_path):
    code, said, got = start(tmp_path, "r:one", silent=True)
    assert code == 1 and got is None and "none reached the gateway" in said


def _rec(status, usage="COMPLETE", reserved=0.1, problem=""):
    return SimpleNamespace(status=status, usage_status=usage, reserved_usd=reserved, usage_problem=problem)


@pytest.mark.parametrize("records,words,fault", [
    ([_rec(200)], {}, None), ([], {}, None),
    ([_rec(529), _rec(200)], {529: "Overloaded"}, None),                                                      # a later call made it good
    ([_rec(200), _rec(529)], {529: "Overloaded"}, False), ([_rec(200), _rec(500, "ERROR")], {}, False),
    ([_rec(200), _rec(429, reserved=0.0)], {429: "the run's budget is used up"}, None),                       # our own cap: the agent's budget
    ([_rec(200), _rec(529), _rec(429, reserved=0.0)], {529: "Overloaded", 429: "the run's budget is used up"}, False),
    ([_rec(200, "ERROR")], {}, False), ([_rec(200, "INVALID", problem="usage lacks a figure")], {}, None),    # the answer came, its figures are odd
    ([_rec(401)], {401: "invalid x-api-key"}, True), ([_rec(402)], {}, True), ([_rec(403)], {}, True), ([_rec(404)], {404: "model: x"}, True),
    ([_rec(400)], {400: "Your credit balance is too low"}, True), ([_rec(400)], {400: "You have reached your specified API usage limits"}, True),
    ([_rec(400)], {400: "something new"}, False), ([_rec(413)], {}, None),
    ([_rec(400)], {400: "prompt is too long: 201000 tokens > 200000 maximum"}, None), ([_rec(400)], {400: "messages.2.content: bad"}, None)])
def test_what_counts_as_a_fault_of_the_provider(records, words, fault):
    got = pb.provider_fault(records, words)
    assert (got if got is None else got[1]) is fault


@pytest.mark.parametrize("kept,fault", [(0, True), (1, True), (3, True), (6, False)])
def test_a_streamed_answer_that_broke_off_is_none(kept, fault):
    from asmh.security.gateway import assess_usage
    usage = {"input_tokens": 5, "output_tokens": 1, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
    events = [("message_start", {"message": {"id": "m", "type": "message", "role": "assistant", "model": "m", "content": [], "stop_reason": None,
                                             "stop_sequence": None, "usage": usage}}),
              ("content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}}),
              ("content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": "hi"}}), ("content_block_stop", {"index": 0}),
              ("message_delta", {"delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 2}}), ("message_stop", {})]
    body = "".join(f"event: {k}\ndata: {json.dumps({'type': k, **v})}\n\n" for k, v in events[:kept]).encode()
    v = assess_usage(200, "text/event-stream", body, "m")
    assert bool(pb.provider_fault([_rec(200, v.status, problem=v.reason)], {})) is fault, v


@needs_ext4
def test_a_provider_that_was_away_until_the_time_was_up_is_no_timeout_of_the_agent(tmp_path, monkeypatch, real_policy_register):
    ex = _executor(tmp_path, monkeypatch, vm=lambda at: {"timed_out": at.startswith("plain_agent") and "trial-2" in at})
    inner = ex.session

    def session(artefacts, rootfs, sd, slot, seed, gw, *a, **k):
        if "plain_agent" in str(sd) and "trial-2" in str(sd):
            gw.records.append(SimpleNamespace(charged_usd=0.0, refused="", **vars(_rec(529))))
        return inner(artefacts, rootfs, sd, slot, seed, gw, *a, **k)
    ex.session = session
    _, trials = _compare(ex)
    assert trials["plain_agent", 2]["status"] == "INFRA_FAILURE" and "HTTP 529" in trials["plain_agent", 2]["detail"]
    assert trials["plain_agent", 1]["status"] == trials["plain_agent", 3]["status"] == "OK"


@needs_ext4
def test_a_start_that_the_grader_or_the_journal_refuses_uses_no_reservation(tmp_path):
    """V-XC-02: each such start used to use up the owner's new reservation."""
    assert start(tmp_path, "r:one", die=[f"plain_agent/{T}/trial-3", "during the call"])[0] == 9
    code, said, _ = start(tmp_path, "r:two", no_grader=True)
    assert code == 1 and "no container engine" in said
    code, said, _ = start(tmp_path, "r:two", env="d")
    assert code == 1 and "belongs to another comparison" in said and "its whole budget and not what is left of it" in said
    code, said, got = start(tmp_path, "r:two")
    assert code == 0, said
    assert got["status"] == "COMPLETE" and got["money"]["starts"] == 2
    code, said, again = start(tmp_path, "r:three")                         # everything is finished: the same report, no reservation used
    assert code == 0 and again["trials"] == got["trials"] and "r:three" not in again["held"]


def test_a_trial_whose_only_calls_were_refused_before_they_were_sent_runs_again(tmp_path, monkeypatch):
    """V-XC-03: it counted as a failure with nothing spent."""
    monkeypatch.setattr("baseline_folder.reservation_registry.account", lambda r: {})
    f = pb.BaselineFolder(tmp_path, {}, reservation="r:one", key=lambda: "k")
    f.begin()
    for name, lines in {"1": [{"reserved_usd": 0.0, "charged_usd": 0.0, "refused": "[OVERRUN]"}], "2": [{"reserved_usd": 0.1, "charged_usd": 0.0}],
                        "3": [{"charged_usd": 0.0}, {"charged_usd": 0.02}]}.items():
        log = tmp_path / f"c/t/trial-{name}/sample-1/usage.jsonl"
        log.parent.mkdir(parents=True)
        log.write_text("".join(json.dumps(x) + "\n" for x in lines))
    (tmp_path / "c/t/trial-4/sample-1").mkdir(parents=True)
    (tmp_path / "c/t/trial-4/sample-1/usage.jsonl").write_text('{"charged_usd": 0.0')                  # cut off: nobody knows what it cost
    assert f.lost("c/t/trial-1", 1.0) is None and f.lost("c/t/trial-2", 1.0) is None and f.lost("c/t/trial-3", 1.0)["spend"] == 0.02
    assert f.lost("c/t/trial-4", 0.5)["spend"] == 0.5
    assert sorted(p.name for p in (tmp_path / "c/t").iterdir()) == ["trial-3", "trial-4", "unanswered-1-trial-1", "unanswered-1-trial-2"]


@pytest.mark.parametrize("ended", ["the run gave it up", "no model ever answered"])
def test_a_trial_begins_again_only_as_often_as_was_fixed_before_the_run(tmp_path, monkeypatch, ended):
    """External review of 28 December, CR-0097: baseline reruns are bounded in advance."""
    monkeypatch.setattr("baseline_folder.reservation_registry.account", lambda r: {})
    t, begun, last = "c/t/trial-1", 0, None
    for start_ in range(6):
        f = pb.BaselineFolder(tmp_path, {}, reservation=f"r:{start_}", key=lambda: "k")
        f.begin()
        last = f.lost(t, 1.0)
        if last is None:
            begun += 1
            f.trial(t)
            (tmp_path / t / "sample-1").mkdir(parents=True)
            if ended == "the run gave it up":
                f.gave_up([t], "away")
        f.close()
    assert begun == 3 and "began 3 times, the most that was fixed before the run" in last["why"] and f.not_run() == {}
    assert f.lines[0]["settings"]["reruns_per_trial"] == 2
    monkeypatch.setattr("baseline_folder.RERUNS", 9)
    with pytest.raises(SystemExit, match="other settings .reruns_per_trial"):                  # not to be raised once the run has begun
        pb.BaselineFolder(tmp_path, {}, reservation="r:9", key=lambda: "k")


def test_the_help_of_continue_run_names_the_budget(capsys):
    with pytest.raises(SystemExit):
        pb.main(["run", "--help"])
    assert "WHOLE budget of the first command" in " ".join(capsys.readouterr().out.split())
