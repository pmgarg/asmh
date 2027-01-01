"""V-P2-01: a paired run whose job ends after the paid full arm goes on with the baseline alone; the full arm is never paid again."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import EventDraft, SqliteStateStore, ValidationError, new_id
from asmh.evals import slice_archive as SA
from tests.dev import kvm_real_model_trial as K
from tests.dev import kvm_rm_research_slice as RUN
from tests.dev import research_slice as S

RES = "reservation:pair-1"
BASE = f"{RES}-baseline"


class Killed(BaseException):
    """The job was cancelled or killed: nothing of this process runs on."""


class Side:
    """The two arms without a model: what each spends is counted, and the job can end at a named place."""

    def __init__(self, tmp_path, monkeypatch):
        self.root, self.m, self.dies, self.full, self.base, self.admitted, self.left = tmp_path, monkeypatch, "", 0, [], 0, 1e9
        self.state, self.archive, self.record, self.budgets = tmp_path / "abc123", tmp_path / "slices", {}, []
        self.ends: list[dict] = []                                    # how the next baselines end, when not well
        (self.state / "evidence").mkdir(parents=True)
        (self.state / "evidence" / "e1.json").write_text("{}")
        src = self.state / "src"
        for a in (["init", "-q", str(src)], ["-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-q", "--allow-empty", "-m", "x"]):
            subprocess.run(["git", *a], check=True)
        (self.state / "w").mkdir()
        subprocess.run(["git", "clone", "-q", "--bare", str(src), str(self.state / "w" / "product.git")], check=True)
        self.commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        side, prj = self, new_id("prj")

        class Baseline:
            def __init__(self, root, _bundle, _controls, _python, _case, owner=None, reservation="", *, budget):
                root.mkdir()
                self.root, self.prj, self.reservation = root, prj, reservation
                side.budgets.append(budget)
                self.store, self.candidates = SqliteStateStore(root / "baseline.db"), side.state / "w" / "product.git"

            def problems(self, budget, _archive=None):
                return [] if budget == 5.0 else [f"budget {budget}"]

            def admit(self):
                side.admitted += 1

            def run(self, budget):
                side.die("between the arms")
                S._mark(self.root / S.STARTED, {"reservation": self.reservation, "budget_usd": budget})
                side.base.append(self.reservation)
                side.die("in the baseline")
                return {"paid": False, "candidate": None, "grading": None, "spend": {"model_usd": 0.5}, "result": "DIAGNOSTIC", "budget_usd": budget,
                        **(side.ends.pop(0) if side.ends else {})}

            def close(self):
                self.store.close()
        monkeypatch.setattr(S, "Baseline", Baseline)
        monkeypatch.setattr(S, "_merged", lambda _records: self.commit)
        monkeypatch.setattr(K.TR, "read_record", lambda _state: dict(self.record))
        monkeypatch.setattr(K, "drive_trial", self.drive_trial)
        self.case = SimpleNamespace(grade=lambda repo, commit: {"criteria": {"a": "PASS" if commit else "FAIL"}, "commit": commit})

    def die(self, where):
        if self.dies == where:
            self.dies = ""
            raise Killed(where)

    def drive_trial(self, *, carry_of, report_path, budget, state, **_kw):
        if self.record.get("status") == "SUSPENDED":
            assert _kw["ledger_run"] == f"{RES}-resume-1"
            shutil.rmtree(state / "trial.db", ignore_errors=True)
            budget = self.record["budget_usd"]                    # the report names the whole trial's
        elif self.record:
            raise K.TR.TrialStateError("already has a trial")
        self.full += 1
        prj = new_id("prj")
        store = SqliteStateStore(state / "trial.db")
        with store.transaction() as u:
            u.events.append(EventDraft(prj, "policy.decided", "policy_decision", new_id("pol"), {"id": "builder", "kind": "agent_role"},
                                       {"decision": "ALLOW", "action_type": "tool.call", "input_redacted": {"commit": self.commit}}))
        plane = SimpleNamespace(store=store, prj=prj)
        self.planes.append(plane)
        carry_of(plane, None)
        self.record = {"reservation": RES, "status": "RUNNING", "budget_usd": budget, "charged_usd": 3.0, "model_id": "m", "process": {}}
        self.die("before the end is recorded")
        carry_of(plane, ())
        self.record.update(status="FINISHED", process={"outcome": "DONE"})
        store.close()
        self.die("before the report")
        return {"outcome": "DONE", "trial_budget_usd": budget, "charged_usd_cumulative": 3.0, "model": "m", "resumable": False, "qualification": "q"}

    def run(self, on=RES, budget=5.0):
        self.planes = []
        self.m.setattr(S, "keep_planes", lambda _m: self.planes)
        return S.pair(case=self.case, ledger_run=on, budget=budget, state=self.state, archive_root=self.archive, baseline_controls=None, baseline_python="python3",
                      policy_bundle=None, monkeypatch=self.m, baseline_owner=None, compose=lambda: None, suite={"suite.py": b"x"},
                      facts=lambda rep, arm: {"provenance": {"full": "SCRIPTED", "baseline": "SCRIPTED"}}, time_left=lambda: self.left,
                      carry_of=lambda p, a: None)


@pytest.fixture
def side(tmp_path, monkeypatch):
    return Side(tmp_path, monkeypatch)


def whole(side, archive):
    """The one archive holds both arms, and nothing else lies beside it."""
    assert archive == side.archive / "slice-reservation-pair-1" and list(side.archive.iterdir()) == [archive]
    said = json.loads((archive / "slice.json").read_text())
    assert side.full == 1 and said["outcome"] == "DONE" and said["cost_usd"] == {"full": 3.0, "baseline": 0.5} and said["budget_usd"] == 5.0
    assert said["grading"]["full"]["commit"] == side.commit and (archive / "full/evidence/e1.json").exists()
    assert side.commit in (archive / "full/events.jsonl").read_text() and (archive / "full/product.bundle").stat().st_size
    assert SA._manifest_problems(archive)[0] == ["empty: baseline/events.jsonl", "empty: baseline/product.bundle"]          # this fake baseline made nothing
    return said


def test_both_arms_in_one_job(side):
    whole(side, side.run()[0])
    assert side.base == [BASE] and side.admitted == 1
    for again in (RES, BASE):
        with pytest.raises(RuntimeError, match="archived already"):
            side.run(again)
    assert side.full == 1 and side.base == [BASE]


@pytest.mark.parametrize("resumable", [True, False, "NOT KEPT: OSError: No space left on device"])
def test_a_full_arm_that_waits_or_was_not_kept_is_not_over(side, monkeypatch, resumable):
    """FR-18-2. BEFORE: anything but True counted as ended for good: the paid baseline ran, and an unfinished full arm was archived."""
    real = side.drive_trial
    monkeypatch.setattr(K, "drive_trial", lambda **kw: {**real(**kw), "outcome": "AWAITING_HUMAN", "resumable": resumable})
    if resumable is True:
        assert side.run()[0] is None
    else:
        with pytest.raises(RuntimeError, match="ended AWAITING_HUMAN and cannot be resumed"):
            side.run()
    assert side.base == [] and not list(side.archive.glob("slice-*"))


def test_after_a_resume_the_baseline_has_the_whole_trials_budget_not_what_is_left(side):
    """V-P1B-01: a full arm resumed with USD 0.50 left of 5 gave its baseline a route that ends at 0.50: no fair comparison."""
    side.record = {"reservation": RES, "status": "SUSPENDED", "budget_usd": 5.0, "charged_usd": 4.5, "model_id": "m", "process": {}}
    whole(side, side.run(f"{RES}-resume-1", budget=0.5)[0])
    assert side.budgets == [5.0] and side.base == [BASE]


@pytest.mark.parametrize("where", ["before the report", "between the arms", "no time left"])
def test_what_ends_the_job_after_the_full_arm_costs_no_second_full_arm(side, where):
    side.dies = where
    if where == "no time left":
        side.left = 1799.0
        archive, rep = side.run()
        assert archive is None and f"Dispatch {BASE} with USD 5.0" in rep["baseline_left"]
        side.left = 1e9
    else:
        with pytest.raises(Killed):
            side.run()
    assert side.full == 1 and side.base == []
    archive, rep = side.run(BASE)
    whole(side, archive)
    assert side.base == [BASE] and side.admitted == 2 and rep["baseline"]["spend"]["model_usd"] == 0.5


def test_a_baseline_that_was_cut_off_counts_as_spent_and_the_next_has_its_own_reservation(side):
    side.dies = "in the baseline"
    with pytest.raises(Killed):
        side.run()
    with pytest.raises(RuntimeError, match=f"counts as wholly spent.*{BASE}-2"):
        side.run(BASE)
    assert side.base == [BASE]
    whole(side, side.run(f"{BASE}-2")[0])
    assert side.base == [BASE, f"{BASE}-2"]


@pytest.mark.parametrize("left", ["", '{"reservation": "reserv', "[]", '{"reservation": "x"}', '{"reservation": "x", "budget_usd": null}'])
@pytest.mark.parametrize("at", [1, 2])
def test_a_start_mark_that_cannot_be_read_counts_as_wholly_spent_on_the_reservation_whose_turn_it_was(side, left, at):
    """V-TCC-03: a job that ended while it wrote the mark left it empty, and every later dispatch ended in a JSONDecodeError for good."""
    on = [RES, BASE, f"{BASE}-2", f"{BASE}-3"]
    for n in range(1, at + 1):
        side.dies = "in the baseline"
        with pytest.raises(Killed):
            side.run(on[0] if n == 1 else on[n])
    (side.state.parent / f"abc123-baseline-{at}" / S.STARTED).write_text(left)
    with pytest.raises(RuntimeError, match=f"counts as wholly spent.*{on[at + 1]}, and is dispatched"):
        side.run(on[at])
    said = whole(side, side.run(on[at + 1])[0])
    last = said["earlier_baselines"][-1]
    assert (last["reservation"], last["result"], last["spent_usd"], last["mark"]) == (on[at], None, 5.0, "unreadable")


def test_an_end_that_cannot_be_read_is_an_end_nobody_saw(side):
    side.ends = [failed(0.0)]
    side.run()
    (side.state.parent / "abc123-baseline-1" / S.ENDED).write_text('{"result": "INFRA')
    with pytest.raises(RuntimeError, match=f"counts as wholly spent.*{BASE}-2"):
        side.run(BASE)
    assert side.base == [BASE]


def test_a_job_that_ends_while_the_baseline_writes_its_start_mark_leaves_none(tmp_path, monkeypatch):
    """The baseline's own `run`: before the mark is whole no model was asked, so the same reservation runs it; after it, no second begins."""
    case = SimpleNamespace(id="c", request="r", start=lambda d: (d / "a.py").write_text("a = 1\n"), visible=("{python}",), suite_digest="d",
                           criteria=("a",), visible_files=(), product_modules=(), command_timeout_s=1.0)
    asked = []
    monkeypatch.setattr(S, "ArmRunner", lambda *_a, **_k: SimpleNamespace(run=lambda *_a, **_k: asked.append(1) or {}))
    monkeypatch.setattr(S, "arm_mechanism", lambda *_a: SimpleNamespace(config_digest=lambda: "d", identity=dict))

    def begin(n):
        root = tmp_path / str(n)
        root.mkdir(exist_ok=True)
        shutil.rmtree(root / "start", ignore_errors=True)
        S.Baseline.run(SimpleNamespace(root=root, case=case, python="python3", prj="p", reservation=BASE, owner=None, problems=lambda _b: [],
                                       cp=SimpleNamespace(data_admission_problems=lambda _p: []), _brokers=lambda: [],
                                       controls=SimpleNamespace(model="m", paid=lambda: False, ledger_run=RES)), 5.0)
        return root
    with monkeypatch.context() as m:
        m.setattr(S.os, "fsync", lambda _fd: (_ for _ in ()).throw(Killed()))
        with pytest.raises(Killed):
            begin(1)
    assert not (tmp_path / "1" / S.STARTED).exists() and asked == []
    assert json.loads((begin(1) / S.STARTED).read_text()) == {"reservation": BASE, "budget_usd": 5.0} and asked == [1]
    with pytest.raises(S.PolicyDenied, match="has begun already"):
        begin(1)
    assert asked == [1]


def test_a_job_that_ended_before_the_archive_was_put_together_runs_no_arm_again(side):
    good, side.case.grade = side.case.grade, lambda *_a: (_ for _ in ()).throw(Killed())
    with pytest.raises(Killed):
        side.run()
    side.case.grade = good
    whole(side, side.run(BASE)[0])
    assert side.base == [BASE]


def test_the_baseline_alone_is_refused_before_it_spends(side):
    with pytest.raises(K.TR.TrialStateError):
        side.m.setattr(K.TR, "read_record", lambda _s: (_ for _ in ()).throw(K.TR.TrialStateError("no identity record")))
        side.run(BASE)
    side.m.setattr(K.TR, "read_record", lambda _state: dict(side.record))
    side.dies = "before the end is recorded"
    with pytest.raises(Killed):
        side.run()
    with pytest.raises(RuntimeError, match="has not ended.*RUNNING"):
        side.run(BASE)
    side.record.update(status="FINISHED")
    with pytest.raises(RuntimeError, match="nothing was kept"):
        side.run(BASE)
    assert side.base == []


@pytest.mark.parametrize("harm", [lambda d: (d / "records.json").write_text("[]"), lambda d: (d / SA.MANIFEST).unlink()], ids=["changed", "no manifest"])
def test_a_kept_arm_that_is_not_whole_is_an_error_and_never_an_arm_that_did_not_run(side, harm):
    side.dies = "between the arms"
    with pytest.raises(Killed):
        side.run()
    harm(side.archive / "arm-reservation-pair-1-full")
    with pytest.raises(ValidationError, match="what was kept of the full arm"):
        side.run(BASE)
    assert side.full == 1 and side.base == []


def test_the_baseline_alone_has_the_full_arms_budget(side):
    side.dies = "between the arms"
    with pytest.raises(Killed):
        side.run()
    with pytest.raises(RuntimeError, match="USD 5.0: dispatch it with that"):
        side.run(BASE, budget=3.0)


def test_whichever_reservation_is_dispatched_names_the_trial_and_what_the_owner_signs():
    for run, trial, base, signed in ((RES, RES, BASE, [RES, BASE]), (f"{RES}-resume-2", RES, BASE, [RES, BASE]), (BASE, RES, BASE, [BASE]),
                                     (f"{BASE}-2", RES, f"{BASE}-2", [f"{BASE}-2"])):
        assert (S.trial_of(run), S.baseline_run(run)) == (trial, base)
        assert [p.reservation for p in RUN.signed_runs(run, 5.0, "tests/dev/x.py")] == signed
    assert S.trial_of(f"{RES}-baseline-1") != RES                    # no such number: the first one has none


def failed(usd, **kw):
    return {"result": "INFRASTRUCTURE_FAILURE", "error": "provider 429", "spend": {"model_usd": usd}, **kw}


@pytest.mark.parametrize("end, counted", [(failed(1.25), 1.25), (failed(0.0, broker={"agrees": False}), 5.0)], ids=["spent", "the broker counted otherwise"])
def test_a_baseline_that_failed_outside_the_agent_ends_no_pair(side, end, counted):
    """V-QBC-04: an outage of the provider was archived as the baseline's result, and the paid full arm went with it."""
    side.ends = [end]
    archive, rep = side.run()
    assert archive is None and rep["baseline"]["result"] == "INFRASTRUCTURE_FAILURE" and "provider 429" in rep["baseline_left"]
    assert f"{BASE}-2, and is dispatched on that" in rep["baseline_left"] and SA.kept(side.archive, "reservation-pair-1", "full")
    with pytest.raises(RuntimeError, match=rf"ended INFRASTRUCTURE_FAILURE.*after USD {counted}.*{BASE}-2"):
        side.run(BASE)
    side.dies = "in the baseline"
    with pytest.raises(Killed):
        side.run(f"{BASE}-2")
    said = whole(side, side.run(f"{BASE}-3")[0])
    assert side.base == [BASE, f"{BASE}-2", f"{BASE}-3"]
    assert [(b["reservation"], b["result"], b["spent_usd"]) for b in said["earlier_baselines"]] == [
        (BASE, "INFRASTRUCTURE_FAILURE", counted), (f"{BASE}-2", None, 5.0)]                       # whoever reviews the pair sees them


def test_a_baseline_that_failed_and_spent_nothing_leaves_its_reservation(side):
    side.ends = [failed(0.0)]
    archive, rep = side.run()
    assert archive is None and f"It spent nothing: dispatch {BASE} with USD 5.0 again" in rep["baseline_left"]
    said = whole(side, side.run(BASE)[0])
    assert side.base == [BASE, BASE] and [b["spent_usd"] for b in said["earlier_baselines"]] == [0.0]


def test_a_stop_before_any_write_after_the_full_arm_loses_no_arm(tmp_path_factory):
    """V-QBC-01: the old copy was deleted before the new one had its place."""
    seen = []
    for at in range(1, 80):
        with pytest.MonkeyPatch.context() as m:
            side, left = Side(tmp_path_factory.mktemp("s"), m), [None]
            for owner, name in ((shutil, "rmtree"), (tempfile, "mkdtemp"), (Path, "rename"), (Path, "write_bytes"), (Path, "write_text")):
                def step(*a, _real=getattr(owner, name), _name=name, **kw):
                    if left[0] is not None:
                        left[0] -= 1
                        if left[0] == 0:
                            left[0] = None
                            raise Killed(_name)
                    return _real(*a, **kw)
                m.setattr(owner, name, step)
            real = side.drive_trial
            m.setattr(K, "drive_trial", lambda **kw: (real(**kw), left.__setitem__(0, at))[0])
            try:
                side.run()
                break
            except Killed as e:
                left[0] = None
                seen.append(str(e))
            for run in (BASE, f"{BASE}-2"):
                try:
                    side.run(run)
                    break
                except RuntimeError as e:
                    assert "wholly spent" in str(e) or "archived already" in str(e), (at, seen[-1], e)
            assert side.full == 1 and [p.name for p in side.archive.iterdir()] == ["slice-reservation-pair-1"], (at, seen[-1])
    assert len(seen) > 20 and seen.count("rename") == 4, seen


def test_the_end_of_one_pair_takes_nothing_of_another_whose_name_begins_the_same(side):
    """V-QBC-02: the folder is shared by all trials."""
    others = ["reservation-pair-1-b", "reservation-pair-1-full.x", "reservation-pair-1-resume"]
    for run in others:
        SA.keep(side.archive, run, "full", {"records.json": b"{}"})
        (side.archive / f".arm-{run}-full.abcd_123.tmp").mkdir()
    (side.archive / ".arm-reservation-pair-1-full.abcd_123.tmp").mkdir()                           # of this one: a process killed while it wrote
    side.run()
    assert all(SA.kept(side.archive, run, "full") for run in others)
    assert {p.name for p in side.archive.iterdir()} == {"slice-reservation-pair-1", *(f"arm-{r}-full" for r in others),
                                                         *(f".arm-{r}-full.abcd_123.tmp" for r in others)}
    with pytest.raises(ValidationError, match="one of full, baseline"):
        SA.keep(side.archive, "r", "b-full", {})
