"""V-P2-01: a paired run whose job ends after the paid full arm goes on with the baseline alone; the full arm is never paid again."""
from __future__ import annotations

import json
import shutil
import subprocess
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
                (self.root / S.STARTED).write_text(json.dumps({"reservation": self.reservation, "budget_usd": budget}))
                side.base.append(self.reservation)
                side.die("in the baseline")
                return {"paid": False, "candidate": None, "grading": None, "spend": {"model_usd": 0.5}, "result": "DIAGNOSTIC", "budget_usd": budget}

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
