"""S5.3.1 and S5.4.1 (LLD C03.8; FR-TG-11, FR-TG-13 MC; SR-19): the candidates of a critical build task on the real engine and scheduler, and
the selection from controller evidence.

What it trusts: `record:nversion_group` (written once by the controller), the evidence rows of the integration controller's own reader and
its measurements of the commits. Those readers are given by the tests here; test_p5_nversion_composed.py uses the plane's own.
Probed: no criteria, criteria changed or written again, a candidate that existed before, evidence that is stale, unsigned, of another
commit, reported by the candidate itself, or cited twice; a candidate without a measured commit; ties; no candidate that passes."""
from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace as NS

import pytest

from asmh.arch.capabilities import CapabilityRegister
from asmh.core.api import Conflict, PreconditionFailed, ReadView, ValidationError, new_id, record_digest, thaw
from asmh.schemas import k5
from asmh.sched import nversion as NV
from asmh.sched.parallel.api import ParallelWriters, container_isolation
from asmh.sched.waits import WaitBounds
from tests.dev import test_integration_flow as IF
from tests.dev.test_p2_ancestor_adaptation import build
from tests.dev.test_p5_parallel_builders import RUNTIME, at_work, baseline, hook, put, world

YES = lambda pid: True                                                                                   # noqa: E731


def crit(p, criterion, **patch):
    r = p.proj("requirement", criterion.split(".")[0])
    p.eng.record_data("requirement", r.entity_id, {"critical": True, "priority": "MANDATORY", **patch}, expected_version=r.version,
                      project_id=p.prj, actor=IF.SVC, note="test: critical requirement")


def opened(n=2, **kw):
    """The project with a critical build task `spec`, a task `after` it, and (unless n is None) its candidates."""
    p = world()
    p.eng.deployed_phase = 5
    p.eng.guards["capability_available"] = CapabilityRegister(deployed_phase=5).guards()["capability_available"]       # K2 T01: capability `nversion`, from phase 5
    crit(p, p.c[1]), crit(p, p.c[2], critical=False)
    p.spec = build(p, p.c[1])
    put(p, p.spec, "PENDING", risk_class="HIGH")
    p.after = build(p, p.c[2], depends=[p.spec])
    p.nv = NV.NVersion(p.eng, clock=p.clock.dt, approved=kw.pop("approved", YES), n=n or 2, enabled_phase=5, **kw)
    hook(p, ParallelWriters(isolation=container_isolation(RUNTIME), enabled_phase=5, nversion=p.nv.waits, max_workers=3))
    if n:
        assert [a["action"] for a in p.nv.step(p.prj)] == ["FROZEN"]
        p.clock.at += timedelta(seconds=1)
        (a,) = p.nv.step(p.prj)
        p.cands = a["candidates"]
    return p


class Facts:
    """The controller's readers over a table: what each candidate's verification left in the evidence store."""

    def __init__(self, p):
        self.p, self.rows, self.sizes, self.outcome = p, {}, {}, {}

    def done(self, no, size, state="SUCCEEDED", channel="CONTROLLER_OBSERVED", **row):
        p, tid = self.p, self.p.cands[no - 1]
        commit = f"{no}" * 40
        obs = sorted(self.group()["criteria"]["obligations"])
        rows = [{"id": new_id("art"), "obligation_id": o, "current": True, "candidate": commit, "outcome": "PASS", **row} for o in obs]
        put(p, tid, state, verification_job={"candidate": commit}, obligation_set={
            "observed": [{"evidence_id": r["id"], "obligation_id": r["obligation_id"], "channel": channel} for r in rows]})
        self.rows[tid], self.sizes[commit], self.outcome[tid] = rows, size, "PASS" if state == "SUCCEEDED" else "FAIL"
        return tid

    def group(self):
        with self.p.eng.store.read() as u:
            return thaw(NV._group(ReadView(u), self.p.prj, f"NV-{self.p.spec}").data)

    def selector(self, waits=None):
        return NV.Selector(self.p.eng, clock=lambda: "2026-12-12T10:00:00.000Z", evidence=lambda t: self.rows.get(t, []), waits=waits,
                           obligations=lambda t: NS(outcome=self.outcome.get(t)),
                           measure=lambda c: None if self.sizes.get(c) is None else {"source size": self.sizes[c], "files": 1})

    def gate(self, no=1, **kw):
        return self.selector(**kw).gate(self.p.prj, self.p.cands[no - 1])


def recorded(p):
    with p.eng.store.read() as u:
        r = NV._selection(ReadView(u), p.prj, f"NV-{p.spec}")
        return None if r is None else thaw(r.data)


# ------------------------------------------------------------------------------------------------ opening a group
def test_a_critical_task_is_built_by_two_candidates_with_criteria_frozen_first():                     # AT-FR-TG-11, AT-FR-TG-13
    p = opened(None)
    p.tick()
    assert p.state("task", p.spec) == "READY"                                       # the scheduler does not give it to one builder
    (a,) = p.nv.step(p.prj)
    assert a["action"] == "FROZEN" and [t.entity_id for t in p.tasks("IMPLEMENTATION")] == [p.spec, p.after]
    (w,) = p.nv.step(p.prj)                                                         # the same instant: not after the criteria
    assert w["action"] == "WAITING"
    p.clock.at += timedelta(seconds=1)
    (o,) = p.nv.step(p.prj)
    g = Facts(p).group()
    one, two = (p.proj("task", t) for t in o["candidates"])
    assert g["criteria"]["obligations"] and all(t.data["created_at"] > g["frozen_at"] for t in (one, two))
    for t in (one, two):
        assert t.data["acceptance_criteria_refs"] == (p.c[1],) and thaw(t.data["budget"]) == g["budget"]
    assert {t.data["nversion_group"]["candidate_no"] for t in (one, two)} == {1, 2}
    assert list(p.proj("task", p.after).data["depends_on"]) == o["candidates"]      # what waited for the task waits for its candidates
    p.tick()
    assert p.state("task", p.spec) == "CANCELLED"
    p.tick()
    assert at_work(p, *o["candidates"]) == sorted(o["candidates"])                 # beside each other, each with its own run
    assert p.state("task", p.after) == "BLOCKED" and p.nv.step(p.prj) == []


@pytest.mark.parametrize("change", [{"critical": False}, {"priority": "PREFERRED"}])
def test_only_mandatory_critical_requirements_get_candidates(change):                                 # LLD C03.8
    p = opened(None)
    crit(p, p.c[1], **change)
    assert p.nv.step(p.prj) == []
    p.tick()
    assert at_work(p, p.spec) == [p.spec]


@pytest.mark.parametrize("risk", ["LOW", "MEDIUM"])
def test_a_task_whose_risk_class_is_not_high_is_built_once(risk):                                     # FR-TG-11: the risk class marks it critical
    p = opened(None)
    put(p, p.spec, "PENDING", risk_class=risk)
    assert p.nv.step(p.prj) == []


def test_no_candidates_below_phase_5_or_without_the_projects_policy():
    p = opened(None, approved=lambda pid: None)
    assert p.nv.step(p.prj) == [] and p.nv.waits(None, p.proj("task", p.spec)) == ""
    p.nv = NV.NVersion(p.eng, clock=p.clock.dt, approved=YES)                       # the runtime phase of today
    assert p.nv.step(p.prj) == []


def test_a_task_that_began_is_not_replaced():
    p = opened(None)
    put(p, p.spec, "READY", attempt=1)
    assert p.nv.step(p.prj) == []
    with pytest.raises(PreconditionFailed):
        p.nv.open(p.prj, p.spec)


def test_criteria_changed_after_the_freeze_are_refused_before_and_after_the_candidates():              # AT-FR-TG-11
    p = opened(None)
    p.nv.step(p.prj)
    p.clock.at += timedelta(seconds=1)
    p.nv.metrics = [{"name": "files", "direction": "MIN", "weight": 1}]             # other wishes later: the frozen ones stay
    r = p.proj("requirement", p.c[1].split(".")[0])
    p.eng.record_data("requirement", r.entity_id, {"version": 2}, expected_version=r.version, project_id=p.prj, actor=IF.SVC, note="test: changed")
    (a,) = p.nv.step(p.prj)
    assert a["action"] == "WAITING" and "changed after it was frozen" in a["reason"] and len(p.tasks("IMPLEMENTATION")) == 2
    p = opened()
    f = Facts(p)
    f.done(1, 100), f.done(2, 90)
    r = p.proj("requirement", p.c[1].split(".")[0])
    p.eng.record_data("requirement", r.entity_id, {"version": 2}, expected_version=r.version, project_id=p.prj, actor=IF.SVC, note="test: changed")
    assert "changed after the criteria were frozen" in f.gate()["reason"] and recorded(p) is None


def test_a_group_record_written_again_is_refused():                                                   # SR-19: frozen means written once
    p = opened()
    f = Facts(p)
    f.done(1, 100), f.done(2, 90)
    with p.eng.store.read() as u:
        rec = NV._group(ReadView(u), p.prj, f"NV-{p.spec}")
    p.eng.put_record(NV.GROUP, rec.entity_id, {**thaw(rec.data), "metrics": [{"name": "files", "direction": "MAX", "weight": 1}]},
                     project_id=p.prj, actor=IF.SVC, idempotency_key="again", expected_version=1)
    assert "changed after that" in f.gate()["reason"]


def test_a_candidate_that_existed_before_the_criteria_is_refused():                                   # AU7-H01, SR-19
    p = opened(None)
    early = build(p, p.c[1])
    put(p, early, "PENDING", nversion_group={"group_id": f"NV-{p.spec}", "candidate_no": 1, "n": 2})
    (a,) = p.nv.step(p.prj)
    assert a["action"] == "WAITING" and "before the selection criteria were frozen" in a["reason"]


@pytest.mark.parametrize("kw", [{"n": 1}, {"n": 6}, {"n": True}, {"metrics": []}, {"metrics": [{"name": "elegance", "direction": "MAX", "weight": 1}]},
                                {"metrics": [{"name": "files", "direction": "MIN", "weight": float("nan")}]},
                                {"metrics": [{"name": "files", "direction": "MIN", "weight": 0}]}])
def test_a_group_the_controller_cannot_compare_is_refused(kw):
    with pytest.raises(ValidationError):
        NV.NVersion(None, clock=None, approved=YES, **kw)


# ------------------------------------------------------------------------------------------------ selecting
def test_the_better_complete_candidate_is_selected_and_the_rest_stays_out():                          # AT-FR-TG-11 (honest case), nversion excursion
    p = opened()
    f = Facts(p)
    one = f.done(1, 400)
    held = f.gate(1)
    assert held["action"] == "WAITING" and held["task_bounded"] and p.cands[1] in held["reason"]     # nothing is merged before all have ended
    two = f.done(2, 310)
    assert f.gate(1)["action"] == "NOT_SELECTED" and f.gate(2) is None
    r = recorded(p)
    k5().validate("artifacts/nversion-selection.schema.json", r["selection"])
    assert (r["winner"], r["selection"]["selected"], r["selection"]["outcome"]) == (two, 2, "SELECTED")
    assert list(p.proj("task", p.after).data["depends_on"]) == [two]
    with p.eng.store.read() as u:
        assert NV.not_selected(ReadView(u), p.prj) == {one}
    assert NV.unselected(p.eng, p.prj, one) and NV.unselected(p.eng, p.prj, two) == "" == NV.unselected(p.eng, p.prj, p.after)


def test_the_candidate_without_full_evidence_loses_whatever_it_measures():                            # AT-FR-TG-13: AU7-H01n, H01n2, H01k, H01kp
    p = opened()
    f = Facts(p)
    cheap, whole = f.done(1, 1), f.done(2, 900)
    f.rows[cheap] = f.rows[cheap][1:]                                               # one frozen obligation has no evidence
    if not f.rows[cheap]:
        f.rows[cheap] = [{"id": new_id("art"), "obligation_id": "TO-OTHER", "current": True, "candidate": "1" * 40, "outcome": "PASS"}]
    assert f.gate(2) is None and recorded(p)["winner"] == whole


@pytest.mark.parametrize("row", [{"current": False}, {"outcome": None}, {"outcome": "FAIL"}, {"candidate": "9" * 40}, {"channel": "CANDIDATE_REPORTED"},
                                 {"channel": None}])
def test_evidence_that_is_not_current_signed_and_observed_makes_no_candidate_eligible(row):            # AT-FR-TG-13, CX-8
    p = opened()
    f = Facts(p)
    f.done(1, 1, **row), f.done(2, 900)
    assert f.gate(2) is None and recorded(p)["winner"] == p.cands[1]
    p = opened()
    f = Facts(p)
    f.done(1, 1, **row), f.done(2, 2, **{**row, **({"candidate": "8" * 40} if "candidate" in row else {})})
    got = f.gate(1)
    assert got["action"] == "WAITING" and "NONE_ACCEPTABLE" in got["reason"] and recorded(p)["winner"] is None
    assert f.gate(1) == got                                                         # said once, not written again
    assert NV.unselected(p.eng, p.prj, p.cands[0])


def test_evidence_cited_by_two_candidates_is_refused():
    p = opened()
    f = Facts(p)
    one, two = f.done(1, 1), f.done(2, 900)
    f.rows[one] = f.rows[two]
    assert "cited by two candidates" in f.gate()["reason"]


def test_a_failed_candidate_does_not_stop_the_other():
    p = opened()
    f = Facts(p)
    f.done(1, 5, state="FAILED_TERMINAL"), f.done(2, 900)
    assert f.gate(2) is None
    assert p.proj("task", p.cands[0]).data["cancel_requested"] is True              # it leaves, so the increment does not wait for it


def test_a_commit_that_is_not_in_the_host_is_waited_for():
    p = opened()
    f = Facts(p)
    f.done(1, None), f.done(2, 900)
    assert "not in the repository host yet" in f.gate(2)["reason"] and recorded(p) is None


def test_unequal_budgets_are_refused():                                                               # SR-19
    p = opened()
    f = Facts(p)
    f.done(1, 1), f.done(2, 900)
    t = p.proj("task", p.cands[0])
    put(p, p.cands[0], "SUCCEEDED", budget={**thaw(t.data["budget"]), "cost_usd": 999})
    assert "unequal candidate budgets" in f.gate(2)["reason"]


@pytest.mark.parametrize("answer, takes", [("GRANTED", 1), ("DENIED", 2)])
def test_a_tie_is_the_owners_decision(answer, takes):                                                 # FR-TG-11: ties sent to a human
    p = opened()
    f = Facts(p)
    f.done(1, 50), f.done(2, 50)
    assert "no owner question is composed" in f.gate()["reason"]
    waits = WaitBounds(p.eng, clock=p.clock.dt)
    asked = f.gate(waits=waits)
    assert asked["owner_ask"] and p.cands[0] in asked["reason"] and f.gate(waits=waits) == asked
    (ask,) = [a for a in p.listing("approval") if a.state == "REQUESTED" and a.data["kind"] == "ESCALATION"]
    p.grant(ask.entity_id) if answer == "GRANTED" else p.approvals.deny(ask.entity_id, IF.OWNER)
    assert f.gate(takes, waits=waits) is None and f.gate(3 - takes, waits=waits)["action"] == "NOT_SELECTED"
    assert recorded(p)["approval"] == ask.entity_id and recorded(p)["selection"]["outcome"] == "HUMAN_TIEBREAK"
    assert "selected" not in recorded(p)["selection"]                               # the rule derived none; the owner chose


def test_below_phase_5_a_candidate_is_never_merged():
    p = opened()
    f = Facts(p)
    f.done(1, 1), f.done(2, 900)
    p.eng.deployed_phase = 2
    assert "not merged below phase 5" in f.gate(1)["reason"]
    with pytest.raises(PreconditionFailed):
        NV.select_candidate({}, evidence={})


def test_a_task_outside_a_group_is_not_asked_anything():
    p = opened()
    assert Facts(p).selector().gate(p.prj, p.after) is None


def test_a_selection_never_keeps_what_it_says_itself():                                               # CX-8: selected and outcome are derived
    base = {"group_id": "g", "selected": 1, "outcome": "SELECTED", "criteria": {
        "digest": record_digest({}), "frozen_at": "2026-01-01T00:00:00.000Z", "mandatory_obligations": ["F1"],
        "metrics": [{"name": "files", "direction": "MIN", "weight": 1}]}, "candidates": [
            {"candidate_no": n, "candidate_ref": f"c{n}", "created_at": "2026-01-02T00:00:00.000Z", "budget_usd": 1, "spent_usd": 1, "workspace": f"w{n}",
             "mandatory_pass": True, "metrics": {"files": n}, "evidence_ids": [f"e{n}"]} for n in (1, 2)]}
    ev = {f"e{n}": {"current": True, "signed": True, "candidate": f"c{n}", "obligation_id": "F1", "outcome": o, "metrics": {"files": n}}
          for n, o in ((1, "FAIL"), (2, "PASS"))}
    assert NV.select_candidate(base, evidence=ev, phase=5)["selected"] == 2
    del ev["e1"]
    with pytest.raises(PreconditionFailed, match="not in the controller store"):
        NV.select_candidate(base, evidence=ev, phase=5)


def test_a_candidate_that_moved_while_it_was_decided_is_decided_again():
    p = opened()
    f = Facts(p)
    f.done(1, 1), f.done(2, 900)
    s = f.selector()
    record = s._record
    s._record = lambda *a: (put(p, p.cands[0], "INVALIDATED"), record(*a))
    with pytest.raises(Conflict):
        s.gate(p.prj, p.cands[1])
    assert recorded(p) is None
