"""Condition-triggered transitions (asmh/sched/triggers.py): only enabled transitions fire, in K2-consistent priority,
idempotently, never a human-act trigger and never Q03 without a DENIED SPEC approval. The composed behaviour (real
guards on the control plane) is in tests/dev/test_integration_flow.py."""
from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from asmh.core.api import Conflict
from asmh.core.statemachines import k2
from asmh.sched.triggers import PROJECT, REQUIREMENT, ROUTER, TASK, TriggerRouter

K2 = k2()


class P(SimpleNamespace):
    pass


class FakeStore:
    def __init__(self, ents):
        self.ents = ents

    @contextmanager
    def read(self):
        ents = self.ents

        class Projections:
            def get(self, machine, eid):
                return ents.get((machine, eid))

            def list(self, machine):
                return [v for (m, _), v in ents.items() if m == machine]
        yield SimpleNamespace(projections=Projections())


class FakeEngine:
    """check() enables the transitions in `enabled`; transition() moves the entity to K2's target state."""
    k2 = K2

    def __init__(self, ents, enabled, race=(), after=None, sticky=()):
        self.store, self.enabled, self.race, self.fired, self.keys = FakeStore(ents), set(enabled), set(race), [], []
        self.after = dict(after or {})                # transition -> one that must have fired first (its guard)
        self.sticky = set(sticky)                     # guards over standing facts: stay enabled after firing

    def check(self, cmd):
        t = cmd.transition_id
        return [] if t in self.enabled and self.after.get(t, t) in self.fired + [t] else ["guard false"]

    def transition(self, cmd):
        if cmd.transition_id in self.race:
            raise Conflict("lost the race")
        t = K2.transition(cmd.transition_id)
        e = self.store.ents[(cmd.machine, cmd.subject_id)]
        assert e.state in t.from_states and cmd.expected_version == e.version and cmd.actor == ROUTER
        e.state, e.version = t.to, e.version + 1
        self.fired.append(cmd.transition_id)
        self.keys.append(cmd.idempotency_key)
        if cmd.transition_id not in self.sticky:
            self.enabled.discard(cmd.transition_id)


    def record_data(self, machine, eid, patch, *, expected_version, project_id, actor, note):
        e = self.store.ents[(machine, eid)]
        assert e.version == expected_version and actor == ROUTER and note
        e.data, e.version = {**e.data, **patch}, e.version + 1


def project(state, pid="prj_1"):
    return {("project", pid): P(entity_id=pid, state=state, version=3, data={"project_id": pid})}


def test_tables_name_only_condition_triggered_transitions_of_the_right_machines_and_states():
    human = {"P16", "P17", "Q05", "T17", "I07", "A01", "A02", "A05", "P12", "P13", "P14", "P15", "P18"}
    for table, machine in ((PROJECT, "project"), (REQUIREMENT, "requirement"), (TASK, "task")):
        for state, tids in table.items():
            for tid in tids:
                t = K2.transition(tid)
                assert t.machine == machine and state in t.from_states and tid not in human


def test_event_triggers_are_never_polled():
    """P06, P08, P09, P11 read standing facts or the triggering report: polled, P05/P08 would loop while the project
    is new and P06 while any requirement is superseded. Their sources fire them (P06 only for a change after the project
    left REQUIREMENTS: test_cp33_h2_small_rows)."""
    polled = {t for ts in PROJECT.values() for t in ts}
    assert not polled & {"P06", "P08", "P09", "P11"}
    eng = FakeEngine(project("DESIGN"), enabled={"P06", "P08", "P09"})
    assert TriggerRouter(eng).advance("prj_1") == []


def test_the_cycle_guard_stops_a_standing_condition_from_looping():
    ents = project("RESEARCH")
    ents[("task", "tsk_1")] = P(entity_id="tsk_1", state="SUSPENDED", version=1, data={"project_id": "prj_1"})
    eng = FakeEngine(ents, enabled={"P05", "T11"}, sticky={"P05"})
    fired = TriggerRouter(eng).advance("prj_1")
    assert [f[2] for f in fired] == ["P05", "T11"]


def test_advance_follows_enabled_transitions_until_none_is_enabled():
    ents = project("DISCOVERY")
    ents[("requirement", "req_1")] = P(entity_id="req_1", state="PROPOSED", version=1,
                                       data={"project_id": "prj_1", "pending_spec_approval": "apr_1"})
    eng = FakeEngine(ents, enabled={"P02", "Q02", "P04"}, after={"P04": "Q02"})   # requirement_approved
    fired = TriggerRouter(eng).advance("prj_1")
    assert [f[2] for f in fired] == ["P02", "Q02", "P04"]
    assert len(set(eng.keys)) == 3 and all(k.startswith("trigger:") for k in eng.keys)


def test_q03_fires_only_on_a_denied_spec_approval():
    def world(approval_state):
        ents = project("REQUIREMENTS")
        ents[("requirement", "req_1")] = P(entity_id="req_1", state="PROPOSED", version=1,
                                           data={"project_id": "prj_1", "pending_spec_approval": "apr_1"})
        ents[("approval", "apr_1")] = P(entity_id="apr_1", state=approval_state, version=1, data={})
        return ents
    eng = FakeEngine(world("REQUESTED"), enabled={"Q03"})
    assert TriggerRouter(eng).advance("prj_1") == []
    eng = FakeEngine(world("DENIED"), enabled={"Q03"})
    assert TriggerRouter(eng).advance("prj_1") == [("requirement", "req_1", "Q03")]


def test_other_projects_and_disabled_transitions_are_left_alone():
    ents = project("DISCOVERY")
    ents[("task", "tsk_9")] = P(entity_id="tsk_9", state="SUSPENDED", version=1, data={"project_id": "prj_other"})
    eng = FakeEngine(ents, enabled={"T11"})
    assert TriggerRouter(eng).advance("prj_1") == []


def test_a_lost_race_is_skipped_and_the_rest_still_advance():
    ents = project("DESIGN")
    ents[("task", "tsk_1")] = P(entity_id="tsk_1", state="SUSPENDED", version=1, data={"project_id": "prj_1"})
    eng = FakeEngine(ents, enabled={"P07", "T11"}, race={"P07"})
    assert TriggerRouter(eng).advance("prj_1") == [("task", "tsk_1", "T11")]


@pytest.mark.parametrize("state, transition, kind", [("DISCOVERY", "P02", "DISCOVERY"), ("IMPLEMENTATION", "P10", "DESIGN"),
                                                    ("IMPLEMENTATION", "P10", "ELICITATION")])
def test_the_project_waits_for_a_task_that_could_not_run_after_it_moved_on(state, transition, kind):
    """KVM run 52094790818: the plane stopped after the discovery report was approved and before its run ended. The project moved on, the
    task whose run was lost could not run in REQUIREMENTS, and the finished trial ended STALLED."""
    def fired(task_state, kind=kind, prj="prj_1"):
        ents = project(state)
        ents[("task", "tsk_1")] = P(entity_id="tsk_1", state=task_state, version=1, data={"project_id": prj, "kind": kind})
        return [f[2] for f in TriggerRouter(FakeEngine(ents, enabled={transition})).advance("prj_1")]
    for s in ("PENDING", "BLOCKED", "READY", "LEASED", "RUNNING", "FAILED_RETRYABLE", "FAILED_TERMINAL"):
        assert fired(s) == [], s
    assert fired("VERIFYING") == ([transition] if kind == "DISCOVERY" else [])      # its run is over; sent back, it is cancelled (next test)
    for s in ("SUCCEEDED", "CANCELLED", "INVALIDATED"):
        assert fired(s) == [transition], s
    assert fired("READY", kind="RESEARCH") == [transition] == fired("READY", prj="prj_other")      # it can go on there; not ours


@pytest.mark.parametrize("state, asked", [("PENDING", True), ("BLOCKED", True), ("READY", True), ("FAILED_RETRYABLE", True), ("LEASED", False),
                                          ("RUNNING", False), ("VERIFYING", False), ("SUSPENDED", False), ("FAILED_TERMINAL", False)])
def test_a_discovery_whose_report_is_approved_is_cancelled_when_its_run_is_gone(state, asked):
    """Not while a run works on it or a person has a question about it, and never before the owner's yes."""
    for stage, enabled in (("DISCOVERY", {"P02"}), ("DISCOVERY", set()), ("REQUIREMENTS", {"later"}), ("VERIFICATION", {"later"})):
        ents = project(stage)
        t = ents[("task", "tsk_1")] = P(entity_id="tsk_1", state=state, version=1, data={"project_id": "prj_1", "kind": "DISCOVERY"})
        o = ents[("task", "tsk_2")] = P(entity_id="tsk_2", state=state, version=1, data={"project_id": "prj_1", "kind": "ELICITATION"})
        TriggerRouter(FakeEngine(ents, enabled=enabled)).advance("prj_1")
        assert bool(t.data.get("cancel_requested")) is (asked and bool(enabled)) and "cancel_requested" not in o.data


@pytest.mark.parametrize("state", ["INTAKE", "RELEASE", "OPERATIONS", "RETIRING", "RETIRED"])
def test_states_left_to_acts_or_later_phases_are_never_advanced(state):
    eng = FakeEngine(project(state), enabled={t for t in K2.transitions if t.startswith("P")})
    assert TriggerRouter(eng).advance("prj_1") == []
