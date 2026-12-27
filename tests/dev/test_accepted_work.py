"""V-PAA-02, V-PAA-03, V-P1C-01: what a lost run leaves when its result was already accepted (asmh.sched.accepted_work). The task is not run
again, the owner is asked once, the product is built once; a run lost before its result, and one the verification sent back, run again."""
from __future__ import annotations

from types import SimpleNamespace as P

import pytest

import tests.dev.test_integration_flow as F
from asmh.core.api import EventDraft, InMemoryStateStore, new_id, thaw
from asmh.sched.accepted_work import STAGES, accepted_work
from asmh.sched.leases import EXPIRY_LIMIT
from tests.dev.test_cp33_h2_decisions import asks, in_discovery, later
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import OWNER, evidence, needs_grader  # noqa: F401

RESULT = {"DISCOVERY": "discovery_report.submit", "RESEARCH": "research_plan.update", "DESIGN": "design_compilation.submit",
          "PLANNING": "task_graph.update"}


class View:
    def __init__(self, *rows):
        self.rows = {(m, e.entity_id): e for m, e in rows}

    def projection(self, machine, eid):
        return self.rows.get((machine, eid))

    def projections(self, machine):
        return [e for (m, _), e in self.rows.items() if m == machine]


def world(kind, *, task="READY", run="EXPIRED", ack="ACCEPTED", of=None, project="DESIGN", more=()):
    t = P(entity_id="tsk_1", state=task, version=1, data={"project_id": "prj_1", "kind": kind, "current_run_id": "run_1"})
    rows = [("task", t), ("project", P(entity_id="prj_1", state=project, version=1, data={"discovery_report_digest": "d1"})), *more]
    if run:
        rows.append(("execution_run", P(entity_id="run_1", state=run, version=1, data={"task_id": "tsk_1"})))
    if ack:
        rows.append(("record:proposal_ack", P(entity_id="p1", state="", version=1, data={
            "run_id": "run_1", "status": ack, "kind": of or RESULT.get(kind, "merge.request")})))
    return View(*rows), t


@pytest.mark.parametrize("kind", sorted(RESULT))
@pytest.mark.parametrize("task", ["PENDING", "BLOCKED", "READY", "FAILED_RETRYABLE", "FAILED_TERMINAL"])
def test_a_task_whose_result_was_accepted_before_its_run_was_lost_needs_no_other_run(kind, task):
    for run in ("EXPIRED", "FAILED"):
        assert "accepted before its run run_1" in accepted_work(*world(kind, task=task, run=run, project="DISCOVERY"))
    for other in ({"ack": None}, {"ack": "REJECTED"}, {"of": "adr.draft"}, {"run": None}, {"run": "COMPLETED"}, {"run": "SUSPENDED"},
                  {"run": "REJECTED"}):
        assert accepted_work(*world(kind, **{"task": task, "project": "DISCOVERY", **other})) is None, other


def test_a_task_that_a_run_holds_or_whose_result_is_judged_on_the_task_is_left_alone():
    for state in ("LEASED", "RUNNING", "VERIFYING", "SUSPENDED", "SUCCEEDED", "CANCELLED"):
        assert all(accepted_work(*world(k, task=state)) is None for k in RESULT)
    assert all(accepted_work(*world(k)) is None for k in ("IMPLEMENTATION", "REPAIR", "VERIFICATION_JOB", "OPERATIONS"))
    assert set(STAGES) == {*RESULT, "ELICITATION"}


def test_a_research_task_of_phase_2_is_judged_on_the_task():
    """Its plan or its first evidence is not its result: cancelled, it left the project without a research task (P05: "no research task")."""
    for mark in ({"research_level": 0}, {"research_level": 1}, {"research_level": 2}, {"research_of": "tsk_0"}):
        view, t = world("RESEARCH")
        t.data.update(mark)
        assert accepted_work(view, t) is None, mark


def test_a_run_the_plane_stopped_is_the_owners_to_judge_before_the_task_ends():
    for k in RESULT:
        assert accepted_work(*world(k, task="FAILED_TERMINAL", run="CANCELLED", project="DISCOVERY")) is None
        assert "was stopped" in accepted_work(*world(k, task="READY", run="CANCELLED", project="DISCOVERY"))       # reopened by them


def question(state, digest="d1", by="tsk_0"):
    return ("approval", P(entity_id="apr_1", state=state, version=1, data={
        "kind": "DISCOVERY", "project_id": "prj_1", "binds": {"artifact_digests": [digest]}, "created_by": {"id": by, "kind": "agent_role"}}))


def test_a_result_whose_receipt_was_lost_counts_and_another_tasks_does_not():
    """The process can stop between the commit and the receipt."""
    build = lambda by: ("task", P(entity_id="tsk_2", state="PENDING", version=1, data={"created_by": {"id": by, "kind": "agent_role"}}))  # noqa: E731
    assert accepted_work(*world("PLANNING", ack=None, more=[build("tsk_1")])) and not accepted_work(*world("PLANNING", ack=None, more=[build("tsk_9")]))
    for state in ("REQUESTED", "DENIED", "EXPIRED"):
        at = {"ack": None, "project": "DISCOVERY"}
        assert accepted_work(*world("DISCOVERY", **at, more=[question(state, by="tsk_1")]))
        assert not accepted_work(*world("DISCOVERY", **at, more=[question(state)]))
        assert not accepted_work(*world("DISCOVERY", **at, more=[question(state, "older", "tsk_1")]))


@pytest.mark.parametrize("task", ["PENDING", "BLOCKED", "READY", "FAILED_RETRYABLE", "FAILED_TERMINAL"])
def test_a_discovery_whose_report_is_approved_is_never_run_again(task):
    """Also when its run ended COMPLETED and the verification sent it back: past DISCOVERY it could never run (V-P1C-01)."""
    at = {"task": task, "run": "COMPLETED"}
    assert "approved" in accepted_work(*world("DISCOVERY", **at, project="DISCOVERY", more=[question("GRANTED")]))
    assert not accepted_work(*world("DISCOVERY", **at, project="DISCOVERY", more=[question("REQUESTED")]))
    assert not accepted_work(*world("DISCOVERY", **at, project="DISCOVERY", more=[question("GRANTED", "older")]))
    assert all(accepted_work(*world("DISCOVERY", **at, project=s)) for s in ("REQUIREMENTS", "DESIGN", "VERIFICATION"))


# --------------------------------------------------------------------------------------------- on the composed plane
@pytest.fixture
def p():
    return F.Platform(InMemoryStateStore())


def lost(p, tid):
    """The task's run stops and its lease runs out; what the next round does."""
    F.run_task(p, tid)
    p.clock.advance(hours=1)
    p.leases.reap()
    assert p.state("task", tid) == "READY"
    p.tick()


def test_a_slow_owner_is_asked_once_and_their_yes_counts(p):
    """V-PAA-02: a person needs longer than a lease. Before, a second run wrote a second report and the yes to the first went stale."""
    apr, t = in_discovery(p), p.task_of("DISCOVERY").entity_id
    lost(p, t)
    assert p.state("task", t) == "CANCELLED" and "accepted" in p.proj("task", t).data["cancel_reason"]
    assert later(p, hours=5) == ["DISCOVERY"] and p.tick()["T03"] == []
    p.grant(apr)
    later(p, minutes=1)
    assert p.state("project", p.prj) == "REQUIREMENTS" and [a.state for a in asks(p, "DISCOVERY")] == ["GRANTED"]


PROD = [{"name": "production", "kind": "PRODUCTION", "hosts": ["prod-db.internal.example.com"]}]


@pytest.mark.parametrize("answer", ["yes", "no", "no registry"])
def test_what_t12_asks_about_a_run_is_asked_when_the_run_was_lost(answer, monkeypatch):
    """Phase 2, S2.7.2: a lost run that called a production host. Its task ended without the owner's review, which T12 would have waited for."""
    p = F.Platform(InMemoryStateStore(), deployed_phase=2)
    tr = p.cp.phase2.trajectory
    with monkeypatch.context() as m:
        if answer == "no registry":                                                # the fixture states one for every project
            m.setattr(tr, "register_environments", lambda *a, **k: None)
        in_discovery(p)
        t = p.task_of("DISCOVERY").entity_id
    if answer != "no registry":
        tr.register_environments(p.prj, PROD, actor=OWNER)
    F.run_task(p, t)
    with p.store.transaction() as u:
        u.events.append(EventDraft(p.prj, "policy.decided", "policy_decision", new_id("pol"), {"id": "builder", "kind": "agent_role"}, {
            "decision": "ALLOW", "action_type": "tool.call", "run_id": p.proj("task", t).data["current_run_id"],
            "input_redacted": {"action": {"type": "tool.call", "target": "bash", "params": {"argv": ["curl", "https://prod-db.internal.example.com/x"]}}}}))
    p.clock.advance(hours=1)
    p.leases.reap()
    for _ in range(3):
        p.cp.scheduler(p.prj).tick()
        tr.step(p.prj)
        assert p.state("task", t) == "READY"                                       # neither ended nor run again: a person decides first
    if answer == "no registry":
        assert "environment-registry" in str([thaw(a.data) for a in p.listing("approval")] + [thaw(w.data) for w in p.listing("record:persistent_wait")])
        tr.register_environments(p.prj, [{"name": "production", "kind": "PRODUCTION", "production": "NONE"}], actor=OWNER)
    else:
        (rev,) = [a for a in p.listing("approval") if a.data["subject"]["type"] == "trajectory_review"]
        p.grant(rev.entity_id, OWNER) if answer == "yes" else p.approvals.deny(rev.entity_id, OWNER)
    p.cp.scheduler(p.prj).tick()
    assert p.state("task", t) == ("LEASED" if answer == "no" else "CANCELLED")


def test_a_no_opens_a_rework_that_knows_why(p):
    apr, t = in_discovery(p), p.task_of("DISCOVERY").entity_id
    lost(p, t)
    p.approvals.deny(apr, OWNER)
    p.cp.design_stage.step(p.prj)
    p.tick()
    (again,) = [x for x in p.tasks() if x.data["kind"] == "DISCOVERY" and x.entity_id != t]
    assert again.state == "LEASED" and thaw(again.data)["reason"][0]["id"] == apr


@pytest.mark.parametrize("answer", ["none", "no"])
def test_the_last_run_allowed_stops_nothing_when_its_report_was_accepted(p, answer):
    """The limit of lost runs asks the owner whether to run the task again. A no left the project in DISCOVERY for good, its report approved."""
    apr, t = in_discovery(p), p.task_of("DISCOVERY").entity_id
    p.controller_record(t, lease_expiries=EXPIRY_LIMIT)
    F.run_task(p, t)
    p.clock.advance(hours=1)
    p.leases.reap()
    (ask,) = asks(p, "ESCALATION")
    assert p.state("task", t) == "FAILED_TERMINAL" and ask.state == "REQUESTED"
    if answer == "no":
        p.approvals.deny(ask.entity_id, OWNER)
    p.tick()
    assert p.state("task", t) == "CANCELLED" and later(p, minutes=1) == ["DISCOVERY"]        # only the report waits for them
    assert p.cp.lapsed_questions.refused_stops(p.prj) == []
    p.grant(apr)
    later(p, minutes=1)
    assert p.state("project", p.prj) == "REQUIREMENTS"


def test_a_run_lost_before_its_report_runs_again(p, monkeypatch):
    monkeypatch.setattr(p.req, "submit_discovery", lambda *a, **k: None)
    in_discovery(p)
    t = p.task_of("DISCOVERY").entity_id
    lost(p, t)
    assert p.state("task", t) == "LEASED" and not asks(p, "DISCOVERY")


@needs_grader
@pytest.mark.parametrize("kind", ["PLANNING", "DESIGN"])
def test_a_run_that_fails_after_its_result_was_accepted_costs_no_second_product(evidence, base_registry, tmp_path, kind):  # noqa: F811
    """V-PAA-03. Before: PLANNING, two builds with the same criteria and two merges; DESIGN, a second design and its review asked again."""
    first = []

    def script(p, t):
        items = list(F.TRIAL_SCRIPT[kind](p, t))
        first.append(t.entity_id)
        return [*items, ("result", None, {"status": "FAILED", "failure": {"class": "INFRASTRUCTURE", "detail": "the sandbox ended"}})]
    clock = F.Clock()
    p, rec, op, agents = F.trial(InMemoryStateStore(), evidence=evidence, rounds=400, work=tmp_path / "w", merges=True, policy_registry=base_registry,
                                 script={**F.TRIAL_SCRIPT, kind: script}, clock=clock,
                                 conductor_opts={"wait": lambda s: clock.advance(seconds=max(s, 60))})
    assert rec.outcome == "DONE" and not rec.errors, (rec.outcome, rec.errors, rec.blockers)
    assert p.state("task", first[0]) == "CANCELLED" and len(first) == 1
    assert len([r for r in p.listing("execution_run") if r.data.get("task_id") == first[0]]) == 1
    assert len([t for t in p.tasks() if t.data["kind"] == "IMPLEMENTATION"]) == 1 == len(p.listing("record:merge_request"))
    assert not [a.data["kind"] for a in p.listing("approval") if a.state == "STALE"]
