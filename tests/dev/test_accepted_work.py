"""V-PAA-02, V-PAA-03, V-P1C-01: what a lost run leaves when its result was already accepted (asmh.sched.accepted_work). The task is not run
again, the owner is asked once, the product is built once; a run lost before its result, and one the verification sent back, run again."""
from __future__ import annotations

from types import SimpleNamespace as P

import pytest

import tests.dev.test_integration_flow as F
from asmh.core.api import Command, EventDraft, InMemoryStateStore, new_id, thaw
from asmh.sched.accepted_work import STAGES, accepted_work
from asmh.sched.leases import EXPIRY_LIMIT
from tests.dev.test_cp33_h2_decisions import asks, in_discovery, later
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.k5_fixtures import k5_entity
from tests.dev.test_integration_flow import OWNER, SVC, ended_runs, evidence, needs_grader  # noqa: F401
from tests.dev.test_planner_admission import World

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


@pytest.mark.parametrize("stands, state", [(True, "CANCELLED"), (None, "READY"), (False, "LEASED")])
def test_what_a_person_must_say_about_the_run_comes_first(w, stands, state):
    (r,) = w.submit([w.item("r", kind="RESEARCH")])
    w.set("project", w.prj, "IMPLEMENTATION")
    lost_after(w, r, "RESEARCH")
    w.sched.run_stands = lambda tid: stands
    w.sched.tick()
    assert w.state(r) == state


@pytest.mark.parametrize("newer, state", [("READY", "CANCELLED"), ("SUCCEEDED", "CANCELLED"), ("FAILED_TERMINAL", "LEASED"), ("CANCELLED", "LEASED"),
                                          (None, "LEASED")])
def test_after_the_persons_no_a_lost_planner_runs_again_only_when_no_later_one_plans(w, newer, state):
    """V-UBB-02: a change came while they decided and opened a second planner; after the no both were leased."""
    cp = {"id": "asmh-control-plane", "kind": "service"}
    t = w.planner
    w.set("task", t, created_by=cp)
    (b,) = w.submit([w.item("b")])
    w.set("project", w.prj, "IMPLEMENTATION")
    lost_after(w, t, "PLANNING")
    said = [None]
    w.sched.run_stands = lambda tid: said[0]
    w.sched.tick()
    if newer is not None:
        w.eng.transition(Command("task", b, "T20", w.proj("task", b).version, SVC, "change", w.prj, guard_inputs={"changed": [b]}))
        (other,) = [x.entity_id for x in w.tasks().values() if x.data["kind"] == "PLANNING" and x.entity_id != t]
        w.set("task", other, newer)
    said[0] = False
    for _ in range(3):
        w.sched.tick()
    planners = {x.entity_id: x.state for x in w.tasks().values() if x.data["kind"] == "PLANNING"}
    assert planners[t] == state and list(planners.values()).count("LEASED") == (newer != "SUCCEEDED"), planners
    if state == "CANCELLED":
        assert other in w.proj("task", t).data["cancel_reason"]


@pytest.mark.parametrize("status, subtasks, ends", [("REPLAYED_CONSISTENT", ["ST-2"], True), ("CLAIMED", ["ST-2"], False), ("REPLAY_FAILED", ["ST-2"], False),
                                                    ("REPLAYED_CONSISTENT", ["ST-2", "ST-3"], False), ("REPLAYED_CONSISTENT", [], False)])
def test_a_lost_experiment_whose_every_report_was_replayed_needs_no_second_run(status, subtasks, ends):
    """V-UBB-01."""
    spike = lambda of: ("record:spike_report", P(entity_id="art_1", state="RECORDED", version=1, data={  # noqa: E731
        "task_id": of, "status": status, "report": {"subtask_id": "ST-2"}}))
    for of, end in (("tsk_0", ends), ("tsk_other", False)):
        view, t = world("RESEARCH", more=[spike(of)])
        t.data.update(research_of="tsk_0", experiment_subtasks=subtasks)
        assert (accepted_work(view, t) is not None) == end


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
def w():
    return World(InMemoryStateStore())


def lost_after(w, tid, kind):
    """The task's run was lost after its result was accepted; the task is READY again."""
    run = new_id("run")
    w.eng.create("execution_run", run, project_id=w.prj, actor=SVC, idempotency_key=run,
                 data=k5_entity("execution_run", {"task_id": tid, "project_id": w.prj}, "REQUESTED"))
    w.set("execution_run", run, "EXPIRED")
    w.eng.put_record("proposal_ack", new_id("evt"), {"run_id": run, "task_id": tid, "status": "ACCEPTED", "kind": RESULT[kind],
                                                     "project_id": w.prj}, project_id=w.prj, actor=SVC, idempotency_key=new_id("evt"))
    w.set("task", tid, "READY", current_run_id=run)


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
@pytest.mark.parametrize("kind", ["RESEARCH", "DESIGN"])
def test_a_plan_or_design_whose_receipt_was_lost_counts_and_another_runs_does_not(kind):
    machine = {"RESEARCH": "record:research_plan", "DESIGN": "record:design_compilation"}[kind]
    for by, done in (("planner:run_1", True), ("planner:run_0", False), ("olivia", False)):
        row = (machine, P(entity_id="art_1", state="", version=1, data={"project_id": "prj_1", "submitted_by": {"id": by}}))
        assert (accepted_work(*world(kind, ack=None, more=[row])) is not None) is done, by


def another(kind, state="BLOCKED", **data):
    return "task", P(entity_id="tsk_2", state=state, version=1, data={"project_id": "prj_1", "kind": kind, **data})


@pytest.mark.parametrize("kind", sorted(RESULT))
def test_a_task_that_another_one_waits_for_runs_again(kind):
    """V-SBA-01: K2 starts the other one only when this one has SUCCEEDED; ended CANCELLED it would hold the build up for ever."""
    for state in ("PENDING", "BLOCKED", "READY", "FAILED_TERMINAL"):
        assert accepted_work(*world(kind, project="DISCOVERY", more=[another("IMPLEMENTATION", state, depends_on=["tsk_1"])])) is None
    for more in (another("IMPLEMENTATION", "CANCELLED", depends_on=["tsk_1"]), another("IMPLEMENTATION", depends_on=["tsk_9"])):
        assert accepted_work(*world(kind, project="DISCOVERY", more=[more])) is not None


@pytest.mark.parametrize("kind", ["RESEARCH", "DESIGN"])
def test_the_build_that_depends_on_a_lost_stage_task_starts(w, kind):
    r, b = w.submit([w.item("r", kind=kind), w.item("b", deps=["r"])])
    w.set("project", w.prj, "IMPLEMENTATION")
    lost_after(w, r, kind)
    w.sched.tick()
    assert w.state(r) == "LEASED"
    w.set("task", r, "SUCCEEDED")
    w.sched.tick()
    assert w.state(b) == "LEASED"


@pytest.mark.parametrize("hold", [False, True])
def test_a_change_after_the_planners_run_was_lost_gets_a_planner_of_its_own(w, hold):
    """V-SBA-02: the change was handed to the very task that the next round ends."""
    w.set("task", w.planner, created_by={"id": "asmh-control-plane", "kind": "service"})
    (b,) = w.submit([w.item("b")])
    w.set("project", w.prj, "IMPLEMENTATION")
    lost_after(w, w.planner, "PLANNING")
    if hold:
        w.set("project", w.prj, on_hold=True)
        w.sched.tick()
    w.eng.transition(Command("task", b, "T20", w.proj("task", b).version, SVC, "t20", w.prj, guard_inputs={"changed": [b]}))
    w.set("project", w.prj, on_hold=False)
    w.sched.tick()
    (new,) = [t for t in w.tasks().values() if t.data["kind"] == "PLANNING" and t.entity_id != w.planner]
    assert w.state(w.planner) == "CANCELLED" and new.state == "LEASED" and thaw(new.data)["reason"] == [{"type": "TASK", "id": b}]


@pytest.mark.parametrize("revised", [False, True])
def test_the_rework_of_a_denied_requirement_is_done_when_the_requirement_was_revised(ended_runs, revised):  # noqa: F811
    """V-SBA-03: its first report comes before the revision, and the untouched set is in order, so the report alone looked like the work."""
    p = F.Platform(InMemoryStateStore())
    rid, apr = F.approved_requirement(p, F.to_requirements(p))
    p.approvals.deny(apr, OWNER)
    p.cp.triggers.advance(p.prj)
    p.cp.design_stage.step(p.prj)
    (task,) = [t for t in p.tasks() if t.data["kind"] == "ELICITATION" and t.data.get("reason")]
    p.tick()
    F.run_task(p, task.entity_id)
    p.eng.put_record("proposal_ack", new_id("evt"), {"run_id": p.proj("task", task.entity_id).data["current_run_id"], "task_id": task.entity_id,
                                                     "status": "ACCEPTED", "kind": "elicitation_report.submit"},
                     project_id=p.prj, actor=SVC, idempotency_key="ack")
    if revised:
        r = p.proj("requirement", rid)
        p.eng.record_data("requirement", rid, {"statement": thaw(r.data)["statement"] + " It says so."}, expected_version=r.version,
                          project_id=p.prj, actor=SVC, note="revised")
    p.clock.advance(hours=1)
    p.leases.reap()
    p.tick()
    assert p.state("task", task.entity_id) == ("CANCELLED" if revised else "LEASED")
    if not revised:
        p.cp.design_stage.step(p.prj)
        assert not p.proj("project", p.prj).data.get("on_hold")


def test_an_elicitation_after_a_change_is_not_done_with_its_first_report(monkeypatch):
    import asmh.adapters.stages as stages
    monkeypatch.setitem(stages.EXTRA_COMPLETION, "draft_set_clean", lambda view, task: [])
    kind = {"kind": "ELICITATION", "of": "elicitation_report.submit"}
    assert accepted_work(*world(**kind)) is not None
    assert accepted_work(*world(**kind, more=[another("ELICITATION", "SUCCEEDED")])) is None
    view, t = world(**kind)
    t.data["reason"] = [{"type": "VERIFIER_CAPABILITY_GAP_DENIED", "record": "g", "digest": "d", "findings": {}}]
    assert accepted_work(view, t) is None


@needs_grader
def test_a_build_behind_a_lost_research_task_is_built_once(evidence, base_registry, tmp_path, monkeypatch):  # noqa: F811
    """V-SBA-01 composed: the plan puts a research task before the build, and its first run fails after its plan was accepted."""
    fail, runs = ("result", None, {"status": "FAILED", "failure": {"class": "INFRASTRUCTURE", "detail": "the sandbox ended"}}), []

    def planning(p, t):
        ((k, e, b),) = F.TRIAL_SCRIPT["PLANNING"](p, t)
        i = b["add_tasks"][0]
        r = {**{x: i[x] for x in ("objective", "requirement_refs", "required_policies", "risk_class", "budget")}, "client_ref": "look",
             "kind": "RESEARCH", "role": "research", "completion_check": "the storage question is answered", "depends_on": []}
        return [(k, e, {**b, "add_tasks": [r, {**i, "depends_on": ["look"]}]})]

    def research(p, t):
        runs.append(t.entity_id)
        out = list(F.TRIAL_SCRIPT["RESEARCH"](p, t))
        return [*out, fail] if len(runs) == 2 else out

    class Again(F.ScriptedAgents):                          # a second run of a task gets its script again
        def launch_all(self, pid):
            seen = self.__dict__.setdefault("seen", set())
            for t in self.p.tasks():
                run = t.data.get("current_run_id")
                if t.data.get("kind") == "RESEARCH" and t.state == "LEASED" and run not in seen:
                    self.done.discard(t.entity_id)
                    seen.add(run)
            return super().launch_all(pid)
    monkeypatch.setattr(F, "ScriptedAgents", Again)
    clk = F.Clock()
    p, rec, _op, _agents = F.trial(InMemoryStateStore(), evidence=evidence, rounds=200, work=tmp_path / "w", merges=True,
                                   policy_registry=base_registry, script={**F.TRIAL_SCRIPT, "PLANNING": planning, "RESEARCH": research}, clock=clk,
                                   conductor_opts={"wait": lambda s: clk.advance(seconds=max(s, 60))})
    assert rec.outcome == "DONE", (rec.blockers, rec.pending_human)
    assert runs[1] == runs[2] and len(runs) == 3 and [t.state for t in p.tasks("IMPLEMENTATION")] == ["SUCCEEDED"]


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
