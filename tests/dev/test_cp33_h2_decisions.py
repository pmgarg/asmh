"""Internal review of phases 0 to 2: decisions that must stay reachable, on the composed plane. SW3-01 and CORE2-01 (a
question nobody answered in time is asked again while the work waits for it) and SW3-02 (the owner's answer moves a
suspended task)."""
from __future__ import annotations

import subprocess

import pytest

import tests.dev.test_integration_flow as F
import tests.dev.test_request_coverage as Q
import tests.dev.test_runflow as TR
from asmh.core.api import Conflict, InMemoryStateStore, PreconditionFailed, new_id, thaw
from asmh.context.loop import RunLoopMonitor
from asmh.evals.conductor import Conductor
from asmh.sched.integration.controller import BaselineSources, IntegrationController, MergeChecks
from asmh.sched.integration.githost import GitHost
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import OWNER, SVC, evidence  # noqa: F401


@pytest.fixture
def p():
    return F.Platform(InMemoryStateStore())


def later(p, **delta):
    """Time passes and the plane's maintenance runs; returns what the conductor would show the owner as pending."""
    p.clock.advance(**delta)
    out = p.cp.maintenance(p.prj).run_due()
    assert not [v for v in out.values() if str(v).startswith("FAILED")], out
    p.cp.triggers.advance(p.prj)
    return [x["kind"] for x in Conductor(p.cp, p.prj, human=None, clock=p.clock.dt).pending_human() if x.get("approval")]


def asks(p, kind, stype=None):
    rows = [a for a in p.listing("approval") if a.data["kind"] == kind
            and stype in (None, (a.data.get("subject") or {}).get("type"))]
    return sorted(rows, key=lambda a: (a.data["created_at"], a.entity_id))


def in_discovery(p):
    p.prj = new_id("prj")
    ref = F.accept_request(p.eng, p.prj)
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c", data=F.k5_project(**{
        "project_id": p.prj, "request_accepted": True, "request_ref": ref, "owner": "olivia", "risk_class": "LOW",
        "budget": F.PROJECT_BUDGET}))
    F.admit_synthetic(p.cp, p.prj, by=OWNER)
    F.fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    d = p.task_of("DISCOVERY")
    apr = p.req.submit_discovery({**thaw(d.data), "id": d.entity_id}, F.discovery_report(p.prj), brownfield=False)
    return apr


# ------------------------------------------------------------------------------------------------- SW3-01 DISCOVERY
def test_sw3_01_an_unanswered_discovery_is_open_for_a_week_then_asked_again_and_the_late_answer_moves_the_project(p):
    apr = in_discovery(p)
    assert later(p, days=6) == ["DISCOVERY"] and len(asks(p, "DISCOVERY")) == 1        # a weekend is no lapse
    assert later(p, days=2) == ["DISCOVERY"]
    old, new = asks(p, "DISCOVERY")
    assert (old.entity_id, old.state, new.state, new.data["renews"]) == (apr, "EXPIRED", "REQUESTED", apr)
    for k in ("binds", "binds_digest", "scope", "required_role", "required_acknowledgements"):
        assert new.data[k] == old.data[k]
    assert later(p, hours=2) == ["DISCOVERY"] and len(asks(p, "DISCOVERY")) == 2       # asked once per lapse
    p.grant(new.entity_id)
    assert later(p, hours=1) == [] and p.state("project", p.prj) == "REQUIREMENTS"


def test_sw3_01_a_no_is_never_asked_again_and_neither_is_a_question_about_an_older_report(p):
    apr = in_discovery(p)
    p.approvals.deny(apr, OWNER)
    assert later(p, days=30) == [] and len(asks(p, "DISCOVERY")) == 1
    with pytest.raises(Conflict):
        p.approvals.renew(apr)
    q = F.Platform(InMemoryStateStore())
    apr = in_discovery(q)
    pj = q.proj("project", q.prj)
    q.eng.record_data("project", q.prj, {"discovery_report_digest": "sha256:" + "9" * 64}, expected_version=pj.version,
                      project_id=q.prj, actor=SVC, note="another report")
    assert later(q, days=8) == [] and len(asks(q, "DISCOVERY")) == 1


# ------------------------------------------------------------------------------------------------------ SW3-01 SPEC
@pytest.mark.parametrize("answer,state", [("grant", "APPROVED"), ("deny", "DRAFT")])
def test_sw3_01_an_unanswered_spec_approval_is_asked_again_and_either_answer_counts(p, answer, state):
    elic = F.to_requirements(p)
    rid, apr = F.approved_requirement(p, elic)
    assert "SPEC" in later(p, days=8)
    new = asks(p, "SPEC")[-1]
    assert new.data["renews"] == apr and p.proj("requirement", rid).data["pending_spec_approval"] == new.entity_id
    p.grant(new.entity_id) if answer == "grant" else p.approvals.deny(new.entity_id, OWNER)
    later(p, minutes=2)
    assert p.state("requirement", rid) == state


# ------------------------------------------------------------------------------------------- SW3-01 request resolution
def test_sw3_01_the_question_about_a_request_part_is_asked_again_and_its_grant_outlives_the_build(p):
    elic = F.to_requirements(p)
    Q._request(p, Q.RUN37)
    e = {"id": "AMB-1", "text": "$PORT unclear", "severity": "MAJOR", "affects": ["S2.d"],
         "resolution": "EXCLUDE: always 8080", "status": "RESOLVED"}
    p.eng.put_record("elicitation_report", new_id("art"), {
        "report": {"ambiguities": [e]}, "task_id": elic.entity_id, "submitted_seq": 1, "digest": "sha256:" + "1" * 64},
        project_id=p.prj, actor=SVC, idempotency_key="er-1")
    Q._draft(p, elic, 0, "add", Q.cite("S1", "S2.a", "S2.b", "S2.c"), [Q.LISTEN], ())
    request = p.req.approvals.request
    p.req.approvals.request = None                           # the process ends between the record and its question
    with pytest.raises(TypeError):
        p.req.attach_review(p.prj)
    p.req.approvals.request = request
    assert "ASK" in later(p, minutes=2)
    kinds = lambda: [f["kind"] for f in p.req.attach_review(p.prj)["coverage"]["findings"]  # noqa: E731
                     if f.get("part") == "S2.d"]
    assert "ASK" in later(p, days=91)
    old, new = asks(p, "ASK", "request_resolution")
    assert (old.state, new.data["renews"]) == ("EXPIRED", old.entity_id) and kinds()
    p.grant(new.entity_id)
    assert not kinds()
    later(p, days=30)
    assert not kinds()                                       # the decision still holds a month later


# ------------------------------------------------------------------------------------------- SW3-01 task escalation
def test_sw3_01_the_escalation_of_a_failed_task_is_asked_again_until_the_task_moves(p):
    elic = F.to_requirements(p)
    F.run_task(p, elic.entity_id)
    p.fire("task", elic.entity_id, "T10", SVC, guard_inputs={"failure_class": "POLICY"})
    (first,) = asks(p, "ESCALATION", "task")
    assert "ESCALATION" in later(p, days=8)
    new = asks(p, "ESCALATION", "task")[-1]
    assert new.data["renews"] == first.entity_id
    p.grant(new.entity_id)
    p.fire("task", elic.entity_id, "T17", OWNER)
    assert p.state("task", elic.entity_id) == "READY"
    n = len(asks(p, "ESCALATION", "task"))
    later(p, days=8)
    assert len(asks(p, "ESCALATION", "task")) == n            # the task moved on: nothing waits for the old question


# ------------------------------------------------------------------------------------------------------------ CORE2-01
def _intake(p, tmp_path, monkeypatch):
    orig = F.discovery_report

    def greenfield(pid):
        r = orig(pid)
        r["report"].pop("brownfield_baseline", None)
        return r
    monkeypatch.setattr(F, "discovery_report", greenfield)
    elic = F.to_requirements(p)
    repo = tmp_path / "product"
    repo.mkdir()
    for a in (("init", "-q", "-b", "main"), ("commit", "-q", "--allow-empty", "-m", "empty")):
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@x", *a], check=True,
                       capture_output=True)
    n = lambda *a: None  # noqa: E731
    ctl = IntegrationController(GitHost(repo), MergeChecks(
        task=n, obligations=n, evidence=n, trajectory_open=n, undeclared_dependencies=n, constraint_graph=n,
        product_validation=n, policy_allows=n, policy_version=n), engine=p.eng, project_id=p.prj, open_incident=n,
        baseline=BaselineSources(lambda pid: "sha256:" + "c" * 64, p.cp.capability_register_digest, lambda t, c: {}))
    p.cp._integration[p.prj] = ctl

    def checkout(name):
        p.cp.intake_baseline_due(p.prj)
        return p.cp.increment_workspace(elic.entity_id, repo=repo, workspace=tmp_path / name).workspace_commit
    return checkout


@pytest.mark.parametrize("baseline_first", [True, False])
def test_core2_01_the_first_build_starts_days_after_discovery_and_after_the_owner_answers_again(
        evidence, tmp_path, monkeypatch, baseline_first):  # noqa: F811
    p = F.Platform(InMemoryStateStore(), evidence=evidence)
    checkout = _intake(p, tmp_path, monkeypatch)
    if baseline_first:
        checkout("ws-0")
    later(p, days=3)
    if baseline_first:
        checkout("ws-1")                                      # +25 h used to refuse every build
    assert "DISCOVERY" in later(p, days=5)                    # the grant ran out before the first merge: asked again
    with pytest.raises(Exception):
        checkout("ws-2")                                      # and nothing starts on the old grant
    old, new = asks(p, "DISCOVERY")
    assert (old.state, new.data["renews"]) == ("GRANTED", old.entity_id)
    p.grant(new.entity_id)
    checkout("ws-3")
    assert len(asks(p, "DISCOVERY")) == 2


def test_core2_01_a_revoked_discovery_is_not_replaced_by_a_renewed_one(evidence, tmp_path, monkeypatch):  # noqa: F811
    p = F.Platform(InMemoryStateStore(), evidence=evidence)
    checkout = _intake(p, tmp_path, monkeypatch)
    checkout("ws-0")
    (apr,) = asks(p, "DISCOVERY")
    p.approvals.revoke(apr.entity_id, OWNER)
    later(p, days=8)
    assert len(asks(p, "DISCOVERY")) == 1
    with pytest.raises(PreconditionFailed):
        checkout("ws-1")


# ------------------------------------------------------------------------------------------------------------- SW3-02
def suspended(p):
    """A build task the run loop monitor stopped: LOOP_DETECTED (T07 with its escalation)."""
    task = next(t for t in p.tasks("IMPLEMENTATION") if t.state not in ("SUCCEEDED", "INVALIDATED"))
    if task.state == "READY":
        p.tick()
    F.run_task(p, task.entity_id)
    run = p.proj("task", task.entity_id).data["current_run_id"]
    m = RunLoopMonitor(p.eng, checkpoint=lambda r: p.cp.checkpoints.write(run_id=r, context_bundle_digest="sha256:" + "c" * 64))
    for _ in range(4):
        m.observe(run_id=run, task_id=task.entity_id, project_id=p.prj, tool="read", params={"path": "a"})
    assert (p.state("task", task.entity_id), p.proj("task", task.entity_id).data["suspension_reason"]) == ("SUSPENDED", "LOOP_DETECTED")
    return task.entity_id, [a for a in asks(p, "ESCALATION", "task") if a.state == "REQUESTED"][-1].entity_id


@pytest.fixture
def build(tmp_path):
    (tmp_path / "w").mkdir()
    ws = F._workspace(tmp_path / "w")
    p = F.Platform(InMemoryStateStore(), workspace_of=lambda r: ws)
    F.to_implementation(p)
    p.tick()
    return p


def test_sw3_02_the_owners_grant_of_a_suspended_tasks_escalation_resumes_it(build):
    p = build
    task, apr = suspended(p)
    assert "ESCALATION" in later(p, hours=1) and p.state("task", task) == "SUSPENDED"      # nothing moves unasked
    p.grant(apr)
    later(p, minutes=2)
    assert p.state("task", task) == "READY"


def test_sw3_02_a_denial_is_the_owners_pending_item_and_an_answer_to_another_stop_resumes_nothing(build):
    p = build
    task, apr = suspended(p)
    t = p.proj("task", task)
    p.grant(apr)
    p.eng.record_data("task", task, {"last_failure": {"note": "another stop"}}, expected_version=t.version,
                      project_id=p.prj, actor=SVC, note="the facts the grant answered changed")
    p.cp.triggers.advance(p.prj)
    assert p.state("task", task) == "SUSPENDED"
    p.eng.record_data("task", task, {"last_failure": t.data.get("last_failure")}, expected_version=p.proj("task", task).version,
                      project_id=p.prj, actor=SVC, note="back")
    later(p, minutes=2)
    assert p.state("task", task) == "READY"
    p.tick()
    task, apr = suspended(p)                                 # a second stop of the same task asks a new question
    p.approvals.deny(apr, OWNER)
    later(p, days=8)
    pending = Conductor(p.cp, p.prj, human=None, clock=p.clock.dt).pending_human()
    assert p.state("task", task) == "SUSPENDED"
    assert [(x["kind"], x["task"], x["reason"]) for x in pending if x.get("dependency") == "owner-denied stop"] == [
        ("OWNER_DENIED_STOP", task, "LOOP_DETECTED")]


# ------------------------------------------------------------------------------------------------------------- SW3-03
def test_sw3_03_a_task_every_runtime_rejected_asks_the_owner_and_a_reopened_one_is_negotiated_again(tmp_path):
    clock = F.Clock()
    s = InMemoryStateStore(clock=clock.dt)
    p = TR.RunPlatform(s, clock, TR._workspace(tmp_path), probes_for=[])
    try:
        _, impl = F.to_implementation(p)
        p.tick()
        assert p.state("task", impl) == "READY" and not asks(p, "ESCALATION", "task")     # not negotiated: no verdict
        name = p.adapter.declare()["runtime"]["name"]
        p.eng.record_data("task", impl, {"rejected_runtimes": [name]}, expected_version=p.proj("task", impl).version,
                          project_id=p.prj, actor=SVC, note="R02/T05 excluded the runtime")
        p.tick()
        assert p.state("task", impl) == "FAILED_TERMINAL"
        (ask,) = asks(p, "ESCALATION", "task")
        p.grant(ask.entity_id)
        p.fire("task", impl, "T17", OWNER)
        p.tick()
        assert (p.state("task", impl), list(p.proj("task", impl).data["rejected_runtimes"])) == ("READY", [])
    finally:
        p.close()
        s.close()
