"""Internal review of phases 0 to 2: decisions that must stay reachable, on the composed plane. SW3-01 and CORE2-01 (a
question nobody answered in time is asked again while the work waits for it), SW3-02 (the owner's answer moves a
suspended task), SW3-03 (no runtime left), SW3-07 (a reopened task's bounds), CORE2-09 (system evidence that went stale)
CORE2-11 (a defect of a rejected build) and SW3-05 (a constraint of the request that no rewrite carried)."""
from __future__ import annotations

import subprocess

import pytest

import tests.dev.test_integration_flow as F
import tests.dev.test_cr0024_constraint_rewrite as CR
import tests.dev.test_request_coverage as Q
import tests.dev.test_runflow as TR
from asmh.core.api import Conflict, InMemoryStateStore, PreconditionFailed, ValidationError, new_id, thaw
from asmh.context.loop import RunLoopMonitor
from asmh.evals.conductor import Conductor, TrialRecord
from asmh.req.proposals import proposal_committers
from asmh.sched import design_stage as DSM
from asmh.sched.integration.controller import BaselineSources, IntegrationController, MergeChecks
from asmh.sched.integration.githost import GitHost
from asmh.verify.api import DefectReportDesk
from asmh.verify.jobs import CONTROLLER
from tests.dev import test_verify_service as TVS
from tests.dev.test_cp21_system_failure_route import _place, _request
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import OWNER, SVC, evidence  # noqa: F401
from tests.dev.methods_signed import sign_methods
from tests.dev.test_verification_failure_route import b, failing  # noqa: F401
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_system import outcomes, s  # noqa: F401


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
    assert later(p, hours=1) == []
    p.tick()                                                    # the run is long gone: its task is cancelled, and the project moves
    assert later(p, minutes=1) == [] and p.state("project", p.prj) == "REQUIREMENTS"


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
@pytest.mark.parametrize("answer", ["grant", "deny"])
def test_sw3_01_the_question_about_a_request_part_is_asked_again_and_its_grant_outlives_the_build(p, answer):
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
    if answer == "deny":                                     # V-RD-02: a no is the owner's pending item
        p.approvals.deny(new.entity_id, OWNER)
        later(p, days=1)
        assert kinds() and refused(p) == [("ASK", None)]
        return
    p.grant(new.entity_id)
    assert not kinds()
    later(p, days=30)
    assert not kinds() and refused(p) == []                  # the decision still holds a month later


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
    later(p, minutes=1)                                      # V-RD-01: the grant itself reopens it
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


# ------------------------------------------------------------------------------------------------------------- V-RD-01
def test_v_rd_01_the_owners_grant_reopens_a_failed_task_once_and_a_second_failure_needs_a_new_answer(build):
    p = build
    task = next(t.entity_id for t in p.tasks("IMPLEMENTATION") if t.state == "LEASED")

    def fail():
        F.run_task(p, task)
        p.fire("task", task, "T10", SVC, guard_inputs={"failure_class": "POLICY"})
        return [a.entity_id for a in asks(p, "ESCALATION", "task") if a.state == "REQUESTED"][-1]
    first = fail()
    later(p, minutes=2)
    assert p.state("task", task) == "FAILED_TERMINAL"                  # nobody answered: nothing reopens it
    p.grant(first)
    assert p.cp.lapsed_questions.reopen_granted(p.prj) == [task] and p.state("task", task) == "READY"
    with p.store.read() as u:
        fired = [e for e in u.events.since(0, project_id=p.prj) if e.transition_id == "T17"]
    assert [dict(e.envelope["actor"]) for e in fired] == [{"kind": "human", "id": OWNER["id"]}]       # the act of who granted it
    p.fire("execution_run", p.proj("task", task).data["current_run_id"], "R11", F.RUNTIME)   # the stopped run ended
    p.tick()
    assert p.state("task", task) == "LEASED"
    second = fail()
    later(p, minutes=2)
    assert p.state("task", task) == "FAILED_TERMINAL" and second != first               # the old grant is used
    p.approvals.deny(second, OWNER)
    later(p, minutes=2)
    assert p.state("task", task) == "FAILED_TERMINAL"


def test_v_rd_01_a_grant_that_ran_out_reopens_nothing_and_is_asked_again(build):
    p = build
    task = next(t.entity_id for t in p.tasks("IMPLEMENTATION") if t.state == "LEASED")
    F.run_task(p, task)
    p.fire("task", task, "T10", SVC, guard_inputs={"failure_class": "POLICY"})
    ask = asks(p, "ESCALATION", "task")[-1]
    p.grant(ask.entity_id)
    p.clock.advance(days=30)
    assert p.cp.lapsed_questions.reopen_granted(p.prj) == [] and p.state("task", task) == "FAILED_TERMINAL"
    later(p, minutes=2)
    assert asks(p, "ESCALATION", "task")[-1].data["renews"] == ask.entity_id


# ------------------------------------------------------------------------------------------------------------- V-RD-02
def refused(p):
    pending = Conductor(p.cp, p.prj, human=None, clock=p.clock.dt).pending_human()
    return [(x["question"], x["reason"]) for x in pending if x.get("kind") == "OWNER_DENIED_QUESTION"]


def test_v_rd_02_a_no_to_discovery_is_the_owners_pending_item_until_new_content_is_asked_about(p):
    apr = in_discovery(p)
    assert refused(p) == []
    p.approvals.deny(apr, OWNER, notes="wrong product")
    later(p, days=8)
    assert refused(p) == [("DISCOVERY", "wrong product")]
    c = Conductor(p.cp, p.prj, human=None, clock=p.clock.dt)
    assert c.no_progress_reason(TrialRecord(p.prj)) == "AWAITING_HUMAN"
    pj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"discovery_report_digest": "sha256:" + "9" * 64}, expected_version=pj.version,
                      project_id=p.prj, actor=SVC, note="another report")
    assert refused(p) == []


@needs_grader
def test_v_rd_02_a_no_to_the_renewed_discovery_question_is_listed(evidence, tmp_path, monkeypatch):  # noqa: F811
    p = F.Platform(InMemoryStateStore(), evidence=evidence)
    _intake(p, tmp_path, monkeypatch)("a")
    later(p, days=8)
    p.approvals.deny(asks(p, "DISCOVERY")[-1].entity_id, OWNER)
    later(p, days=8)
    assert refused(p) == [("DISCOVERY", None)] and len(asks(p, "DISCOVERY")) == 2


def test_v_rd_02_one_question_that_cannot_be_asked_never_keeps_the_others_from_being_asked(p, monkeypatch):
    elic = F.to_requirements(p)
    F.approved_requirement(p, elic)
    F.run_task(p, elic.entity_id)
    p.fire("task", elic.entity_id, "T10", SVC, guard_inputs={"failure_class": "POLICY"})
    p.clock.advance(days=8)
    p.approvals.expire_due()
    due, real = p.cp.lapsed_questions.due(p.prj), p.cp.approvals.renew
    assert len(due) >= 2

    def renew(rid):
        if rid == due[0]:
            raise Conflict("this one cannot be asked now")
        return real(rid)
    monkeypatch.setattr(p.cp.approvals, "renew", renew)
    with pytest.raises(Conflict, match="this one"):
        p.cp.lapsed_questions.sweep(p.prj)
    assert p.cp.lapsed_questions.due(p.prj) == due[:1]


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


# ------------------------------------------------------------------------------------------------------------- SW3-07
@needs_grader
def test_sw3_07_a_task_reopened_after_its_report_cap_starts_a_new_generation_and_can_end_again(b, tmp_path):  # noqa: F811
    p = b.p
    b.design()
    failing(b, tmp_path)
    b.vc.defects = DefectReportDesk(p.eng, p.clock.iso, cap=1)
    q = p.proj("task", b.task)
    p.eng.record_data("task", b.task, {"defect_reports": {"count": 1, "reports": [
        {"report_no": 1, "attempt": 9, "report_id": "art_01J00000000000000000000001", "digest": "sha256:" + "0" * 64}]},
        "unknown_diagnoses": 1}, expected_version=q.version, project_id=p.prj, actor=dict(CONTROLLER), note="earlier")
    (a,) = b.vc.work(p.prj, build_job=b.jobs())
    assert (a["route"]["action"], p.state("task", b.task)) == ("T10", "FAILED_TERMINAL")

    def fail_again():
        while p.state("task", b.task) != "LEASED":                       # T14 after its backoff, then the lease
            p.clock.advance(minutes=30)
            p.tick()
        p.fire("task", b.task, "T06", F.RUNTIME, token=F.run_task(p, b.task))
        p.cp.dispatcher.drain()
        sign_methods(p.cp, p.prj)                                        # months have passed here: the yes of the verification methods ran out
        (a,) = b.vc.work(p.prj, build_job=b.jobs())
        return a["route"]["action"], p.state("task", b.task)

    def reopen():
        ask = [x for x in asks(p, "ESCALATION", "task") if x.state == "REQUESTED"][-1]
        p.grant(ask.entity_id)
        p.fire("task", b.task, "T17", OWNER)
        d = thaw(p.proj("task", b.task).data)
        assert d["defect_reports"]["count"] == 0 and "cap_reached_at" not in d["defect_reports"]
        assert d["unknown_diagnoses"] == 0 and d["defect_reports"]["earlier"][-1]["cap_reached_at"]
    reopen()
    assert fail_again() == ("T13", "FAILED_RETRYABLE")                   # a report of its own for the first failure
    assert p.proj("task", b.task).data["defect_reports"]["count"] == 1
    assert fail_again() == ("T10", "FAILED_TERMINAL")                    # its next failure: the cap again, and T10 again
    reopen()
    assert fail_again() == ("T13", "FAILED_RETRYABLE")
    assert len(p.proj("task", b.task).data["defect_reports"]["earlier"]) == 2


@needs_grader
def test_sw3_07_a_stop_between_the_cap_and_its_t10_is_finished_by_the_next_round(b, tmp_path, monkeypatch):  # noqa: F811
    import asmh.verify.enforcement as E
    p = b.p
    b.design()
    failing(b, tmp_path)
    b.vc.defects = DefectReportDesk(p.eng, p.clock.iso, cap=1)
    q = p.proj("task", b.task)
    p.eng.record_data("task", b.task, {"defect_reports": {"count": 1, "reports": []}}, expected_version=q.version,
                      project_id=p.prj, actor=dict(CONTROLLER), note="earlier")
    real = E._terminal
    monkeypatch.setattr(E, "_terminal", lambda *a: None)                 # the T10 is lost
    (a,) = b.vc.work(p.prj, build_job=b.jobs())
    assert a["route"]["action"] == "T10_REFUSED", a
    monkeypatch.setattr(E, "_terminal", real)
    (a,) = b.vc.work(p.prj, build_job=b.jobs())
    assert (a["route"]["action"], p.state("task", b.task)) == ("T10", "FAILED_TERMINAL")


# ------------------------------------------------------------------------------------------------------------ CORE2-11
@needs_grader
def test_core2_11_a_defect_of_a_rejected_merge_candidate_does_not_keep_the_repaired_product_from_done(
        evidence, base_registry, tmp_path):  # noqa: F811
    p, rec, _op, _ = F.trial(InMemoryStateStore(), evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                             policy_registry=base_registry)
    assert rec.outcome == "DONE", rec.completion
    fact = lambda: p.conductor.completion()["no_open_mandatory_defects"]  # noqa: E731
    base = max((thaw(x.data) for x in p.listing("record:verified_baseline")), key=lambda d: d["sequence"])
    sess = max((x for x in p.listing("record:product_validation_session")
                if thaw(x.data)["record"]["binding"]["artifact"] == base["tree"]), key=lambda x: x.data["order"])

    def ticket(n, **over):
        rid = new_id("art")
        r = {"mandatory": True, "stage": "MERGE_CANDIDATE", "subject": "0" * 40, "affected": ["0" * 40], **over}
        p.eng.put_record("defect_ticket", rid, {"project_id": p.prj, "ticket_id": n, "status": "OPEN", "order": 9, "record": r},
                         project_id=p.prj, actor=SVC, idempotency_key=rid)
    ticket("dt_rejected")
    assert fact() == "" and p.conductor.verified_increment()                     # the build before the repair: history
    ticket("dt_recurred", affected=["0" * 40, base["tree"]])                     # found in the merged product too
    ticket("dt_stage", stage="STAGING")
    ticket("dt_unknown", subject=None, affected=[])
    assert fact() == "OPEN mandatory defects ['dt_recurred', 'dt_stage', 'dt_unknown']"
    d = thaw(sess.data)
    p.eng.put_record("product_validation_session", sess.entity_id, {**d, "record": {**d["record"], "verdict": "FAIL"}},
                     project_id=p.prj, actor=SVC, idempotency_key="fail", expected_version=sess.version)
    assert "dt_rejected" in fact()                                               # its own product did not pass: counted


# ------------------------------------------------------------------------------------------------------------ CORE2-09
def _more_tests(s, body, critical=True):
    """One more protected test of the criterion, proposed only: the suite in force changes."""
    rec = TVS.ptest(s.crit, body, "TO-ADD")
    rec.update(project_id=s.p.prj, requirement={"id": s.rid, "version": 1})
    s.store.admit(CONTROLLER, rec, body, critical=critical, approved_criteria=[s.crit],
                  obligation={"id": "TO-ADD", "criteria": [s.crit], "contract": {"polarity": "POSITIVE"}})


@pytest.fixture
def system(s):  # noqa: F811
    _place(s.p, "VERIFICATION")
    _request(s.p)
    cp = s.p.cp
    cp.register_currency(s.p.prj, lambda pid, d: None, s.read)
    s.sys.on_failure, s.sys.on_limitation, s.sys.on_stale = (cp.route_system_failure, cp.route_system_limitation,
                                                             cp.route_system_staleness)
    s.sys.waits = cp.waits

    def rounds(n=3):
        out = []
        for _ in range(n):
            s.p.clock.advance(minutes=10)
            out += [a["action"] for a in s.sys.work(s.p.prj, system_job=s.sjobs)]
        return out
    s.rounds = rounds
    return s


@needs_grader
def test_core2_09_a_passed_system_verification_that_went_stale_runs_again_once_per_change(system):
    s = system
    assert s.rounds() == ["VERIFIED"] and outcomes(s) == ["PASS"]
    _more_tests(s, b"def test_more():\n    assert True\n")
    assert outcomes(s) == ["STALE"]
    assert s.rounds() == ["SYSTEM_RERUN", "VERIFIED"] and outcomes(s) == ["PASS"]
    _more_tests(s, b"def test_yet_more():\n    assert True\n")
    assert s.rounds() == ["SYSTEM_RERUN", "VERIFIED"] and outcomes(s) == ["PASS"]
    assert not [a for a in asks(s.p, "ESCALATION") if a.state == "REQUESTED"]


@needs_grader
def test_core2_09_a_rerun_that_is_stale_at_once_asks_the_owner_and_an_unknown_environment_is_waited_for(system):
    s = system
    assert s.rounds(1) == ["VERIFIED"]
    real = s.read

    def never_current(view, pid):                               # e.g. a signer the store no longer trusts
        return ["STALE"]
    never_current.basis = real.basis
    s.p.cp.register_currency(s.p.prj, lambda pid, d: None, never_current)
    assert s.rounds(5) == ["SYSTEM_RERUN", "VERIFIED", *["SYSTEM_STALE"] * 4]
    (ask,) = [a for a in asks(s.p, "ESCALATION") if a.state == "REQUESTED"]             # asked once, no loop of runs
    never_current.basis = lambda view, pid: None
    assert s.rounds(2) == ["SYSTEM_STALE_WAITING"] * 2


# ------------------------------------------------------------------ SW3-05: a constraint whose rewrite changed its meaning
def _escalated_constraint(p):
    """The agent states the request's limit as a constraint (refused, CR-0023), and its one rewrite says 200."""
    p.c = proposal_committers(p.req)
    elic = F.to_requirements(p).entity_id
    cid = CR.refuse(p, elic)
    body = CR.draft_body(title="Rate limit", statement="Clients are rate limited.", acceptance_criteria=[CR.rate(200)],
                         source_refs=CR.cite(cid))
    with pytest.raises(ValidationError, match="escalated to the owner"):
        p.c["requirement.draft"](CR.ctx(p, elic, "requirement.draft", body, key="d1"))
    other = p.req.draft({**thaw(p.proj("task", elic).data), "id": elic}, CR.draft_body(), idempotency_key="other")
    return elic, cid, body, other


def _submit(p, rid):
    return p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key=f"s-{rid}")


def test_sw3_05_the_owner_drops_an_escalated_constraint_and_the_specification_waits_for_it(p):
    _, cid, body, other = _escalated_constraint(p)
    with pytest.raises(ValidationError, match="waits for the owner's decision"):
        _submit(p, other)
    assert later(p, seconds=60) == ["ESCALATION"] and later(p, seconds=60) == ["ESCALATION"]       # asked once, shown
    assert len(asks(p, "ESCALATION", "persistent_wait")) == 1
    assert later(p, days=8) == ["DISCOVERY", "ESCALATION"]                   # nobody answered: asked again, same question
    first, second = asks(p, "ESCALATION", "persistent_wait")
    assert first.state == "EXPIRED" and not p.proj("project", p.prj).data.get("on_hold")
    p.grant(second.entity_id)
    assert "ESCALATION" not in later(p, seconds=60) and CR.state(p, cid)["status"] == "DROPPED"
    (dec,) = CR.state(p, cid)["decisions"]
    assert dec["approval"] == second.entity_id and dec["by"]["id"] == OWNER["id"]
    assert _submit(p, other) == "PROPOSED"
    with pytest.raises(ValidationError, match="dropped by the owner"):
        p.c["requirement.draft"](CR.ctx(p, p.tasks("ELICITATION")[0].entity_id,
                                        "requirement.draft", body, key="d3"))


def test_sw3_05_the_owner_keeps_the_constraint_one_more_rewrite_and_a_second_failure_asks_again(p, monkeypatch):
    elic, cid, body, other = _escalated_constraint(p)
    later(p, seconds=60)
    (a,) = asks(p, "ESCALATION", "persistent_wait")
    p.approvals.deny(a.entity_id, OWNER)
    assert later(p, seconds=60) == [] and CR.state(p, cid)["status"] == "REFUSED"
    assert p.cp.waits.denied(p.prj) == []                                    # the decision was used: nothing is left open
    with pytest.raises(ValidationError, match="waits for its rewrite"):
        _submit(p, other)
    assert not any("refused constraint" in x for x in p.cp.design_stage.step(p.prj))   # the author's task still runs
    monkeypatch.setattr(DSM.DesignStageController, "_live_task", staticmethod(lambda view, pid, kind: False))    # it ended
    assert [x for x in p.cp.design_stage.step(p.prj) if cid in x], "one ELICITATION rework for the constraint"
    (t,) = [t for t in p.tasks("ELICITATION") if t.entity_id != elic]
    assert t.data["reason"][0]["type"] == "CONSTRAINT_SENT_BACK"
    assert not [x for x in p.cp.design_stage.step(p.prj) if cid in x]        # once
    with pytest.raises(ValidationError, match="escalated to the owner"):     # wrong again: the owner decides again
        p.c["requirement.draft"](CR.ctx(p, elic, "requirement.draft", body, key="d4"))
    assert later(p, seconds=60) == ["ESCALATION"]
    b = asks(p, "ESCALATION", "persistent_wait")[-1]
    p.approvals.deny(b.entity_id, OWNER)
    later(p, seconds=60)
    good = dict(body, acceptance_criteria=[CR.rate(100)])
    out = p.c["requirement.draft"](CR.ctx(p, elic, "requirement.draft", good, key="d5"))
    assert CR.state(p, cid)["rewritten_as"] == out["id"] and p.req.spec_held(p.prj) == []
