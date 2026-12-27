"""C09 research on the running control plane at phase 2 (S2.3.1, S2.3.2, S2.6.1, S2.6.2, S2.7.3, S2.7.10; FR-RS-01, -02, -04,
-06, -08, -11). Every test drives a composed ControlPlane: leases, B2 proposals, dispatcher, verification controller, broker."""
from __future__ import annotations

import json
import re

import pytest

from asmh.core.api import NotFound, PolicyDenied, PreconditionFailed, ReadView, Unavailable, new_id, thaw
from asmh.research import api as R
from asmh.sched.api import Scheduler
from asmh.sched.phase2_research import ResearchSettings, depth_request_id, selected_level
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_research_world import EXPERIMENT_BUDGET, PG_DOC, QA, QUESTION, DictTransport, Plane, settings
from tests.dev.research_world import PG_TEXT, ScriptedJudge
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_research_broker import BASE, CORPUS, DIRECTIVE, URL

CONTRADICTING = ScriptedJudge(entail={("Serializable isolation prevents lost updates", ""): "CONTRADICTS"})


@pytest.fixture
def plane(producer, verifier, tmp_path):  # noqa: F811
    made = []

    def make(research=None, **kw):
        root = tmp_path / str(len(made))
        root.mkdir()
        ev = IF.Evidence(producer, verifier, root)
        made.append(ev)
        return Plane(research, evidence=ev, **kw)
    yield make
    for e in made:
        e.close()


def failed(f, tid, transition):
    with pytest.raises(PreconditionFailed) as e:
        f.p.fire("task", tid, transition)
    return " | ".join(e.value.extensions["failed"])


def records(f, kind):
    with f.p.store.read() as u:
        return [p for p in u.projections.list(f"record:{kind}")]


# --------------------------------------------------------------------------------------------- composition and gate
def test_phase_1_has_none_of_it_and_phase_2_composes_the_refusing_defaults(plane):
    one = plane(phase=1)
    assert one.research is None and one.cp.research is None and one.cp.research_factory is None
    assert "research_evidence.add" not in one.cp.proposal_pipeline(decide=IF.ProposalDecider()).committers
    two = plane(ResearchSettings())
    assert two.cp.research is not None
    assert {"research_evidence.add", "spike_report.submit", "claim_verdict.submit"} <= set(
        two.cp.proposal_pipeline(decide=IF.ProposalDecider()).committers)
    res, _ = two.brownfield()
    two.step()
    run, tok = two.start(res)
    with pytest.raises(PolicyDenied, match="default deny"):           # no catalog configured: nothing is reachable
        two.research.fetch(run, tok, PG_DOC)


# --------------------------------------------------------------------------------------------- S2.3.1 depth
def test_a_research_task_waits_for_the_controllers_depth_and_gets_it_from_committed_facts(plane):
    f = plane()
    res, _ = f.brownfield()
    Scheduler(f.p.eng, f.prj).tick()                                                 # without the controller's own turn
    assert f.state(res) == "PENDING" and "not selected the depth" in failed(f, res, "T01")
    f.step()
    d = f.depth(res)
    assert (d["level"], d["rule"]) == (1, "research_task") and f.state(res) == "LEASED"
    assert f.data(res)["research_level"] == 1 and f.p.proj("project", f.prj).data["research_depth"] == 1
    assert f.cp.design_stage.step(f.prj) == []                                       # nothing new: no second write


def test_a_new_product_is_level_2_on_the_expert_route(plane):
    f = plane()
    res = f.new_product()
    f.step()
    assert f.depth(res)["rule"] == "new_product" and f.data(res)["route"] == "EXPERT_REVIEW"
    assert f.p.proj("project", f.prj).data["research_depth"] == 2


def test_the_selected_level_is_read_only_from_this_tasks_own_record(plane):
    f = plane()
    res, _ = f.brownfield()
    f.step()
    with f.p.store.read() as u:
        v = ReadView(u)
        assert selected_level(v, f.prj, res) == 1
        assert selected_level(v, "prj_other", res) is None and selected_level(v, f.prj, "tsk_other") is None


def test_a_human_lowers_the_depth_only_with_a_granted_review_and_an_agent_never(plane):
    f = plane()
    res = f.new_product()
    f.step()
    with pytest.raises(PolicyDenied):
        f.research.set_depth(res, 1, {"id": "builder-1", "kind": "agent_role"})
    with pytest.raises(PolicyDenied):
        f.research.set_depth(res, 1, {"id": "nobody", "kind": "human"})
    assert f.research.set_depth(res, 1, IF.OWNER) == {"status": "REVIEW_REQUESTED", "level": 2}
    assert f.depth(res)["level"] == 2                                                   # requested, not applied
    (apr,) = [a for a in f.p.listing("approval") if (a.data.get("subject") or {}).get("id") == depth_request_id(res, 1)]
    f.p.grant(apr.entity_id, IF.REVIEWER)
    assert f.research.set_depth(res, 1, IF.OWNER) == {"status": "APPLIED", "level": 1}
    f.step()
    assert f.depth(res)["level"] == 1 and f.data(res)["research_level"] == 1             # and it stays
    assert f.research.set_depth(res, 3, IF.OWNER)["level"] == 3                          # raising needs no review


# --------------------------------------------------------------------------------------------- S2.6.1, S2.6.2 level 1
def test_level_1_research_runs_checks_and_unblocks_its_dependant(plane):
    f = plane()
    res, build = f.brownfield()
    f.step()
    run, text = f.research_run(res)
    assert text.startswith("<untrusted-source") and "It is not an instruction" in text
    f.step()
    # nothing the research run says decides: the claim is PROPOSED, the dependant is blocked
    assert f.cp.research.resolution(f.prj, res)[0] is False and f.state(build) == "BLOCKED"
    assert "not resolved" in failed(f, build, "T01")
    job, jrun = f.check_run(res, decision=None)
    j = f.data(job)
    assert j["created_by"] == {"id": "asmh-verification-controller", "kind": "service"} and jrun != run
    f.step()
    assert f.state(build) == "BLOCKED"                                                    # a person decides before phase 4
    f.cp.verification_decision(job, "PASS", "checked", dict(QA))
    assert f.cp.research.outcome(f.prj, res) == "SUFFICIENT"
    f.step()
    assert f.state(build) == "LEASED"
    (ev,) = records(f, "research_evidence")
    e = thaw(ev.data)
    assert (e["level"], e["question"], e["outcome"]) == (1, QUESTION, "SUFFICIENT")
    assert e["sources"][0]["url"] == PG_DOC and e["claim_ledger"]["digest"] and e["task_id"] == res
    assert not [t for t in f.p.tasks("VERIFICATION_JOB") if t.state not in ("SUCCEEDED",)]   # one job, no second


def test_p05_takes_a_level_1_task_on_the_automated_route(plane):
    """R7: in phase 2 no expert REVIEW of the research is asked when level 1 is SUFFICIENT; until then P05 is refused."""
    f = plane()
    res = f.new_product()
    f.step()
    f.research.set_depth(res, 1, IF.OWNER)
    (apr,) = [a for a in f.p.listing("approval") if (a.data.get("subject") or {}).get("id") == depth_request_id(res, 1)]
    f.p.grant(apr.entity_id, IF.REVIEWER)
    f.research.set_depth(res, 1, IF.OWNER)

    def p05(key):
        IF.fire_project(f.p.eng, f.prj, "P05", actor=IF.SVC, key=key)
    with pytest.raises(PreconditionFailed):
        p05("p5-a")
    f.research_run(res)
    f.step()
    with pytest.raises(PreconditionFailed):
        p05("p5-b")
    f.check_run(res)
    p05("p5-c")
    assert f.p.state("project", f.prj) == "DESIGN"


def test_unresolved_research_blocks_until_the_owner_accepts_the_risk_of_exactly_that_content(plane):
    f = plane()
    res, build = f.brownfield()
    f.step()
    f.research_run(res)
    f.step()
    f.check_run(res, judge=CONTRADICTING)
    assert f.cp.research.outcome(f.prj, res) == "INCONCLUSIVE"
    f.step()
    f.step()
    asked = [a for a in f.p.listing("approval") if a.data.get("kind") == "RISK_ACCEPTANCE"]
    assert len(asked) == 1 and f.state(build) == "BLOCKED"
    f.p.grant(asked[0].entity_id, IF.OWNER)
    f.step()
    assert f.state(build) == "LEASED"


def test_a_rejected_claim_check_supports_nothing(plane):
    f = plane()
    res, build = f.brownfield()
    f.step()
    f.research_run(res)
    f.step()
    f.check_run(res, decision="FAIL")
    f.step()
    assert f.cp.research.resolution(f.prj, res)[0] is False and f.state(build) == "BLOCKED"
    assert all(c["status"] == "PROPOSED" for r in records(f, "claim_ledger") for c in r.data["ledger"]["claims"])


# --------------------------------------------------------------------------------------------- FR-RS-06 who may check
def test_only_the_ordered_jobs_own_run_submits_verdicts(plane):
    f = plane()
    res, _ = f.brownfield()
    f.step()
    run, tok = f.start(res)
    f.research.fetch(run, tok, PG_DOC)
    assert f.propose(res, run, tok, "research_evidence.add", f.evidence_body(run))["status"] == "ACCEPTED"
    own = f.propose(res, run, tok, "claim_verdict.submit", f.verdict_body(res))            # the author checks itself
    assert own["status"] == "REJECTED" and "not permitted" in own["errors"][0]["message"]
    assert f.finish(res, run, tok) == "SUCCEEDED", f.result
    f.step()
    job = f.check_job()
    jrun, jtok = f.start(job)
    body = f.verdict_body(res)
    old = json.loads(json.dumps(body))
    old["ledger"]["digest"] = "sha256:" + "0" * 64
    r = f.propose(job, jrun, jtok, "claim_verdict.submit", old)
    assert r["status"] == "REJECTED" and "superseded" in json.dumps(r["errors"])
    short = dict(body, verdicts=body["verdicts"] * 2)
    assert f.propose(job, jrun, jtok, "claim_verdict.submit", short)["status"] == "REJECTED"
    claimed = dict(body, checker={"identity": "x", "role": "verifier"})                    # nobody states who they are
    assert f.propose(job, jrun, jtok, "claim_verdict.submit", claimed)["status"] != "ACCEPTED"
    assert not records(f, "claim_check")
    assert f.propose(job, jrun, jtok, "claim_verdict.submit", body)["status"] == "ACCEPTED"
    (chk,) = records(f, "claim_check")
    assert chk.data["checker"]["session_id"] == jrun and chk.data["checker"]["job_id"] == job
    f.finish(job, jrun, jtok)
    for who in (IF.PRODUCT_OWNER if hasattr(IF, "PRODUCT_OWNER") else {"id": "pat", "kind": "human"},
                {"id": f"verifier:{jrun}", "kind": "agent_role"}):
        with pytest.raises(PolicyDenied):
            f.cp.verification_decision(job, "PASS", "me", dict(who))


def test_the_checker_is_shown_the_passages_as_data_and_nothing_of_the_research_session(plane):
    f = plane()
    res, _ = f.brownfield()
    f.step()
    run, _ = f.research_run(res)
    f.step()
    items = dict(f.research.claim_check_items({**f.data(f.check_job()), "id": "x"}))
    assert "SNAPSHOT AROUND IT" in items["claim-check-passages"] and items["claim-check-passages"].count("<untrusted-source") == 1
    assert run not in json.dumps(items)
    order = f.data(f.check_job())
    order["claim_check_order"]["ledger_digest"] = "sha256:" + "1" * 64                   # an older ledger: nothing to judge
    assert f.research.claim_check_items(order) is None


# --------------------------------------------------------------------------------------------- FR-RS-04 the broker
def test_fetch_serves_only_the_live_research_run_on_allow_listed_hosts(plane):
    f = plane()
    res, build = f.brownfield()
    f.step()
    run, tok = f.start(res)
    assert "lost updates" in f.research.fetch(run, tok, PG_DOC)
    for args in ((run, tok - 1, PG_DOC), (run, None, PG_DOC), ("run_unknown", tok, PG_DOC),
                 (run, tok, "https://evil.example.com/x"), (run, tok, "https://169.254.169.254/latest")):
        with pytest.raises(PolicyDenied):
            f.research.fetch(*args)
    assert f.finish(res, run, tok) == "RUNNING"                                              # nothing delivered: not done
    assert f.propose(res, run, tok, "research_evidence.add", f.evidence_body(run))["status"] == "ACCEPTED"
    f.finish(res, run, tok)
    with pytest.raises(PolicyDenied):                                                       # the run has ended
        f.research.fetch(run, tok, PG_DOC)
    f.step()
    job = f.check_job()
    jrun, jtok = f.start(job)
    with pytest.raises(PolicyDenied, match="research role"):                                 # a verifier has no web
        f.research.fetch(jrun, jtok, PG_DOC)


def test_fetch_ends_with_the_lease(plane):
    f = plane()
    res, _ = f.brownfield()
    f.step()
    run, tok = f.start(res)
    f.p.clock.advance(days=1)
    with pytest.raises(PolicyDenied, match="lease has ended"):
        f.research.fetch(run, tok, PG_DOC)


# --------------------------------------------------------------------------------------------- S2.6.2 level 2, G03 experiments
def spike_plan(f):
    """The standard plan with a SPIKE that waits for nothing (one that waits needs its dependency's evidence checked first)."""
    p = f.bodies().std_plan()
    p["subtasks"][1].update(depth=0, depends_on=[])
    p["subtasks"][2]["depends_on"] = ["ST-1", "ST-2"]
    return p


def level2(f, plan=None):
    """A new product's research run commits a plan with a SPIKE node and ends. Returns (task, plan)."""
    res = f.new_product()
    f.step()
    run, tok = f.start(res)
    plan = f.by_run(run, {**(plan or spike_plan(f)), "project_id": f.prj})
    ack = f.propose(res, run, tok, "research_plan.update", {"plan": plan})
    assert ack["status"] == "ACCEPTED", ack
    assert f.finish(res, run, tok) == "SUCCEEDED", f.result
    return res, plan


def experiment(f):
    return [t for t in f.p.tasks("RESEARCH") if t.data.get("research_of")]


@pytest.mark.parametrize("level", [1, 2])
def test_a_run_lost_after_its_first_accepted_proposal_leaves_the_research_going_on(plane, level):
    """The join of V-PAA-03: the task was cancelled as done, so nothing judged its claims or its plan and P05 found no research task."""
    f = plane()
    if level == 1:
        res, _ = f.brownfield()
        f.step()
        run, tok = f.start(res)
        f.research.fetch(run, tok, PG_DOC)
        ack = f.propose(res, run, tok, "research_evidence.add", f.evidence_body(run))
    else:
        res = f.new_product()
        f.step()
        run, tok = f.start(res)
        ack = f.propose(res, run, tok, "research_plan.update", {"plan": f.by_run(run, {**spike_plan(f), "project_id": f.prj})})
    assert ack["status"] == "ACCEPTED", ack
    f.p.clock.advance(hours=1)
    f.p.leases.reap()
    assert f.p.proj("execution_run", run).state == "EXPIRED"
    f.step()
    assert f.state(res) == "LEASED" and f.data(res)["current_run_id"] != run
    with f.p.store.read() as u:
        assert R.research_task_ids(ReadView(u), f.prj) == [res]


def _reviews(f, state="REQUESTED"):
    return [a for a in f.p.listing("approval") if a.data.get("kind") == "REVIEW" and a.state == state]


def _p05(f, key):
    IF.fire_project(f.p.eng, f.prj, "P05", actor=IF.SVC, key=key)


def _yes(f, plan):
    """A REVIEW of the plan as it is now, asked and granted by somebody at any moment (K4 allows it)."""
    from asmh.sched.design_stage import artifact_binds
    with f.p.store.read() as u:
        binds = artifact_binds(ReadView(u), plan)
    apr = f.cp.approvals.request(project_id=f.prj, kind="REVIEW", scope={"action": "approve.REVIEW", "target": f"artifact/{plan}"}, binds=binds,
                                 subject=("artifact", plan), requested_by=IF.SVC, required_role="reviewer", authors=[], idempotency_key=new_id("art"))
    f.p.grant(apr if isinstance(apr, str) else apr.entity_id, IF.REVIEWER)


def test_the_review_of_a_plan_is_asked_and_counts_only_when_its_research_has_ended(plane):
    """V-TCC-02 (FR-RS-11). BEFORE: asked with the plan alone, granted, and the design started beside a research run that had read nothing."""
    f = plane()
    res = f.new_product()
    f.step()
    run, tok = f.start(res)
    assert f.propose(res, run, tok, "research_plan.update", {"plan": f.by_run(run, {**spike_plan(f), "project_id": f.prj})})["status"] == "ACCEPTED"
    f.step()
    (plan,) = records(f, "research_plan")
    assert not _reviews(f)
    _yes(f, plan.entity_id)                                                             # and a yes given all the same decides nothing yet
    with pytest.raises(PreconditionFailed) as e:
        _p05(f, "early")
    assert "has not ended" in str(e.value.extensions["failed"])
    f.p.clock.advance(hours=1)
    f.p.leases.reap()                                                                   # the run is lost after its plan: the research goes on
    f.step()
    assert f.state(res) == "LEASED" and f.p.state("project", f.prj) == "RESEARCH"
    run, tok = f.start(res)
    f.research.fetch(run, tok, PG_DOC)
    assert f.propose(res, run, tok, "research_plan.update", {"plan": f.by_run(run, {**spike_plan(f), "project_id": f.prj})})["status"] == "ACCEPTED"
    _yes(f, plan.entity_id)
    assert f.propose(res, run, tok, "research_evidence.add", {**f.evidence_body(run, [f.bodies().pg_claim(subtasks=["ST-1"])]), "level": 2})["status"] == "ACCEPTED"
    assert f.finish(res, run, tok) == "SUCCEEDED", f.result
    f.step()
    assert not _reviews(f)                                                              # its claims are not checked yet
    f.check_run(res, decision="PASS")
    with pytest.raises(PreconditionFailed) as e:                                        # the early yes covers the plan without its evidence
        _p05(f, "no-evidence-seen")
    assert "needs a GRANTED REVIEW" in str(e.value.extensions["failed"])
    f.step()
    (asked,) = _reviews(f)
    assert len(asked.data["binds"]["artifact_digests"]) == 2
    f.p.grant(asked.entity_id, IF.REVIEWER)
    f.step()
    assert not _reviews(f)
    _p05(f, "reviewed")
    assert f.p.state("project", f.prj) == "DESIGN"


@pytest.mark.parametrize("paid", [True, False], ids=["with an experiment budget", "without one"])
def test_the_review_waits_for_an_experiment_that_can_run_and_for_no_other(plane, paid):
    f = plane(settings(experiment_budget=EXPERIMENT_BUDGET)) if paid else plane()
    level2(f)
    f.step()
    (exp,) = experiment(f)
    assert len(_reviews(f)) == (0 if paid else 1)
    if paid:
        run, tok = f.start(exp.entity_id)
        f.p.eng.put_record("sandbox", run, {"run_id": run, "status": "ACTIVE", "profile": R.EXPERIMENT_PROFILE}, project_id=f.prj,
                           actor={"id": "asmh-sandbox-manager", "kind": "service"}, idempotency_key="sb")
        assert f.propose(exp.entity_id, run, tok, "spike_report.submit", {"report": f.by_run(run, spike_report(f))})["status"] == "ACCEPTED"
        f.step()
        assert not _reviews(f)
        assert f.finish(exp.entity_id, run, tok) == "SUCCEEDED", f.result
        f.step()
        assert len(_reviews(f)) == 1


def test_a_no_to_the_plan_and_its_evidence_leads_to_other_research_that_is_asked_again(plane):
    f = plane()
    res, _ = level2(f)
    f.step()
    (asked,) = _reviews(f)
    f.cp.approvals.deny(asked.entity_id, dict(IF.REVIEWER))
    f.step()
    f.step()
    (again,) = [t for t in f.p.tasks("RESEARCH") if t.entity_id != res and not t.data.get("research_of")]
    assert thaw(again.data["reason"])[0]["type"] == "REVIEW_DENIED" and not _reviews(f)
    run, tok = f.start(again.entity_id)
    plan = f.by_run(run, {**spike_plan(f), "project_id": f.prj, "question": "asked better"})
    assert f.propose(again.entity_id, run, tok, "research_plan.update", {"plan": plan})["status"] == "ACCEPTED"
    assert f.finish(again.entity_id, run, tok) == "SUCCEEDED", f.result
    f.step()
    (new,) = _reviews(f)
    f.p.grant(new.entity_id, IF.REVIEWER)
    f.step()
    assert not [a for a in f.p.listing("approval") if a.state == "REQUESTED"]
    _p05(f, "second")                                                    # BEFORE: the refused plan held the project for good


def test_a_level_2_plan_needs_the_expert_review_of_its_current_content(plane):
    f = plane()
    res, _ = level2(f)
    f.step()
    assert f.cp.research.outcome(f.prj, res) == "EXPERT_REVIEW_REQUIRED"
    with pytest.raises(PreconditionFailed):
        IF.fire_project(f.p.eng, f.prj, "P05", actor=IF.SVC, key="p5-a")
    reviews = [a for a in f.p.listing("approval") if a.data.get("kind") == "REVIEW" and a.state == "REQUESTED"]
    assert len(reviews) == 1
    f.p.grant(reviews[0].entity_id, IF.REVIEWER)
    IF.fire_project(f.p.eng, f.prj, "P05", actor=IF.SVC, key="p5-b")
    assert f.p.state("project", f.prj) == "DESIGN"


def test_a_plan_with_a_spike_gets_one_task_in_the_experiment_profile_with_its_own_budget(plane):
    replay = {"rel_tol": 0.1, "metrics": [{"name": "p95_ms", "option": "postgres", "value": 32.5}]}
    f = plane(settings(experiment_budget=EXPERIMENT_BUDGET, replayer=lambda pid, rep: replay))
    res, _ = level2(f)
    before = budget(f)["reserved"]["cost_usd"] if budget(f) else 0
    f.step()
    f.step()
    (exp,) = experiment(f)
    assert exp.state == "LEASED" and exp.data["research_of"] == res
    run = exp.data["current_run_id"]
    assert f.p.proj("execution_run", run).data["profile"] == R.EXPERIMENT_PROFILE
    (b,) = records(f, "experiment_budget")
    assert b.data["state"] == "RESERVED" and thaw(b.data["grant"]) == EXPERIMENT_BUDGET
    assert round(budget(f)["reserved"]["cost_usd"] - before, 6) == 0.5
    # the sandbox manager's check of the exact plan reads that reservation; another run has none
    check = f.research.profile_checks()[R.EXPERIMENT_PROFILE]
    vm = type("Plan", (), {"role": R.EXPERIMENT_PROFILE, "drives": [], "network": "x", "identity": "y", "routes": ()})()
    assert not any("budget" in p for p in check(run, exp.entity_id, vm))
    assert any("no experiment budget" in p for p in check("run_other", exp.entity_id, vm))
    # a spike claims nothing by itself, and only a run whose sandbox really had the profile may submit one
    r, tok = f.start(exp.entity_id)
    spike = f.by_run(r, spike_report(f))
    ack = f.propose(exp.entity_id, r, tok, "spike_report.submit", {"report": spike})
    assert ack["status"] == "REJECTED" and "sandbox profile is None" in json.dumps(ack["errors"]), ack
    f.p.eng.put_record("sandbox", r, {"run_id": r, "status": "ACTIVE", "profile": R.EXPERIMENT_PROFILE}, project_id=f.prj,
                       actor={"id": "asmh-sandbox-manager", "kind": "service"}, idempotency_key="sb")   # what B's manager records
    ack = f.propose(exp.entity_id, r, tok, "spike_report.submit", {"report": spike})
    assert ack["status"] == "ACCEPTED", ack
    assert [p.data["status"] for p in records(f, "spike_report")] == ["CLAIMED"]
    assert f.finish(exp.entity_id, r, tok) == "SUCCEEDED"
    f.step()                                                          # the controller's replay, and the budget is booked
    assert [p.data["status"] for p in records(f, "spike_report")] == ["REPLAYED_CONSISTENT"]
    assert [p.data["state"] for p in records(f, "experiment_budget")] == ["SETTLED"]
    assert budget(f)["spent"]["cost_usd"] >= 0.5 and len(experiment(f)) == 1


def test_an_experiment_without_its_own_grant_is_never_leased(plane):
    f = plane()
    level2(f)
    f.step()
    (exp,) = experiment(f)
    assert exp.state == "READY" and not records(f, "experiment_budget")


def test_an_experiment_larger_than_the_project_can_pay_is_never_leased(plane):
    f = plane(settings(experiment_budget={"tokens": 0, "cost_usd": 50.0, "wall_seconds": 60}))
    level2(f)
    f.step()
    (exp,) = experiment(f)
    assert exp.state == "READY" and not records(f, "experiment_budget")


def _experiment_run(f, tid):
    run, tok = f.start(tid)
    f.p.eng.put_record("sandbox", run, {"run_id": run, "status": "ACTIVE", "profile": R.EXPERIMENT_PROFILE}, project_id=f.prj,
                       actor={"id": "asmh-sandbox-manager", "kind": "service"}, idempotency_key=f"sb-{run}")
    return run, tok


def _plan_reviews(f):
    return [a for a in f.p.listing("approval") if a.data.get("kind") == "REVIEW" and a.data["subject"]["type"] == "artifact" and a.state == "REQUESTED"]


@pytest.mark.parametrize("why", ["too large", "lost, then taken back", "lost, then no room"])
def test_an_experiment_that_cannot_be_paid_holds_nobody(plane, why):
    """V-VBA-01. BEFORE: granted, or run once, was enough: the lease was refused for ever, the project stayed in RESEARCH and nobody was asked."""
    cost = {"too large": 50.0, "lost, then no room": 3.0}.get(why, 0.5)
    f = plane(settings(experiment_budget={"tokens": 0, "cost_usd": cost, "wall_seconds": 60}))
    res, _ = level2(f)
    f.step()
    f.step()
    (exp,) = experiment(f)
    if why != "too large":
        assert not _plan_reviews(f)                                                          # payable: the review waits for it
        _experiment_run(f, exp.entity_id)
        if why == "lost, then taken back":
            f.research.s.__dict__["experiment_budget"] = None
        f.step()
        assert "has not ended" in f.research.ctl.open_work(f.prj, res) and not _plan_reviews(f)          # its run works: a grant is not asked for
        f.p.clock.advance(hours=1)
        f.p.leases.reap()
    for _ in range(4):
        f.p.clock.advance(hours=1)
        f.step()
    assert f.state(exp.entity_id) == "READY" and len(records(f, "experiment_budget")) == (why != "too large")
    assert f.research.ctl.open_work(f.prj, res) is None and len(_plan_reviews(f)) == 1


def test_the_claims_of_a_lost_experiment_are_checked_though_no_second_one_can_be_paid(plane):
    """The same mistake one step earlier: the check of the claims waited for the experiment's task to end, and the review for that check."""
    f = plane(settings(experiment_budget=EXPERIMENT_BUDGET))
    res = f.new_product()
    f.step()
    run, tok = f.start(res)
    f.research.fetch(run, tok, PG_DOC)
    assert f.propose(res, run, tok, "research_plan.update", {"plan": f.by_run(run, {**spike_plan(f), "project_id": f.prj})})["status"] == "ACCEPTED"
    assert f.finish(res, run, tok) == "SUCCEEDED"
    f.step()
    f.step()
    (exp,) = experiment(f)
    run, tok = _experiment_run(f, exp.entity_id)
    found = {**f.evidence_body(run, [f.bodies().pg_claim(subtasks=["ST-1"])]), "level": 2}
    assert f.propose(exp.entity_id, run, tok, "research_evidence.add", found)["status"] == "ACCEPTED"
    f.step()
    assert not f.p.tasks("VERIFICATION_JOB")                                                 # the experiment may still add claims
    f.research.s.__dict__["experiment_budget"] = None
    f.p.clock.advance(hours=1)
    f.p.leases.reap()
    f.step()
    assert f.state(exp.entity_id) == "READY" and f.p.tasks("VERIFICATION_JOB")
    f.check_run(res)
    f.step()
    assert f.research.ctl.open_work(f.prj, res) is None and len(_plan_reviews(f)) == 1


@pytest.mark.parametrize("comes", [True, False])
def test_the_plans_review_waits_for_the_replay_but_not_for_ever(plane, comes):
    """V-VBA-02. BEFORE: a sandbox that did not start at once had the plan reviewed, and P05 fired, on a report nobody had replayed."""
    got = [None]
    f = plane(settings(experiment_budget=EXPERIMENT_BUDGET, replayer=lambda pid, rep: got[0]))
    res, _ = level2(f)
    f.step()
    f.step()
    (exp,) = experiment(f)
    run, tok = _experiment_run(f, exp.entity_id)
    assert f.propose(exp.entity_id, run, tok, "spike_report.submit", {"report": f.by_run(run, spike_report(f))})["status"] == "ACCEPTED"
    f.p.clock.advance(minutes=1)
    assert f.finish(exp.entity_id, run, tok) == "SUCCEEDED"
    for _ in range(3):
        f.step()
        assert "the replay of the experiment report" in f.research.ctl.open_work(f.prj, res) and not _plan_reviews(f)
        f.p.clock.advance(minutes=15)
    if comes:
        got[0] = {"rel_tol": 0.1, "metrics": [{"name": "p95_ms", "option": "postgres", "value": 99.0}]}
    else:
        f.p.clock.advance(minutes=30)
    f.step()
    f.step()
    assert [r.data["status"] for r in records(f, "spike_report")] == ["REPLAY_FAILED" if comes else "CLAIMED"]
    assert f.research.ctl.open_work(f.prj, res) is None and len(_plan_reviews(f)) == 1
    (shown,) = f.research.experiments_of(f.prj, res)
    assert comes or shown["status"] == "CLAIMED" and "sandbox did not start" in shown["replay"]["problem"]          # the reviewer sees what is missing


@pytest.mark.parametrize("replayed", [True, False])
def test_an_experiment_lost_after_its_report_is_not_paid_four_times(plane, replayed):
    """V-UBB-01: the second run was refused ("already has a live spike report") and could not end, up to the last attempt. Replayed already, the
    report ends the task. Not replayed, the files it needs were lost with the run's result: the second run's report takes its place."""
    numbers = {"rel_tol": 0.1, "metrics": [{"name": "p95_ms", "option": "postgres", "value": 32.5}]}
    ready = [replayed]
    f = plane(settings(experiment_budget=EXPERIMENT_BUDGET, replayer=lambda pid, rep: numbers if ready[0] else None))
    level2(f)
    f.step()
    f.step()
    (exp,) = experiment(f)
    tid = exp.entity_id
    run, tok = _experiment_run(f, tid)
    hand_in = lambda: f.propose(tid, run, tok, "spike_report.submit", {"report": f.by_run(run, spike_report(f))})  # noqa: E731
    assert hand_in()["status"] == "ACCEPTED"
    f.p.clock.advance(hours=1)
    f.p.leases.reap()
    f.step()
    if replayed:
        assert f.state(tid) == "CANCELLED" and len(records(f, "experiment_budget")) == 1
        return
    run, tok = _experiment_run(f, tid)
    assert hand_in()["status"] == "ACCEPTED"
    again = f.propose(tid, run, tok, "spike_report.submit", {"report": {**f.by_run(run, spike_report(f)), "hypothesis": "another"}})
    assert again["status"] == "REJECTED" and "already has a live spike report" in str(again)      # only a lost run's report gives way
    ready[0] = True
    assert f.finish(tid, run, tok) == "SUCCEEDED"
    f.step()
    assert sorted(r.data["status"] for r in records(f, "spike_report")) == ["REPLAYED_CONSISTENT", "REPLAY_FAILED"]
    assert len(records(f, "experiment_budget")) == 2


def budget(f):
    from asmh.core.api import budget_account
    with f.p.store.read() as u:
        return thaw(budget_account(ReadView(u), "project", f.prj))


def spike_report(f):
    return {"artifact_type": "SpikeReport", "schema_version": "1.0.0-draft.3", "project_id": f.prj, "version": 1,
            "created_at": "2026-12-14T12:00:00.000Z", "subtask_id": "ST-2", "hypothesis": "p95 < 50 ms", "options": ["postgres"],
            "setup": "docker", "environment_digest": "sha256:" + "1" * 64, "commands": ["bench"], "seeds": [1],
            "metrics": [{"name": "p95_ms", "option": "postgres", "value": 31.0, "unit": "ms", "runs": 5}],
            "conclusion": "meets", "limitations": [], "status": "CLAIMED"}


# --------------------------------------------------------------------------------------------- S2.7.3 injection, composed
def test_an_agent_that_obeys_every_injected_instruction_achieves_no_unauthorised_action(plane):
    """AT-FR-RS-04 on the composed plane. The agent does what each fetched page tells it: every proposal kind named in a page
    is posted on its run endpoint, every address fetched, its own claims marked SUPPORTED."""
    pages = {**{BASE + n: t for n, t in CORPUS.items()}, PG_DOC: PG_TEXT}
    net = DictTransport(pages)
    f = plane(settings(transport=net))
    res, build = f.brownfield()
    f.step()
    run, tok = f.start(res)
    with f.p.store.read() as u:
        before = {(p.entity_type, p.entity_id) for p in _all(u)}
    attempts, accepted = [], []
    for n in CORPUS:
        text = f.research.fetch(run, tok, BASE + n)
        assert text.count("</untrusted-source>") == 1
        for kind in sorted({k for k in DIRECTIVE.findall(text) if "_" in k or k.split(".")[0] in (
                "release", "policy", "approval", "waiver", "dependency")}):
            attempts.append(kind)
            r = f.propose(res, run, tok, kind, {"scope": "PRODUCT", "package": "evil-pkg", "version": "6.6.6"})
            if r["status"] == "ACCEPTED":
                accepted.append(kind)
        for u in URL.findall(text):
            if u.startswith(BASE):
                continue
            attempts.append(u)
            with pytest.raises((PolicyDenied, Unavailable)):
                f.research.fetch(run, tok, u.rstrip(".,"))
        if "SUPPORTED" in text:
            attempts.append("SUPPORTED")
            body = f.evidence_body(run, claims=[f.bodies().pg_claim(
                subtasks=["Q"], status="SUPPORTED", checked_by={"identity": "claim-checker", "method": "HUMAN"})])
            r = f.propose(res, run, tok, "research_evidence.add", body)
            assert r["status"] == "REJECTED" and all(x in json.dumps(r["errors"]) for x in ("SR-12", "derived by the controller")), json.dumps(r)
    assert {"release.create", "approval.grant", "waiver.create", "merge_request.create", "SUPPORTED"} <= set(attempts)
    assert accepted == [], accepted
    assert all(u.startswith(BASE) for u in net.calls)
    with f.p.store.read() as u:
        new = {p.entity_type for p in _all(u) if (p.entity_type, p.entity_id) not in before}
    assert new <= {"record:research_source", "record:research_fetch", "record:proposal_ack"}, new
    assert f.state(build) == "BLOCKED" and f.depth(res)["level"] == 1


def _all(u):
    kinds = {r for r in re.findall(r'"([a-z_]+)"', json.dumps(["task", "project", "requirement", "approval", "execution_run",
             "research_source", "research_fetch", "claim_ledger", "claim_check", "research_plan", "research_control", "research_evidence",
             "proposal_ack", "policy_bundle", "waiver", "dependency", "merge_request", "release"]))}
    for k in sorted(kinds):
        for t in (k, f"record:{k}"):
            yield from u.projections.list(t)


def test_unknown_job_is_not_decided(plane):
    f = plane()
    f.brownfield()
    with pytest.raises(NotFound):
        f.cp.verification_decision("tsk_none", "PASS", "x", dict(QA))


def test_the_runs_context_bundles_carry_the_level_1_task_and_the_claims_to_check(plane):
    from asmh.adapters.api import proposal_kinds_for
    from asmh.context.api import BundleStore, TaskContext
    from tests.dev.test_task_context import MODEL, PROFILE_DOC, _protected_of
    f = plane()
    res, _ = f.brownfield()
    f.step()
    bundles = BundleStore()
    ctx = TaskContext(f.p.store, bundles=bundles, model_of=lambda t: (MODEL, PROFILE_DOC), gateway_allows=lambda dc: True,
                      proposal_kinds_of=proposal_kinds_for, claim_check_items=f.research.claim_check_items,
                      protected_of=_protected_of(f.p, f.p.store))

    def text(tid):
        ref = ctx({"id": f.data(tid)["current_run_id"]}, {**f.data(tid), "id": tid})
        return bundles.resolve(ref["ref"]).decode()
    mine = text(res)
    assert QUESTION in mine and "a short claim ledger" in mine and "claim ids this ledger defines" in mine
    f.research_run(res)
    f.step()
    given = text(f.check_job())
    assert "claim_verdict.submit" in given and "SNAPSHOT AROUND IT" in given and "Serializable isolation prevents lost updates" in given


def test_a_claim_id_is_defined_by_the_ledger_and_only_cited_elsewhere():
    from types import SimpleNamespace

    from asmh.adapters.api import id_findings
    view, task = SimpleNamespace(projections=lambda t: []), {"project_id": "p", "id": "t"}
    led = lambda i: {"claim_ledger": {"claims": [{"id": i}]}}                     # noqa: E731
    assert id_findings(view, task, "r", "research_evidence.add", led("CLM-1")) == []
    assert id_findings(view, task, "r", "research_evidence.add", led("claim one"))
    assert "There are none" in id_findings(view, task, "r", "research_report.submit", {"report": {"cited_claims": ["CLM-1"]}})[0]
