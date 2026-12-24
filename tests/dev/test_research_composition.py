"""Phase 2 w3 batch 2: research proposal committers and the P05 / dependency guards as A composes them.
Committers are called with A's ProposalContext shape after admission; the guards read a real ReadView of the store,
with approvals decided by A's own design_stage.granted_on over real approval entities (B's binds form)."""
from __future__ import annotations

import copy
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

import pytest

from asmh.core.api import Conflict, PolicyDenied
from asmh.core.statemachines import k2
from asmh.core.transitions import Command, GuardContext, ReadView
from asmh.policy.api import binds_digest
from asmh.research import api as R
from asmh.sched import design_stage as DS
from asmh.sched.proposals import ProposalContext
from tests.dev.k5_fixtures import k5_approval, k5_project, k5_task
from tests.dev.research_world import NOW, World

SVC = {"id": "asmh-control-plane", "kind": "service"}


class Plane(World):
    """The research world plus project, RESEARCH task and approval entities on the same engine."""

    def __post_init__(self):
        super().__post_init__()
        self.engine.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="p",
                           data=k5_project(project_id=self.prj, owner="olivia", risk_class="LOW"))
        self.engine.create("task", self.task, project_id=self.prj, actor=SVC, idempotency_key="t",
                           data=k5_task(project_id=self.prj, kind="RESEARCH", role="research"))
        self.actor = {"id": f"research:{self.run}", "kind": "agent_role"}
        self.profile = None
        self.cs = R.proposal_committers(self.ctl, run_profile=lambda run: self.profile)

    def propose(self, kind, body, key=None, task=None):
        ctx = ProposalContext({"kind": kind, "body": body, "idempotency_key": key or self.key()},
                              SimpleNamespace(run_id=self.run, task_id=self.task, project_id=self.prj),
                              task or {"id": self.task, "kind": "RESEARCH", "role": "research", "state": "RUNNING"})
        return self.cs[kind](ctx)

    def mine(self, art):
        a = copy.deepcopy(art)
        a["produced_by"] = {"principal": dict(self.actor), "run_id": self.run, "task_id": self.task}
        return a

    def grant(self, kind, artifact_id, digest):
        from asmh.core.api import new_id
        aid = new_id("apr")
        binds = {"artifact_digests": [digest]}
        self.engine.create("approval", aid, project_id=self.prj, actor=SVC, idempotency_key=aid,
                           data=k5_approval(project_id=self.prj, kind=kind, subject={"type": "artifact", "id": artifact_id},
                                            binds=binds, binds_digest=binds_digest(binds),
                                            expires_at=(NOW + timedelta(days=1)).isoformat().replace("+00:00", "Z")))
        with self.store.transaction() as u:
            p = u.projections.get("approval", aid)
            u.projections.put(replace(p, state="GRANTED"))

    def guard_ctx(self, u):
        view = ReadView(u)
        ent = view.projection("project", self.prj)
        return GuardContext(view, Command("project", self.prj, "P05", ent.version, SVC, "k", self.prj), "project", ent,
                            k2().transition("P05"), None)


class ViewApprovals:
    """The approval port over a guard's view, as A composes it from design_stage.granted_on."""

    def __init__(self, view):
        self.view = view

    def granted(self, project_id, kinds, subject_id, digest):
        return next((a for k in kinds if (a := DS.granted_on(self.view, project_id, k, subject_id, digest, NOW))), None)


def test_committers_drive_the_controller_and_replay_retries():
    w = Plane()
    plan = w.mine(w.std_plan())
    ref = w.propose("research_plan.update", {"plan": plan}, key="k-plan")
    assert ref["entity"] == "record:research_plan" and ref["version"] == 1
    assert w.propose("research_plan.update", {"plan": plan}, key="k-plan") == ref          # a retry replays
    with pytest.raises(Conflict):
        w.propose("research_plan.update", {"plan": dict(plan, question="other")}, key="k-plan")
    w.fetch()
    led = w.mine(w.ledger([w.pg_claim()], [w.pg_source()]))
    assert w.propose("research_evidence.add", {"claim_ledger": led, "level": 2, "question": "q", "sources": [{}],
                                               "stopping_reason": "s"})["entity"] == "record:claim_ledger"
    with pytest.raises(PolicyDenied, match="independent claim checker"):
        w.propose("research_evidence.add", {"claim_ledger": w.mine(w.ledger([w.pg_claim(status="SUPPORTED")], [w.pg_source()]))})


def test_committers_refuse_foreign_author_and_non_research_task():
    w = Plane()
    with pytest.raises(PolicyDenied, match="produced_by"):
        w.propose("research_plan.update", {"plan": w.std_plan()})                        # names another principal
    other = w.mine(w.std_plan())
    other["produced_by"]["run_id"] = "run_other"
    with pytest.raises(PolicyDenied, match="produced_by"):
        w.propose("research_plan.update", {"plan": other})
    with pytest.raises(PolicyDenied, match="RESEARCH task"):
        w.propose("research_plan.update", {"plan": w.mine(w.std_plan())}, task={"id": w.task, "kind": "DESIGN", "role": "planner"})


def test_spike_needs_the_runs_experiment_profile():
    w = Plane()
    p = w.mine(w.plan([{"id": "ST-1", "question": "a", "depth": 0, "type": "SPIKE", "addresses": ["U1"]},
                       {"id": "ST-2", "question": "s", "depth": 1, "type": "SYNTHESIS", "depends_on": ["ST-1"], "addresses": ["U1"]}]))
    w.propose("research_plan.update", {"plan": p})
    rep = w.mine({"artifact_type": "SpikeReport", "schema_version": "1.0.0-draft.3", "project_id": w.prj, "version": 1,
                  "created_at": "2026-12-14T12:00:00.000Z", "subtask_id": "ST-1", "hypothesis": "h", "options": ["a"],
                  "setup": "s", "environment_digest": "sha256:" + "1" * 64, "commands": ["c"],
                  "metrics": [{"name": "m", "option": "a", "value": 1.0, "unit": "ms", "runs": 1}], "conclusion": "c",
                  "limitations": [], "status": "CLAIMED"})
    with pytest.raises(PolicyDenied, match="no run-profile port|not research_experiment"):
        w.propose("spike_report.submit", {"report": rep})
    w.profile = "research"
    with pytest.raises(PolicyDenied):
        w.propose("spike_report.submit", {"report": rep})
    w.profile = "research_experiment"
    assert w.propose("spike_report.submit", {"report": rep})["entity"] == "record:spike_report"


def test_p05_guard_on_the_view_with_real_approvals():
    w = Plane()
    guard = R.research_resolved(w.ctl, ViewApprovals)
    with w.store.read() as u:
        ok, why = guard(w.guard_ctx(u))
    assert not ok and "no research plan" in why
    w.happy_path()
    with w.store.read() as u:
        assert guard(w.guard_ctx(u)) == (True, "")
        assert R.research_task_ids(ReadView(u), w.prj) == [w.task]


def test_p05_failed_research_needs_risk_acceptance_on_the_current_digest():
    w = Plane()
    p = w.std_plan()
    w.commit(p)
    p = w.set(p, ["ST-1"], **{"ST-1": "FAILED"})
    w.commit(p)
    pruned = w.set(p, None, **{"ST-2": "PRUNED", "ST-3": "PRUNED"})
    rec = w.commit(pruned)
    guard = R.research_resolved(w.ctl, ViewApprovals)
    dep = R.research_dependency(w.ctl, ViewApprovals)
    with w.store.read() as u:
        ok, why = guard(w.guard_ctx(u))
        assert not ok and "RISK_ACCEPTANCE" in why
        assert not dep(ReadView(u), w.prj, w.task)[0]
    w.grant("RISK_ACCEPTANCE", rec.entity_id, DS.content_digest(rec.data))
    with w.store.read() as u:
        assert guard(w.guard_ctx(u)) == (True, "")
        assert dep(ReadView(u), w.prj, w.task) == (True, "")
    w.commit(dict(pruned, question="changed after approval"))
    with w.store.read() as u:
        assert not guard(w.guard_ctx(u))[0]


def test_plan_digest_matches_design_stage():
    w = Plane()
    rec = w.commit(w.std_plan())
    assert R.plan_record_digest(rec.data) == DS.content_digest(rec.data)


def test_view_bound_controller_is_read_only():
    w = Plane()
    with w.store.read() as u:
        ro = w.ctl.on_view(ReadView(u))
        with pytest.raises(PolicyDenied, match="read-only"):
            ro.commit_plan_update(project_id=w.prj, task_id=w.task, run_id=w.run, plan=w.std_plan(),
                                  actor=w.actor, idempotency_key="x")
