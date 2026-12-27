"""CR-0082 (SW3-12, FR-CP-08; K2 T11 trigger budget.raised): the owner's signed operation raises the budget of the one task its own
budget stopped, within what the project's budget has left. Probes: ABSENT (no raise), OLDER COPY (a raise signed for an earlier
stop), ALTERED (signed by someone who is no owner), over the project's budget, below the refused call, a registered trial."""
from __future__ import annotations

import json
import re
from datetime import timedelta

import pytest

from asmh.core.api import BudgetExhausted, InMemoryStateStore, PolicyDenied, ReadView, ValidationError, budget_account, new_id, thaw
from asmh.policy.api import Directory
from asmh.sched.api import OwnerOperations
from tests.dev import test_integration_flow as IF
from tests.dev.owner_signing import owner_register, signed_operation

DIGEST = "sha256:" + "c" * 64
OWNER = {"id": "olivia-owner", "kind": "human"}


class World:
    def __init__(self, tmp):
        ws = IF._workspace(tmp)
        who = Directory({**IF.DIRECTORY.principals, OWNER["id"]: {"kind": "human", "roles": ["owner"]}})
        self.p = p = IF.Platform(InMemoryStateStore(), workspace_of=lambda run: ws, directory=who)
        _, self.task = IF.to_implementation(p)
        p.tick()
        IF.run_task(p, self.task)
        self.run = p.proj("task", self.task).data["current_run_id"]
        self.cp, self.ops = p.cp, tmp / "ops"
        self.cp.owner_operations = OwnerOperations(self.cp, self.ops, trust_of=owner_register)
        self.cp.run_checkpoint = lambda run: self.cp.checkpoints.write(run_id=run, context_bundle_digest=DIGEST, workspace=ws)
        self.budget = thaw(self.data()["budget"])
        rid = self.cp.budget.reserve_or_suspend(self.run, {"tokens": 100, "cost_usd": 0.01}, purpose="model", idempotency_key="c1")
        self.cp.budget.ledger.settle(rid, {"tokens": 90, "cost_usd": 0.009})

    def data(self):
        return thaw(self.p.proj("task", self.task).data)

    def stop(self, tokens=None, run=None, key="c2"):
        with pytest.raises(BudgetExhausted):
            self.cp.budget.reserve_or_suspend(run or self.run, {"tokens": tokens or self.data()["budget"]["tokens"]}, purpose="model",
                                              idempotency_key=key)
        assert self.p.state("task", self.task) == "SUSPENDED"

    def account(self, kind, owner):
        with self.cp.store.read() as u:
            return budget_account(ReadView(u), kind, owner)

    def target(self, **more):
        (n,) = self.cp.budget_raises.needs(self.p.prj)
        return {"task": self.task, "digest": n["digest"], "reason": "one more try", **more}

    def sign(self, target):
        now = self.cp.clock.dt()
        d = self.ops / self.p.prj
        d.mkdir(parents=True, exist_ok=True)
        (d / "raise.json").write_text(json.dumps(signed_operation({
            "capability": "TASK_BUDGET", "operation": "raise", "projects": [self.p.prj], "target": target, "decision_ref": "CR-0082",
            "nonce": new_id("evt"), "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat()})))
        return self.cp.owner_operations.step(self.p.prj)[0]


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def test_the_signed_raise_lets_the_task_go_on_and_keeps_what_was_spent(w):
    w.stop()
    w.p.tick()
    assert w.p.state("task", w.task) == "SUSPENDED"                              # nobody raised anything: it stays
    before = w.account("project", w.p.prj), w.account("run", w.run)
    (need,) = w.cp.budget_raises.needs(w.p.prj)
    assert need["at_least"]["tokens"] > w.budget["tokens"]
    assert "applied" in w.sign(w.target(tokens=str(need["at_least"]["tokens"])))
    d = w.data()
    assert d["budget"] == {**w.budget, "tokens": need["at_least"]["tokens"]}
    (entry,) = d["budget_raises"]
    assert entry["from"] == w.budget and entry["by"]["id"] == "olivia-owner" and entry["reason"] == "one more try"
    assert (w.account("project", w.p.prj), w.account("run", w.run)) == before
    esc = [a.state for a in w.p.listing("approval") if a.data.get("kind") == "ESCALATION"]
    assert esc == ["GRANTED"]
    w.cp.triggers.advance(w.p.prj)
    assert w.p.state("task", w.task) == "READY" and w.cp.budget_raises.needs(w.p.prj) == []
    w.p.tick()
    assert w.p.state("task", w.task) == "LEASED"


def test_the_run_s_questions_name_the_stop_and_the_conductor_waits_for_the_owner(w):
    from asmh.evals.conductor import Conductor, TrialRecord
    w.stop()
    w.cp.owner_operations.step(w.p.prj)
    (row,) = json.loads((w.ops / w.p.prj / "questions.json").read_text())["budgets"]
    assert row["task"] == w.task
    c = Conductor.__new__(Conductor)
    c.cp, c.project_id = w.cp, w.p.prj
    assert c.no_progress_reason(TrialRecord(w.p.prj)) == "AWAITING_HUMAN"
    w.cp.owner_operations = None                                                 # no channel for a signed decision: nobody can raise it
    assert c.no_progress_reason(TrialRecord(w.p.prj)) == "BUDGET_EXHAUSTED"


@pytest.mark.parametrize("more,why", [
    ({"tokens": "10000000000"}, "more than the project's budget has left"), ({"tokens": "1"}, "only raises"),
    ({"tokens": "nan"}, "not a budget amount"), ({"cost_usd": "+"}, "still refuses|only raises|left"), ({}, "names the task"),
    ({"sandbox_cpu_seconds": "5"}, "names the task")])
def test_a_raise_beyond_the_project_or_of_no_use_is_refused(w, more, why):
    w.stop()
    if more.get("cost_usd") == "+":
        more = {"cost_usd": str(w.budget["cost_usd"] * 1.01)}                    # money does not help a call refused for its tokens
    line = w.sign(w.target(**more))
    assert "refused" in line and re.search(why, line), line
    assert w.data()["budget"] == w.budget and w.p.state("task", w.task) == "SUSPENDED"
    assert [a.state for a in w.p.listing("approval") if a.data.get("kind") == "ESCALATION"] == ["REQUESTED"]


def test_a_raise_is_for_one_stop_and_applied_once(w):
    w.stop()
    (need,) = w.cp.budget_raises.needs(w.p.prj)
    target = w.target(tokens=str(need["at_least"]["tokens"]))
    first = w.cp.budget_raises.apply(w.p.prj, target, OWNER)
    assert w.cp.budget_raises.apply(w.p.prj, target, OWNER) == first             # repeated after a crash
    assert len(w.data()["budget_raises"]) == 1
    with pytest.raises(ValidationError, match="another digest"):
        w.cp.budget_raises.apply(w.p.prj, {**target, "tokens": str(need["at_least"]["tokens"] + 1)}, OWNER)


def test_only_the_owner_and_never_a_registered_trial(w, monkeypatch):
    from asmh.sched import budget_raise
    w.stop()
    (need,) = w.cp.budget_raises.needs(w.p.prj)
    target = w.target(tokens=str(need["at_least"]["tokens"]))
    for who in ({"id": "olivia-owner", "kind": "service"}, {"id": "quinn-qa", "kind": "human"}, {}):
        with pytest.raises(PolicyDenied, match="only a human owner"):
            w.cp.budget_raises.apply(w.p.prj, target, who)
    monkeypatch.setattr(budget_raise, "evaluation_of", lambda d: {"registration": {"trial": "t"}})
    assert w.cp.budget_raises.needs(w.p.prj) == []
    with pytest.raises(PolicyDenied, match="preregistered"):
        w.cp.budget_raises.apply(w.p.prj, target, OWNER)


def test_a_budget_stop_is_one_need_of_the_owner(w):
    """V-SEE-03: the stopped task's escalation was named beside the raise, and approving it alone resumes nothing."""
    from asmh.evals.conductor import Conductor
    w.stop()
    w.p.cp.triggers.advance(w.p.prj)
    assert [a for a in w.p.listing("approval") if a.state == "REQUESTED" and a.data["kind"] == "ESCALATION"]
    c = Conductor.__new__(Conductor)
    c.cp, c.project_id, c.human_dependencies = w.cp, w.p.prj, {}
    needs = c.pending_human()
    assert [n for n in needs if n.get("dependency") == "task budget to raise"] and not [n for n in needs if n.get("kind") == "ESCALATION"], needs
