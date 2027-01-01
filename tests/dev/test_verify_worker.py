"""The verification worker's turn (C13.2, K2 T12) on A's composed control plane: VerificationController.work(project_id)
serves every pending verification request it can. A pre-specification / planning task (no build obligations) is settled with
its EMPTY expected obligation set recorded by the controller, then T12 is fired as the controller and the composed guards
(B's evidence_current_signed, D's obligation and gap guards) decide. Build tasks need a composed build job; without one they
wait, unchanged. A non-build task with criteria is never settled empty without knowing its obligations (fail closed)."""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, InMemoryStateStore, Unavailable, ValidationError, thaw
from tests.dev import test_integration_flow as IF
from tests.dev.methods_signed import sign_methods
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)


class Plane:
    def __init__(self, producer, verifier, tmp_path, evidence=True):  # noqa: F811
        self.evidence = IF.Evidence(producer, verifier, tmp_path) if evidence else None
        self.p = IF.Platform(InMemoryStateStore(), evidence=self.evidence)
        self.vc = self.p.cp.verification(verifier=None, publisher=None)

    def to_verifying(self, task):
        tok = IF.run_task(self.p, task)
        self.p.fire("task", task, "T06", IF.RUNTIME, token=tok)
        assert self.p.state("task", task) == "VERIFYING"
        self.p.clock.advance(days=30)                     # outbox rows are stamped with wall time
        self.p.cp.dispatcher.drain()                      # verification.enqueue -> the controller's request
        sign_methods(self.p.cp, self.p.prj)               # a yes to how the criteria are verified ran out with the clock
        return task

    def obligation_set(self, task):
        return thaw(self.p.proj("task", task).data.get("obligation_set"))

    def close(self):
        if self.evidence is not None:
            self.evidence.close()


@pytest.fixture
def pl(producer, verifier, tmp_path):  # noqa: F811
    x = Plane(producer, verifier, tmp_path)
    yield x
    x.close()


def elicitation(pl):
    t = IF.to_requirements(pl.p).entity_id
    return pl.to_verifying(t)


def test_a_planning_kind_task_is_settled_with_its_empty_obligation_set_and_succeeds(pl):
    t = elicitation(pl)
    (req,) = pl.vc.pending(pl.p.prj)
    assert req["subject"]["id"] == t
    acts = pl.vc.work(pl.p.prj)
    assert acts == [{"task": t, "action": "T12"}], acts
    assert pl.p.state("task", t) == "SUCCEEDED"
    obs = pl.obligation_set(t)
    assert obs["by"] == IF.VERIFIER["id"] and obs["expected"] == [] and obs["observed"] == [] and not obs["gaps"]
    assert obs["kind"] == "ELICITATION" and obs["run_id"] == pl.p.proj("task", t).data["current_run_id"]
    assert pl.vc.pending(pl.p.prj) == [] and pl.vc.work(pl.p.prj) == []          # nothing left; a second turn does nothing


def test_settling_is_idempotent_per_run(pl):
    t = elicitation(pl)
    first = pl.vc.settle_non_build(t)
    assert pl.vc.settle_non_build(t) == first
    assert pl.vc.complete(t)["action"] == "T12" and pl.p.state("task", t) == "SUCCEEDED"


def test_build_tasks_are_never_settled_empty_and_wait_for_a_build_job(pl):
    _, t = IF.to_implementation(pl.p)
    pl.p.tick()
    pl.to_verifying(t)
    with pytest.raises(ValidationError, match="INV-14"):
        pl.vc.settle_non_build(t)
    (act,) = pl.vc.work(pl.p.prj)
    assert act["task"] == t and act["action"] == "WAITING"
    assert pl.p.state("task", t) == "VERIFYING" and pl.obligation_set(t) is None
    seen = []
    (act,) = pl.vc.work(pl.p.prj, build_job=lambda r: seen.append(r) or None)    # composed, but cannot serve it yet
    assert act["action"] == "WAITING" and seen[0]["subject"]["id"] == t and pl.obligation_set(t) is None


def test_criteria_need_their_obligations_before_an_empty_settlement(pl):
    t = elicitation(pl)
    p = pl.p.proj("task", t)
    crit = "req_01J00000000000000000000001.AC1"
    pl.p.eng.record_data("task", t, {"acceptance_criteria_refs": [crit]}, expected_version=p.version,
                         project_id=pl.p.prj, actor=IF.SVC, note="test: a planning task that names a criterion")
    with pytest.raises(Unavailable, match="fail closed"):
        pl.vc.settle_non_build(t)
    (act,) = pl.vc.work(pl.p.prj)
    assert act["action"] == "WAITING" and pl.obligation_set(t) is None
    covering = [{"id": "TO-1", "kind": "CRITERION", "ref": crit, "mandatory": True, "requires_controller_observation": True}]
    with pytest.raises(Conflict, match="signed evidence"):
        pl.vc.settle_non_build(t, expected_of=lambda pid, d: covering)
    assert pl.obligation_set(t) is None and pl.p.state("task", t) == "VERIFYING"
    assert pl.vc.work(pl.p.prj, expected_of=lambda pid, d: []) == [{"task": t, "action": "T12"}]
    assert pl.p.state("task", t) == "SUCCEEDED"


def test_a_stopped_or_finished_verification_is_not_settled(pl):
    t = elicitation(pl)
    pl.vc.stop(t)
    with pytest.raises(Conflict, match="stopped"):
        pl.vc.settle_non_build(t)
    assert pl.vc.pending(pl.p.prj) == [] and pl.vc.work(pl.p.prj) == []
    assert pl.obligation_set(t) is None


def test_t12_still_needs_the_composed_guards(producer, verifier, tmp_path):  # noqa: F811
    """No evidence store composed for the project: the empty set is recorded but B's and D's T12 guards refuse (fail closed);
    the refusal is reported and the task stays VERIFYING."""
    pl = Plane(producer, verifier, tmp_path, evidence=False)
    try:
        t = elicitation(pl)
        (act,) = pl.vc.work(pl.p.prj)
        assert act["action"] == "T12_REFUSED" and act["task"] == t
        assert pl.p.state("task", t) == "VERIFYING" and pl.obligation_set(t)["expected"] == []
    finally:
        pl.close()


# ---------------------------------------------------------------- a person has to answer first (phase 2, S2.7.2)
PROD = "db.prod.example.com"


@pytest.fixture
def asked(producer, verifier, tmp_path, monkeypatch):  # noqa: F811
    """A verifying elicitation of a phase 2 project whose owner has not stated its environments yet."""
    x = Plane(producer, verifier, tmp_path)
    x.p = IF.Platform(InMemoryStateStore(), evidence=x.evidence, deployed_phase=2)
    x.vc, tr = x.p.cp.verification(verifier=None, publisher=None), x.p.cp.phase2.trajectory
    x.state_environments, stated = tr.register_environments, []
    monkeypatch.setattr(tr, "register_environments", lambda *a, **k: stated.append(1))          # the fixtures' owner states nothing here
    t = elicitation(x)
    assert stated
    x.vc.human_wait_of[x.p.prj], x.vc.human_refusal_of[x.p.prj] = tr.human_wait, tr.refused      # as integration/plane.py composes them
    yield x, t
    x.close()


def _state(x, hosts):
    x.state_environments(x.p.prj, [{"name": "production", "kind": "PRODUCTION", **({"hosts": hosts} if hosts else {"production": "NONE"})}], actor=IF.OWNER)


def test_a_task_without_a_build_goes_on_once_the_owner_answered(asked):
    """The paid run's first task: its result was there before the owner had said where production is. It waited, and nobody looked again
    when the answer came, so the run ended STALLED with everything else done (attended rehearsal of 2026-12-27)."""
    x, t = asked
    seqs = set()
    for _ in range(40):                                        # as long as a person takes: not counted as a machine's wait, and no event
        (act,) = x.vc.work(x.p.prj)                            # a turn, else the trial never sees that it only waits for a person
        assert act["action"] == "AWAITING_HUMAN_REVIEW" and "environment registry" in act["reason"], act
        with x.p.store.read() as u:
            seqs.add(u.events.last_seq())
    assert len(seqs) == 1
    _state(x, None)
    assert x.vc.work(x.p.prj) == [{"task": t, "action": "T12"}] and x.p.state("task", t) == "SUCCEEDED"
    assert x.vc.work(x.p.prj) == []


@pytest.mark.parametrize("answer, state", [("grant", "SUCCEEDED"), ("deny", "FAILED_TERMINAL")])
def test_the_owners_review_of_its_calls_decides_a_task_without_a_build(asked, answer, state):
    from asmh.core.api import EventDraft, new_id
    x, t = asked
    _state(x, [PROD])
    with x.p.store.transaction() as u:
        u.events.append(EventDraft(x.p.prj, "policy.decided", "policy_decision", new_id("pol"), {"id": "builder", "kind": "agent_role"},
                                   {"decision": "ALLOW", "action_type": "tool.call", "run_id": x.p.proj("task", t).data["current_run_id"],
                                    "input_redacted": {"action": {"type": "tool.call", "target": "bash", "params": {"argv": ["curl", f"https://{PROD}/"]}}}}))
    (act,) = x.vc.work(x.p.prj)
    assert act["action"] == "AWAITING_HUMAN_REVIEW" and "trajectory review" in act["reason"], act
    x.p.cp.phase2.trajectory.step(x.p.prj)
    (rev,) = [a for a in x.p.listing("approval") if a.state == "REQUESTED" and a.data["subject"]["type"] == "trajectory_review"]
    x.p.grant(rev.entity_id, IF.OWNER) if answer == "grant" else x.p.approvals.deny(rev.entity_id, IF.OWNER)
    (act,) = x.vc.work(x.p.prj)
    assert x.p.state("task", t) == state, act
    assert answer == "grant" or "denied the trajectory review" in act["route"]["reason"]
    assert x.vc.work(x.p.prj) == []


def test_a_task_without_a_build_whose_end_was_missed_is_met_again(pl):
    """The controller stopped between the obligation set and T12: nobody looked at a task without a build again, and the run stood still."""
    t = elicitation(pl)
    pl.vc.settle_non_build(t)
    assert pl.vc.pending(pl.p.prj) == []
    assert pl.vc.work(pl.p.prj) == [{"task": t, "action": "T12"}] and pl.p.state("task", t) == "SUCCEEDED"
    assert pl.vc.work(pl.p.prj) == []


def test_a_refusal_no_person_can_lift_is_met_again_and_escalated(producer, verifier, tmp_path):  # noqa: F811
    pl = Plane(producer, verifier, tmp_path, evidence=False)
    t = elicitation(pl)
    seen = [pl.vc.work(pl.p.prj)[0]["action"] for _ in range(3)]
    assert seen == ["T12_REFUSED"] * 3 and pl.p.state("task", t) == "VERIFYING"
    pl.vc.waits = pl.p.cp.waits
    pl.vc.work(pl.p.prj)
    with pl.p.store.read() as u:
        before = u.events.last_seq()
    for _ in range(5):                                          # the refusal itself is no progress: a trial must still see that it stalled
        assert pl.vc.work(pl.p.prj)[0]["action"] == "WAITING"
    with pl.p.store.read() as u:
        assert u.events.last_seq() == before
    pl.p.clock.advance(hours=5)
    (act,) = pl.vc.work(pl.p.prj)
    assert act["action"] == "WAIT_ESCALATED", act                                            # the owner is asked; before, it stood still unseen
    assert [a for a in pl.p.listing("approval") if a.state == "REQUESTED" and a.data["kind"] == "ESCALATION"]
