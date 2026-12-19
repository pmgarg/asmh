"""CR-0012 owner condition C1 (engine side): evaluation data of a project can only be set by the trial runner when it
creates the project, has a fixed shape, and no later write can add, change or remove it (record_data, an effect's
patch, a transition). A project without it is a normal project (C5: R3 stays a human run)."""
from __future__ import annotations

import pytest

from asmh.core.api import (TRIAL_RUNNER, Command, InMemoryStateStore, PolicyDenied, SqliteStateStore,
                           TransitionEngine, evaluation_of, evaluation_refusal, k2, new_id)
from tests.dev.k5_fixtures import k5_project

K2 = k2()
ALL_PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
EVAL = {"protocol_digest": "sha256:" + "a" * 64, "trial_id": "trial-1", "arm": "F"}
OWNER = {"id": "olivia", "kind": "human"}
SVC = {"id": "scheduler", "kind": "service"}


@pytest.fixture(params=["memory", "sqlite"])
def eng(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    patches = {}

    def effect(name):
        def fn(ctx):
            if name in patches:
                ctx.patch(**patches[name])
        return fn
    e = TransitionEngine(s, guards={p: (lambda ctx: True) for p in ALL_PREDICATES},
                         effects={n: effect(n) for n in IN_TXN})
    e.patches = patches
    yield e
    s.close()


def create(eng, actor=TRIAL_RUNNER, evaluation=EVAL, **data):
    pid = new_id("prj")
    d = {"owner": "olivia", "risk_class": "LOW", **data}
    if evaluation is not None:
        d["evaluation"] = evaluation
    eng.create("project", pid, project_id=pid, actor=actor, idempotency_key="c", data=k5_project(**(d or {})))
    return pid


def data(eng, pid):
    with eng.store.read() as u:
        return u.projections.get("project", pid)


def test_the_trial_runner_creates_an_evaluation_project(eng):
    pid = create(eng)
    assert dict(evaluation_of(data(eng, pid).data)) == EVAL


@pytest.mark.parametrize("actor", [OWNER, SVC, {"id": "asmh-trial-runner", "kind": "human"},
                                   {"id": "asmh-eval-operator", "kind": "evaluation_operator"},
                                   {"id": "planner:run_1", "kind": "agent_role"}])
def test_forged_evaluation_data_from_any_other_creator_is_refused(eng, actor):
    with pytest.raises(PolicyDenied, match="only be set by the trial runner"):
        create(eng, actor=actor)


@pytest.mark.parametrize("bad", [{"protocol_digest": "sha256:abc", "trial_id": "t", "arm": "F"},
                                 {"protocol_digest": "sha256:" + "a" * 64, "trial_id": "", "arm": "F"},
                                 {**EVAL, "operator": "anyone"}, {"trial_id": "t", "arm": "F"}, "yes", True,
                                 {**EVAL, "slice": ""}, {**EVAL, "slice": 1},
                                 {**EVAL, "registration": "sha256:abc"}, {**EVAL, "registration": 7}])
def test_evaluation_data_has_a_fixed_shape(eng, bad):
    with pytest.raises(PolicyDenied):
        create(eng, evaluation=bad)


def test_the_trial_runner_may_name_the_protocol_slice_and_it_is_fixed_too(eng):
    """CR-0012 amendment 3: the trial names its protocol slice (the QA pre-attested manifest it binds)."""
    pid = create(eng, evaluation={**EVAL, "slice": "SLICE-1"})
    p = data(eng, pid)
    assert evaluation_of(p.data)["slice"] == "SLICE-1"
    with pytest.raises(PolicyDenied, match="fixed when the project is created"):
        eng.record_data("project", pid, {"evaluation": {**EVAL, "slice": "SLICE-2"}}, expected_version=p.version,
                        project_id=pid, actor=TRIAL_RUNNER, note="change")


def test_the_trial_registration_digest_is_part_of_the_fixed_evaluation_data(eng):
    """Re-review N03: the project names the digest of its trial register start line, so the event log proves the
    trial was registered before the project (its execution) existed; like the rest it can never change."""
    reg = "sha256:" + "c" * 64
    pid = create(eng, evaluation={**EVAL, "registration": reg})
    p = data(eng, pid)
    assert evaluation_of(p.data)["registration"] == reg
    with pytest.raises(PolicyDenied, match="fixed when the project is created"):
        eng.record_data("project", pid, {"evaluation": {**EVAL, "registration": "sha256:" + "d" * 64}},
                        expected_version=p.version, project_id=pid, actor=TRIAL_RUNNER, note="change")


def test_a_normal_project_can_never_become_an_evaluation_project(eng):
    pid = create(eng, actor=OWNER, evaluation=None)
    p = data(eng, pid)
    for actor in (OWNER, TRIAL_RUNNER, SVC):
        with pytest.raises(PolicyDenied, match="fixed when the project is created"):
            eng.record_data("project", pid, {"evaluation": EVAL}, expected_version=p.version, project_id=pid,
                            actor=actor, note="forge")
    assert evaluation_of(data(eng, pid).data) is None


@pytest.mark.parametrize("patch", [{"evaluation": {**EVAL, "arm": "A"}},
                                   {"evaluation": {**EVAL, "protocol_digest": "sha256:" + "b" * 64}},
                                   {"evaluation": {**EVAL, "slice": "SLICE-2"}},
                                   {"evaluation": None}])
def test_evaluation_data_can_never_be_changed_or_removed_after_creation(eng, patch):
    pid = create(eng)
    p = data(eng, pid)
    with pytest.raises(PolicyDenied, match="fixed when the project is created"):
        eng.record_data("project", pid, patch, expected_version=p.version, project_id=pid, actor=TRIAL_RUNNER,
                        note="change")
    assert dict(evaluation_of(data(eng, pid).data)) == EVAL


def test_other_project_writes_keep_it_and_pass(eng):
    pid = create(eng)
    p = data(eng, pid)
    eng.record_data("project", pid, {"profile": "web-saas"}, expected_version=p.version, project_id=pid, actor=SVC,
                    note="profile")
    p = data(eng, pid)
    eng.transition(Command("project", pid, "P01", p.version, SVC, "p01", pid))
    p = data(eng, pid)
    assert p.state == "DISCOVERY" and dict(evaluation_of(p.data)) == EVAL


def test_an_effect_patch_cannot_touch_it_either(eng):
    pid = create(eng, actor=OWNER, evaluation=None)
    eng.patches["planning_task.create"] = {"evaluation": EVAL}
    p = data(eng, pid)
    with pytest.raises(PolicyDenied, match="fixed when the project is created"):
        eng.transition(Command("project", pid, "P01", p.version, SVC, "p01", pid))
    assert data(eng, pid).state == "INTAKE"


def test_only_project_writes_are_checked():
    assert evaluation_refusal("task", None, {"evaluation": "anything"}, OWNER) is None


def test_the_trial_runner_accepts_the_request_only_of_the_evaluation_project_it_creates(eng):
    """CR-0012 amendment 1: request_accepted by the trial runner at creation, with evaluation data only; it creates no
    other project and never records request acceptance later (production: the owner's requests:accept, unchanged;
    the K4 project-create body cannot carry request_accepted or evaluation)."""
    pid = create(eng, request_accepted=True)
    assert data(eng, pid).data["request_accepted"] is True
    with pytest.raises(PolicyDenied, match="creates only evaluation projects"):
        create(eng, evaluation=None, request_accepted=True)
    with pytest.raises(PolicyDenied, match="creates only evaluation projects"):
        create(eng, evaluation=None)
    later = create(eng)
    p = data(eng, later)
    with pytest.raises(PolicyDenied, match="only when it creates the project"):
        eng.record_data("project", later, {"request_accepted": True}, expected_version=p.version, project_id=later,
                        actor=TRIAL_RUNNER, note="accept later")
    normal = create(eng, actor=OWNER, evaluation=None)
    p = data(eng, normal)
    with pytest.raises(PolicyDenied, match="only when it creates the project"):
        eng.record_data("project", normal, {"request_accepted": True}, expected_version=p.version, project_id=normal,
                        actor=TRIAL_RUNNER, note="accept a production request")
    assert "request_accepted" not in data(eng, normal).data
