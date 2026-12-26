"""CR-0081 (SW3-08, FR-POL-05): an approval request nobody answered stays the DENY of the run that asked it. A later run may ask
the exact same question again in its own request, three times in all, and never once a person said no."""
from __future__ import annotations

from datetime import timedelta

import pytest

from asmh.core.api import Conflict, PolicyDenied, thaw
from asmh.policy.api import HumanToken
from asmh.security.api import InstallRefused
from tests.dev.policy_fixtures import AGENT
from tests.dev.test_cp27_run_admission import OWNER, SHELL, Run, _wait, answered, ask_registry, settle  # noqa: F401
from tests.dev.test_dep_controller import LOCK, SEC, env, publish  # noqa: F401
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401


def run(n):
    return {**AGENT, "run_id": f"run_0000000000000000000000000{n}", "principal": f"builder-{n}"}


def new_package(reg, w):
    reg.add("asmhnew", "0.1.0", "X = 1\n", uploaded=(w.clock() - timedelta(days=9)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    return [{"name": "asmhnew", "version": "0.1.0"}]


def lapse(w):
    w.clock.now += timedelta(hours=25)
    w.svc.expire_due()


def test_a_later_run_asks_the_expired_dependency_review_again_and_it_can_be_granted(env):  # noqa: F811
    ctl, reg, w, _ = env
    lock = new_package(reg, w)
    first = ctl.request(lock, root="asmhnew", subject=run(1))
    lapse(w)
    with pytest.raises(InstallRefused, match="was expired"):                # the run that asked keeps its DENY
        ctl.request(lock, root="asmhnew", subject=run(1))
    second = ctl.request(lock, root="asmhnew", subject=run(2))
    assert second.status == "APPROVAL_REQUIRED" and second.approval_id != first.approval_id
    with w.engine.store.read() as u:
        a, b = (thaw(u.projections.get("approval", x.approval_id).data) for x in (first, second))
    assert (a["scope"], a["binds"], a["required_role"]) == (b["scope"], b["binds"], b["required_role"])
    assert b["renews"] == first.approval_id and first.approval_id in b["reask_reason"]
    assert b["authors"] == ["builder-1", "builder-2"]
    assert w.svc.record(first.approval_id)["state"] == "EXPIRED"
    with pytest.raises(Conflict):
        w.svc.grant(first.approval_id, SEC, a["binds_digest"])
    w.svc.grant(second.approval_id, SEC, b["binds_digest"])
    assert ctl.request(lock, root="asmhnew", subject=run(2)).status == "ADMITTED"


def test_the_question_is_asked_three_times_in_all(env):  # noqa: F811
    ctl, reg, w, _ = env
    lock = new_package(reg, w)
    asked = []
    for n in (1, 2, 3):
        asked.append(ctl.request(lock, root="asmhnew", subject=run(n)).approval_id)
        lapse(w)
    assert len(set(asked)) == 3
    with pytest.raises(InstallRefused, match="was expired"):
        ctl.request(lock, root="asmhnew", subject=run(4))


def test_a_person_s_no_is_never_asked_again(env):  # noqa: F811
    ctl, reg, w, _ = env
    lock = new_package(reg, w)
    ctl.request(lock, root="asmhnew", subject=run(1))
    lapse(w)
    out = ctl.request(lock, root="asmhnew", subject=run(2))
    w.svc.deny(out.approval_id, SEC)
    for n in (1, 2, 3):
        with pytest.raises(InstallRefused, match="was denied"):
            ctl.request(lock, root="asmhnew", subject=run(n))


def test_the_policy_ask_of_a_later_run_is_asked_again_and_not_that_of_the_run_that_waited(env):  # noqa: F811
    ctl, reg, w, risk = env
    publish(reg)
    risk["class"] = "HIGH"
    first = ctl.request(LOCK, root="asmhdemo", subject=run(1)).approval_id
    assert ctl.request(LOCK, root="asmhdemo", subject=run(3)).approval_id == first      # a second run waits for the same request
    lapse(w)
    for n in (1, 3):
        with pytest.raises(PolicyDenied, match="was expired"):
            ctl.request(LOCK, root="asmhdemo", subject=run(n))
    second = ctl.request(LOCK, root="asmhdemo", subject=run(2)).approval_id
    assert second != first
    w.svc.grant(second, SEC, w.svc.record(second)["binds_digest"])
    assert ctl.request(LOCK, root="asmhdemo", subject=run(2)).status == "ADMITTED"


def test_composed_the_owner_resumes_and_the_next_run_asks_again(tmp_path, ask_registry):  # noqa: F811
    from tests.dev.test_cp27_run_admission import _endpoints, run_task
    w = Run(tmp_path, ask_registry)
    p = w.p
    assert answered(w, SHELL).body["decision"] == "ASK"
    _wait(w, 3700)
    p.cp.maintenance(p.prj).run_due()
    settle(p)
    assert p.state("task", w.impl) == "SUSPENDED"
    roles = frozenset({"owner"})
    api = p.cp.api(verify_token=lambda b: HumanToken(OWNER["id"], roles, {p.prj: roles}))
    assert api.handle("POST", f"/v1/projects/{p.prj}/tasks/{w.impl}:resume", body={"note": "seen"},
                      headers={"Authorization": "Bearer t", "Idempotency-Key": "k-resume-ask"}).status == 202
    p.tick()
    old = w.run
    w.tok = run_task(p, w.impl)
    w.run = p.proj("task", w.impl).data["current_run_id"]
    assert w.run != old
    w.ids, w.b2 = _endpoints(p)
    w.bearer = w.ids.issue(run_id=w.run, task_id=w.impl, project_id=p.prj, fencing_token=w.tok,
                           audience="control_plane_run_api").token
    assert answered(w, SHELL).body["decision"] == "ASK"
    with p.store.read() as u:
        states = sorted(a.state for a in u.projections.list("approval") if a.data.get("kind") == "ASK")
        (new,) = [a.entity_id for a in u.projections.list("approval") if a.data.get("kind") == "ASK" and a.state == "REQUESTED"]
    assert states == ["EXPIRED", "REQUESTED"]
    p.cp.approvals.grant(new, {"id": "sam-sec", "kind": "human"}, p.cp.approvals.record(new)["binds_digest"])
    assert answered(w, SHELL).body["decision"] == "ALLOW"
