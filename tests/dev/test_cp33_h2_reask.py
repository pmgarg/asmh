"""CR-0081 (SW3-08, FR-POL-05): an approval request nobody answered stays the DENY of the run that asked it. A later run may ask
the exact same question again in its own request, three times in all, and never once a person said no."""
from __future__ import annotations

from datetime import timedelta

import pytest

from asmh.core.api import Conflict, PolicyDenied, thaw
from asmh.policy.api import HumanToken
from asmh.security.api import InstallRefused
from tests.dev.policy_fixtures import signed_answer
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
    p.cp.approvals.grant(new, {"id": "sam-sec", "kind": "human"}, p.cp.approvals.record(new)["binds_digest"], decision=signed_answer(new, "sam-sec"))
    assert answered(w, SHELL).body["decision"] == "ALLOW"
    p.cp.approvals.revoke(new, {"id": "sam-sec", "kind": "human"})                      # a person took it back: no run asks again
    said = answered(w, SHELL).body
    assert said["decision"] == "DENY" and "ask_approval_revoked" in str(said)
    with p.store.read() as u:
        assert sorted(a.state for a in u.projections.list("approval") if a.data.get("kind") == "ASK") == ["EXPIRED", "REVOKED"]


# ---------------------------------------------------------------- V-TA-02: the expiry is the DENY of every run that asked
def test_every_run_that_waited_for_the_expired_dependency_review_keeps_its_deny(env):  # noqa: F811
    ctl, reg, w, _ = env
    lock = new_package(reg, w)
    first = ctl.request(lock, root="asmhnew", subject=run(1)).approval_id
    for _i in range(2):                                                     # waiting twice is one record
        assert ctl.request(lock, root="asmhnew", subject=run(2)).approval_id == first
    with w.engine.store.read() as u:
        assert [r.data["asked_for"] for r in u.projections.list("record:approval_waiter")] == [run(2)["run_id"]]
    lapse(w)
    for n in (1, 2):
        with pytest.raises(InstallRefused, match="was expired"):
            ctl.request(lock, root="asmhnew", subject=run(n))
    second = ctl.request(lock, root="asmhnew", subject=run(3)).approval_id    # a run that did not wait may ask
    with w.engine.store.read() as u:
        authors = thaw(u.projections.get("approval", second).data)["authors"]
    assert second != first and authors == ["builder-1", "builder-2", "builder-3"]
    assert ctl.request(lock, root="asmhnew", subject=run(2)).approval_id == second
    w.svc.grant(second, SEC, w.svc.record(second)["binds_digest"])
    assert ctl.request(lock, root="asmhnew", subject=run(2)).status == "ADMITTED"        # a person's yes serves every run


def test_a_run_that_joined_the_second_request_keeps_the_deny_of_that_one(env):  # noqa: F811
    ctl, reg, w, _ = env
    lock = new_package(reg, w)
    first = ctl.request(lock, root="asmhnew", subject=run(1)).approval_id
    lapse(w)
    again = [w.svc.ask_again(first, asked_for=run(n)["run_id"], requested_by={"id": "asmh", "kind": "service"}, authors=[f"b{n}"])
             for n in (2, 3)]                                                # both ask at once: one request
    assert again[0] == again[1]
    lapse(w)
    assert [w.svc.may_ask_again(again[0], run(n)["run_id"]) for n in (1, 2, 3, 4)] == [False, False, False, True]


def test_the_run_that_only_waited_is_told_of_the_expiry_after_another_run_asked_again(env):  # noqa: F811
    ctl, reg, w, risk = env
    publish(reg)
    risk["class"] = "HIGH"
    first = ctl.request(LOCK, root="asmhdemo", subject=run(1)).approval_id
    ctl.request(LOCK, root="asmhdemo", subject=run(3))
    lapse(w)
    ctl.request(LOCK, root="asmhdemo", subject=run(2))
    d = w.svc.record(first)
    s = d["scope"]
    scope = (d["project_id"], s["action"], s["target"], s["params_digest"], d["binds_digest"])
    assert [w.svc.expired_for(run(n)["run_id"], *scope) for n in (1, 3)] == [(first, "EXPIRED")] * 2
    assert w.svc.expired_for(run(2)["run_id"], *scope) is None


# ---------------------------------------------------------------- V-VC-02: a question that was answered is not "expired unanswered"
def _asks(env, path):  # noqa: F811
    """The same question by run n: over the policy's ASK or the dependency review."""
    ctl, reg, w, risk = env
    if path == "policy":
        publish(reg)
        risk["class"] = "HIGH"
        return lambda n: ctl.request(LOCK, root="asmhdemo", subject=run(n))
    lock = new_package(reg, w)
    return lambda n: ctl.request(lock, root="asmhnew", subject=run(n))


REFUSED = (InstallRefused, PolicyDenied)


@pytest.mark.parametrize("path", ["policy", "dependency"])
def test_a_grant_that_ran_out_lets_the_next_run_ask_and_the_owner_answer(env, path):  # noqa: F811
    w, ask = env[2], _asks(env, path)
    first = ask(1).approval_id
    lapse(w)
    second = ask(2).approval_id
    w.svc.grant(second, SEC, w.svc.record(second)["binds_digest"])
    d = w.svc.record(second)
    scope = (d["project_id"], *(d["scope"][k] for k in ("action", "target", "params_digest")), d["binds_digest"])
    assert w.svc.scope_outcome(*scope) is None                             # the run that got the yes is not told of an expiry
    lapse(w)
    with pytest.raises(REFUSED, match="was expired"):                      # the run whose own request expired keeps its DENY
        ask(1)
    third = ask(3)
    assert third.status == "APPROVAL_REQUIRED" and third.approval_id not in (first, second)
    assert w.svc.record(third.approval_id)["state"] == "REQUESTED" and ask(4).approval_id == third.approval_id
    assert ask(2).approval_id == third.approval_id
    w.svc.grant(third.approval_id, SEC, w.svc.record(third.approval_id)["binds_digest"])
    assert ask(3).status == "ADMITTED"


@pytest.mark.parametrize("ran_out_first", [False, True])
@pytest.mark.parametrize("path", ["policy", "dependency"])
def test_a_grant_a_person_took_back_is_a_no_that_no_run_asks_again(env, path, ran_out_first):  # noqa: F811
    """V-XC, CR-0081 clause 4: the run after a revocation used to ask again by itself."""
    w, ask = env[2], _asks(env, path)
    ask(1)
    lapse(w)
    yes = ask(2).approval_id
    w.svc.grant(yes, SEC, w.svc.record(yes)["binds_digest"])
    assert ask(2).status == "ADMITTED"
    if ran_out_first:
        lapse(w)
    w.svc.revoke(yes, SEC)
    for n in (1, 2, 3, 4):
        with pytest.raises(REFUSED, match="was revoked"):
            ask(n)
    with w.engine.store.read() as u:
        assert sorted(a.state for a in u.projections.list("approval")) == ["EXPIRED", "REVOKED"]


@pytest.mark.parametrize("path", ["policy", "dependency"])
def test_three_requests_stay_without_an_answer_in_all_whatever_was_granted_between(env, path):  # noqa: F811
    """V-XC, the owner's condition of decision 23: a grant used to start the count again, nine requests for one question."""
    w, ask = env[2], _asks(env, path)
    asked = []
    for n, answer in enumerate([None, "yes", None, "yes", None], start=1):
        asked.append(ask(n).approval_id)
        if answer:
            w.svc.grant(asked[-1], SEC, w.svc.record(asked[-1])["binds_digest"])
        lapse(w)
    assert len(set(asked)) == 5
    for n in (6, 7, 1):
        with pytest.raises(REFUSED, match="was expired"):
            ask(n)


def test_the_count_also_holds_when_the_last_answer_was_a_yes(env):  # noqa: F811
    """Three requests without an answer cannot be followed by a grant, except of a request made before the third one ran out."""
    w, ask = env[2], _asks(env, "dependency")
    asked = []
    for n in (1, 2, 3):
        asked.append(ask(n).approval_id)
        lapse(w)
    d = w.svc.record(asked[0])
    late = w.svc.request(project_id=d["project_id"], kind="ASK", required_role=d["required_role"], scope=d["scope"], binds=d["binds"],
                         subject=("policy_scope", d["scope"]["params_digest"]), requested_by={"id": "asmh", "kind": "service"})
    w.svc.grant(late, SEC, w.svc.record(late)["binds_digest"])               # a person's own way in stays open, and holds while it lasts
    assert ask(5).status == "ADMITTED"
    lapse(w)
    with pytest.raises(REFUSED, match="was expired"):
        ask(6)


def test_asking_an_old_request_again_goes_on_from_the_newest(env):  # noqa: F811
    ctl, reg, w, _ = env
    lock = new_package(reg, w)
    again = lambda n: w.svc.ask_again(first, asked_for=run(n)["run_id"], requested_by={"id": "asmh", "kind": "service"})  # noqa: E731
    first = ctl.request(lock, root="asmhnew", subject=run(1)).approval_id
    lapse(w)
    second = again(2)
    lapse(w)
    third = again(3)
    assert third not in (first, second) and w.svc.record(third)["state"] == "REQUESTED"
    w.svc.deny(third, SEC)
    with pytest.raises(Conflict):
        again(4)
