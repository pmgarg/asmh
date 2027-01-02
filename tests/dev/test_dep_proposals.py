"""CP18 section 10 ("agent dependency proposal" on the production mediation path): B's `dependency.add` committer
hands the agent's proposal to the real dependency controller (registry facts from the approved registry behind the
guarded fetcher, closure check, `dep.add` through the PEP for the proposing run, admission, record). The registry is
the real HTTP registry of tests/dev/test_dep_controller.py; the proposal context has the shape of A's pipeline
context (the pipeline's own checks and its composition are A's tests)."""
from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.policy.api import ApprovalRequired
from asmh.security.api import dependency_committers, run_subject
from asmh.security.dep_install import InstallRefused
from tests.dev.policy_fixtures import PRJ, RUN, TSK
from tests.dev.test_dep_controller import env, publish  # noqa: F401
from tests.dev.test_dep_install_hashes import run_import


def ctx(body, key="k1", run_id=RUN, project_id=PRJ):
    return SimpleNamespace(run=SimpleNamespace(run_id=run_id, task_id=TSK, project_id=project_id),
                           task={"role": "builder", "kind": "IMPLEMENTATION", "id": TSK},
                           proposal={"body": body, "idempotency_key": key, "fencing_token": 1},
                           body=body, idempotency_key=key)


def body(reg, name, version, *, direct, sha=None):
    f = reg.projects[name][version]["file"]
    return {"ecosystem": "pypi", "name": name, "version": version, "registry": "pypi-proxy",
            "integrity_hash": sha or "sha256:" + f["digests"]["sha256"], "direct": direct, "reason": "needed"}


def test_the_agents_proposal_is_admitted_by_the_controller_and_installs(env, tmp_path):
    ctl, reg, w, _ = env
    publish(reg)
    commit = dependency_committers(lambda pid: ctl if pid == PRJ else None)["dependency.add"]
    dep = commit(ctx(body(reg, "asmhdep", "2.0.0", direct=False), key="p1"))
    assert dep["entity"] == "record:dependency_proposal"
    got = commit(ctx(body(reg, "asmhdemo", "1.0.0", direct=True), key="p2"))
    assert got["entity"] == "record:dependency_admission"
    aid = got["id"]
    ca = ctl.admissions.load(aid)
    assert {a.name for a in ca.artifacts} == {"asmhdemo", "asmhdep"} and ca.scope == "product"
    assert ctl.admissions.requester(aid)["principal"] == f"builder:{RUN}"            # the proposing run's subject
    rep = ctl.install(aid, tmp_path / "t", subject={"principal": "asmh-verification-controller", "kind": "service",
                                                    "role": "verification_controller"})
    assert {n for n, _, _ in rep.installed} == {"asmhdemo", "asmhdep"} and run_import(tmp_path / "t", "asmhdemo")
    # a retry of the same proposal returns the same admission and requests nothing new
    n = len(list(w.engine.store.iter_events()))
    assert commit(ctx(body(reg, "asmhdemo", "1.0.0", direct=True), key="p2")) == got
    assert len(list(w.engine.store.iter_events())) == n


def test_a_proposed_hash_that_is_not_the_registrys_is_refused_before_any_decision(env):
    ctl, reg, w, _ = env
    publish(reg)
    commit = dependency_committers(lambda pid: ctl)["dependency.add"]
    commit(ctx(body(reg, "asmhdep", "2.0.0", direct=False, sha="sha256:" + "0" * 64), key="p1"))
    before = [e for e in w.engine.store.iter_events() if e.type == "policy.decided"]
    with pytest.raises(InstallRefused, match="not the registry's"):
        commit(ctx(body(reg, "asmhdemo", "1.0.0", direct=True), key="p2"))
    assert [e for e in w.engine.store.iter_events() if e.type == "policy.decided"] == before
    with pytest.raises(ValidationError, match="sha256"):
        commit(ctx({**body(reg, "asmhdemo", "1.0.0", direct=True), "integrity_hash": "sha512-abc"}, key="p3"))


def test_a_closure_missing_a_member_is_refused(env):
    ctl, reg, _, _ = env
    publish(reg)
    commit = dependency_committers(lambda pid: ctl)["dependency.add"]
    with pytest.raises(InstallRefused, match="not in the locked closure"):
        commit(ctx(body(reg, "asmhdemo", "1.0.0", direct=True), key="p2"))      # asmhdep never proposed by this run


def test_another_runs_members_are_not_part_of_this_runs_lock(env):
    ctl, reg, _, _ = env
    publish(reg)
    commit = dependency_committers(lambda pid: ctl)["dependency.add"]
    commit(ctx(body(reg, "asmhdep", "2.0.0", direct=False), key="p1", run_id="run_01J00000000000000000000001"))
    with pytest.raises(InstallRefused, match="not in the locked closure"):
        commit(ctx(body(reg, "asmhdemo", "1.0.0", direct=True), key="p2"))


def test_one_run_adds_two_direct_dependencies(env):
    """FR-10-1: the second lock held the members of the first ("not required by the root"), whatever the second one needs."""
    ctl, reg, _, _ = env
    publish(reg)
    reg.add("asmhnull", "1.0.0", "X = 'n'\n")
    reg.add("asmhtop", "1.0.0", "X = 't'\n", requires=["asmhdemo[fast]", "asmhnull==1.0.0"])
    reg.add("asmhextra", "1.0.0", "X = 'e'\n")
    commit = dependency_committers(lambda pid: ctl)["dependency.add"]

    def members(name, key):
        return {a.name for a in ctl.admissions.load(commit(ctx(body(reg, name, "1.0.0", direct=True), key=key))["id"]).artifacts}
    commit(ctx(body(reg, "asmhdep", "2.0.0", direct=False), key="p1"))
    assert members("asmhdemo", "p2") == {"asmhdemo", "asmhdep"}
    assert members("asmhnull", "p3") == {"asmhnull"}
    with pytest.raises(InstallRefused, match="asmhextra.*not in the locked closure"):
        members("asmhtop", "p4")                                        # its extra is a need as well, and was never proposed
    commit(ctx(body(reg, "asmhextra", "1.0.0", direct=False), key="p5"))
    assert members("asmhtop", "p6") == {"asmhtop", "asmhdemo", "asmhdep", "asmhnull", "asmhextra"}


def test_a_member_proposed_at_a_wrong_version_is_corrected_by_proposing_it_again(env):
    ctl, reg, _, _ = env
    publish(reg)
    reg.add("asmhdep", "1.0.0", "X = 'old'\n")
    commit = dependency_committers(lambda pid: ctl)["dependency.add"]
    commit(ctx(body(reg, "asmhdep", "1.0.0", direct=False), key="p1"))
    with pytest.raises(InstallRefused, match="the lock has asmhdep 1.0.0"):
        commit(ctx(body(reg, "asmhdemo", "1.0.0", direct=True), key="p2"))
    commit(ctx(body(reg, "asmhdep", "2.0.0", direct=False), key="p3"))
    got = ctl.admissions.load(commit(ctx(body(reg, "asmhdemo", "1.0.0", direct=True), key="p4"))["id"])
    assert {(a.name, a.version) for a in got.artifacts} == {("asmhdemo", "1.0.0"), ("asmhdep", "2.0.0")}


def test_an_ask_closure_is_rejected_with_the_pending_security_review(env, tmp_path):
    ctl, reg, w, _ = env
    publish(reg)
    reg.add("asmhnew", "0.1.0", "X = 'new'\n", uploaded=(w.clock() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    commit = dependency_committers(lambda pid: ctl)["dependency.add"]
    with pytest.raises(ApprovalRequired) as e:
        commit(ctx(body(reg, "asmhnew", "0.1.0", direct=True), key="p1"))
    rid = e.value.extensions["approval_id"]
    with w.engine.store.read() as u:
        apr = thaw(u.projections.get("approval", rid).data)
    assert apr["required_role"] == "security_approver"
    with w.engine.store.read() as u:
        assert list(u.projections.list("record:dependency_admission")) == []


def test_without_a_controller_or_from_another_source_the_proposal_fails_closed(env):
    ctl, reg, _, _ = env
    publish(reg)
    with pytest.raises(PolicyDenied, match="no dependency controller"):
        dependency_committers(lambda pid: None)["dependency.add"](ctx(body(reg, "asmhdemo", "1.0.0", direct=True)))
    commit = dependency_committers(lambda pid: ctl)["dependency.add"]
    for change in ({"ecosystem": "npm"}, {"registry": "pypi"}):
        with pytest.raises(PolicyDenied, match="approved dependency source"):
            commit(ctx({**body(reg, "asmhdemo", "1.0.0", direct=True), **change}))


def test_run_subject_is_the_pipelines_subject_shape():
    s = run_subject(ctx({}))
    assert s == {"kind": "agent_role", "principal": f"builder:{RUN}", "role": "builder", "run_id": RUN,
                 "task_id": TSK, "task_kind": "IMPLEMENTATION", "fencing_token": 1}
