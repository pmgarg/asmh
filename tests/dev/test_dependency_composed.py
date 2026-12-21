"""Re-review CP15-07 composed (FR-RL-01): B's production dependency controller on A's control plane. The K6 input's
project, budget and time come from the plane's committed state; dep.add goes through B's PEP on the plane's policy
engine (signed base bundle, synthetic keys) and the plane's approval service. ALLOW reaches installed files; an ASK
admission opens exactly one security_approver review in the plane bound to the exact dependency view."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from asmh.core.api import Conflict, InMemoryStateStore, PolicyDenied, ValidationError, new_id
from asmh.security.dep_install import ADMIT_SCOPE
from tests.dev.policy_fixtures import AGENT
from tests.dev.test_dep_controller import LOCK, ORG, Registry, publish
from tests.dev.test_dep_install_hashes import run_import
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_integration_flow import Clock, Platform, _policy_engine
from tests.dev.k5_fixtures import admit_synthetic, k5_project


@pytest.fixture
def plane(base_registry, tmp_path):
    store = InMemoryStateStore()
    p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store))
    pid = new_id("prj")
    p.eng.create("project", pid, project_id=pid, actor={"id": "asmh-scheduler", "kind": "service"},
                 idempotency_key="c", data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia",
                                            "risk_class": "LOW", "budget": {"tokens": 1000, "cost_usd": 5.0,
                                                                            "wall_seconds": 3600}}))
    admit_synthetic(p.cp, pid)          # checkpoint 27 CP26-02: no dependency path for an unadmitted project
    reg = Registry(tmp_path / "registry")
    yield p, pid, reg
    reg.close()


def _ctl(p, pid, reg, tmp_path):
    return p.cp.dependency_controller(pid, registry=reg.pypi(clock=p.clock.dt),
                                      org=ORG, admission_policy=DOC, wheelhouse=tmp_path / "wheelhouse")


def test_the_planes_dependency_path_installs_an_allowed_closure_and_asks_for_a_new_one(plane, tmp_path):
    p, pid, reg = plane
    ctl = _ctl(p, pid, reg, tmp_path)
    publish(reg)
    out = ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert out.status == "ADMITTED" and out.decision == "ALLOW", out
    rep = ctl.install(out.admission_id, tmp_path / "t", subject=AGENT)
    assert {n for n, _, _ in rep.installed} == {"asmhdemo", "asmhdep"}
    assert run_import(tmp_path / "t", "asmhdemo") == "demo"
    decided = [e.payload for e in p.store.iter_events() if e.type == "policy.decided"
               and e.payload.get("action_type") == "dep.add"]
    assert decided and all(d["input_redacted"]["project"]["id"] == pid for d in decided), decided
    # a closure the admission policy marks ASK: one security_approver review of the exact view, in this plane
    reg.add("asmhnew", "0.1.0", "X = 'new'\n",
            uploaded=(p.clock.dt() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    lock = [{"name": "asmhnew", "version": "0.1.0"}]
    ask = ctl.request(lock, root="asmhnew", subject=AGENT)
    assert ask.status == "APPROVAL_REQUIRED", ask
    rec = p.cp.approvals.record(ask.approval_id)
    assert (rec["kind"], rec["required_role"]) == ("ASK", "security_approver")
    assert (rec["scope"]["action"], rec["scope"]["target"], rec["scope"]["params_digest"]) == (*ADMIT_SCOPE,
                                                                                                ask.view_digest)
    assert ctl.request(lock, root="asmhnew", subject=AGENT).approval_id == ask.approval_id


def test_the_dependency_path_is_composed_once_per_project_and_never_without_a_policy_engine(plane, tmp_path):
    p, pid, reg = plane
    _ctl(p, pid, reg, tmp_path)
    with pytest.raises(Conflict):
        _ctl(p, pid, reg, tmp_path)
    bare = Platform(InMemoryStateStore(), Clock())
    with pytest.raises(ValidationError, match="no policy engine"):
        _ctl(bare, pid, reg, tmp_path)
    other = new_id("prj")                         # a project the plane does not hold: no K6 input, nothing decided
    with pytest.raises(PolicyDenied, match="no project"):
        publish(reg)
        _ctl(p, other, reg, tmp_path).request(LOCK, root="asmhdemo", subject=AGENT)


def test_the_planes_merge_boundary_port_rechecks_the_exact_tree_and_fails_closed_without_a_controller(
        plane, tmp_path, monkeypatch):
    """Re-review CP16-04 composed: D's merge_checks(dependency_check_of=) takes the plane's port. A merge tree whose
    declared dependency no current product admission covers, or that declares one through an unmediated manifest, is
    refused; a project without a composed dependency controller gets no check (None) so D's merge check refuses."""
    from types import SimpleNamespace

    from asmh.sched.integration import worker as W
    p, pid, reg = plane
    assert p.cp.dependency_check_of(pid) is None                     # nothing composed yet
    ctl = _ctl(p, pid, reg, tmp_path)
    check = p.cp.dependency_check_of(pid)
    assert check is not None and check.__self__ is ctl
    clean, foreign, undeclared = (tmp_path / n for n in ("clean", "foreign", "undeclared"))
    for d in (clean, foreign, undeclared):
        d.mkdir()
        (d / "app.py").write_text("print('x')\n")
    (foreign / "requirements.txt").write_text("asmhdemo==1.0.0\n")
    (undeclared / "asmh.deps.json").write_text(json.dumps({"format": "asmh-deps/1", "dependencies": [
        {"name": "asmhdemo", "version": "1.0.0", "sha256": "0" * 64, "admission_id": new_id("art")}]}))
    subject = {"kind": "task", "id": new_id("tsk"), "project_id": pid}
    assert check(clean, subject=subject) == []
    assert check(foreign, subject=subject) and check(undeclared, subject=subject)
    monkeypatch.setattr(W, "_task", lambda engine, t: SimpleNamespace(data={"project_id": pid}, state="SUCCEEDED"))
    n = lambda *a, **k: None  # noqa: E731
    checks = W.merge_checks(p.eng, evidence_store_of=n, evidence_status=n, current_versions_of=n,
                            policy_allows=lambda k, b: True, policy_version=lambda: "p",
                            dependency_check_of=p.cp.dependency_check_of)
    assert checks.dependencies(subject["id"], foreign)
    assert checks.dependencies(subject["id"], clean) == []
    monkeypatch.setattr(W, "_task", lambda engine, t: SimpleNamespace(data={"project_id": new_id("prj")},
                                                                       state="SUCCEEDED"))
    assert "fail closed" in checks.dependencies(subject["id"], clean)[0]
