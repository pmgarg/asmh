"""Checkpoint 18 policy item 9.1 (with B and A): production dependency mediation from admission to merge, with the real
parts of each owner.

* B: the control plane's dependency controller (`ControlPlane.dependency_controller`: approved PyPI proxy facts, dep.add
  through the plane's PEP and signed base bundle, scoped admission, hash-pinned install from the controller's
  wheelhouse, merge_check of a tree directory), reached through the plane's merge-boundary port
  `ControlPlane.dependency_check_of`.
* D: the verifier (`VerifierService(dependencies=controller.install)`: the candidate's asmh.deps.json admissions
  installed outside the candidate, isolated Docker executor without network) and the integration controller (exact
  merge tree exported and re-checked before authorisation and at I01, real Git host, A's TransitionEngine, outbox,
  side-effect executor and reconciler).

The dependency-bearing product imports the admitted package in its own test, so the verification passes only with the
controller's install. A revoked admission stops verification and stops a merge already authorised; an unmediated
manifest is refused at the merge tree; the build sandbox cannot fetch a package itself (no network)."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.sched.integration import worker as W
from asmh.verify import product_deps as PD
from tests.dev.policy_fixtures import AGENT
from tests.dev.test_dep_controller import LOCK, publish
from tests.dev.test_dependency_composed import _ctl, plane  # noqa: F401 (fixture)
from tests.dev.test_integration_controller import A, World, task
from tests.dev.test_verify_service import BUILDER, plan as vplan
from tests.dev.test_verify_service import needs_grader

USES = {"calc/deps.py": "import asmhdemo\n\n\ndef demo():\n    return asmhdemo.X\n",
        "tests/test_demo.py": "from calc.deps import demo\n\n\ndef test_demo():\n    assert demo() == 'demo'\n"}


class Mediated:
    """World (D's integration test world) with B's composed dependency controller as installer and merge check."""

    def __init__(self, tmp_path, p, pid, reg):
        self.w = World(tmp_path / "world")
        self.p, self.pid = p, pid
        self.ctl = _ctl(p, pid, reg, tmp_path)
        publish(reg)
        out = self.ctl.request(LOCK, root="asmhdemo", subject=AGENT)
        assert out.status == "ADMITTED", out
        self.aid = out.admission_id
        rep = self.ctl.install(self.aid, tmp_path / "probe", subject=AGENT)
        self.deps = {"format": "asmh-deps/1", "dependencies": [
            {"name": n, "version": v, "sha256": h, "admission_id": self.aid} for n, v, h in rep.installed]}
        self.w.svc = replace(self.w.svc, dependencies=self.ctl.install)
        check = p.cp.dependency_check_of(pid)
        self.w.ctl.checks = replace(self.w.facts.checks(), dependencies=lambda t, tree: check(
            tree, subject=dict(W.MERGE_SUBJECT, task_id=t)))

    def candidate(self, extra=None):
        t = task()
        files = {**A, **USES, PD.DEPS_FILE: json.dumps(self.deps) + "\n", **(extra or {})}
        ca = self.w.repo.commit("a", files)
        mr = self.w.request(t, ca, "a")
        self.w.facts.ok(t, ca)
        return t, ca, mr

    def revoke(self):
        self.ctl.revoke(self.aid, reason="licence change", by={"id": "sec-1", "kind": "human", "role": "security_approver"})


@pytest.fixture
def m(plane, tmp_path):  # noqa: F811
    p, pid, reg = plane
    return Mediated(tmp_path, p, pid, reg)


@needs_grader
def test_an_admitted_dependency_is_built_verified_and_merged_on_the_exact_tree(m):
    _t, ca, mr = m.candidate()
    iv = m.w.integrate(mr)
    assert iv.outcome == "PASS", iv
    iid = m.w.ctl.authorise(mr)
    m.w.d.drain()
    assert m.w.intent_state(iid) == "CONFIRMED"
    head = m.w.repo.host.head("main")
    assert PD.DEPS_FILE in m.w.repo.host.tree_paths(m.w.repo.host.tree_of(head))
    assert m.w.ctl.reconcile(mr).status == "MATCH"


@needs_grader
def test_the_product_test_needs_the_controllers_install(m):
    """Without an installer the same candidate fails its build step; it never passes on whatever the image holds."""
    _t, ca, mr = m.candidate()
    m.w.svc = replace(m.w.svc, dependencies=None)
    assert m.w.integrate(mr).outcome != "PASS"
    with pytest.raises(PolicyDenied):
        m.w.ctl.authorise(mr)


@needs_grader
def test_a_revoked_admission_fails_verification(m):
    _t, ca, mr = m.candidate()
    m.revoke()
    assert m.w.integrate(mr).outcome != "PASS"
    with pytest.raises(PolicyDenied):
        m.w.ctl.authorise(mr)


@needs_grader
def test_an_admission_revoked_after_authorisation_stops_the_merge_at_i01(m):
    _t, ca, mr = m.candidate()
    assert m.w.integrate(mr).outcome == "PASS"
    iid = m.w.ctl.authorise(mr)
    m.revoke()
    m.w.d.drain()
    assert m.w.intent_state(iid) == "ABORTED" and m.w.repo.host.head("main") == m.w.repo.main


@needs_grader
def test_an_unmediated_manifest_in_the_merge_tree_is_refused(m):
    _t, ca, mr = m.candidate({"requirements.txt": "asmhdemo==1.0.0\n"})
    m.w.integrate(mr)
    E, _ = m.w.ctl.merge_decision(mr)
    assert any(e.startswith("C19.5/FR-RL-01") and "requirements.txt" in e for e in E), E


@needs_grader
def test_the_build_sandbox_cannot_fetch_a_package_itself(m, tmp_path):
    """Alternate installation: the candidate's own build tries pip from the registry; the isolated executor has no
    network, so the build fails and nothing is verified."""
    _t, ca, _mr = m.candidate()
    pl = vplan(build_command=("python", "-m", "pip", "install", "--no-cache-dir", "--target", "/tmp/x",
                              "--index-url", "https://pypi.org/simple", "asmhdemo"), criteria=())
    run = m.w.svc.verify(repo=m.w.repo.wc, commit=ca, plan=pl, builder=BUILDER, candidate_run="run_b",
                         verifying_run="run_v")
    b = next(r for r in run.results if r.check == "build")
    assert b.outcome == "FAIL" and run.outcome == "FAIL"
    assert run.executor["flags"][:3] == ["--rm", "--network", "none"]     # the step had no network route at all
