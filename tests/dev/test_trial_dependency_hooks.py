"""Checkpoint 19 section 9 (B's KVM dependency scenario, tests/dev/kvm_dep_mediation.py): the trial harness hooks B
drives. H1: `trial(dependencies=...)` composes B's production dependency controller for the trial project before the
first agent run, the verifier installs admitted closures through it and the merge checks recheck the merge tree's
admissions. H5: `trial(evidence=ProjectEvidencePath(...))` takes B's deployed signer path per project."""
from __future__ import annotations

import pytest

from tests.dev.test_dep_controller import ORG, Registry
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import ProjectEvidencePath, evidence, store, trial  # noqa: F401


def test_a_trial_composes_the_projects_dependency_controller_and_its_merge_recheck(store, evidence,  # noqa: F811
                                                                                  base_registry, tmp_path):
    reg = Registry(tmp_path / "registry")
    checked = []
    try:
        deps = {"registry": None, "org": ORG, "admission_policy": DOC, "wheelhouse": tmp_path / "wheelhouse"}
        # the registry facts reach the controller on the plane's clock, so it is built once the plane exists
        from asmh.sched.composition import ControlPlane
        real = ControlPlane.dependency_controller

        def controller(self, pid, **kw):
            ctl = real(self, pid, **{**kw, "registry": reg.pypi(clock=self.clock.dt)})
            check = ctl.merge_check

            def merge_check(tree, *, subject, **more):
                checked.append(str(tree))
                return check(tree, subject=subject, **more)
            ctl.merge_check = merge_check
            return ctl
        mp = pytest.MonkeyPatch()
        mp.setattr(ControlPlane, "dependency_controller", controller)
        try:
            p, rec, op, agents = trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                                       policy_registry=base_registry, dependencies=deps)
        finally:
            mp.undo()
    finally:
        reg.close()
    assert not rec.errors, rec.errors
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers)
    assert p.cp.dependency_check_of(p.prj) is not None          # composed for the trial project, once
    assert checked, "the merge checks never rechecked the merge tree's dependency admissions"


def test_dependencies_without_a_policy_engine_are_refused(store, evidence, tmp_path):  # noqa: F811
    with pytest.raises(ValueError, match="policy engine"):
        trial(store, evidence=evidence, rounds=5, work=tmp_path / "w",
              dependencies={"registry": None, "org": ORG, "admission_policy": DOC, "wheelhouse": tmp_path / "wh"})


def test_a_deployed_evidence_path_is_bound_per_project():
    class Store:
        def __init__(self):
            self.closed = False

        def revoked_ids(self):
            return {"evd_1"}

        def close(self):
            self.closed = True
    made = []
    path = ProjectEvidencePath(lambda pid: made.append(pid) or (f"producer-{pid}", Store()))
    with pytest.raises(ValueError):
        path.producer                                             # nothing bound yet
    s = path.store("prj_a")
    assert path.store("prj_a") is s and made == ["prj_a"]         # one path per project
    assert path.producer == "producer-prj_a" and path.revoked() == {"evd_1"}
    path.store("prj_b")
    with pytest.raises(ValueError):
        path.producer                                             # never another project's signer
    with pytest.raises(ValueError):
        path.versions("prj_a", {})                                # no stand-in versions on a deployed path
    path.close()
    assert s.closed
