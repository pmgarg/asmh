"""Checkpoint 19 CP19-07 (D): the verification and integration plane is composed by production code
(asmh/sched/integration/plane.py) on A's real ControlPlane, not only in the test harness; every required port fails
closed when missing, and the composed components are the ones the conductor's workers run."""
from __future__ import annotations

import pytest

from asmh.core.api import ValidationError
from asmh.sched.integration.githost import GitHost
from asmh.sched.integration.plane import PLANE_FORMAT, verification_plane
from asmh.thread.api import evidence_status
from asmh.verify.api import DockerExecutor
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)


def _ports(p, evidence, tmp_path, **over):
    import tempfile
    from pathlib import Path
    repo, _sha = TVS.make_repo(Path(tempfile.mkdtemp(dir=tmp_path)))
    kw = dict(executor=DockerExecutor(), workdir=tmp_path / "plane", evidence_producer=evidence.producer,
              evidence_store_of=evidence.store, evidence_status=evidence_status,
              policy={"version": "1.0.0-phase1.1", "digest": IF.POL}, harness_version="0.1.0",
              product_of=lambda pid: IF.TRIAL_PRODUCT, repo_of=lambda d: None, run_result_of=lambda run_id: None,
              system_repo_of=lambda pid: None, host=GitHost(repo), repo_name="asmh-product",
              policy_allows=IF.MergePolicy(), human_roles=IF.OPERATOR_DIRECTORY.human_roles, qa_signers=lambda: None)
    kw.update(over)
    return kw


@pytest.fixture
def p(store, evidence):  # noqa: F811
    plat = IF.Platform(store, evidence=evidence)
    IF.to_implementation(plat)
    return plat


def test_the_plane_composes_every_component_on_the_real_control_plane(p, evidence, tmp_path):  # noqa: F811
    plane = verification_plane(p.cp, p.prj, **_ports(p, evidence, tmp_path))
    assert plane.composed == {"format": PLANE_FORMAT, "merges": True}
    assert plane.verifier.store is p.cp.protected_store_of(p.prj)          # the project's tier-2 store
    assert plane.system.product is plane.product and plane.worker.product is plane.product
    assert plane.integration is p.cp._integration[p.prj]               # the control plane's one controller of it
    assert plane.worker.controller_of(p.prj) is plane.integration and plane.worker.controller_of("prj_other") is None
    assert set(plane.workers()) == {"verification", "system", "integration", "phase2"}
    # S1.9.6: level 4 falls back to the human semantic review; CP19-02: TEST_REVIEW gets the null-candidate run
    assert plane.verifier.semantic_review is not None
    assert p.cp.vacuity_of(p.prj) == (plane.verifier.executor, int(IF.TRIAL_PRODUCT.get("service_port", 8080)))
    # CP20-02 residual: the plane's system verification states K2 P11 through the control plane's route
    assert plane.system.on_failure == p.cp.route_system_failure
    # S1.3.1 / FR-CP-04: verifying tasks get VERIFICATION checkpoints through A's Checkpoints.write
    assert plane.controller.checkpoint == p.cp.checkpoints.write
    for name, work in plane.workers().items():                         # one round with nothing to do yet
        assert isinstance(work(p.prj), list), name
    with pytest.raises(Exception):                                     # one verification controller per control plane
        verification_plane(p.cp, p.prj, **_ports(p, evidence, tmp_path / "b"))


def test_without_merges_only_the_verification_side_is_composed(p, evidence, tmp_path):  # noqa: F811
    plane = verification_plane(p.cp, p.prj, **_ports(p, evidence, tmp_path, merges=False, host=None))
    assert plane.worker is None and plane.product is None and set(plane.workers()) == {"verification", "system"}


@pytest.mark.parametrize("missing", ["executor", "evidence_producer", "evidence_store_of", "evidence_status",
                                     "product_of", "repo_of", "run_result_of", "system_repo_of", "host",
                                     "policy_allows", "human_roles", "qa_signers", "repo_name"])
def test_a_missing_port_fails_at_composition(p, evidence, tmp_path, missing):  # noqa: F811
    with pytest.raises(ValidationError, match=missing):
        verification_plane(p.cp, p.prj, **_ports(p, evidence, tmp_path, **{missing: None}))


def test_no_policy_digest_or_no_protected_store_fails_closed(p, evidence, tmp_path):  # noqa: F811
    with pytest.raises(ValidationError, match="digest"):
        verification_plane(p.cp, p.prj, **_ports(p, evidence, tmp_path, policy={"version": "1"}))
    with pytest.raises(ValidationError, match="project id"):
        verification_plane(p.cp, None, **_ports(p, evidence, tmp_path))
    from types import SimpleNamespace
    no_store = SimpleNamespace(protected_store_of=lambda pid: None, clock=p.cp.clock, engine=p.cp.engine)
    with pytest.raises(ValidationError, match="protected test store"):
        verification_plane(no_store, p.prj, **_ports(p, evidence, tmp_path))


def test_each_project_runs_its_null_candidate_vacuity_on_its_own_executor_and_port(p, evidence, tmp_path,  # noqa: F811
                                                                                   monkeypatch):
    """Cold review N2-15: the vacuity executor and port were one shared control-plane field (executor of the plane
    composed first, port of the plane composed last), read for every project. Two projects on two planes of one control
    plane: each project's null-candidate runs use its own plane's executor and its own product's test port (read when
    the check runs); a project no plane registered runs nothing (its vacuity stays NOT_RUN, fail closed); a second
    registration of a project with another executor is refused."""
    from asmh.core.api import Conflict, new_id
    other, stray = new_id("prj"), new_id("prj")
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir()
    e1, e2 = DockerExecutor(), DockerExecutor()
    product = {p.prj: dict(IF.TRIAL_PRODUCT), other: dict(IF.TRIAL_PRODUCT, service_port=9000)}
    one = verification_plane(p.cp, p.prj, **_ports(p, evidence, tmp_path / "a", executor=e1, merges=False, host=None,
                                                   product_of=lambda pid: product[pid]))
    two = verification_plane(p.cp, other, **_ports(p, evidence, tmp_path / "b", executor=e2, merges=False, host=None,
                                                   product_of=lambda pid: product[pid], controller=one.controller))
    assert one.verifier.executor is e1 and two.verifier.executor is e2
    assert p.cp.vacuity_of(p.prj) == (e1, 8080) and p.cp.vacuity_of(other) == (e2, 9000)
    assert p.cp.vacuity_of(stray) is None
    product[p.prj]["service_port"] = 8181                   # the product's port is read when the check runs
    assert p.cp.vacuity_of(p.prj) == (e1, 8181) and p.cp.vacuity_of(other) == (e2, 9000)
    with pytest.raises(Conflict):
        p.cp.register_vacuity(other, e1, lambda: 8080)
    assert p.cp.vacuity_of(other) == (e2, 9000)

    # the composed TEST_REVIEW analysis path (ControlPlane._analyse_protected_test) on each project's store
    ran = []

    class Store:
        def __init__(self, pid):
            self.pid = pid

        def analyse_test(self, *a, **kw):
            pass

        def vacuity_job(self, principal, handle):          # D's split API (cold review 4 N4-01: the only path)
            pid = self.pid

            class Job:
                def run(self, executor, *, port):
                    ran.append((pid, handle, executor, port))
            return Job()

        def record_vacuity(self, principal, job):
            pass
    monkeypatch.setattr(type(p.cp), "_compilation", lambda self, pid: {"test_obligations": [{"id": "TO-1"}]})
    monkeypatch.setattr(type(p.cp), "_criterion", lambda self, pid, cid: None)
    for pid in (other, p.prj, stray):
        assert p.cp._analyse_protected_test(Store(pid), pid, f"h-{pid}", {"obligation_id": "TO-1", "criterion": "c"})
    assert ran == [(other, f"h-{other}", e2, 9000), (p.prj, f"h-{p.prj}", e1, 8181)]     # nothing for `stray`
