"""S2.8.4 and S2.8.1 on the composed verification plane, phase 2 (FR-EV-21, FR-VR-34): the seeded defects of the real product are
caught by the plane's own ProductValidation with the exploratory job and the regression replay in every session, the correct
product passes, and a command-line product runs behind the adapter its category names. The ninth defect
(regression_after_integration) is decided by the integration controller in tests/dev/test_p2_merge_regression.py.

TRUST ANCHORS: sessions and tickets as the plane persists them; the runtime adapter follows the registered manifest, never a caller
argument. Probe: an unmodified product is the false-alarm control."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from asmh.core.api import SqliteStateStore
from asmh.sched.integration.plane import verification_plane
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_verification_plane import _ports

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cli_product as TCLI  # noqa: E402
from test_apv_seeded_acceptance import NINE, variant_snapshot  # noqa: E402
from test_product_runtime import SERVICES, needs_grader  # noqa: E402
from tests.dev.seeded_archive import write_case  # noqa: E402

QUINN = {"kind": "human", "id": "quinn"}


@pytest.fixture
def service(tmp_path, producer, verifier):  # noqa: F811
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "p.db")

    def make(manifest, services):
        p = IF.Platform(store, evidence=ev, directory=IF.OPERATOR_DIRECTORY, deployed_phase=2)
        IF.to_requirements(p)
        pl = verification_plane(p.cp, p.prj, **_ports(p, ev, tmp_path, services_of=lambda pid: services))
        s = pl.product.service(p.prj)
        s.registry.attest_obligations(manifest["journeys"] + manifest["checks"], QUINN)
        s.registry.register(manifest, TPV.REQV, produced_by=TPV.AGENT)
        return s
    yield make
    store.close()
    ev.close()


@needs_grader
@pytest.mark.parametrize("defect", [d for d in NINE if d != "regression_after_integration"] + [None])
def test_seeded_defects_on_the_composed_plane(tmp_path, service, defect):
    s = service(TPV.real_manifest(), SERVICES)
    stage, classes = NINE[defect] if defect else ("RELEASE_CANDIDATE", set())
    r = s.validate(variant_snapshot(tmp_path / "product", defect), stage, TPV.REQV, environment=TPV.ENV)
    write_case(defect or "control-correct-product", service=s, session=r, engine=s.phase2.engine, repo=tmp_path / "product" / "repo")
    found = {s.tickets[t].record["class"] for t in r.record["defect_tickets"]}
    if defect is None:
        assert r.verdict == "PASS" and not found, r.record["reasons"]
        return
    assert r.verdict == "FAIL" and found & classes, (r.record["reasons"], found)
    assert {s.tickets[t].record["regression_test"] for t in r.record["defect_tickets"]} <= set(s.phase2.suite(s.project_id).entries)


@needs_grader
def test_a_cli_product_runs_behind_the_adapter_of_its_category(tmp_path, service):
    s = service(TCLI.manifest(), {})
    r = s.validate(TCLI.snapshot(tmp_path / "cli"), "INCREMENT", TPV.REQV, environment=TPV.ENV)
    assert r.verdict == "PASS", r.record["reasons"]
    b = s.store.get({"kind": "service", "id": "asmh-verification-controller"}, "evidence", r.record["evidence_digest"], purpose="gate")
    assert b["exploration"]["job"]["profile"] and any(x["action"]["op"] == "cli" for x in b["exploration"]["trajectory"])
