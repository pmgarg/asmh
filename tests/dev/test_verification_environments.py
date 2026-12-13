"""Executor identity records for signed verification evidence (review N03/N04: per-run isolation must be resolvable
from authenticated evidence; batch 35)."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, SqliteStateStore, record_digest
from asmh.verify.api import environment_of, isolation_of, record_environment
from asmh.verify.environments import RECORD, environment_record_id
from tests.dev import test_integration_flow as IF

IDENT = {"executor": "docker", "image": "asmh-eval-runner:dev", "image_id": "sha256:" + "1" * 64,
         "flags": ["--network", "none", "--read-only"], "isolation": "CONTAINER_NOT_MICROVM"}


@pytest.fixture(params=["memory", "sqlite"])
def plat(request, tmp_path):
    st = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    p = IF.Platform(st)
    IF.to_requirements(p)                         # creates the project
    return p


def test_the_evidence_environment_digest_resolves_to_the_executor_identity_and_its_isolation(plat):
    d = record_environment(plat.eng, plat.prj, IDENT)
    assert d == record_digest(IDENT)
    assert environment_of(plat.eng, plat.prj, d) == IDENT
    assert isolation_of(plat.eng, plat.prj, d) == "CONTAINER_NOT_MICROVM"


def test_recording_is_idempotent_and_one_record_per_digest(plat):
    d1 = record_environment(plat.eng, plat.prj, IDENT)
    d2 = record_environment(plat.eng, plat.prj, dict(IDENT))
    assert d1 == d2
    with plat.store.read() as u:
        recs = [r for r in u.projections.list(f"record:{RECORD}") if r.data.get("digest") == d1]
    assert len(recs) == 1


def test_an_unknown_digest_or_another_project_is_undeclared(plat):
    d = record_environment(plat.eng, plat.prj, IDENT)
    assert environment_of(plat.eng, plat.prj, "sha256:" + "9" * 64) is None
    assert isolation_of(plat.eng, plat.prj, "sha256:" + "9" * 64) == "UNDECLARED"
    assert isolation_of(plat.eng, "prj_01" + "0" * 24, d) == "UNDECLARED"


def test_a_record_whose_identity_does_not_hash_to_the_digest_is_refused(plat):
    d = record_digest(IDENT)
    forged = dict(IDENT, isolation="MICROVM")       # claims a digest it does not hash to
    plat.eng.put_record(RECORD, environment_record_id(plat.prj, d), {"digest": d, "identity": forged},
                        project_id=plat.prj, actor={"id": "asmh-verification-controller", "kind": "service"},
                        idempotency_key="forged")
    assert environment_of(plat.eng, plat.prj, d) is None
    assert isolation_of(plat.eng, plat.prj, d) == "UNDECLARED"
