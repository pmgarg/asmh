"""Review CP16-05 (with B's project-scoped signer keys): a typed verification record signed with a key the signer
register scopes to a project is accepted only for a record of that project (K5 ``project_id``, or
``bindings.project_id`` for a schema without one). A key without a project scope is not restricted by this check.
The project scope comes from ``SignerKeyRegister.project(keyid)`` (B's API); ``Scoped`` below adds it to B's real
register built from synthetic test keys, since B's change is not on main yet."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.thread.api import EvidenceRejected
from asmh.verify.typed_records import record_project, sign_typed_record, verify_typed_record
from tests.dev.test_evidence import signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

EX = Path(__file__).resolve().parents[2] / "asmh/schemas/examples/artifacts"
VVR = "artifacts/verifier-validation-report.schema.json"
JCR = "artifacts/judge-calibration-report.schema.json"
EXEC = {"executor": {"isolation": "MICROVM"}}    # B's signer requires the isolation class on a qualification
P1, P2 = "prj_01J00000000000000000000001", "prj_01J00000000000000000000002"


def example(name):
    return json.loads((EX / name / "valid-min.json").read_text())


class Scoped:
    """B's key register plus a project scope per keyid (None = unscoped)."""
    def __init__(self, keys, project):
        self._keys, self._project = keys, project

    def keys(self):
        return self._keys.keys()

    def identity(self, keyid):
        return self._keys.identity(keyid)

    def project(self, keyid):
        return self._project


def scoped(verifier, project):  # noqa: F811
    return SimpleNamespace(keys=Scoped(verifier.keys, project), record_signers=verifier.record_signers)


def vvr(project):
    return dict(example("verifier-validation-report"), project_id=project)


def test_a_project_scoped_key_signs_only_records_of_its_project(signer, verifier):  # noqa: F811
    env = sign_typed_record(signer, VVR, vvr(P1), dict(EXEC, project_id=P1))
    assert verify_typed_record(env, scoped(verifier, P1), VVR)[0]["project_id"] == P1
    with pytest.raises(EvidenceRejected, match="scoped to project"):
        verify_typed_record(env, scoped(verifier, P2), VVR)
    assert verify_typed_record(env, scoped(verifier, None), VVR)[0]["project_id"] == P1     # unscoped key
    assert verify_typed_record(env, verifier, VVR)[0]["project_id"] == P1                   # register without scopes


def test_the_bound_project_must_agree_with_the_records_project(signer, verifier):  # noqa: F811
    env = sign_typed_record(signer, VVR, vvr(P1), dict(EXEC, project_id=P2))
    for v in (scoped(verifier, P1), scoped(verifier, P2)):
        with pytest.raises(EvidenceRejected, match="differ"):
            verify_typed_record(env, v, VVR)


def test_a_record_without_a_project_never_passes_a_project_scoped_key(signer, verifier):  # noqa: F811
    rec = example("judge-calibration-report")
    assert "project_id" not in rec
    env = sign_typed_record(signer, JCR, rec, {})
    with pytest.raises(EvidenceRejected, match="scoped to project"):
        verify_typed_record(env, scoped(verifier, P1), JCR)
    assert verify_typed_record(env, scoped(verifier, None), JCR)[0] == rec
    bound = sign_typed_record(signer, JCR, rec, {"project_id": P1})       # bound project for a schema without one
    assert verify_typed_record(bound, scoped(verifier, P1), JCR)[1] == {"project_id": P1}
    with pytest.raises(EvidenceRejected, match="scoped to project"):
        verify_typed_record(bound, scoped(verifier, P2), JCR)


def test_record_project_reads_the_record_then_the_bindings():
    assert record_project({"record": {"project_id": P1}, "bindings": {}}) == P1
    assert record_project({"record": {}, "bindings": {"project_id": P2}}) == P2
    assert record_project({"record": {}, "bindings": {}}) is None
    with pytest.raises(EvidenceRejected):
        record_project({"record": {"project_id": P1}, "bindings": {"project_id": P2}})
