"""Re-review 16 CP16-05 composed (LLD C19.3, owner decision 2026-12-14 16:09 UTC: one KMS-held key per project and
signing identity). B's project-scoped signing service and project-bound verifier (require_project_keys, as
asmh.thread.api.project_evidence_path composes them) behind A's control plane: T12 succeeds on evidence signed with the
project's own controller key, and the plane's evidence guard refuses evidence signed with a per-identity key bound to
no project or with another project's key. Synthetic keys only (tmp KMS); the deployed TLS hop is B's
tests/dev/test_signer_deploy.py."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, PreconditionFailed
from asmh.security.api import LiveKeyRegister, SigningService
from asmh.security.privacy import Kms
from asmh.security.project_signer import Principal, ProjectKeyring, ProjectKms, ProjectSigningService
from asmh.thread.api import EvidenceProducer, EvidenceVerifier
from tests.dev.policy_fixtures import ensure_tools
from tests.dev.test_integration_flow import (C1, RUNTIME, VERIFIER, Evidence, Platform, failed_guards, run_task,
                                             to_implementation, verify)

ROOT = Path(__file__).resolve().parents[2]
TRUST = json.loads((ROOT / "governance/policies/asmh-trust-policy-v3.json").read_text())
CTRL = VERIFIER["id"]


class ProjectProducer:
    """The controller's signing path for the project a record names: the signer service authorises the controller
    for that project only and signs with that project's key (the request path RemoteSigner takes, without TLS)."""

    def __init__(self, service, keyring, signer_project=None):
        self.service, self.keyring, self.signer_project = service, keyring, signer_project

    def produce(self, record):
        project = self.signer_project or record["project_id"]
        self.keyring.ensure(project, CTRL)
        svc = self.service

        class Remote:
            def sign(self, identity, payload, payload_type):
                return svc.sign_for(Principal(CTRL, frozenset({project})), payload, payload_type, project)

            def public_keys(self):
                return svc.public_keys()
        return EvidenceProducer(Remote()).produce(record)


@pytest.fixture
def plane(tmp_path):
    ensure_tools()
    keyring = ProjectKeyring(tmp_path / "keys", ProjectKms(Kms(tmp_path / "kms.sqlite"), "signer"))
    service = ProjectSigningService(keyring, trust_policy=TRUST)
    verifier = EvidenceVerifier(TRUST, LiveKeyRegister(keyring.records), require_project_keys=True)
    ev = Evidence(ProjectProducer(service, keyring), verifier, tmp_path / "ev")
    (tmp_path / "ev").mkdir()
    p = Platform(InMemoryStateStore(), evidence=ev)
    yield p, ev, keyring, service
    ev.close()


def _verifying(p):
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    return impl


def test_t12_on_evidence_signed_with_the_projects_own_key(plane):
    p, ev, keyring, _ = plane
    impl = _verifying(p)
    verify(p, impl, "PASS", candidate=C1)
    p.fire("task", impl, "T12", VERIFIER)
    assert p.state("task", impl) == "SUCCEEDED"
    assert [r["project_id"] for r in keyring.records()] == [p.prj]       # the key used is bound to this project


def test_a_per_identity_key_bound_to_no_project_never_reaches_t12(plane, identity_keys):
    from asmh.core.api import PolicyDenied
    from asmh.thread.api import EvidenceRejected
    p, ev, keyring, _ = plane
    impl = _verifying(p)
    keyring.ensure(p.prj, CTRL)
    legacy = SigningService({CTRL: identity_keys[CTRL]}, trust_policy=TRUST)   # the pre-CP16-05 shared key
    ev.verifier = EvidenceVerifier(TRUST, LiveKeyRegister(lambda: keyring.records() + legacy.public_keys()),
                                   require_project_keys=True)
    ev.producer = EvidenceProducer(legacy)
    ev.close()                                   # a phase 2 guard has opened the project's store with the first verifier
    ev.stores.clear()
    with pytest.raises((EvidenceRejected, PolicyDenied), match="not bound to a project"):
        verify(p, impl, "PASS", candidate=C1)
    verify(p, impl, "PASS", candidate=C1, signed=False)              # the claim alone, no signed record
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T12", VERIFIER)
    assert "evidence_current_signed" in failed_guards(exc)


def test_evidence_signed_with_another_projects_key_never_reaches_t12(plane):
    from asmh.core.api import PolicyDenied
    from asmh.thread.api import EvidenceRejected
    p, ev, keyring, service = plane
    impl = _verifying(p)
    other = "prj_01J0KEYB000000000000000000"
    ev.producer = ProjectProducer(service, keyring, signer_project=other)
    with pytest.raises((EvidenceRejected, PolicyDenied)):            # cross-project: the signer or the store refuses
        verify(p, impl, "PASS", candidate=C1)
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T12", VERIFIER)
    assert "evidence_current_signed" in failed_guards(exc)
