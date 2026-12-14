"""Review 15 (S1.5.6, FR-RL-05, NFR-SE-08): the signer zone as a deployed process (asmh.security.signer_deploy) and
the authenticated signing path from a separate client process. The same exercise (tools/signer_exercise.py) runs on
the KVM runner from tools/role_sandbox.py `all` and reports there."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from asmh.core.api import ValidationError
from tests.dev.policy_fixtures import ensure_tools

ROOT = Path(__file__).resolve().parents[2]


def test_signer_zone_deployment_and_authenticated_signing(tmp_path):
    ensure_tools()
    sys.path.insert(0, str(ROOT / "tools"))
    import signer_exercise
    rep = signer_exercise.run(tmp_path / "out")
    assert rep["verdict"] == "PASS", rep
    assert set(rep["cells"]) == {
        "mtls_controller_signs_and_verifies", "socket_peer_uid_signs_and_verifies",
        "mtls_lifecycle_manager_may_not_sign_verification_evidence", "mtls_requester_field_refused",
        "mtls_foreign_ca_refused", "mtls_without_client_certificate_refused", "tls12_refused",
        "private_files_0600_dirs_0700", "every_signing_decision_logged", "restart_keeps_kms_held_keys",
        "signs_after_restart", "copied_key_without_kms_cannot_sign"}


def test_client_certificates_only_for_signing_identities(tmp_path):
    import json
    from asmh.security.signer_deploy import SignerDeployment
    ensure_tools()
    trust = json.loads((ROOT / "governance/policies/asmh-trust-policy-v3.json").read_text())
    for who in ("builder-1", "run-identity", "owner"):
        with pytest.raises(ValidationError, match="only to signing identities"):
            SignerDeployment(tmp_path / who, trust, clients=[who])
