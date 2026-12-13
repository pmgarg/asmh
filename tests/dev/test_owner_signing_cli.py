"""Checkpoint 12 review E07/E04: the owner signs a protocol approval and an audit-disagreement resolution with an
OWNER_APPROVER SSH-Ed25519 key through tools/reviewer_cli.py, and the trial code accepts exactly those records.
SYNTHETIC keys made here in temporary directories with ssh-keygen; the builder never holds the owner's key."""
import json
import shutil
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.evals.api import load_protocol, protocol_digest
from asmh.evals.operator import AuditDisagreement, audit_clearance, audit_sample
from asmh.evals.protocol import run_authorised, verify_protocol_review
from asmh.evals.reviewers import (EVALUATION_SERVICE, OWNER_APPROVER, ReviewerRegister, ReviewerTrust,
                                  _provision_ssh)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import reviewer_cli  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="OpenSSH ssh-keygen not installed")


@pytest.fixture
def env(tmp_path):
    owner = _provision_ssh(tmp_path / "owner.cred", "prateek-owner", OWNER_APPROVER, now="t0", passphrase="")
    svc = _provision_ssh(tmp_path / "svc.cred", "asmh-evaluation-runner", EVALUATION_SERVICE, now="t0", passphrase="")
    return {"tmp": tmp_path, "trust": ReviewerTrust(ReviewerRegister([owner, svc]))}


def typed(phrase_ok=True):
    def confirm(summary):
        phrase = summary.rsplit("Type exactly: ", 1)[1].strip()
        return phrase if phrase_ok else phrase + "x"
    return confirm


def test_the_owner_signs_the_protocol_approval_and_only_that_record_authorises(env):
    out = env["tmp"] / "review.json"
    rc = reviewer_cli.main(["protocol-review", "--credential-file", str(env["tmp"] / "owner.cred"),
                            "--decision", "APPROVED", "--decision-ref", "owner card", "--out", str(out)],
                           confirm=typed())
    assert rc == 0
    rec = json.loads(out.read_text())
    review = verify_protocol_review(rec, env["trust"])
    assert review.verified and review.protocol_digest == protocol_digest(load_protocol())
    assert review.reviewer == "prateek-owner" and review.decision == "APPROVED"
    with pytest.raises(PolicyDenied, match="runtime qualification|QA"):        # still needs the slice's evidence
        run_authorised(load_protocol(), review, "SLICE-1")
    rec["body"]["protocol_digest"] = "sha256:" + "0" * 64                      # altered after signing
    with pytest.raises(PolicyDenied):
        verify_protocol_review(rec, env["trust"])


def test_nothing_is_signed_without_the_typed_phrase_or_with_another_role(env):
    out = env["tmp"] / "r.json"
    assert reviewer_cli.main(["protocol-review", "--credential-file", str(env["tmp"] / "owner.cred"),
                              "--decision", "APPROVED", "--decision-ref", "x", "--out", str(out)],
                             confirm=typed(False)) == 2 and not out.exists()
    assert reviewer_cli.main(["protocol-review", "--credential-file", str(env["tmp"] / "svc.cred"),
                              "--decision", "APPROVED", "--decision-ref", "x", "--out", str(out)],
                             confirm=typed()) == 2 and not out.exists()


def test_the_owner_signs_an_audit_resolution_that_clears_exactly_its_disagreement(env):
    out = env["tmp"] / "res.json"
    assert reviewer_cli.main(["audit-resolution", "--credential-file", str(env["tmp"] / "owner.cred"),
                              "--batch", "batch-1", "--decision", "apr_3", "--trials", "t1,t2",
                              "--outcome", "OPERATOR_OVERRULED", "--revalidated", "t1", "--out", str(out)],
                             confirm=typed()) == 0
    rec = json.loads(out.read_text())
    dis = AuditDisagreement("batch-1", "apr_3", ("t1", "t2"), True, "")
    b = audit_sample([], batch_id="batch-1")
    assert audit_clearance(b, [dis], {dis.digest: rec}, env["trust"]).blocked_trials == {"t2"}
    other = AuditDisagreement("batch-1", "apr_3", ("t1", "t2"), True, "another note")
    assert audit_clearance(b, [other], {other.digest: rec}, env["trust"]).blocked_trials == {"t1", "t2"}
