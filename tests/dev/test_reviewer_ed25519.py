"""Owner decision 2026-12-12: SSH-ED25519 reviewer signatures (public key in the register; anyone, CI included,
verifies from the register alone). SYNTHETIC keys made by the tests in temporary directories with ssh-keygen."""
import base64
import json
import shutil
import subprocess

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.admission import AdmissionVerifier
from asmh.evals.reviewers import (REQUIRED_CHECKS, HELDOUT_TASK_AUTHOR, INDEPENDENT_VERIFIER, RELEVANCE_REVIEWER,
                                  SSH_ED25519,
                                  SSH_NAMESPACE, ReviewerRegister, ReviewerTrust, SignedEvidenceResolver,
                                  _provision_ssh, _signed_bytes, candidate_ref, confirmation_phrase, load_credential,
                                  parse_ssh_public_key, prepare_evidence, prepare_record, provision, sign_evidence,
                                  sign_record, verify_record)

pytestmark = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="OpenSSH ssh-keygen not installed")
DIGEST = "sha256:" + "d" * 64
TESTS = ["step-1/test_a.py::test_one"]
AUTHOR = "ChatGPT (independent technical reviewer)"


def registry():
    return {"tasks": [{"task_id": "t", "task_digest": DIGEST, "admitted_tests": list(TESTS)}]}


@pytest.fixture
def env(tmp_path):
    ents = {}
    for name, ident, role in (("rev", "synthetic-ssh-reviewer", RELEVANCE_REVIEWER),
                              ("ver", "synthetic-ssh-verifier", INDEPENDENT_VERIFIER),
                              ("aut", "synthetic-ssh-author", HELDOUT_TASK_AUTHOR),
                              ("other", "synthetic-other-reviewer", RELEVANCE_REVIEWER)):
        ents[name] = _provision_ssh(tmp_path / f"{name}.cred", ident, role, now="t0", passphrase="")
    creds = {n: load_credential(tmp_path / f"{n}.cred") for n in ents}
    register = ReviewerRegister([ents[n] for n in ("rev", "ver", "aut")])
    return {"tmp": tmp_path, "e": ents, "c": creds, "register": register, "trust": ReviewerTrust(register)}


def signed(env, cred="rev"):
    c = env["c"][cred]
    r = prepare_record(registry(), "t", verdict="RELEVANT_ALL", review_author=AUTHOR, review_ref="sha256:" + "e" * 64,
                       signer_identity=c.identity, signer_key_id=c.key_id)
    return sign_record(r, c, lambda s: confirmation_phrase(r))


def test_register_entry_is_public_and_its_key_id_is_the_openssh_fingerprint(env):
    e = env["e"]["rev"]
    assert e["algorithm"] == SSH_ED25519 and e["public_key"].startswith("ssh-ed25519 ")
    assert "PRIVATE" not in json.dumps(e) and "key_b64" not in e
    fp = subprocess.run(["ssh-keygen", "-lf", str(env["tmp"] / "rev.cred.key.pub")], capture_output=True,
                        text=True).stdout.split()[1]
    assert e["key_id"] == f"ssh-ed25519:{fp}"
    assert oct((env["tmp"] / "rev.cred.key").stat().st_mode & 0o777) == "0o600"
    with pytest.raises(FileExistsError):
        _provision_ssh(env["tmp"] / "rev.cred", "synthetic-ssh-reviewer", RELEVANCE_REVIEWER, now="t", passphrase="")


def test_verification_needs_only_the_register(env):
    att = verify_record(signed(env), registry(), env["trust"])             # trust holds NO credential
    assert att.reviewer == "synthetic-ssh-reviewer" and att.verdict == "RELEVANT_ALL"
    AdmissionVerifier({}, env["trust"]).verify_attestation(att, DIGEST, tuple(TESTS))


def test_tampered_foreign_revoked_and_unregistered_signatures_are_refused(env):
    s = signed(env)
    bad = json.loads(json.dumps(s))
    bad["attestation"]["signature"] = signed(env, "other")["attestation"]["signature"]   # another key's signature
    with pytest.raises(PolicyDenied, match="signature invalid"):
        verify_record(bad, registry(), env["trust"])
    with pytest.raises(PolicyDenied, match="not registered"):
        verify_record(signed(env, "other"), registry(), env["trust"])
    with pytest.raises(PolicyDenied):
        altered = {**s, "verdict": "REJECTED"}
        verify_record(altered, registry(), env["trust"])
    revoked = ReviewerTrust(env["register"].revoke(env["e"]["rev"]["key_id"], "rotated", now="t1"))
    with pytest.raises(PolicyDenied, match="revoked"):
        verify_record(s, registry(), revoked)


def test_a_signature_in_another_namespace_never_verifies(env):
    s = signed(env)
    att = s["attestation"]
    body = {k: att[k] for k in ("task_digest", "reviewer", "verdict", "role", "key_id", "review_author",
                                "record_digest")}
    body["tests"] = sorted(att["tests"])
    other = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(env["tmp"] / "rev.cred.key"), "-n", "git"],
                           input=_signed_bytes(body), capture_output=True).stdout.decode()
    forged = json.loads(json.dumps(s))
    forged["attestation"]["signature"] = other
    assert SSH_NAMESPACE != "git"
    with pytest.raises(PolicyDenied, match="signature invalid"):
        verify_record(forged, registry(), env["trust"])


def test_register_refuses_mismatched_or_non_ed25519_keys(env):
    e = dict(env["e"]["rev"])
    with pytest.raises(ValidationError, match="fingerprint"):
        ReviewerRegister([{**e, "public_key": env["e"]["other"]["public_key"]}])
    blob = base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + b"\x00" * 40).decode()
    with pytest.raises(ValidationError, match="Ed25519"):
        parse_ssh_public_key(f"ssh-ed25519 {blob}")
    with pytest.raises(ValidationError):
        parse_ssh_public_key("ssh-rsa AAAAB3NzaC1yc2E")


def test_credential_file_names_a_private_key_next_to_it_and_must_be_private(env):
    p = env["tmp"] / "rev.cred"
    body = json.loads(p.read_text())
    assert body["algorithm"] == SSH_ED25519 and body["ssh_private_key"] == "rev.cred.key" and "key_b64" not in body
    (env["tmp"] / "rev.cred.key").chmod(0o644)
    with pytest.raises(PolicyDenied, match="chmod 600"):
        load_credential(p)
    (env["tmp"] / "rev.cred.key").chmod(0o600)
    p2 = env["tmp"] / "evil.cred"
    p2.write_text(json.dumps({**body, "ssh_private_key": "../rev.cred.key"}))
    p2.chmod(0o600)
    with pytest.raises(ValidationError, match="next to the credential"):
        load_credential(p2)


def test_exit_evidence_signed_with_ed25519_resolves_trusted_from_the_register(env):
    v = env["c"]["ver"]
    ref = "ev-1"
    rec = prepare_evidence(ref=ref, obligation_id="OB-1", candidate=candidate_ref("a" * 40, "b" * 40), outcome="PASS",
                           observations=[{"kind": "ci_check_run", "name": n, "head_sha": "a" * 40, "conclusion": "success"}
                                         for n in REQUIRED_CHECKS], verifier=v, rationale="r")
    s = sign_evidence(rec, v, lambda summary: summary.split("Type exactly: ")[1].strip())
    assert SignedEvidenceResolver(env["trust"], [s]).resolve(ref).trusted is True
    tampered = {**s, "outcome": "FAIL"}
    assert SignedEvidenceResolver(env["trust"], [tampered]).resolve(ref).trusted is False
    redated = {**s, "owner_confirmation": {**s["owner_confirmation"], "confirmed_at": "2099-01-01T00:00:00Z"}}
    assert SignedEvidenceResolver(env["trust"], [redated]).resolve(ref).trusted is False     # IR21: time is signed


def test_holdout_author_signatures_verify_through_the_register(env):
    a = env["c"]["aut"].holdout_author()
    m = a.sign({"set_id": "s", "tasks": []})
    verify = env["trust"].author_verifier()
    body = {k: v for k, v in m.items() if k != "signature"}
    verify("synthetic-ssh-author", body, m["signature"])
    with pytest.raises(PolicyDenied):
        verify("synthetic-ssh-author", {**body, "set_id": "other"}, m["signature"])
    with pytest.raises(PolicyDenied, match="not a registered holdout author"):
        verify("synthetic-ssh-reviewer", body, m["signature"])


def test_provision_creates_the_private_parent_folder(tmp_path):
    p = tmp_path / "new" / "dir" / "rev.cred"
    provision(p, "synthetic-hmac-reviewer", RELEVANCE_REVIEWER, now="t")
    assert p.is_file() and oct(p.parent.stat().st_mode & 0o777) == "0o700"
