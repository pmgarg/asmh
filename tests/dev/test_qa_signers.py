"""asmh.verify.qa_signers: the QA signer register and the CLI a human QA runs on their own machine (synthetic keys)."""
from __future__ import annotations

import json
import subprocess

import pytest

from asmh.core.api import ValidationError
from asmh.verify.qa_signers import (REGISTER_FORMAT, QaSignerRegister, _main, attestation_body, register_entry,
                                    template_digests, verify_attestation)
from tests.dev import test_product_validation as TPV

PROTOCOL = "sha256:" + "a" * 64


@pytest.fixture()
def qa(tmp_path):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "k")], check=True)
    return tmp_path / "k", (tmp_path / "k.pub").read_text()


def test_register_entries_are_checked(qa):
    e = register_entry(qa[1], "qa-quinn", use="QUALIFIED", registered_by="owner-prateek")
    assert e["key_id"].startswith("ssh-ed25519:SHA256:") and e["status"] == "ACTIVE" and "PRIVATE" not in str(e)
    for bad in (dict(e, role="DEV"), dict(e, algorithm="HMAC"), dict(e, status="MAYBE"),
                dict(e, key_id="ssh-ed25519:SHA256:x"), dict(e, identity="")):
        with pytest.raises(ValidationError):
            QaSignerRegister([bad])
    with pytest.raises(ValidationError, match="twice"):
        QaSignerRegister([e, dict(e, identity="qa-other")])
    with pytest.raises(ValidationError):
        register_entry("ssh-rsa AAAAB3NzaC1yc2E= x", "qa-quinn", use="QUALIFIED", registered_by="o")


def test_cli_prepare_sign_verify(qa, tmp_path):
    (tmp_path / "t.json").write_text(json.dumps(TPV.SIM_MANIFEST))
    (tmp_path / "c.json").write_text(json.dumps({TPV.C1: {"given": "g", "when": "w", "then": "t"}}))
    (tmp_path / "reg.json").write_text(json.dumps({"format": REGISTER_FORMAT,
                                                   "entries": [register_entry(qa[1], "qa-quinn", use="QUALIFIED", registered_by="o")]}))
    (tmp_path / "k.pubfile").write_text(qa[1])
    assert _main(["prepare", "--template", str(tmp_path / "t.json"), "--criteria", str(tmp_path / "c.json"),
                  "--identity", "qa-quinn", "--public-key", str(tmp_path / "k.pubfile"), "--protocol-digest", PROTOCOL,
                  "--scope", "SLICE-1", "--use", "QUALIFIED", "--out", str(tmp_path / "body.json")]) == 0
    assert _main(["sign", "--body", str(tmp_path / "body.json"), "--key", str(qa[0]),
                  "--out", str(tmp_path / "att.json")]) == 0
    assert _main(["verify", "--attestation", str(tmp_path / "att.json"), "--register", str(tmp_path / "reg.json")]) == 0
    att = json.loads((tmp_path / "att.json").read_text())
    att["body"]["criteria"][TPV.C1]["then"] = "other"
    (tmp_path / "att.json").write_text(json.dumps(att))
    assert _main(["verify", "--attestation", str(tmp_path / "att.json"), "--register", str(tmp_path / "reg.json")]) == 1
    assert verify_attestation(att, QaSignerRegister.load(tmp_path / "reg.json"))
    (tmp_path / "bad.json").write_text(json.dumps({"format": "x", "entries": []}))
    with pytest.raises(ValidationError):
        QaSignerRegister.load(tmp_path / "bad.json")


def test_template_digests_are_what_the_body_names():
    d = template_digests(TPV.SIM_MANIFEST)
    body = attestation_body(TPV.SIM_MANIFEST, qa_identity="qa-quinn", key_id="k", criteria={TPV.C1: {
        "given": "g", "when": "w", "then": "t"}}, protocol_digest=PROTOCOL, scope="SLICE-1", attested_at="t",
        use="QUALIFIED")
    assert d == {"template_digest": body["template_digest"], "obligations": body["obligations"]}
