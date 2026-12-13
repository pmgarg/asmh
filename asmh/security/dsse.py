"""DSSE envelopes signed and verified with the pinned cosign binary (DD-07; K3; used by policy bundles (S1.4.2)
and, in S1.10.1, by evidence attestations).

* Pre-authentication encoding (DSSE v1): ``"DSSEv1" SP len(type) SP type SP len(body) SP body``.
* Signatures are ECDSA P-256 / SHA-256 produced by ``cosign sign-blob`` over the PAE bytes with a key file; they are
  verified by ``cosign verify-blob`` against a registered public key. Transparency-log upload and lookup are off:
  trust comes from the key register, never from a log (a limitation recorded in the handoff; the production signer is
  the KMS-backed signing service of S1.5.6).
* ``keyid`` is the SHA-256 of the public key PEM text with surrounding white space removed. A verifier looks the key
  up by keyid in its own register; a keyid it does not hold verifies nothing.
* Every failure (cosign missing or not the pinned digest, timeout, bad encoding, wrong key) is a verification failure.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import Unavailable, ValidationError
from asmh.security.toolchain import tool_path

IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
_TIMEOUT_S = 20


def pae(payload_type: str, body: bytes) -> bytes:
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def key_id(public_key_pem: str) -> str:
    return "sha256:" + hashlib.sha256(public_key_pem.strip().encode("ascii")).hexdigest()


def _cosign_env(password: str | None) -> dict[str, str]:
    env = {"PATH": "/usr/bin:/bin", "HOME": tempfile.gettempdir(), "SIGSTORE_NO_CACHE": "1",
           "TUF_ROOT": os.path.join(tempfile.gettempdir(), "asmh-no-tuf")}
    if password is not None:
        env["COSIGN_PASSWORD"] = password
    return env


@dataclass(frozen=True)
class CosignKeySigner:
    """Signs with a cosign key file. `password` is a callable so the secret is read only when signing."""
    private_key: Path
    public_key_pem: str
    password: Callable[[], str]

    @property
    def keyid(self) -> str:
        return key_id(self.public_key_pem)

    def sign(self, data: bytes) -> bytes:
        cosign = tool_path("cosign")
        with tempfile.TemporaryDirectory(prefix="asmh-sign-") as d:
            blob, sig = Path(d, "blob"), Path(d, "sig")
            blob.write_bytes(data)
            r = subprocess.run([cosign, "sign-blob", "--yes", "--tlog-upload=false", "--key", str(self.private_key),
                                "--output-signature", str(sig), str(blob)], env=_cosign_env(self.password()),
                               capture_output=True, timeout=_TIMEOUT_S)
            if r.returncode != 0 or not sig.exists():
                raise Unavailable("cosign sign-blob failed: " + r.stderr.decode("utf-8", "replace")[-300:])
            return base64.b64decode(sig.read_bytes().strip(), validate=True)


def generate_key_pair(directory: Path, password: str) -> CosignKeySigner:
    """A new cosign key pair in `directory` (tests and owner key ceremonies; the builder never holds owner keys)."""
    directory.mkdir(parents=True, exist_ok=True)
    r = subprocess.run([tool_path("cosign"), "generate-key-pair"], cwd=directory, env=_cosign_env(password),
                       capture_output=True, timeout=_TIMEOUT_S)
    if r.returncode != 0:
        raise Unavailable("cosign generate-key-pair failed: " + r.stderr.decode("utf-8", "replace")[-300:])
    pub = (directory / "cosign.pub").read_text("ascii")
    return CosignKeySigner(directory / "cosign.key", pub, lambda: password)


def verify_signature(data: bytes, signature: bytes, public_key_pem: str) -> bool:
    try:
        cosign = tool_path("cosign")
    except Unavailable:
        return False
    with tempfile.TemporaryDirectory(prefix="asmh-verify-") as d:
        blob, sig, pub = Path(d, "blob"), Path(d, "sig"), Path(d, "key.pub")
        blob.write_bytes(data)
        sig.write_bytes(base64.b64encode(signature))
        pub.write_text(public_key_pem, "ascii")
        try:
            r = subprocess.run([cosign, "verify-blob", "--insecure-ignore-tlog=true", "--key", str(pub),
                                "--signature", str(sig), str(blob)], env=_cosign_env(None), capture_output=True,
                               timeout=_TIMEOUT_S)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0


def sign_envelope(payload: bytes, payload_type: str, signers: list[CosignKeySigner]) -> dict[str, Any]:
    if not signers:
        raise ValidationError("a DSSE envelope needs at least one signature")
    msg = pae(payload_type, payload)
    return {"payload": base64.b64encode(payload).decode("ascii"), "payloadType": payload_type,
            "signatures": [{"keyid": s.keyid, "sig": base64.b64encode(s.sign(msg)).decode("ascii")} for s in signers]}


def add_signature(envelope: Mapping[str, Any], signer: CosignKeySigner) -> dict[str, Any]:
    """A copy of `envelope` with one more signature over the SAME payload (a second signer on another machine, e.g. a
    reviewer co-signing what an author signed). Refuses a malformed envelope and a key that already signed it."""
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        ptype = envelope["payloadType"]
        sigs = [dict(s) for s in envelope["signatures"]]
        if not isinstance(ptype, str) or not all(isinstance(s.get("keyid"), str) for s in sigs):
            raise ValueError("payloadType and keyed signatures are required")
    except (KeyError, TypeError, ValueError) as e:
        raise ValidationError(f"malformed DSSE envelope: {e}") from e
    if any(s["keyid"] == signer.keyid for s in sigs):
        raise ValidationError("this key already signed the envelope")
    sig = base64.b64encode(signer.sign(pae(ptype, payload))).decode("ascii")
    return {"payload": envelope["payload"], "payloadType": ptype, "signatures": sigs + [{"keyid": signer.keyid,
                                                                                          "sig": sig}]}


@dataclass(frozen=True)
class VerifiedEnvelope:
    payload: bytes
    payload_type: str
    keyids: frozenset[str]          # keyids whose signature verified against the caller's key register

    def json(self) -> Any:
        return json.loads(self.payload)


def verify_envelope(envelope: Mapping[str, Any], keys: Mapping[str, str]) -> VerifiedEnvelope:
    """Verify every signature whose keyid is in `keys` (keyid -> public key PEM). Raises ValidationError when the
    envelope is malformed or no registered key verifies; signatures by unregistered keys are ignored, and a signature
    by a registered key that does not verify is an error (tampering), not something to skip."""
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        ptype = envelope["payloadType"]
        sigs = list(envelope["signatures"])
        if not isinstance(ptype, str) or not sigs:
            raise ValueError("payloadType and at least one signature are required")
    except (KeyError, TypeError, ValueError) as e:
        raise ValidationError(f"malformed DSSE envelope: {e}") from e
    msg = pae(ptype, payload)
    good: set[str] = set()
    for s in sigs:
        kid = s.get("keyid") if isinstance(s, Mapping) else None
        if kid not in keys:
            continue
        if key_id(keys[kid]) != kid:
            raise ValidationError(f"key register entry {kid} does not match its public key")
        try:
            raw = base64.b64decode(s["sig"], validate=True)
        except (KeyError, TypeError, ValueError) as e:
            raise ValidationError(f"malformed signature for {kid}") from e
        if not verify_signature(msg, raw, keys[kid]):
            raise ValidationError(f"signature by registered key {kid} does not verify")
        good.add(kid)
    if not good:
        raise ValidationError("no signature by a registered key")
    return VerifiedEnvelope(payload, ptype, frozenset(good))
