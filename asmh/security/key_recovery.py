"""The owner's recovery copy of the deployment's two wrapping keys (SEC-09, owner decision 10 of 27 December 2026).

The KMS wrapping key and the KMS custodian key lie on the custody volume, away from the data volume. When that volume is lost, all
content is lost with it. The recovery copy is one small file that the owner keeps somewhere else: both keys, sealed under a
passphrase that only the owner knows (scrypt, AES-256-GCM).

What it does not hold: a project key or a content key. A project that was crypto-shredded, and content whose period ended, therefore
stay gone whatever copy is used later.

Trust anchors: the passphrase, typed on a terminal and stored nowhere. The header (format, salt, fingerprints, date) is readable
without it and is authenticated with it: a copy whose header was altered does not open. An older copy opens and holds older
keys; whether they are the keys in use is decided by their fingerprints (asmh.evals.key_recovery)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from typing import Any, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from asmh.core.interfaces.errors import PolicyDenied, ValidationError

COPY_FORMAT = "asmh-key-recovery-copy/1"
MIN_PASSPHRASE = 16
KEY_BYTES = 32
_SCRYPT = {"n": 2 ** 17, "r": 8, "p": 1}            # fixed: a copy that names a weaker or a costlier setting is refused
_HEADER = frozenset({"format", "scrypt", "salt", "fingerprints", "made_at"})
SIGNERS = "signers_from_the_start"             # V-OAA-02: only in a copy whose keys the runner's user never had


def key_fingerprint(name: str, key: bytes) -> str:
    """Names a key without giving it away (it is 32 random bytes)."""
    return "sha256:" + hashlib.sha256(b"asmh-key-fingerprint-v1\0" + name.encode() + b"\0" + key).hexdigest()


def _seal_key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, **_SCRYPT).derive(passphrase.encode("utf-8"))


def _aad(header: Mapping[str, Any]) -> bytes:
    return json.dumps(dict(header), sort_keys=True, separators=(",", ":")).encode()


def seal_recovery_copy(keys: Mapping[str, bytes], passphrase: str, *, made_at: str, signers: bool = False) -> bytes:
    """The file with `keys` (name -> 32 bytes) under `passphrase`. `signers`: they were the signer's user's from their first byte."""
    if not keys or any(not isinstance(k, bytes) or len(k) != KEY_BYTES for k in keys.values()):
        raise ValidationError(f"a recovery copy holds {KEY_BYTES}-byte keys")
    if len(passphrase) < MIN_PASSPHRASE or len(set(passphrase)) < 6:
        raise ValidationError(f"the passphrase of a recovery copy has at least {MIN_PASSPHRASE} characters, six of them different")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {"format": COPY_FORMAT, "scrypt": _SCRYPT, "salt": salt.hex(), "made_at": made_at,
              "fingerprints": {n: key_fingerprint(n, k) for n, k in sorted(keys.items())}, **({SIGNERS: True} if signers else {})}
    plain = json.dumps({n: k.hex() for n, k in keys.items()}).encode()
    sealed = nonce + AESGCM(_seal_key(passphrase, salt)).encrypt(nonce, plain, _aad(header))
    return json.dumps({**header, "sealed": base64.b64encode(sealed).decode()}, indent=1, sort_keys=True).encode() + b"\n"


def open_recovery_copy(raw: bytes, passphrase: str) -> dict[str, bytes]:
    """The keys of a recovery copy. PolicyDenied when the passphrase is wrong or the file was altered."""
    try:
        doc = json.loads(raw)
        header = {k: doc[k] for k in _HEADER | ({SIGNERS} & set(doc))}
        sealed, salt = base64.b64decode(doc["sealed"], validate=True), bytes.fromhex(header["salt"])
        known = set(doc) == set(header) | {"sealed"} and header.get(SIGNERS, True) is True and header["format"] == COPY_FORMAT and header["scrypt"] == _SCRYPT
    except (KeyError, TypeError, ValueError, binascii.Error):
        known = False
    if not known:
        raise ValidationError(f"not a {COPY_FORMAT} file")
    try:
        plain = json.loads(AESGCM(_seal_key(passphrase, salt)).decrypt(sealed[:12], sealed[12:], _aad(header)))
        keys = {n: bytes.fromhex(k) for n, k in plain.items()}
    except (InvalidTag, ValueError):
        raise PolicyDenied("the recovery copy does not open: the passphrase is wrong or the file was altered") from None
    if {n: key_fingerprint(n, k) for n, k in keys.items()} != header["fingerprints"]:
        raise PolicyDenied("the recovery copy names other keys than it holds")
    return keys


def signers_copy(raw: bytes) -> bool:
    """Whether a copy that `open_recovery_copy` opened says that its keys were never the runner's user's. The passphrase vouches for the line."""
    return SIGNERS in json.loads(raw)


__all__ = ["COPY_FORMAT", "MIN_PASSPHRASE", "key_fingerprint", "open_recovery_copy", "seal_recovery_copy", "signers_copy"]
