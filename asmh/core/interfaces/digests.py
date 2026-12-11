"""Digests (LLD-0.2): `sha256:<hex>` over RFC 8785 (JCS) canonical JSON for records, raw bytes for artifacts."""
from __future__ import annotations

import hashlib
import re
from typing import Any

import rfc8785

_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def canonical_json(record: Any) -> bytes:
    """RFC 8785 canonical form. Rejects values JCS cannot represent (NaN, infinities, non-string keys)."""
    return rfc8785.dumps(record)


def record_digest(record: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(record)).hexdigest()


def bytes_digest(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("artifact digests are computed over raw bytes")
    return "sha256:" + hashlib.sha256(bytes(data)).hexdigest()


def is_digest(value: object) -> bool:
    return isinstance(value, str) and bool(_RE.match(value))
