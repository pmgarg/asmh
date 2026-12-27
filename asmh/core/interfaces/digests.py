"""Digests (LLD-0.2): `sha256:<hex>` over RFC 8785 (JCS) canonical JSON for records, raw bytes for artifacts."""
from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

import rfc8785

_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")


def canonical_json(record: Any) -> bytes:
    """RFC 8785 canonical form. Rejects values JCS cannot represent (NaN, infinities, non-string keys)."""
    return rfc8785.dumps(record)


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _finite(text: str) -> float:
    v = float(text)
    if not math.isfinite(v):
        raise ValueError(f"the number {text[:40]} is beyond the range of a double")
    return v


def parse_json(raw: str | bytes) -> Any:
    """The JSON of a request (P0C-06): Python's parser also takes NaN and Infinity, which are not JSON (RFC 8259) and which every
    bound of a schema lets through, and turns 1e999 into infinity. ValueError for all of them, as for any other text that is none."""
    return json.loads(raw, parse_constant=_no_constant, parse_float=_finite)


def record_digest(record: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(record)).hexdigest()


def bytes_digest(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("artifact digests are computed over raw bytes")
    return "sha256:" + hashlib.sha256(bytes(data)).hexdigest()


def is_digest(value: object) -> bool:
    return isinstance(value, str) and bool(_RE.match(value))
