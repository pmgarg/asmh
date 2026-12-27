"""Identifiers (LLD-0.2): `<prefix>_<ULID>` with a fixed prefix set. ULID = 48-bit ms timestamp + 80 random bits,
Crockford base32, 26 characters."""
from __future__ import annotations

import os
import re
import time

PREFIXES = frozenset({"prj", "req", "con", "rse", "adr", "cmp", "tsk", "run", "art", "evd", "apr", "rel", "dep", "inc",
                      "evt", "prp", "int", "pol"})
_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_RE = re.compile(r"^([a-z]{3})_([0-9A-HJKMNP-TV-Z]{26})\Z")


def _ulid(ms: int, rand: bytes) -> str:
    if not 0 <= ms < (1 << 48):
        raise ValueError("timestamp out of ULID range")
    if len(rand) != 10:
        raise ValueError("ULID randomness must be 10 bytes")
    n = (ms << 80) | int.from_bytes(rand, "big")
    return "".join(_B32[(n >> (5 * i)) & 31] for i in reversed(range(26)))


def new_id(prefix: str, *, ms: int | None = None, rand: bytes | None = None) -> str:
    if prefix not in PREFIXES:
        raise ValueError(f"unknown identifier prefix {prefix!r}")
    return f"{prefix}_{_ulid(int(time.time() * 1000) if ms is None else ms, os.urandom(10) if rand is None else rand)}"


def is_id(value: object, prefix: str | None = None) -> bool:
    if not isinstance(value, str):
        return False
    m = _RE.match(value)
    if not m or m.group(1) not in PREFIXES or m.group(2)[0] > "7":   # first char <= 7: 128-bit range
        return False
    return prefix is None or m.group(1) == prefix


def prefix_of(value: str) -> str:
    if not is_id(value):
        raise ValueError(f"not an ASMH identifier: {value!r}")
    return value.split("_", 1)[0]
