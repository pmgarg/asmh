"""Pinned external tools of the policy and signing path (LLD C04.1/C04.2 OPA; DD-03, DD-07 cosign).

Each tool is pinned by release version and SHA-256 of the exact binary. `tool_path(name)` returns a binary only after
its digest matches the pin; anything else (missing, wrong digest, not executable) raises `Unavailable`, and every
caller turns that into a fail-closed result (policy DENY `fail_closed`, bundle refused, signature not verified).
Binaries are fetched by `tools/fetch_policy_tools.py` into the cache directory; nothing here downloads.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from asmh.core.api import Unavailable


@dataclass(frozen=True)
class PinnedTool:
    name: str
    version: str
    url: str
    sha256: str


PINS: dict[str, PinnedTool] = {
    "opa": PinnedTool("opa", "v1.4.2",
                      "https://github.com/open-policy-agent/opa/releases/download/v1.4.2/opa_linux_amd64_static",
                      "2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f"),
    "cosign": PinnedTool("cosign", "v2.5.0",
                         "https://github.com/sigstore/cosign/releases/download/v2.5.0/cosign-linux-amd64",
                         "1f6c194dd0891eb345b436bb71ff9f996768355f5e0ce02dde88567029ac2188"),
}


def cache_dir() -> Path:
    return Path(os.environ.get("ASMH_TOOL_CACHE") or Path.home() / ".cache" / "asmh" / "bin")


def cached_path(name: str) -> Path:
    pin = PINS[name]
    return cache_dir() / f"{pin.name}-{pin.version}"


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_VERIFIED: dict[tuple[str, int, int], str] = {}


def tool_path(name: str) -> str:
    """Path of the pinned binary after its digest check (cached per path, size and mtime)."""
    if name not in PINS:
        raise Unavailable(f"tool {name!r} is not pinned")
    p = cached_path(name)
    try:
        st = p.stat()
    except OSError:
        raise Unavailable(f"{name} {PINS[name].version} is not installed at {p} (run tools/fetch_policy_tools.py)")
    key = (str(p), st.st_size, st.st_mtime_ns)
    if _VERIFIED.get(key) != PINS[name].sha256:
        digest = file_sha256(p)
        if digest != PINS[name].sha256:
            raise Unavailable(f"{name} at {p} has digest {digest}, pinned {PINS[name].sha256}")
        _VERIFIED[key] = digest
    if not os.access(p, os.X_OK):
        raise Unavailable(f"{name} at {p} is not executable")
    return str(p)
