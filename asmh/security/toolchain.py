"""Pinned external tools of the policy and signing path (LLD C04.1/C04.2 OPA; DD-03, DD-07 cosign).

Each tool is pinned by release version and SHA-256 of the exact binary, per host platform (linux-amd64,
darwin-arm64, darwin-amd64; any other platform is refused). `tool_path(name)` returns a binary only after
its digest matches the pin; anything else (missing, wrong digest, not executable) raises `Unavailable`, and every
caller turns that into a fail-closed result (policy DENY `fail_closed`, bundle refused, signature not verified).
Binaries are fetched by `tools/fetch_policy_tools.py` into the cache directory; nothing here downloads.
"""
from __future__ import annotations

import hashlib
import os
import platform
from dataclasses import dataclass
from pathlib import Path

from asmh.core.api import Unavailable


@dataclass(frozen=True)
class PinnedTool:
    name: str
    version: str
    url: str
    sha256: str
    platform: str = "linux-amd64"


_OPA = "https://github.com/open-policy-agent/opa/releases/download/v1.4.2/"
_COSIGN = "https://github.com/sigstore/cosign/releases/download/v2.5.0/"

# One table per supported host platform; every entry is a binary of the SAME release (OPA v1.4.2, cosign v2.5.0),
# digests taken from the projects' published checksums (opa_*.sha256, cosign_checksums.txt) and re-hashed after
# download. A platform that is not listed has no pinned binary and every lookup on it is refused.
PLATFORM_PINS: dict[str, dict[str, PinnedTool]] = {
    "linux-amd64": {
        "opa": PinnedTool("opa", "v1.4.2", _OPA + "opa_linux_amd64_static",
                          "2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f", "linux-amd64"),
        "cosign": PinnedTool("cosign", "v2.5.0", _COSIGN + "cosign-linux-amd64",
                             "1f6c194dd0891eb345b436bb71ff9f996768355f5e0ce02dde88567029ac2188", "linux-amd64"),
    },
    "darwin-arm64": {
        "opa": PinnedTool("opa", "v1.4.2", _OPA + "opa_darwin_arm64_static",
                          "e6cc4a691625958c3ad315eac8a51838ab8a1c13372777736342021fbc6b8cc3", "darwin-arm64"),
        "cosign": PinnedTool("cosign", "v2.5.0", _COSIGN + "cosign-darwin-arm64",
                             "780da3654d9601367b0d54686ac65cb9716578610cabe292d725c7008de4db85", "darwin-arm64"),
    },
    "darwin-amd64": {
        "opa": PinnedTool("opa", "v1.4.2", _OPA + "opa_darwin_amd64",
                          "5509df39af8bbfb6518f05c7f32966ffc19e6af9f4657ca2fb30405d6256ff7c", "darwin-amd64"),
        "cosign": PinnedTool("cosign", "v2.5.0", _COSIGN + "cosign-darwin-amd64",
                             "d61cc50f6f32c2b63cb81cd8a935e5dd1be8520d639242031a1102092bee44d4", "darwin-amd64"),
    },
}

_SYSTEMS = {"linux": "linux", "darwin": "darwin"}
_MACHINES = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}


def host_platform(system: str | None = None, machine: str | None = None) -> str:
    """The pin table key of this host (or of the given system/machine); `Unavailable` when nothing is pinned for it."""
    system = platform.system() if system is None else system
    machine = platform.machine() if machine is None else machine
    key = f"{_SYSTEMS.get(system.lower(), system.lower())}-{_MACHINES.get(machine.lower(), machine.lower())}"
    if key not in PLATFORM_PINS:
        raise Unavailable(f"no pinned policy tools for platform {system}/{machine} (supported: "
                          f"{', '.join(sorted(PLATFORM_PINS))})")
    return key


def pins(plat: str | None = None) -> dict[str, PinnedTool]:
    """The pinned tools of `plat` (default: this host); unknown platforms are refused."""
    key = host_platform() if plat is None else plat
    if key not in PLATFORM_PINS:
        raise Unavailable(f"no pinned policy tools for platform {key!r}")
    return PLATFORM_PINS[key]


# Names of the pinned tools (the same on every supported platform).
PINS: dict[str, PinnedTool] = PLATFORM_PINS["linux-amd64"]


def cache_dir() -> Path:
    return Path(os.environ.get("ASMH_TOOL_CACHE") or Path.home() / ".cache" / "asmh" / "bin")


def cached_path(name: str, plat: str | None = None) -> Path:
    pin = pins(plat)[name]
    return cache_dir() / f"{pin.name}-{pin.version}-{pin.platform}"


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_VERIFIED: dict[tuple[str, int, int], str] = {}


def tool_path(name: str, plat: str | None = None) -> str:
    """Path of this platform's pinned binary after its digest check (cached per path, size and mtime)."""
    if name not in PINS:
        raise Unavailable(f"tool {name!r} is not pinned")
    pin = pins(plat)[name]
    p = cached_path(name, pin.platform)
    try:
        st = p.stat()
    except OSError:
        raise Unavailable(f"{name} {pin.version} ({pin.platform}) is not installed at {p} "
                          "(run tools/fetch_policy_tools.py)")
    key = (str(p), st.st_size, st.st_mtime_ns)
    if _VERIFIED.get(key) != pin.sha256:
        digest = file_sha256(p)
        if digest != pin.sha256:
            raise Unavailable(f"{name} at {p} has digest {digest}, pinned {pin.sha256} for {pin.platform}")
        _VERIFIED[key] = digest
    if not os.access(p, os.X_OK):
        raise Unavailable(f"{name} at {p} is not executable")
    return str(p)
