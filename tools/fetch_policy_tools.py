#!/usr/bin/env python3
"""Fetch the pinned OPA and cosign binaries (asmh/security/toolchain.py PINS) into the tool cache, checking SHA-256.

Usage: fetch_policy_tools.py [--check]   (--check: only verify what is installed; exit 1 if anything is missing)
"""
from __future__ import annotations

import os
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from asmh.security.toolchain import PINS, cached_path, file_sha256  # noqa: E402


def ensure(name: str, check_only: bool = False) -> Path:
    pin, dest = PINS[name], cached_path(name)
    if dest.exists() and file_sha256(dest) == pin.sha256:
        return dest
    if check_only:
        raise SystemExit(f"{name} {pin.version} missing or wrong digest at {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=f".{name}-")
    try:
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(pin.url, timeout=120) as resp:
            while chunk := resp.read(1 << 20):
                out.write(chunk)
        got = file_sha256(Path(tmp))
        if got != pin.sha256:
            raise SystemExit(f"{name}: downloaded digest {got} != pinned {pin.sha256}")
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return dest


def main() -> int:
    check = "--check" in sys.argv[1:]
    for name in sorted(PINS):
        print(name, PINS[name].version, ensure(name, check))
    return 0


if __name__ == "__main__":
    sys.exit(main())
