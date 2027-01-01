#!/usr/bin/env python3
"""Fetch this platform's pinned OPA and cosign binaries (asmh/security/toolchain.py PLATFORM_PINS) into the tool
cache, checking SHA-256. Supported platforms: linux-amd64, darwin-arm64 (Apple silicon), darwin-amd64 (Intel Mac);
anything else is refused. A download whose digest differs from the pin is deleted and refused.

Usage: fetch_policy_tools.py [--check] [--path NAME]
  --check      only verify what is installed; exit 1 if anything is missing or has the wrong digest
  --path NAME  print only the verified path of NAME (e.g. `$(python3 tools/fetch_policy_tools.py --path cosign)`)
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from asmh.core.api import Unavailable  # noqa: E402
from asmh.security.toolchain import cached_path, file_sha256, pins  # noqa: E402


def _download(url: str, out) -> None:
    with urllib.request.urlopen(url, timeout=120) as resp:
        while chunk := resp.read(1 << 20):
            out.write(chunk)


def ensure(name: str, check_only: bool = False, *, plat: str | None = None, download=_download) -> Path:
    pin = pins(plat)[name]
    dest = cached_path(name, pin.platform)
    if dest.exists() and file_sha256(dest) == pin.sha256:
        return dest
    if check_only:
        raise SystemExit(f"{name} {pin.version} ({pin.platform}) missing or wrong digest at {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=f".{name}-")
    try:
        with os.fdopen(fd, "wb") as out:
            download(pin.url, out)
        got = file_sha256(Path(tmp))
        if got != pin.sha256:
            raise SystemExit(f"{name} ({pin.platform}): downloaded digest {got} != pinned {pin.sha256}")
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return dest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Download (or --check) the pinned policy tools")
    ap.add_argument("--check", action="store_true", help="download nothing; fail if a tool is absent or not the pinned one")
    ap.add_argument("--path", metavar="TOOL", help="print the path of one tool")
    args = ap.parse_args(argv)
    check = args.check                                     # V-IA-03: an unknown argument is refused, never a download
    try:
        table = pins()
    except Unavailable as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    if args.path is not None:
        name = args.path
        if name not in table:
            print(f"refused: {name!r} is not a pinned tool ({', '.join(sorted(table))})", file=sys.stderr)
            return 2
        print(ensure(name, check))
        return 0
    for name in sorted(table):
        print(name, table[name].version, table[name].platform, ensure(name, check))
    return 0


if __name__ == "__main__":
    sys.exit(main())
