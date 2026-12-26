"""The length of an HTTP request body as its sender declares it (SEC-12)."""
from __future__ import annotations

from typing import Mapping


def content_length(headers: Mapping[str, str]) -> int:
    """The declared Content-Length (0: none). ValueError for anything but a plain decimal number (RFC 9110, 8.6): a negative number would
    make a server's `rfile.read(n)` wait for the end of a connection the client keeps open."""
    raw = (headers.get("Content-Length") or "0").strip()
    if not (raw.isascii() and raw.isdecimal() and len(raw) <= 18):
        raise ValueError(f"not a Content-Length: {raw[:40]!r}")
    return int(raw)
