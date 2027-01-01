"""The length of an HTTP request body, for every server of the control plane that reads one.

A header is the client's word: a negative number made `rfile.read(-1)` wait for the connection's end (a held thread per
request), and a value that is no number ended the handler thread without an answer (SEC-12)."""
from __future__ import annotations

from typing import Any


class BodyTooLarge(ValueError):
    """More than the server takes in one request: it answers 413, and closes like for every other ValueError."""


def body_length(headers: Any, limit: int) -> int:
    """The declared body length (0 when none is declared), at most `limit` bytes: a server keeps the whole body in memory, and
    the sender may be a sandbox (FR-13-1). ValueError: not one plain decimal number, or a body whose length is not declared this
    way (Transfer-Encoding); the server answers 400 and closes the connection, because the unread body would be taken for the
    next request."""
    if headers.get("Transfer-Encoding"):
        raise ValueError("a request body needs a Content-Length, not a Transfer-Encoding")
    got = headers.get_all("Content-Length") or []
    if not got:
        return 0
    if len(set(got)) != 1 or not (got[0].strip().isascii() and got[0].strip().isdecimal()):
        raise ValueError("Content-Length is not one non-negative number")
    n = int(got[0]) if len(got[0]) < 20 else limit + 1
    if n > limit:
        raise BodyTooLarge(f"request body above {limit} bytes")
    return n
