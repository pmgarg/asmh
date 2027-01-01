"""The research run's web tool (S2.3.1; FR-RS-04, LLD C09.5): `fetch_source(url, first?)`.

The sandbox has no network. The call goes over the run's control socket to the control plane, whose research broker
decides (live research run, current lease, owner's source catalogue, deny floor), fetches, snapshots and logs, and
answers with the content inside its untrusted-data envelope. This module holds only the tool's name and argument check."""
from __future__ import annotations

from typing import Any, Mapping

FETCH_SOURCE = "fetch_source"
MAX_URL = 2000


def request_of(args: Mapping[str, Any]) -> tuple[str, int, str | None]:
    """(url, first, problem) of a model's call; problem None: it may be sent."""
    url, first = args.get("url"), args.get("first", 0)
    if not isinstance(url, str) or not url or len(url) > MAX_URL:
        return "", 0, f"fetch_source needs `url`, an https address of at most {MAX_URL} characters"
    if type(first) is not int or first < 0:
        return url, 0, "`first` is the character the window starts at (an integer, 0 or more)"
    return url, first, None


__all__ = ["FETCH_SOURCE", "MAX_URL", "request_of"]
