"""One request with a body over an open connection, and its answer. A server may answer before it has read the whole body (a rate limit, a
body that is too large) and close: the write then fails although the answer is already here. It is read, so that a refusal counts as the
refusal it is and not as a lost answer."""
from __future__ import annotations

import http.client
from collections.abc import Mapping

ANSWER_WAIT_S = 5.0                    # for the rest of an answer that began before the write failed


def post(conn: http.client.HTTPConnection, path: str, body: bytes, headers: Mapping[str, str] | None = None
         ) -> tuple[http.client.HTTPResponse, bytes]:
    """The response and its whole body. Raises what the write raised when no whole answer is behind it."""
    unsent = None
    try:
        conn.request("POST", path, body=body, headers=dict(headers or {}))
    except OSError as e:
        if conn.sock is None:                                 # never connected
            raise
        unsent = e
        conn.sock.settimeout(ANSWER_WAIT_S)
    try:
        r = conn.getresponse()
        return r, r.read()
    except (OSError, http.client.HTTPException) as e:
        raise unsent or e


__all__ = ["ANSWER_WAIT_S", "post"]
