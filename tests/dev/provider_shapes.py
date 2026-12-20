"""Provider-shaped answers for the offline provider doubles (checkpoint 25 CP24-02).

B's gateway settles a call measured only when the answer has the pinned protocol's STRICT shape
(asmh.security.gateway.PROTOCOL: a message id, the request's model, typed content blocks, stop_reason and
stop_sequence, the four usage counts). These helpers build genuinely valid shapes, so a double settles measured
because it is valid, never because the checker is loose. Synthetic, from the provider's documented protocol: no real
provider capture exists in the repository and none is imitated here."""
from __future__ import annotations

import itertools
import json
from typing import Any

_ids = itertools.count(1)


def request_model(request: bytes | str | dict) -> str:
    """The model a request asked for (a provider's answer names it)."""
    req = request if isinstance(request, dict) else json.loads(request)
    return req["model"]


def message(request: bytes | str | dict, usage: dict[str, Any], *, content: list | None = None,
            stop: str = "end_turn") -> dict[str, Any]:
    """A complete non-streaming Messages answer to `request`."""
    return {"id": f"msg_{next(_ids)}", "type": "message", "role": "assistant", "model": request_model(request),
            "content": [{"type": "text", "text": "ok"}] if content is None else content, "stop_reason": stop,
            "stop_sequence": None, "usage": usage}


def message_json(request: bytes | str | dict, usage: dict[str, Any], **kw: Any) -> bytes:
    return json.dumps(message(request, usage, **kw)).encode()


def message_sse(request: bytes | str | dict, start_usage: dict[str, Any], output_tokens: int, *,
                text: str | None = "ok", stop: str = "end_turn") -> bytes:
    """A complete streamed Messages answer to `request`: message_start (with `start_usage`), an optional text block,
    message_delta (cumulative `output_tokens`, the stop reason), message_stop."""
    start = message(request, start_usage, content=[], stop=stop)
    start["stop_reason"] = None
    ev: list[dict[str, Any]] = [{"type": "message_start", "message": start}]
    if text is not None:
        ev += [{"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
               {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
               {"type": "content_block_stop", "index": 0}]
    ev += [{"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
            "usage": {"output_tokens": output_tokens}}, {"type": "message_stop"}]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in ev).encode()
