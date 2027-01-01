"""Scripted model provider for adapter tests: speaks the Anthropic Messages streaming protocol on a Unix socket and
answers from a fixed script (tool calls, then a final text). It replaces only the model, so the real Pi runtime, the
real ASMH extension, shim, tools, sandbox and B2 endpoints are exercised without a model key. It never counts as
evidence about model behaviour; real-model runs happen on the KVM runner through the gateway."""
from __future__ import annotations

import hashlib
import json
import os
import re
import socketserver
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any


def _sse(events: list[dict[str, Any]]) -> bytes:
    return b"".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode() for e in events)


# Checkpoint 24 CP23-03: B's gateway settles a call below its maximum only when the reported output_tokens covers
# the generated content the answer carries at no more than asmh.security.gateway.PROTOCOL.output_bytes_per_token
# bytes a token (tests/dev/test_cp24_gateway_protocol.py checks the two stay equal). The scripted model reports what a
# provider would: about 4 bytes a token, at least 5. CP33-IR07: it used to report the gateway's own limit exactly, without the
# 2 bytes of a tool call's opening "input": {}, so 1 answer in 32 was refused as low usage and booked at its maximum.
OUTPUT_BYTES_PER_TOKEN = 64
TYPICAL_BYTES_PER_TOKEN = 4


def output_tokens(events: list[dict[str, Any]], most: Any = None) -> int:
    """``most``: the request's max_tokens; no provider reports a longer answer than was asked for."""
    n = 0
    for e in events:
        d = e.get("delta") if e.get("type") == "content_block_delta" else None
        if isinstance(d, dict):
            n += len(str(d.get("text") or d.get("partial_json") or d.get("thinking") or "").encode("utf-8"))
        if (e.get("content_block") or {}).get("type") == "tool_use":
            n += len(json.dumps(e["content_block"]["input"]))
    said = max(5, -(-n // TYPICAL_BYTES_PER_TOKEN))
    return max(min(said, most), -(-n // OUTPUT_BYTES_PER_TOKEN)) if type(most) is int else said


def turn_events(turn: dict[str, Any], n: int, model: str = "scripted", most: Any = None) -> list[dict[str, Any]]:
    """`model`: the model the answer names; a provider names the request's (checkpoint 25 CP24-02), so the server
    below passes it."""
    ev = [{"type": "message_start", "message": {"id": f"msg_{n}", "type": "message", "role": "assistant",
                                                "model": model, "content": [], "stop_reason": None,
                                                "stop_sequence": None,
                                                "usage": {"input_tokens": turn.get("input_tokens", 10), "output_tokens": 1,
                                                          "cache_creation_input_tokens": 0,
                                                          "cache_read_input_tokens": 0}}}]
    i = 0
    if turn.get("thinking"):                         # bound to the conversation before it, as the provider binds it (`unbound`)
        ev += [{"type": "content_block_start", "index": i, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
               {"type": "content_block_delta", "index": i, "delta": {"type": "thinking_delta", "thinking": turn["thinking"]}},
               {"type": "content_block_delta", "index": i, "delta": {"type": "signature_delta", "signature": turn["signature"]}},
               {"type": "content_block_stop", "index": i}]
        i += 1
    for k, call in enumerate(turn.get("tools", [])):
        ev += [{"type": "content_block_start", "index": i,
                "content_block": {"type": "tool_use", "id": f"toolu_{n}_{k}", "name": call["name"], "input": {}}},
               {"type": "content_block_delta", "index": i,
                "delta": {"type": "input_json_delta", "partial_json": call["raw"] if "raw" in call else json.dumps(call["input"])}},
               {"type": "content_block_stop", "index": i}]
        i += 1
    if turn.get("text"):
        ev += [{"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}},
               {"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": turn["text"]}},
               {"type": "content_block_stop", "index": i}]
    stop = turn.get("stop") or ("tool_use" if turn.get("tools") else "end_turn")   # "stop": e.g. max_tokens
    ev += [{"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
            "usage": {"output_tokens": output_tokens(ev, most)}}, {"type": "message_stop"}]
    return ev


def _bound_to(messages: list[dict[str, Any]]) -> str:
    """The signature of thinking that follows `messages`: their exact content, cache markers apart."""
    def said(o):
        if isinstance(o, dict):
            return {k: said(v) for k, v in o.items() if k != "cache_control"}
        return [said(v) for v in o] if isinstance(o, list) else o
    plain = [{**m, "content": [{"type": "text", "text": m["content"]}] if isinstance(m["content"], str) else said(m["content"])}
             for m in messages]
    return "bound:" + hashlib.sha256(json.dumps(plain, sort_keys=True).encode()).hexdigest()


def unbound(messages: list[dict[str, Any]]) -> list[int]:
    """The messages whose thinking was produced after another conversation than the one now before it: the provider refuses them."""
    return [i for i, m in enumerate(messages) if isinstance(m.get("content"), list) and any(
        b.get("type") == "thinking" and b.get("signature") != _bound_to(messages[:i]) for b in m["content"])]


class _Srv(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class ScriptedModel:
    def __init__(self, sock_path: Path, script: list[dict[str, Any]]):
        self.path, self.script, self.requests = Path(sock_path), list(script), []
        self._n = 0
        self._lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_POST(self):                      # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                with outer._lock:
                    outer.requests.append(body)
                    turn, n = outer._next(body)
                if turn.get("thinking"):
                    turn = {**turn, "signature": _bound_to(body["messages"])}
                if unbound(body.get("messages") or []):
                    turn = {"refused": [400, "invalid_request_error"]}
                m = body.get("model") if isinstance(body, dict) else None
                events = turn_events(turn, n, m if isinstance(m, str) and m else "scripted", body.get("max_tokens"))
                if turn.get("broken"):              # the provider's stream ends on an error event, the answer unfinished
                    events = [*events[:-2], {"type": "error", "error": {"type": turn["broken"], "message": "scripted"}}]
                data = _sse(events)
                if turn.get("refused"):             # {"refused": [529, "overloaded_error"]}: the provider's error object
                    data = json.dumps({"type": "error", "error": {"type": turn["refused"][1], "message": (turn["refused"][2:] or ["scripted"])[0]},
                                       "request_id": f"req_{n}"}).encode()
                status = turn["refused"][0] if turn.get("refused") else 200
                ctype = "application/json" if turn.get("refused") else "text/event-stream"
                if turn.get("bytes"):               # {"bytes": [status, content type, text]}: whatever a provider or proxy sent
                    status, ctype, data = turn["bytes"][0], turn["bytes"][1], turn["bytes"][2].encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

        self.retries: list[str] = []
        if self.path.exists():
            self.path.unlink()
        self.srv = _Srv(str(self.path), H)
        os.chmod(self.path, 0o666)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def _next(self, body: dict[str, Any]) -> tuple[dict[str, Any], int]:
        """The next turn. A `{"retry": tool_call, "on": text, "max": k}` entry re-issues the tool call (as a real model
        would after a transient refusal) while the last tool result contains `on` (a text, or a list of texts: any of
        them), at most k times, then is skipped.
        A turn with `"fill_sha": true` has `{{sha}}` replaced by the 40-hex commit id in the last tool result."""
        while True:
            n = self._n
            turn = self.script[n] if n < len(self.script) else {"text": "done"}
            if "retry" not in turn:
                self._n += 1
                turn = _fill_ids(turn, body)
                if turn.get("fill_sha"):            # {{sha}} = the commit the last tool result printed (git rev-parse)
                    m = re.search(r"\b[0-9a-f]{40}\b", _last_tool_result(body))
                    turn = json.loads(json.dumps({k: v for k, v in turn.items() if k != "fill_sha"})
                                      .replace("{{sha}}", m.group(0) if m else "{{sha}}"))
                return turn, n
            last = _last_tool_result(body)
            on = (turn["on"],) if isinstance(turn["on"], str) else tuple(turn["on"])
            if any(t in last for t in on) and turn.setdefault("_tries", 0) < turn["max"]:
                turn["_tries"] += 1
                self.retries.append(last)
                return {"tools": [turn["retry"]]}, n
            self._n += 1

    def tool_results(self) -> list[str]:
        """Text of every tool_result the runtime sent back to the model, in order."""
        out = []
        seen = 0
        for req in self.requests:
            msgs = req.get("messages", [])
            res = [c for m in msgs if m.get("role") == "user" and isinstance(m.get("content"), list)
                   for c in m["content"] if c.get("type") == "tool_result"]
            for c in res[seen:]:
                content = c.get("content")
                out.append(content if isinstance(content, str) else
                           "".join(x.get("text", "") for x in content or []))
            seen = len(res)
        return out

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


def _last_tool_result(body: dict[str, Any]) -> str:
    msgs = body.get("messages") or []
    for m in reversed(msgs):
        if m.get("role") == "user" and isinstance(m.get("content"), list):
            res = [c for c in m["content"] if c.get("type") == "tool_result"]
            if res:
                c = res[-1].get("content")
                return c if isinstance(c, str) else "".join(x.get("text", "") for x in c or [])
    return ""


ID_LINE = {"run_id": re.compile(r"\brun_id = (run_[0-9A-HJKMNP-TV-Z]{26})"),
           "task_id": re.compile(r"\btask_id = (tsk_[0-9A-HJKMNP-TV-Z]{26})")}


def _fill_ids(turn: dict[str, Any], body: dict[str, Any]) -> dict[str, Any]:
    """`{{run_id}}` / `{{task_id}}` in a turn are what a real model copies from the context item `id-references`
    (`run_id = ..., task_id = ...`) in the prompt it was sent; left as they are when the prompt does not state them."""
    raw = json.dumps(turn)
    if "{{run_id}}" not in raw and "{{task_id}}" not in raw:
        return turn
    text = json.dumps(body)
    for k, rx in ID_LINE.items():
        m = rx.search(text)
        if m:
            raw = raw.replace("{{" + k + "}}", m.group(1))
    return json.loads(raw)
