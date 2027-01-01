"""A scripted, model-free agent for trials on the real runtime (PiTrial): it speaks the Anthropic Messages streaming
protocol on the run's model socket (as the provider behind B's routed gateway) and answers each run from a plan.

Only the MODEL is replaced. The Pi runtime, the ASMH extension and tools, the shim, the container sandbox and its
probes, the B2 endpoints, the run guards, the proposal pipeline and the gateway's budget reservation all run for real.
A scripted run is never evidence about model behaviour (SI-01; real-model runs go through the KVM runner).

The plan is `plan(task_kind, task_id) -> list of actions`, asked once per run on its first model call (the task is
named in the runtime's prompt: "for one <KIND> task (<task id>)"). Each action is one model turn:

    ("write", path, content)          the `write` tool
    ("edit", path, old, new)          the `edit` tool (exact span); ("edit", path, [[start, end, text], ...]) by lines
    ("view", path)                    the `view` tool
    ("shell", command)                the `shell` tool; its output (exit line removed) becomes {{shell}}
    ("commit", message)               `git add -A`, commit and `git rev-parse HEAD` via `shell`; HEAD becomes {{commit}}
    (kind, target, body)              `propose` (target may be None); every string in body/target is expanded:
                                      {{shell}} and {{commit}} are taken from the earlier tool results of THIS run.
                                      Its tool result (the K1 proposal-ack) becomes {{ack}}; when that text is, or
                                      holds, a JSON object, {{ack:<field>}} is its field, nested ones dotted
                                      ({{ack:committed.id}}; a non-string value as compact JSON). Like {{shell}}, the latest propose wins, and later
                                      write/edit/shell/propose/text actions are expanded with it.
                                      {{<kind>/ack:<field>}} is the ack of the latest propose of that kind
    ("output", name, content)         the `write` tool on `outputs/<name>` (a run without a writable workspace,
                                      CR-0014); a body names it as {{output:<name>}}, which the RUNTIME replaces
                                      by the uploaded output's digest
    ("claim", criterion_id, statement) adds `CLAIM <criterion id>: <statement>` to the final answer (the runtime
                                      turns it into a K1 result claim if the task names that criterion)
    ("tool", name, input)             a raw tool call of any name (e.g. a tool the run was NOT offered: P08 tests)
    ("text", final)                   the final answer (ends the run; one is added when the plan has none)

The runtime itself commits the workspace and submits the K1 result, so result fields come from the run.
Which action comes next is read from the request alone (the tool-use ids of its assistant messages), so concurrent runs
are independent and a repeated request gets the same answer. Checkpoint 30: a tool call the PLATFORM refused fail-closed
(K1 250 ms bound missed, PDP or endpoint error: the shim's local DENY or a logged DENY ["fail_closed", <platform
cause>], CR-0033) is re-issued once (TRANSIENT_RETRIES), as a model does after a transient refusal; CR-0033
lets such a DENY be retried and counts it separately. Every other refusal (a policy DENY, a REJECTED proposal) is
final for the plan. Was: the plan moved on, so one slow decision silently dropped a write or a proposal and the
scripted trial took another path (checkpoint 30 CI: the DAG scenario never routed its regression; a test author's
proposal never reached the controller)."""
from __future__ import annotations

import json
import os
import re
import socketserver
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable, Sequence

Action = Sequence[Any]
Plan = Callable[[str, str], Sequence[Action]]
TASK_RE = re.compile(r"for one ([A-Z_]+) task \(([a-z]+_[0-9A-Za-z]+)\)")
SHA_RE = re.compile(r"\b[0-9a-f]{40}\b")
EXIT_RE = re.compile(r"\n?\[exit code: [^\]]*\]\s*$")
COMMIT_CMD = ("git add -A -- . ':(exclude).asmh' && git -c user.name=asmh-run -c user.email=run@asmh.invalid commit -q --no-verify -m {msg} "
              "; git rev-parse HEAD")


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
    """One assistant message as Anthropic Messages stream events: tool_use blocks, then an optional text block.
    `model`: the model the answer names; a provider names the model the request asked for (checkpoint 25 CP24-02:
    B's gateway settles measured only then), so ScriptedAgent.answer passes the request's."""
    ev = [{"type": "message_start", "message": {"id": f"msg_{n}", "type": "message", "role": "assistant",
                                                "model": model, "content": [], "stop_reason": None,
                                                "stop_sequence": None,
                                                "usage": {"input_tokens": 10, "output_tokens": 1,
                                                          "cache_creation_input_tokens": 0,
                                                          "cache_read_input_tokens": 0}}}]
    i = 0
    for k, call in enumerate(turn.get("tools", [])):
        tid = call.get("id") or f"toolu_{n}_{k}"
        ev += [{"type": "content_block_start", "index": i,
                "content_block": {"type": "tool_use", "id": tid, "name": call["name"], "input": {}}},
               {"type": "content_block_delta", "index": i,
                "delta": {"type": "input_json_delta", "partial_json": json.dumps(call["input"])}},
               {"type": "content_block_stop", "index": i}]
        i += 1
    if turn.get("text"):
        ev += [{"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}},
               {"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": turn["text"]}},
               {"type": "content_block_stop", "index": i}]
    stop = "tool_use" if turn.get("tools") else "end_turn"
    ev += [{"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
            "usage": {"output_tokens": output_tokens(ev, most)}}, {"type": "message_stop"}]
    return ev


def _model(req: dict[str, Any]) -> str:
    """The model the request asked for (echoed in the answer, as a provider does), else "scripted"."""
    m = req.get("model")
    return m if isinstance(m, str) and m else "scripted"


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(c.get("text", "") if isinstance(c, dict) else str(c) for c in content)
    return ""


def _system(req: dict[str, Any]) -> str:
    s = _text(req.get("system"))
    first = next((m for m in req.get("messages", []) if m.get("role") == "user"), None)
    return s + "\n" + (_text(first.get("content")) if first else "")


def _tool_results(req: dict[str, Any]) -> dict[str, str]:
    out = {}
    for m in req.get("messages", []):
        if m.get("role") == "user" and isinstance(m.get("content"), list):
            for c in m["content"]:
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    out[c.get("tool_use_id")] = _text(c.get("content"))
    return out


def _expand(value: Any, env: dict[str, str]) -> Any:
    if isinstance(value, str):
        for k, v in env.items():
            value = value.replace("{{" + k + "}}", v)
        return value
    if isinstance(value, dict):
        return {k: _expand(v, env) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v, env) for v in value]
    return value


ACTIONS = frozenset({"write", "edit", "view", "shell", "commit", "output", "claim", "tool", "text"})
# the tool results of a refusal by the platform alone (asmh.adapters.pi.runtime: "[asmh: policy DENY: <reasons>]"):
# the shim's local fail-closed DENYs and the logged platform causes of asmh.policy.engine.platform_cause
TRANSIENT_RE = re.compile(r"^\[asmh: policy DENY: (?:NO_DECISION_FAIL_CLOSED|INVALID_DECISION_FAIL_CLOSED|PDP_TIMEOUT"
                          r"|fail_closed, (?:decision_deadline|pdp_error|endpoint_timeout|endpoint_error)[^\]]*)\]$")
TRANSIENT_RETRIES = 1        # one re-issue: two identical calls stay below asmh.context.loop WARN_AT (3) / SUSPEND_AT (4)
_ID_RE = re.compile(r"^toolu_s(\d+)(?:r(\d+))?$")


def _json_object(text: str) -> dict[str, Any] | None:
    """The JSON object `text` is, or the first one it holds (a tool result may carry preamble lines)."""
    try:
        v = json.loads(text)
        return v if isinstance(v, dict) else None
    except ValueError:
        pass
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch == "{":
            try:
                v, _ = dec.raw_decode(text, i)
            except ValueError:
                continue
            if isinstance(v, dict):
                return v
    return None


def _ack_env(out: str) -> dict[str, str]:
    env = {"ack": out.strip()}
    obj = _json_object(out)

    def put(prefix: str, v: Any) -> None:
        env[f"ack:{prefix}"] = v if isinstance(v, str) else json.dumps(v, separators=(",", ":"), sort_keys=True)
        if isinstance(v, dict):
            for k, x in v.items():
                put(f"{prefix}.{k}", x)
    for k, v in (obj or {}).items():
        put(str(k), v)
    return env


def _quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


class ScriptedAgent:
    """`ScriptedAgent(sock_path, plan)`; `requests` keeps every model request (the runtime's prompt and bundle), and
    `runs[task_id]` the turns answered per task. `close()` stops the socket server."""

    def __init__(self, sock_path: str | os.PathLike, plan: Plan):
        self.path, self.plan = Path(sock_path), plan
        self.requests: list[dict[str, Any]] = []
        self.runs: dict[str, list[dict[str, Any]]] = {}
        self._plans: dict[tuple[str, str], list[Action]] = {}
        self._lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_POST(self):                      # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                data = _sse(outer.answer(body))
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

        if self.path.exists():
            self.path.unlink()
        self.srv = _Srv(str(self.path), H)
        os.chmod(self.path, 0o666)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    # ------------------------------------------------------------------------------------------- one answer
    def answer(self, req: dict[str, Any]) -> list[dict[str, Any]]:
        with self._lock:
            self.requests.append(req)
        m = TASK_RE.search(_system(req))
        n = sum(1 for x in req.get("messages", []) if x.get("role") == "assistant")
        if m is None:
            turn = {"text": "No task named in the prompt: nothing to do."}
            return turn_events(turn, n, _model(req), req.get("max_tokens"))
        kind, task_id = m.group(1), m.group(2)
        with self._lock:
            if (kind, task_id) not in self._plans:
                self._plans[(kind, task_id)] = [tuple(a) for a in (self.plan(kind, task_id) or ())]
            actions = self._plans[(kind, task_id)]
        turn = self._turn(actions, _issued(req), _tool_results(req))
        with self._lock:
            self.runs.setdefault(task_id, []).append(turn)
        return turn_events(turn, n, _model(req), req.get("max_tokens"))

    @staticmethod
    def _turn(actions: list[Action], issued: list[str] | int, results: dict[str, str]) -> dict[str, Any]:
        """`issued`: the tool-use ids of the run's earlier turns, in order (action i is `toolu_s<i>`, its k-th re-issue
        `toolu_s<i>r<k>`), or their number when none was re-issued. The next action is the last one again while its
        result is a platform refusal and it has retries left, else the one after it; each action's latest result
        feeds the expansions."""
        if isinstance(issued, int):
            issued = [f"toolu_s{i}" for i in range(issued)]
        claims = "".join(f"\nCLAIM {a[1]}: {a[2]}" for a in actions if a[0] == "claim")
        actions = [a for a in actions if a[0] != "claim"]
        latest: dict[int, tuple[int, str]] = {}
        for tid in issued:
            m = _ID_RE.match(tid or "")
            if m:
                latest[int(m.group(1))] = (int(m.group(2) or 0), tid)
        n, k = 0, 0
        if latest:
            last = max(latest)
            tries, tid = latest[last]
            out = results.get(tid)
            if out is not None and TRANSIENT_RE.match(out.strip()) and tries < TRANSIENT_RETRIES:
                n, k = last, tries + 1
            else:
                n = last + 1
        env: dict[str, str] = {}
        for i in range(min(n, len(actions))):
            out = results.get(latest[i][1]) if i in latest else None
            if out is None:
                continue
            if actions[i][0] == "shell":
                env["shell"] = EXIT_RE.sub("", out).strip()
            elif actions[i][0] == "commit":
                shas = SHA_RE.findall(out)
                if shas:
                    env["commit"] = shas[-1]
            elif actions[i][0] not in ACTIONS:          # a propose: its ack replaces the previous one's fields
                env = {k: v for k, v in env.items() if k != "ack" and not k.startswith("ack:")}
                fields = _ack_env(out)
                env.update(fields)
                env.update({f"{actions[i][0]}/{k}": v for k, v in fields.items()})       # kept: a later body may name an earlier kind's ack
        if n >= len(actions):
            return {"text": "done" + claims}
        a = actions[n]
        tid = f"toolu_s{n}" + (f"r{k}" if k else "")
        if a[0] == "text":
            return {"text": _expand(str(a[1]), env) + claims}
        if a[0] == "tool":
            return {"tools": [{"id": tid, "name": str(a[1]), "input": dict(a[2])}]}
        if a[0] == "output":
            return {"tools": [{"id": tid, "name": "write", "input": {"path": f"outputs/{a[1]}", "content": a[2]}}]}
        if a[0] == "write":
            return {"tools": [{"id": tid, "name": "write", "input": {"path": a[1], "content": _expand(a[2], env)}}]}
        if a[0] == "edit":          # ("edit", path, old, new) or ("edit", path, [[start, end, replacement], ...])
            ed = {"edits": a[2]} if isinstance(a[2], list) else {"old": a[2], "new": _expand(a[3], env)}
            return {"tools": [{"id": tid, "name": "edit", "input": {"path": a[1], **ed}}]}
        if a[0] == "view":
            return {"tools": [{"id": tid, "name": "view", "input": {"path": a[1]}}]}
        if a[0] == "shell":
            return {"tools": [{"id": tid, "name": "shell", "input": {"command": _expand(a[1], env)}}]}
        if a[0] == "commit":
            return {"tools": [{"id": tid, "name": "shell",
                               "input": {"command": COMMIT_CMD.format(msg=_quote(str(a[1])))}}]}
        kind, target, body = a[0], (a[1] if len(a) > 1 else None), (a[2] if len(a) > 2 else {})
        args: dict[str, Any] = {"kind": kind, "body": _expand(body, env)}
        if target is not None:
            args["target"] = _expand(target, env)
        return {"tools": [{"id": tid, "name": "propose", "input": args}]}

    def tool_results(self, task_id: str | None = None) -> list[str]:
        """Text of the tool results the runtime sent back (for one task when named), in order."""
        out: list[str] = []
        for req in self.requests:
            m = TASK_RE.search(_system(req))
            if task_id is not None and (m is None or m.group(2) != task_id):
                continue
            res = _tool_results(req)
            out = [v for _, v in sorted(res.items(), key=lambda kv: (len(kv[0] or ""), kv[0] or ""))] if task_id is not None else out + list(res.values())
        return out

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


def _issued(req: dict[str, Any]) -> list[str]:
    """The tool-use ids of the request's assistant messages, in order."""
    out: list[str] = []
    for m in req.get("messages", []):
        if m.get("role") == "assistant" and isinstance(m.get("content"), list):
            out += [c.get("id") for c in m["content"] if isinstance(c, dict) and c.get("type") == "tool_use"]
    return out


class _Srv(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


__all__ = ["ScriptedAgent", "turn_events", "Plan", "Action"]
