"""In-sandbox side of the Pi adapter (S1.6.2, S1.16.7; FR-RT-11, FR-RT-12, FR-RT-16; LLD C11.2, C11.6).

`python3 -m asmh.adapters.pi.runtime /asmh/run/config.json` is the container's entry point. It is the shim: Pi runs
as its child with ONLY the harness tools (built-in tools, extensions, skills and context-file discovery are off; the
ASMH extension registers view, search, edit, write and shell), and every tool call comes back to this process over a
private socket, where the mandatory middleware runs before anything executes:

* mw.policy (before_tool_call): a B2 permission request; anything but ALLOW (including timeout) is a refusal;
* loop detector (C12.3): a repeated call is warned once, a fourth repeat suspends the run (LOOP_DETECTED);
* the tool itself: file tools through asmh.adapters.tools (fail-closed edit guard), shell through
  Shim.run_command (idle 60 s / absolute 600 s, process group killed, output capped at 2,000 tokens and offloaded);
* the context strategy (C12.2): before each model request, on the provider's token count of the last one (`next_request`);
* mw.secret_scan (after_tool_result): secret material and canaries are redacted before the result reaches Pi.

Model calls leave the sandbox only through the model socket (the gateway applies mw.budget). The run ends with a
K1 result: COMPLETED when Pi exits 0, FAILED with a failure class otherwise; usage tokens are booked by the gateway
(C17.4), the result carries the wall time.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Mapping

from asmh.adapters import proposal_tool as PT
from asmh.adapters import source_tool as ST
from asmh.adapters import tools as T
from asmh.adapters.container.stores import OUTPUTS_ROOT
from asmh.adapters.pi.channel import INCOMPLETE_ANSWER, NO_ANSWER, ModelTap, control_transport, forward_tcp_to_unix, serve_json
from asmh.adapters.sdk import warm_validators
from asmh.adapters.shim import CHARS_PER_TOKEN, RunRevoked, Shim, ShimConfig
from asmh.core.api import RUNTIME_PHASE, open_to_owner
from asmh.core.interfaces import ValidationError, record_digest
from asmh.context.api import (CONTRACT_KINDS, PROGRESS_STEP, SECRET_PATTERNS, ArchiveFailed, LoopDetector, Reminders, RepositoryContext, RunContext,
                              WorkState, fingerprint, is_overflow, paths_in)

MODEL_PORT = 18080
TOOL_SOCK = "/tmp/asmh-tools.sock"
SESSION_DIR = "/tmp/asmh-pi/sessions"      # Pi's session of this run (sandbox tmpfs): a refused completion continues it
# mw.completion_gate (CP17-01): the control plane refuses a COMPLETED result of a planner task that has not delivered
# its deliverable proposal (asmh.adapters.runflow COMPLETION_DELIVERABLES). The runtime gives the refusal back to the
# model as a new turn of the same Pi session; the Nth refused completion ends the run FAILED with class
# COMPLETION_GATE_FAILURE_CLASS, after which the frozen T09/T14/T15 retry bound applies. N is pending a focused CR.
COMPLETION_GATE_REFUSALS = 2
COMPLETION_GATE_FAILURE_CLASS = "OUTPUT_INVALID"
COMPLETION_GATE_MARK = "completion_gate"
EXT = Path(__file__).with_name("asmh_extension.ts")
REDACTED = "[asmh: redacted secret material]"



PI_CONFIG_DIR = ".pi"       # Pi 0.73 merges <cwd>/.pi/settings.json over the agent-dir settings (CONFIG_DIR_NAME)


def workspace_pi_config(ws: Path) -> list[str]:
    """Pi configuration in the workspace (a brownfield repository or a run could ship one): Pi would merge it over
    the harness's own settings, so its presence refuses the run."""
    d = Path(ws) / PI_CONFIG_DIR
    if not (d.exists() or d.is_symlink()):
        return []
    if d.is_symlink() or not d.is_dir():
        return [PI_CONFIG_DIR]
    return sorted(str(p.relative_to(ws)) for p in d.rglob("*"))[:5] or [PI_CONFIG_DIR + "/"]


# RUN-01: one retry layer. Pi's own default is 3 provider tries inside each of 4 agent tries, 12 calls for one failure within
# 21 seconds; here Pi asks again after 4, 8, 16, 32 and 64 seconds (two minutes), and its provider client never does.
PI_RETRY = {"enabled": True, "maxRetries": 5, "baseDelayMs": 4000, "provider": {"maxRetries": 0}}


def pi_settings(strategy: Mapping[str, Any]) -> dict[str, Any]:
    """Pi's global settings for the run (S1.8.2): compaction on or off as the adapter's selected context strategy
    says, and the retries. A run config without that strategy is refused (the runtime never falls back to Pi's own
    default)."""
    comp = (strategy.get("pi_settings") or {}).get("compaction")
    if not isinstance(comp, Mapping) or not isinstance(comp.get("enabled"), bool):
        raise SystemExit("asmh: the run config carries no context strategy for Pi (S1.8.2); refusing to start")
    return {"compaction": {"enabled": comp["enabled"]}, "retry": PI_RETRY}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def redact(text: str, canaries: list[str]) -> tuple[str, int]:
    n = 0
    for c in canaries:
        if c and c in text:
            n += text.count(c)
            text = text.replace(c, REDACTED)
    for p in SECRET_PATTERNS:
        text, k = p.subn(REDACTED, text)
        n += k
    return text, n


CLOSED = "unreadable"


class CommitRefused(Exception):
    """Git could not take the workspace as the run left it; the text is git's."""


def snapshot(root: Path) -> dict[str, str]:
    """The digest of every file of the workspace. What the agent closed against its own user is opened first (V-YDD-02: `chmod 000` on one
    file ended the whole run); a file that stays closed, one of another user or on a read-only mount, is CLOSED."""
    open_to_owner(root)
    out = {}
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root)
        if f.is_file() and not f.is_symlink() and not (rel.parts and rel.parts[0] in (".asmh", ".git", ".pi")):
            try:
                out[rel.as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
            except PermissionError:
                out[rel.as_posix()] = CLOSED
    return out


def git(ws: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-c", "safe.directory=*", "-c", "user.name=asmh-builder",
                           "-c", "user.email=builder@asmh.invalid", "-C", str(ws), *args],
                          capture_output=True, text=True, encoding="utf-8", errors="backslashreplace", timeout=120)


def commit_workspace(ws: Path, message: str, *, read_only: bool = False) -> str | None:
    """Commit the run's changes on the workspace branch (the result names this commit). Harness files under .asmh/
    stay out of the commit. Returns the commit SHA, or None when the workspace is not a git repository. A read-only
    workspace (planner, K5 start-request) cannot change: its result names the commit it was given. CommitRefused when git cannot
    take all of it (V-YDD-02): such a run never passes for one that changed nothing."""
    if not read_only:
        open_to_owner(ws)
        open_to_owner(ws / ".git", write=True)               # V-XCC-06: `chmod -R a-w .` takes git's own files too
    if git(ws, "rev-parse", "--is-inside-work-tree").returncode != 0:
        return None
    if read_only:
        r = git(ws, "rev-parse", "HEAD")
        return r.stdout.strip() if r.returncode == 0 else None
    excl = ws / ".git" / "info" / "exclude"
    try:
        if excl.exists() and not excl.is_file():
            raise CommitRefused(".git/info/exclude is no file")      # a pipe would hold the run for ever
        if excl.parent.is_dir() and b".asmh/" not in (excl.read_bytes() if excl.exists() else b""):
            with excl.open("ab") as f:
                f.write(b"\n.asmh/\n")
    except OSError as e:
        raise CommitRefused(f".git/info/exclude cannot be written: {type(e).__name__}") from e
    r = git(ws, "add", "-A")
    if r.returncode != 0:
        raise CommitRefused(r.stderr.strip()[-600:] or f"git add ended with {r.returncode}")
    if git(ws, "diff", "--cached", "--quiet").returncode != 0:
        r = git(ws, "commit", "-q", "--no-verify", "-m", message)
        if r.returncode != 0:
            return None
    r = git(ws, "rev-parse", "HEAD")
    return r.stdout.strip() if r.returncode == 0 else None


REFUSAL_SPAN_CHARS = 600             # run 18: the redacted refusal text kept on a propose span (asmh.tool.refusal)
OUTPUTS = Path(OUTPUTS_ROOT)        # CR-0014: a read-only run writes its outputs here (tmpfs, in the sandbox)
OUTPUT_REF = re.compile(r"\{\{output:([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)\}\}")
CLAIM_LINE = re.compile(r"^\s*CLAIM\s+(\S+?)\s*:\s*(.+?)\s*$", re.M)


def claims_of(text: str, criteria: Any) -> tuple[list[str], list[str]]:
    """K1 result claims from the final answer: each line `CLAIM <criterion id>: <statement>` for a criterion the
    task names becomes "<criterion id>: <statement>"; a line naming any other criterion is refused (returned apart)."""
    allowed = set(criteria or ())
    ok, refused = [], []
    for cid, stmt in CLAIM_LINE.findall(text or ""):
        (ok if cid in allowed else refused).append(f"{cid}: {stmt}"[:2000])
    return list(dict.fromkeys(ok)), refused



def modification_problem(tool: str, params: Mapping[str, Any], decision: Mapping[str, Any]) -> str | None:
    """P08 (checkpoint 12): a MODIFY decision is executed only when what runs IS the modified action. The runtime
    never rewrites a call into something else, so it accepts a modification only when the modified action is this
    tool with these params (bound by its own params digest), except for the one constraint the sandbox already
    enforces: shell `network: none` (the run has no network). Anything else is refused, never run as asked."""
    ma = decision.get("modified_action")
    if not isinstance(ma, Mapping) or ma.get("type") != "tool.call" or ma.get("target") != tool:
        return "modified action is another action"
    mp = ma.get("params")
    if not isinstance(mp, Mapping) or ma.get("params_digest") != record_digest(dict(mp)):
        return "modified params do not match their digest"
    mp = dict(mp)
    if mp == dict(params):
        return None
    if tool == "shell" and mp.get("network") == "none" and {k: v for k, v in mp.items() if k != "network"} == dict(params):
        return None
    return "the runtime cannot apply this modification"

class Runtime:
    context: RunContext | None = None         # the run's context strategy (FR-CX-02), from the start of the run
    repository: RepositoryContext | None = None    # nested repository context files, shown on first touch (A-P26-2)
    reminders = Reminders({})                 # FR-CX-04: none, unless the run's strategy has them
    context_failed: dict[str, str] | None = None   # the next request could not be prepared: the K1 failure

    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg
        self.outputs: dict[str, dict[str, Any]] = {}
        self.refused: Counter[str] = Counter()       # proposal (its first idempotency key) -> how often it was REJECTED in this run
        self.ws = Path(cfg.get("workspace", "/workspace"))
        self.pi: subprocess.Popen | None = None
        # the harness's own files (.asmh/: long outputs, archived history): in the outputs of a run whose workspace is read-only
        self.files: tuple[Path, str] = (self.ws, "") if cfg.get("workspace_mode") != "ro" else \
            (OUTPUTS, "outputs/" if cfg.get("outputs") else f"{OUTPUTS}/")
        self.shim = Shim(ShimConfig(run_id=cfg["run_id"], task_id=cfg["task_id"], project_id=cfg["project_id"],
                                    lease_id=cfg["lease_id"], fencing_token=int(cfg["fencing_token"]), workspace=self.ws,
                                    idle_s=int(cfg.get("idle_s", 60)), absolute_s=int(cfg.get("absolute_s", 600)),
                                    output_cap_tokens=int(cfg.get("output_cap_tokens", 2000)),
                                    files_root=self.files[0], files_prefix=self.files[1],
                                    files_shell=f"{OUTPUTS}/" if self.files[0] is OUTPUTS else "", phase=int(cfg.get("phase", RUNTIME_PHASE))),
                         control_transport(cfg["control_sock"], cfg["run_id"], cfg["token"]), stop_runtime=self._kill_pi)
        self.loop = LoopDetector(wall_clock_cap_s=cfg.get("wall_clock_cap_s"))
        self.work_state = WorkState(self.ws, OUTPUTS)
        self.reminders = Reminders(cfg.get("context_strategy") or {}, task=str(cfg.get("prompt") or ""))
        self.spent = {"tokens": 0, "cost_usd": 0.0}
        self.suspended: str | None = None
        self.config_refused: str | None = None    # a workspace-supplied Pi configuration was found (never applied)
        self.start_failed: str | None = None      # Pi could not be started at all (the reason, for the K1 result)
        self.last_model_call: dict[str, Any] | None = None   # the last call the model taps saw end, and when it began
        self._last_asked, self._taps = 0, []
        self._answered: dict[str, str | None] = {}           # tool call id -> why its call must not run (None: it may)
        self._answers = threading.Condition()
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.run_span = secrets.token_hex(8)          # K1 section 9: every runtime span hangs under asmh.run
        self._spans: list[dict[str, Any]] = []
        self._span_lock = threading.Lock()
        self.telemetry_errors = 0

    # ------------------------------------------------------------------------------------------- telemetry
    def span(self, name: str, start: float, end: float, attrs: Mapping[str, Any], *, root: bool = False) -> None:
        s = {"name": name, "span_id": self.run_span if root else secrets.token_hex(8), "start": _iso(start),
             "end": _iso(max(end, start)), "attributes": self.shim.span_attributes(**attrs)}
        if not root:
            s["parent_id"] = self.run_span
        with self._span_lock:
            self._spans.append(s)
            flush = len(self._spans) >= 25
        if flush:
            self.flush_spans()

    def step_span(self, step: str, details: Mapping[str, Any], *, failed: bool = False) -> None:
        """A step of the harness itself in the run's trace. K1's telemetry batch has a closed list of span names, and a batch with any
        other name is refused whole, the model calls in it too: the step is an `asmh.tool` span that took no time of the agent's."""
        now, args = time.time(), json.dumps(details, sort_keys=True, default=str)
        self.span("asmh.tool", now, now, {
            "asmh.tool.name": step, "asmh.tool.args_digest": f"sha256:{hashlib.sha256(args.encode()).hexdigest()}",
            "asmh.tool.exit_code": int(failed), "asmh.tool.output_bytes": 0,
            **{f"{step}.{k}": ",".join(map(str, v)) if isinstance(v, (list, tuple)) else v for k, v in details.items()}})

    def flush_spans(self) -> None:
        with self._span_lock:
            batch, self._spans = self._spans, []
        if not batch:
            return
        try:
            self.shim.emit(batch)
        except Exception as e:                        # telemetry loss is counted and logged, never fatal to the run
            self.telemetry_errors += 1
            print(f"asmh: telemetry batch lost: {type(e).__name__}: {e} {getattr(e, '__dict__', '')}"[:2000],
                  file=sys.stderr)

    def _tap(self) -> ModelTap:
        self._taps.append(ModelTap(self.model_call))
        return self._taps[-1]

    def model_call(self, call: Mapping[str, Any]) -> None:
        """One model call observed on the model socket (ModelTap): a gen_ai.client span with the usage split."""
        self.span("gen_ai.client", call["start"], call["end"], {
            "gen_ai.operation.name": "chat", "gen_ai.system": "anthropic",
            "gen_ai.request.model": call.get("model") or self.cfg["model_id"],
            "gen_ai.usage.input_tokens": call.get("input_tokens"),
            "gen_ai.usage.output_tokens": call.get("output_tokens"),
            "asmh.usage.cache_read_tokens": call.get("cache_read_tokens"),
            "asmh.usage.cache_write_tokens": call.get("cache_write_tokens"),
            "asmh.usage.reasoning_tokens": 0, "http.response.status_code": call.get("status"),
            "asmh.stop_reason": call.get("stop_reason"),
            "asmh.max_tokens": self.cfg.get("max_tokens"),
            "asmh.profile_max_output_tokens": self.cfg.get("profile_max_output_tokens"),
            **({"error.type": call["error"]} if call.get("error") else {})})
        if call["asked"] >= self._last_asked:          # a connection's end can report a call after the one that repeated it
            self._last_asked = call["asked"]
            self.last_model_call = {k: call.get(k) for k in ("status", "error", "error_message", "stop_reason", "lost")}
        cut = call.get("stop_reason") in CUT_OFF
        if cut:                                        # run 20: a cut-off answer is never silent
            print(f"asmh: model call stopped at {call['stop_reason']} ({self.cfg.get('max_tokens')}): the "
                  "answer, including any tool call in it, is truncated", file=sys.stderr)
        if self.context is not None:
            self.context.answered(call)
        self.reckon(call)
        tools = call.get("tools") or {}
        with self._answers:                            # RUN-02: known before Pi can ask for any of these tool calls
            self._answered.update({i: CUT_CALL if cut else None if whole else BROKEN_CALL for i, whole in tools.items()})
            self._answers.notify_all()
        error, status = call.get("error"), call.get("status")
        if error in FINAL_ERRORS or call.get("lost") or error and self.guarded() and is_overflow(call):  # RUN-01: asking again cannot help; a lost answer is booked at the maximum
            self._kill_pi()                            # (V-RA-01: the tap says so) and nothing more is paid for until it is resolved
        elif not error and status == 200:              # RUN-12 (LLD C12.3): the limit on malformed answers
            with self._lock:
                v = self.loop.observe_model_response(well_formed=not cut and all(tools.values()))
                if v.action == "SUSPEND" and not self.suspended:
                    self.suspended = v.reason
            if v.action == "SUSPEND":
                self._kill_pi()

    def reckon(self, call: Mapping[str, Any]) -> None:
        """How much of the run's budget its answered calls used, for the reminder only (FR-CX-04): the gateway's ledger is what counts."""
        budget = self.cfg.get("run_budget")
        if not budget:
            return
        n = {k: int(call.get(k) or 0) for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")}
        per = {"input_tokens": "input_per_mtok", "output_tokens": "output_per_mtok", "cache_read_tokens": "cached_input_per_mtok",
               "cache_write_tokens": "cache_write_per_mtok"}
        self.spent["tokens"] += sum(n.values())
        self.spent["cost_usd"] += sum(n[k] * float(budget["pricing"].get(p) or 0) for k, p in per.items()) / 1e6
        self.reminders.happened("budget", used=max(v / budget[k] if budget.get(k) else 0 for k, v in self.spent.items()))

    def remind(self) -> list[str]:
        """The optional reminders (S5.1.5) for the start of the next model turn; the run's trace names each."""
        with self._lock:
            before = len(self.reminders.sent)
            out = self.reminders.turn_preamble()
            new = self.reminders.sent[before:]
        for key in new:
            self.step_span("asmh.context.reminder", {"trigger": key.partition("/")[0]})
        return out

    def guarded(self) -> bool:
        return self.context is not None and self.context.on

    def next_request(self, messages: Any) -> dict[str, Any]:
        """FR-CX-02: what stands for the older messages of the request Pi is about to send (`RunContext.request`), or `stop`: a run
        whose history cannot be archived, or whose request cannot be prepared, sends nothing more."""
        try:
            return self.context.request(messages)
        except Exception as e:                         # noqa: BLE001 - whatever it was, the request is not sent
            cls = "ENVIRONMENT" if isinstance(e, ArchiveFailed) else "INFRASTRUCTURE"
            self.context_failed = {"class": cls, "detail": f"the run's context could not be prepared: {type(e).__name__}: {e}"[:2000]}
            print(f"asmh: {self.context_failed['detail']}", file=sys.stderr)
            threading.Thread(target=self._kill_pi, daemon=True).start()
            return {"stop": self.context_failed["detail"]}

    def _compacted(self, rec: Mapping[str, Any]) -> None:
        self.step_span("asmh.context.compact", rec)
        self.reminders.happened("compacted")
        print(f"asmh: context {rec['strategy']} (stage {rec['stage']}, {rec['source']}): {rec['before_tokens']} -> about "
              f"{rec['after_tokens_estimate']} tokens; history in {rec['archive']}", file=sys.stderr)

    def call_problem(self, call_id: str) -> str | None:
        """RUN-02: why this tool call must not run. Pi repairs a tool call that was cut off or is not valid JSON and asks for
        it as if it were whole; the tap saw what the model really sent. Pi can act on the last event before the tap has the
        end of the response, so an id not known yet is waited for; one that stays unknown is refused."""
        with self._answers:
            self._answers.wait_for(lambda: call_id in self._answered, timeout=ANSWER_WAIT_S)
            return self._answered.get(call_id, UNKNOWN_CALL)

    def _kill_pi(self) -> None:
        p = self.pi
        if p is not None and p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    # ------------------------------------------------------------------------------------------- tool calls
    def root_for(self, args: Mapping[str, Any]) -> Any:
        """The directory a file tool's path is under: the run's outputs (CR-0014) or the working directory."""
        if self.cfg.get("outputs") and str(args.get("path", "")).startswith("outputs/"):
            return OUTPUTS
        return self.ws

    def permission_requests(self, name: str, args: dict[str, Any]) -> list[tuple[str, dict[str, Any]]] | None:
        return T.permission_requests(self.read_text, name, args)

    def read_text(self, path: str) -> str:
        """A file as the file tools read it (outputs/... from the run's outputs): edit permission requests name it."""
        if self.root_for({"path": path}) is OUTPUTS:
            return T.reader(OUTPUTS)(path[len("outputs/"):])
        return T.reader(self.ws)(path)

    def tool(self, name: str, args: dict[str, Any], call_id: str | None = None) -> dict[str, Any]:
        """One tool call from Pi: whole as the model sent it (`call_id`), policy, loop detector, execution, secret scan.
        Returns {text, isError} and `reminders` for the start of the next model turn: the loop detector's, and the repository's context
        files for a folder the call was the first to touch, and the optional ones (FR-CX-04)."""
        problem = self.call_problem(call_id) if call_id is not None else None
        if problem:
            self.calls.append({"tool": name, "decision": "NOT_WHOLE", "executed": False})
            return {"isError": True, "text": problem}
        out = self._tool(name, args)
        touched = [args.get("path")] if name != "shell" else paths_in(str(args.get("command") or ""))
        ran = out.pop("ran", False)
        if ran:
            self.reminders.happened("call", tool=name, args=args, text=out["text"] if out["isError"] else "", error=out["isError"])
        elif out.pop("denied", False):
            self.reminders.happened("refused")
        # one text block each: a context file is kept word for word when the context is compacted
        reminders = self.loop.turn_preamble() + self.remind() + (self.repository_files([str(p) for p in touched if p]) if ran else [])
        return {**out, "reminders": reminders} if reminders else out

    def repository_files(self, paths: list[str]) -> list[str]:
        """A-P26-2: the repository's own context files for the folders this call was the first to touch. Part of FR-CX-02, off with the guard."""
        if self.repository is None or not self.guarded():
            return []
        with self._lock:
            before = dict(self.repository.shown)
            out = self.repository.touched(paths)
            new = {p: d for p, d in self.repository.shown.items() if p not in before}
        for path, digest in new.items():
            self.step_span("asmh.context.file", {"path": path, "digest": f"sha256:{digest}"})
        return out

    def _tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self.suspended:
                return {"isError": True, "text": f"[asmh: run suspended ({self.suspended})]"}
            try:
                record_digest(args)
            except ValueError as e:                    # half a character pair, a number that no JSON text carries: no decision can name it
                self.calls.append({"tool": name, "decision": "UNDESCRIBABLE", "executed": False})
                return {"isError": True, "text": f"[asmh: the arguments of {name} hold what no request can carry ({e}); nothing was run]"[:600]}
            offered = self.cfg.get("tools", T.TOOLS)
            if name not in offered or name not in (*T.TOOLS, *self.proposal_tools(), ST.FETCH_SOURCE):
                return {"isError": True, "text": f"[asmh: unknown tool {name!r}]"}
            verdict = self.loop.observe_tool_call(name, args, self.work_state.digest())
            if verdict.action == "SUSPEND":
                self.suspended = verdict.reason
        if verdict.action == "SUSPEND":
            if verdict.reason == "LOOP_DETECTED":
                try:        # the call still goes to the control plane, whose own monitor persists the suspension
                    reqs = self.permission_requests(name, args) or [(name, args)]
                    self.shim.request_permission(*reqs[0])
                except Exception:       # noqa: BLE001 - never executed either way; the run is stopping
                    pass
            threading.Thread(target=self._kill_pi, daemon=True).start()
            return {"isError": True, "text": f"[asmh: run suspended ({verdict.reason})]"}
        args_digest = "sha256:" + hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()
        if name in PT.TOOL_NAMES:
            return self.proposal_tool(name, args, args_digest)
        if name == ST.FETCH_SOURCE:
            return self.source_tool(name, args, args_digest)
        # K6 names the registered tool (B's registry), never Pi's own name: one request per registered action
        reqs = self.permission_requests(name, args)
        if reqs is None:
            self.calls.append({"tool": name, "decision": "UNDESCRIBABLE", "executed": False})
            hint = (" edits must be a list of [start_line, end_line, replacement] (integer, integer, string) inside"
                    " the file's lines." if name == "edit" else "")
            return {"isError": True, "text": f"[asmh: {name} call arguments are invalid; nothing was run.{hint}"
                                             " The file has NOT been changed.]"}
        for reg, params in reqs:
            t0 = time.time()
            try:
                decision = self.shim.request_permission(reg, params)
            except RunRevoked as e:
                return {"isError": True, "text": f"[asmh: run revoked: {e}]"}
            bundle = decision.get("bundle") or {}
            self.span("asmh.policy", t0, time.time(), {"asmh.policy.decision": decision.get("decision"),
                                                       "asmh.policy.bundle_digest": bundle.get("digest", "unknown"),
                                                       "asmh.policy.action": f"tool.{reg}"})
            why = modification_problem(reg, params, decision) if decision.get("decision") == "MODIFY" else None
            if why or not self.shim.allowed(decision):
                rec = {"tool": name, "registered": reg, "decision": decision.get("decision"), "executed": False}
                if why:
                    rec["refused"] = why
                    self.calls.append(rec)
                    return {"isError": True, "text": f"[asmh: policy MODIFY not applied ({why}); nothing was run]"}
                self.calls.append(rec)
                why = decision.get("reason") or ", ".join(decision.get("reasons") or [])
                return {"isError": True, "text": f"[asmh: policy {decision.get('decision')}: {why}]", "denied": decision.get("decision") == "DENY"}
        t1, code = time.time(), 0
        try:
            if name == "shell":
                out = self.shim.run_command([*T.SHELL_ARGV, str(args["command"])], cwd=self.ws)
                text = f"{out.output}\n[exit code: {out.exit_code if out.exit_code is not None else out.killed}]"
                err = out.exit_code != 0
                code = out.exit_code if out.exit_code is not None else -9
                with self._lock:
                    shown = self.loop.observe_result(str(args["command"]), out.output, out.exit_code)
                if shown:      # CR-0075: the control plane sees no results; it hears at once that this one is new, before the next call
                    self.step_span(PROGRESS_STEP, {"call": fingerprint(*reqs[0]), "result": shown})
                    self.flush_spans()
            else:
                root, a = self.ws, args
                if self.root_for(args) is OUTPUTS:
                    OUTPUTS.mkdir(parents=True, exist_ok=True)   # CR-0014: the run's own outputs, never the store
                    root, a = OUTPUTS, {**args, "path": str(args["path"])[len("outputs/"):]}
                res = T.run_tool(root, name, a)
                text, err = json.dumps(res, indent=1), bool(res.get("error"))
                code = 1 if err else 0
        except Exception as e:                        # reported to the model as a tool error
            text, err, code = f"[asmh: tool error {type(e).__name__}: {e}]", True, -1
        text, hits = redact(text, self.cfg.get("canaries", []))
        self.span("asmh.tool", t1, time.time(), {"asmh.tool.name": name, "asmh.tool.args_digest": args_digest,
                                                 "asmh.tool.exit_code": code,
                                                 "asmh.tool.output_bytes": len(text.encode()),
                                                 "asmh.tool.redactions": hits})
        self.calls.append({"tool": name, "decision": "ALLOW", "executed": True, "redactions": hits})
        return {"isError": err, "text": text, "ran": True}

    # ------------------------------------------------------------------------------------------- proposals
    def proposal_tools(self) -> tuple[str, ...]:
        """The proposal tools are offered only when the run may submit at least one kind."""
        return PT.TOOL_NAMES if self.cfg.get("proposal_kinds") else ()

    def proposal_tool(self, name: str, args: dict[str, Any], args_digest: str) -> dict[str, Any]:
        """`propose` with `schema_only: true` answers a kind's body schema from the run config (FR-RT-12: no separate
        schema tool); otherwise it sends a K1 proposal through the shim and returns the control plane's ack, and a
        refusal for the body's schema carries the kind's schema. No tool permission request: the proposal pipeline
        decides K6 `proposal.commit` for the proposal itself (C02.9), and nothing runs in the sandbox."""
        kinds = list(self.cfg.get("proposal_kinds") or ())
        t1, err, outcome, body_str, target_str = time.time(), True, None, False, False
        schemas = self.cfg.get("proposal_schemas") or {}
        kind = args.get("kind")
        schema = schemas.get(kind) if isinstance(kind, str) and kind in kinds else None
        if args.get("schema_only") is True:
            if schema is None:
                text, outcome = f"[asmh: kind {kind!r} is not offered to this run; offered: {', '.join(kinds)}]", \
                    "NOT_OFFERED"
            else:
                text, err, outcome = json.dumps(schema, separators=(",", ":")), False, "SCHEMA"
        else:
            kind, body, target = args.get("kind"), args.get("body"), args.get("target")
            body, body_str = PT.object_from_string(body)        # run 18: a JSON-string body/target is parsed first
            target, target_str = PT.object_from_string(target)
            try:
                body = self.expand_outputs(body)
            except (OSError, ValueError, ValidationError) as e:
                body, problems_out = None, [f"run output: {e}"]
            else:              # run 11: an output field must carry a file this run wrote to outputs/ (never a typed digest)
                problems_out = PT.output_field_problems(kind, body, {o["digest"] for o in self.outputs.values()})
            problems = problems_out or PT.check_call(kinds, kind, body, target)
            if problems:
                refusal = {"status": "NOT_SENT", "errors": problems}
                if schema is not None and not isinstance(body, dict):      # the body is no object: the schema helps
                    refusal["schema"] = schema
                text, outcome = json.dumps(refusal), "NOT_SENT"
            else:
                tgt = dict(target) if target is not None else PT.default_target(kind)
                rationale = args.get("rationale") if isinstance(args.get("rationale"), str) else None
                rationale = rationale[:4000] if rationale else None
                first = PT.envelope_ids(self.cfg["run_id"], kind, tgt, body, rationale)[1]
                pid, key = PT.envelope_ids(self.cfg["run_id"], kind, tgt, body, rationale, self.refused[first])
                try:
                    ack = self.shim.propose(kind, tgt, body, rationale=rationale,
                                            proposal_id=pid, idempotency_key=key)
                    self.refused[first] += ack.get("status") == "REJECTED"
                    shown = dict(ack)
                    if ack.get("status") == "REJECTED" and schema is not None and any(
                            isinstance(e, Mapping) and str(e.get("message", "")).startswith("schema:")
                            for e in ack.get("errors") or ()):    # the pipeline's schema check refused the body
                        shown["schema"] = schema
                    text, err = json.dumps(shown, indent=1), ack.get("status") == "REJECTED"
                    outcome = str(ack.get("status"))
                    if outcome == "ACCEPTED" and kind in CONTRACT_KINDS:          # the control plane's own word (CR-0075)
                        with self._lock:
                            self.loop.established()
                except RunRevoked as e:
                    return {"isError": True, "text": f"[asmh: run revoked: {e}]"}
                except ValidationError as e:          # the shim's own K5 check: the message never left the sandbox
                    issues = (getattr(e, "extensions", None) or {}).get("issues") or ()
                    refusal = {"status": "NOT_SENT", "errors": [
                        f"{i.get('pointer') or '(root)'}: {i.get('message')}"[:500] for i in list(issues)[:20]]
                        or [str(e)]}
                    if schema is not None:
                        refusal["schema"] = schema
                    text = json.dumps(refusal, indent=1)
                    outcome = "NOT_SENT"
                except Exception as e:                # delivery failure: reported, nothing assumed committed
                    text = f"[asmh: proposal not delivered: {type(e).__name__}: {e}]"
                    outcome = "NOT_DELIVERED"
        text, hits = redact(text, self.cfg.get("canaries", []))
        attrs = {"asmh.tool.name": name, "asmh.tool.args_digest": args_digest, "asmh.tool.exit_code": 1 if err else 0,
                 "asmh.tool.output_bytes": len(text.encode()), "asmh.tool.redactions": hits}
        attrs["asmh.tool.proposal_kind"] = str(kind)[:100]
        attrs["asmh.tool.proposal_status"] = outcome
        if outcome not in ("SCHEMA", "NOT_OFFERED"):              # a schema request sends nothing
            attrs["asmh.tool.body_was_string"] = body_str
            attrs["asmh.tool.target_was_string"] = target_str
            if outcome != "ACCEPTED":     # run 18: a refusal seen only inside the VM is now on the span (redacted text)
                attrs["asmh.tool.refusal"] = f"{str(kind)[:100]}: {text[:REFUSAL_SPAN_CHARS]}"
        self.span("asmh.tool", t1, time.time(), attrs)
        self.calls.append({"tool": name, "decision": "PIPELINE", "executed": True, "redactions": hits})
        return {"isError": err, "text": text}

    # ------------------------------------------------------------------------------------------- web sources (FR-RS-04)
    def source_tool(self, name: str, args: dict[str, Any], args_digest: str) -> dict[str, Any]:
        """`fetch_source` asks the control plane's research broker over the control socket. No tool permission request:
        nothing runs in the sandbox, and the broker decides role, lease and host for every call (as the proposal pipeline
        decides a proposal). What comes back is the broker's untrusted-data envelope, passed on unchanged but for the
        secret scan."""
        t1, err, outcome = time.time(), True, "NOT_SENT"
        url, first, problem = ST.request_of(args)
        if problem:
            text = f"[asmh: {problem}; nothing was fetched]"
        else:
            try:
                got = self.shim.fetch_source(url, first)
                text, err = (got["text"], False) if "text" in got else (f"[asmh: not fetched: {got['refused']}]", True)
                outcome = "REFUSED" if err else "FETCHED"
            except RunRevoked as e:
                return {"isError": True, "text": f"[asmh: run revoked: {e}]"}
            except Exception as e:                    # noqa: BLE001 - delivery failure: reported, nothing assumed
                text, outcome = f"[asmh: source not delivered: {type(e).__name__}: {e}]", "NOT_DELIVERED"
        text, hits = redact(text, self.cfg.get("canaries", []))
        self.span("asmh.tool", t1, time.time(), {
            "asmh.tool.name": name, "asmh.tool.args_digest": args_digest, "asmh.tool.exit_code": 1 if err else 0,
            "asmh.tool.output_bytes": len(text.encode()), "asmh.tool.redactions": hits, "asmh.tool.source_status": outcome})
        warn = self.loop.turn_preamble()
        if warn:
            text = "\n".join(warn) + "\n" + text
        self.calls.append({"tool": name, "decision": "BROKER", "executed": outcome == "FETCHED", "redactions": hits})
        return {"isError": err, "text": text}

    def expand_outputs(self, value: Any) -> Any:
        """Replace each `{{output:<name>}}` in a proposal body by the digest of the run output `outputs/<name>`,
        uploaded first (content-addressed) through the shim; a body names outputs only by digest."""
        if isinstance(value, str):
            def sub(m: re.Match) -> str:
                name = m.group(1)
                if ".." in name.split("/"):
                    raise ValueError(f"output name {name!r}")
                if name not in self.outputs:
                    p = OUTPUTS / name
                    if not self.cfg.get("outputs") or p.is_symlink() or not p.is_file():
                        raise ValueError(f"no run output {name!r} (write it to outputs/{name} first)")
                    self.outputs[name] = self.shim.upload_output(name, p.read_bytes())
                return self.outputs[name]["digest"]
            return OUTPUT_REF.sub(sub, value)
        if isinstance(value, dict):
            return {k: self.expand_outputs(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.expand_outputs(v) for v in value]
        return value

    def _serve(self) -> None:
        def handler(path, headers, body):
            if path == "/context" and isinstance(body, dict):
                return 200, self.next_request(body.get("messages"))
            if path != "/tool" or not isinstance(body, dict):
                return 404, {"isError": True, "text": "unknown"}
            return 200, self.tool(str(body.get("tool")), dict(body.get("args") or {}), str(body.get("id")))
        self._srv, _ = serve_json(TOOL_SOCK, handler)

    # ------------------------------------------------------------------------------------------- run
    def _pi_argv(self, feedback: str | None = None) -> list[str]:
        """The Pi command (print mode). `feedback` continues the run's own session with one new user turn (a refused
        completion); the session lives in the sandbox's /tmp and ends with it. The prompt itself is never an argument:
        `_pi_input` gives it to Pi on stdin (real-model run 46: a research prompt over the kernel's 128 KiB limit for
        one argument, MAX_ARG_STRLEN, made the start fail with E2BIG before Pi existed)."""
        argv = ["pi", "--provider", "asmh-gateway", "--model", self.cfg["model_id"], "--session-dir", SESSION_DIR,
                "--no-extensions", "--no-skills", "--no-prompt-templates", "--no-context-files", "--no-themes",
                "--no-builtin-tools", "-e", str(EXT), "--tools", ",".join(self.cfg.get("tools", T.TOOLS))]
        return argv + (["--continue", "-p"] if feedback is not None else ["-p"])

    def _pi_input(self, feedback: str | None = None) -> bytes:
        """Pi's first user turn, sent on its stdin (Pi 0.73 print mode reads piped stdin as the initial message, with
        surrounding whitespace trimmed): the run's prompt (the whole context bundle), or the completion feedback."""
        return (feedback if feedback is not None else self.cfg["prompt"]).encode("utf-8")

    def _run_pi(self, env: Mapping[str, str], timeout_s: float, feedback: str | None = None) -> tuple[bytes, bool]:
        found = workspace_pi_config(self.ws)
        if found:                                     # Pi would merge it over the harness's settings: never run it
            self.config_refused = (f"the workspace contains Pi configuration {found}: Pi merges a project "
                                   f"{PI_CONFIG_DIR}/ over the harness settings (compaction, retry, packages), so "
                                   "the run is refused (remove it; the harness configures the runtime)")
            return f"asmh: {self.config_refused}".encode(), False
        try:
            self.pi = subprocess.Popen(self._pi_argv(feedback), cwd=self.ws, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                                       env=env)
        except OSError as e:
            # run 46: the runtime died here and the control plane learnt nothing until the run's lease expired.
            # A Pi that cannot be started ends the run FAILED with the reason (_outcome), like any other Pi failure
            self.start_failed = f"pi could not be started: {type(e).__name__}: {e}"[:2000]
            return f"asmh: {self.start_failed}".encode(), False
        try:
            out, _ = self.pi.communicate(input=self._pi_input(feedback), timeout=max(1.0, timeout_s))
            return out, False
        except subprocess.TimeoutExpired:
            self._kill_pi()
            out, _ = self.pi.communicate()
            return out, True

    @staticmethod
    def gate_refusal(ack: Mapping[str, Any] | None) -> str | None:
        """The completion gate's refusal in a result-ack, or None (accepted, or refused for another reason)."""
        if not isinstance(ack, Mapping) or ack.get("status") != "REJECTED":
            return None
        hits = [str(e) for e in ack.get("errors") or () if COMPLETION_GATE_MARK in str(e)]
        return "; ".join(hits) or None

    def run(self) -> int:
        """The run. Whatever goes wrong inside the runtime itself ends the run FAILED with the reason (`_crashed`),
        never a silent exit that the control plane learns of only when the run's lease expires (run 46)."""
        try:
            return self._run()
        except RunRevoked:
            return 3
        except Exception as e:                        # noqa: BLE001 - every crash is reported, then the run ends
            return self._crashed(e)

    def _crashed(self, e: BaseException) -> int:
        import traceback
        tb = traceback.extract_tb(e.__traceback__)
        where = f" at {tb[-1].filename.rsplit('/', 1)[-1]}:{tb[-1].lineno} ({tb[-1].name})" if tb else ""
        detail = f"runtime crashed: {type(e).__name__}: {e}{where}"[:2000]
        traceback.print_exception(e, file=sys.stderr)
        self._kill_pi()
        try:
            self.span("asmh.error", time.time(), time.time(), {"asmh.error.class": "INFRASTRUCTURE",
                                                               "asmh.error.detail": detail})
            self.flush_spans()
        except Exception:                             # noqa: BLE001 - telemetry must not hide the result below
            pass
        try:
            self.shim.submit_result(status="FAILED", failure={"class": "INFRASTRUCTURE", "detail": detail},
                                    idempotency_key=f"{self.cfg['run_id']}:result:crash",
                                    final_message=f"asmh: {detail}",
                                    usage={"tokens_in": 0, "tokens_out": 0, "cost_usd": 0, "wall_seconds": 0})
        except Exception as e2:                       # noqa: BLE001 - nothing left to report through
            print(f"asmh: the crash result could not be delivered: {type(e2).__name__}: {e2}", file=sys.stderr)
            return 2
        finally:
            try:
                self.shim.stop_heartbeats()
            except Exception:                         # noqa: BLE001
                pass
        return 1

    def _run(self) -> int:
        t0 = time.monotonic()
        agent_dir = Path("/tmp/asmh-pi")
        agent_dir.mkdir(parents=True, exist_ok=True)
        strategy = self.cfg.get("context_strategy") or {}         # S1.8.2: the adapter's selected strategy
        (agent_dir / "settings.json").write_text(json.dumps(pi_settings(strategy)))
        self.context = RunContext(strategy, window_tokens=int(self.cfg["context_window"]), files_root=self.files[0],
                                  files_prefix=self.files[1], criteria=self.cfg.get("criteria") or (), on_compaction=self._compacted)
        (agent_dir / "models.json").write_text(json.dumps({"providers": {"asmh-gateway": {
            "baseUrl": f"http://127.0.0.1:{MODEL_PORT}", "api": "anthropic-messages",
            "apiKey": "gateway-injects-the-credential",
            "models": [{"id": self.cfg["model_id"], "contextWindow": int(self.cfg["context_window"]),
                        "maxTokens": int(self.cfg["max_tokens"])}]}}}))      # run 20: the pinned profile's, no default
        self._t_warm = time.time()
        warm_validators()                             # process start-up, recorded as asmh.startup_s on the run span
        self._t_run = time.time()
        stop_fwd = forward_tcp_to_unix(MODEL_PORT, self.cfg["model_sock"],
                                       tap_factory=self._tap)
        self._serve()
        self.shim.start_heartbeats(float(self.cfg.get("heartbeat_s", 30)))
        before = snapshot(self.ws)
        canaries = self.cfg.get("canaries", [])
        self.repository = RepositoryContext(self.ws, before, cap_chars=self.shim.cfg.output_cap_tokens * CHARS_PER_TOKEN,
                                            redact=lambda t: redact(t, canaries)[0])
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": "/tmp",
               "PI_CODING_AGENT_DIR": str(agent_dir), "ASMH_TOOL_SOCK": TOOL_SOCK, "NO_COLOR": "1",
               "ASMH_PROPOSAL_KINDS": ",".join(self.cfg.get("proposal_kinds") or ()),
               "ASMH_SOURCE_HOSTS": json.dumps(self.cfg.get("source_hosts") or {}),
               "ASMH_MAX_TOKENS": str(int(self.cfg["max_tokens"])),           # run 20: the profile's, every request
               "ASMH_ADAPTIVE_THINKING": "1" if self.cfg.get("adaptive_thinking") else "0",     # RUN-04
               "ASMH_EFFORT": str(self.cfg.get("effort") or ""), "ASMH_REMINDERS": str(agent_dir / "reminders.json")}
        Path(SESSION_DIR).mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + float(self.cfg.get("run_timeout_s", 1800))
        limit = int(self.cfg.get("completion_gate_refusals", COMPLETION_GATE_REFUSALS))
        refusals, cuts, feedback, texts, code = 0, 0, None, [], 0
        try:
            while True:
                out, timed_out = self._run_pi(env, deadline - time.monotonic(), feedback)
                texts.append(redact(out.decode("utf-8", errors="replace"), self.cfg.get("canaries", []))[0])
                if not self.stopped(timed_out) and self.context.overflow(self.last_model_call):
                    feedback = OVERFLOW_FEEDBACK
                    continue
                if self.cut_off(timed_out) and cuts < CUT_CONTINUES:
                    cuts, feedback = cuts + 1, CUT_FEEDBACK
                    continue
                status, failure, body = self._outcome(timed_out, before, t0, "\n".join(texts))
                ack = self._submit(status, failure, body, refusals)
                if ack is None:
                    return 2
                refusal = self.gate_refusal(ack) if status == "COMPLETED" else None
                if refusal is None:
                    code = 0 if status == "COMPLETED" else 1
                    break
                refusals += 1
                if refusals >= limit:          # the Nth refused completion: FAILED, the frozen retry bound applies
                    failure = {"class": COMPLETION_GATE_FAILURE_CLASS,
                               "detail": f"completion refused {refusals} times by the completion gate: {refusal}"[:2000]}
                    if self._submit("FAILED", failure, body, refusals) is None:
                        return 2
                    code = 1
                    break
                feedback = (f"The harness refused to complete this task ({refusals} of {limit}): {refusal}. Deliver "
                            "what the task asks for now, through `propose` (`schema_only: true` shows a kind's schema); read each "
                            "answer and "
                            "fix and resend a REJECTED proposal. Stop only once it is ACCEPTED.")
        except RunRevoked:
            return 3
        finally:
            stop_fwd.set()
            self.shim.stop_heartbeats()
        return code

    def stopped(self, timed_out: bool = False) -> bool:
        """The harness ended the run, or could not start it: Pi is not asked again."""
        return bool(timed_out or self.suspended or self.config_refused or self.start_failed or self.context_failed)

    def cut_off(self, timed_out: bool = False) -> bool:
        """Pi ended normally on an answer that was cut off: what the run says it did is not the model's whole answer."""
        return not self.stopped(timed_out) and self.pi.returncode == 0 \
            and (self.last_model_call or {}).get("stop_reason") in CUT_OFF

    def _outcome(self, timed_out: bool, before: Mapping[str, Any], t0: float, text: str):
        """The K1 status, failure and result body of what Pi did so far (all of its turns)."""
        after = snapshot(self.ws)
        changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
        arts = [self.shim.artifact(p, "application/octet-stream") for p in changed if after.get(p, CLOSED) != CLOSED]
        arts += list(self.outputs.values())             # uploaded run outputs (content-addressed)
        claims, refused = claims_of(text, self.cfg.get("criteria"))
        if refused:
            print(f"asmh: claims naming no criterion of this task were dropped: {refused[:5]}", file=sys.stderr)
        usage = {"tokens_in": 0, "tokens_out": 0, "cost_usd": 0, "wall_seconds": round(time.monotonic() - t0, 3)}
        failure, commit, refused_tree = None, None, None
        failed_call = self.failed_last_call()
        if not self.stopped(timed_out) and self.pi.returncode == 0 and failed_call is None and not self.cut_off():
            try:
                commit = commit_workspace(self.ws, f"asmh run {self.cfg['run_id']}", read_only=self.cfg.get("workspace_mode") == "ro")
            except CommitRefused as e:
                refused_tree = str(e)
        if self.config_refused:
            status, failure = "FAILED", {"class": "POLICY", "detail": self.config_refused[:2000]}
        elif self.start_failed:
            status, failure = "FAILED", {"class": "ENVIRONMENT", "detail": self.start_failed[:2000]}
        elif self.suspended:
            status, failure = "FAILED", {"class": "REPEATED_FAILURE", "detail": f"suspended: {self.suspended}"}
        elif self.context_failed:
            status, failure = "FAILED", self.context_failed
        elif timed_out:
            status, failure = "FAILED", {"class": "INFRASTRUCTURE", "detail": "run timeout"}
        elif self.pi.returncode != 0:
            # RUN-01: the last model call says why when it failed; Pi's own text only when it says nothing
            cls = gateway_failure_class(text) if failed_call is None or failed_call["class"] == "UNKNOWN" else None
            status, failure = "FAILED", {"class": cls or failed_call["class"], "detail": (
                f"pi exited {self.pi.returncode}" + (f": {failed_call['detail']}" if failed_call else ""))[:2000]}
        elif failed_call is not None:
            status, failure = "FAILED", failed_call
        elif self.cut_off():
            status, failure = "FAILED", {"class": "OUTPUT_INVALID", "detail": (
                f"the last answer was cut off ({self.last_model_call['stop_reason']}), after {CUT_CONTINUES} requests to finish "
                "it in smaller parts")}
        elif refused_tree is not None:
            status, failure = "FAILED", {"class": "OUTPUT_INVALID", "detail": f"the workspace cannot be committed as it was left: {refused_tree}"}
        elif commit is None:
            status, failure = "FAILED", {"class": "ENVIRONMENT",
                                         "detail": "workspace is not a git repository or the commit failed"}
        else:
            status = "COMPLETED"
        return status, failure, {"final_message": text[-20000:] or (failure or {}).get("detail") or "(no output)",
                                 "usage": usage, "changed_files": changed, "artifacts": arts, "commit": commit, "claims": claims}

    def failed_last_call(self) -> dict[str, str] | None:
        """cp21 scale preflight: Pi 0.73 exits 0 with no output when its last model call failed after a context
        overflow recovery (a 413 request_too_large from the model channel), so an exit code of 0 alone is never
        taken for a completion: a run whose last observed model call was refused ends FAILED with that refusal, and so does
        one that ended while a call was still waiting for its answer."""
        c = self.last_model_call
        if any((asked := t.unanswered()) is not None and asked >= self._last_asked for t in list(self._taps)):
            c = {"status": None, "error": NO_ANSWER}
        status = c.get("status") if c else None
        if not c or (isinstance(status, int) and status < 400 and not c.get("error")):
            return None
        cls = dict(GATEWAY_ERRORS).get(str(c.get("error")))
        if cls is None and (re.search(r"413|too_large", str(c.get("error"))) or is_overflow(c)):
            cls = "POLICY"                             # the same request is refused every time, by the provider as by our own limit
        if cls is None and isinstance(status, int):
            cls = {413: "POLICY", 403: "POLICY", 429: "INFRASTRUCTURE"}.get(status) or (
                "INFRASTRUCTURE" if status >= 500 or c.get("lost") else None)   # V-SBB-02: whatever the provider called it
        return {"class": cls or "UNKNOWN", "detail": (f"no answer: the last model call failed (status {status}, {c.get('error')})"
                                                   + (f": {c['error_message']}" if c.get("error_message") else ""))[:2000]}

    def _submit(self, status: str, failure: Mapping[str, str] | None, body: Mapping[str, Any],
                attempt: int) -> dict[str, Any] | None:
        """Send one K1 result (its own idempotency key per completion attempt); None when it was refused locally."""
        if failure is not None:
            self.span("asmh.error", time.time(), time.time(), {"asmh.error.class": failure["class"],
                                                               "asmh.error.detail": failure["detail"]})
        if attempt == 0:                                # one run span a run (FR-EV-11)
            self.span("asmh.run", self._t_run, time.time(), {
                "asmh.runtime": "pi", "asmh.runtime.version": self.cfg.get("runtime_version", "unknown"),
                "asmh.status": status, "asmh.tool_calls": len(self.calls), "asmh.telemetry_errors": self.telemetry_errors,
                "asmh.startup_s": round(self._t_run - self._t_warm, 3)}, root=True)
        else:
            self.step_span("asmh.completion_attempt", {"attempt": attempt, "status": status, "tool_calls": len(self.calls),
                                                       "telemetry_errors": self.telemetry_errors}, failed=status == "FAILED")
        self.flush_spans()
        key = f"{self.cfg['run_id']}:result"            # one key per completion attempt and per gate-ended FAILED
        if attempt:
            key += f":{attempt}" + (":failed" if status == "FAILED" else "")
        try:
            return self.shim.submit_result(status=status, failure=failure, idempotency_key=key, **body)
        except ValidationError as e:                  # never silently: the control plane sees no result -> lease expiry
            print(f"asmh: result rejected locally: {e} {getattr(e, 'details', '') or e.__dict__}", file=sys.stderr)
            return None


GATEWAY_ERRORS = (("budget_exhausted", "BUDGET_EXHAUSTED"),      # the run's gateway refused the reservation
                  ("gateway_refused", "POLICY"),                  # route, model, inventory or request policy
                  ("accounting_hold", "INFRASTRUCTURE"),          # a charge waits for the owner (CR-0074): nothing was sent
                  ("request_too_large", "POLICY"),                # over the gateway's or channel's size limit
                  ("gateway_unreachable", "INFRASTRUCTURE"),      # the request never left the gateway
                  ("gateway_upstream_error", "INFRASTRUCTURE"),   # the provider's answer was lost
                  (INCOMPLETE_ANSWER, "INFRASTRUCTURE"),          # the answer broke off
                  (NO_ANSWER, "INFRASTRUCTURE"),                  # the connection ended without one
                  ("overloaded_error", "INFRASTRUCTURE"), ("rate_limit_error", "INFRASTRUCTURE"),   # the provider's own
                  ("api_error", "INFRASTRUCTURE"), ("timeout_error", "INFRASTRUCTURE"),             # documented errors
                  ("authentication_error", "ENVIRONMENT"), ("billing_error", "ENVIRONMENT"),
                  ("permission_error", "ENVIRONMENT"))
FINAL_ERRORS = ("budget_exhausted", "gateway_refused", "accounting_hold")             # the same request is refused again: Pi is stopped
# RUN-02: an answer that stopped for its length is not whole
CUT_OFF = ("max_tokens", "model_context_window_exceeded")
CUT_CONTINUES = 2
ANSWER_WAIT_S = 2.0
CUT_CALL = ("[asmh: your answer was cut off at the output limit, so this call is not whole; nothing was run and no file was "
            "changed. Send it again in smaller parts (for a file: write the first part, then add the rest with edits).]")
BROKEN_CALL = "[asmh: the arguments of this call are not valid JSON; nothing was run and no file was changed. Send it again.]"
UNKNOWN_CALL = "[asmh: this call was not seen in a model answer; nothing was run.]"
OVERFLOW_FEEDBACK = ("The conversation had become too long for the model, so its older part was made shorter; the full history is in the file "
                     "named above. Continue the task from where you were.")
CUT_FEEDBACK = ("Your last answer was cut off at the output limit, so it does not count. Continue the task from where you were, in "
                "smaller parts, and end with a short final answer.")


def gateway_failure_class(output: str) -> str:
    """K5 recovery class (LLD C03.5) of a Pi run that ended on a model-gateway error, from the error type the gateway
    returned (Pi prints it). Anything else stays UNKNOWN: it is never guessed as a local defect."""
    for marker, cls in GATEWAY_ERRORS:
        if f'"type":"{marker}"' in output or f'"type": "{marker}"' in output:
            return cls
    return "UNKNOWN"


def main(argv: list[str]) -> int:
    cfg = json.loads(Path(argv[1]).read_text())
    return Runtime(cfg).run()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
