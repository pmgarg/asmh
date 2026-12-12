"""In-sandbox side of the Pi adapter (S1.6.2, S1.16.7; FR-RT-11, FR-RT-12, FR-RT-16; LLD C11.2, C11.6).

`python3 -m asmh.adapters.pi.runtime /asmh/run/config.json` is the container's entry point. It is the shim: Pi runs
as its child with ONLY the harness tools (built-in tools, extensions, skills and context-file discovery are off; the
ASMH extension registers view, search, edit, write and shell), and every tool call comes back to this process over a
private socket, where the mandatory middleware runs before anything executes:

* mw.policy (before_tool_call): a B2 permission request; anything but ALLOW (including timeout) is a refusal;
* loop detector (C12.3): a repeated call is warned once, a fourth repeat suspends the run (LOOP_DETECTED);
* the tool itself: file tools through asmh.adapters.tools (fail-closed edit guard), shell through
  Shim.run_command (idle 60 s / absolute 600 s, process group killed, output capped at 2,000 tokens and offloaded);
* mw.secret_scan (after_tool_result): secret material and canaries are redacted before the result reaches Pi.

Model calls leave the sandbox only through the model socket (the gateway applies mw.budget). The run ends with a
K1 result: COMPLETED when Pi exits 0, FAILED with a failure class otherwise; usage tokens are booked by the gateway
(C17.4), the result carries the wall time.
"""
from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from asmh.adapters import tools as T
from asmh.adapters.pi.channel import control_transport, forward_tcp_to_unix, serve_json
from asmh.adapters.shim import RunRevoked, Shim, ShimConfig
from asmh.core.interfaces import ValidationError
from asmh.context.api import SECRET_PATTERNS, LoopDetector

MODEL_PORT = 18080
TOOL_SOCK = "/tmp/asmh-tools.sock"
EXT = Path(__file__).with_name("asmh_extension.ts")
REDACTED = "[asmh: redacted secret material]"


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


def snapshot(root: Path) -> dict[str, str]:
    out = {}
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root)
        if f.is_file() and not f.is_symlink() and not (rel.parts and rel.parts[0] in (".asmh", ".git", ".pi")):
            out[rel.as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    return out


def git(ws: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-c", "safe.directory=*", "-c", "user.name=asmh-builder",
                           "-c", "user.email=builder@asmh.invalid", "-C", str(ws), *args],
                          capture_output=True, text=True, timeout=120)


def commit_workspace(ws: Path, message: str) -> str | None:
    """Commit the run's changes on the workspace branch (the result names this commit). Harness files under .asmh/
    stay out of the commit. Returns the commit SHA, or None when the workspace is not a git repository."""
    if git(ws, "rev-parse", "--is-inside-work-tree").returncode != 0:
        return None
    excl = ws / ".git" / "info" / "exclude"
    if excl.parent.is_dir() and ".asmh/" not in (excl.read_text() if excl.exists() else ""):
        with excl.open("a") as f:
            f.write("\n.asmh/\n")
    git(ws, "add", "-A")
    if git(ws, "diff", "--cached", "--quiet").returncode != 0:
        r = git(ws, "commit", "-q", "--no-verify", "-m", message)
        if r.returncode != 0:
            return None
    r = git(ws, "rev-parse", "HEAD")
    return r.stdout.strip() if r.returncode == 0 else None


class Runtime:
    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg
        self.ws = Path(cfg.get("workspace", "/workspace"))
        self.pi: subprocess.Popen | None = None
        self.shim = Shim(ShimConfig(run_id=cfg["run_id"], task_id=cfg["task_id"], project_id=cfg["project_id"],
                                    lease_id=cfg["lease_id"], fencing_token=int(cfg["fencing_token"]), workspace=self.ws,
                                    idle_s=int(cfg.get("idle_s", 60)), absolute_s=int(cfg.get("absolute_s", 600)),
                                    output_cap_tokens=int(cfg.get("output_cap_tokens", 2000))),
                         control_transport(cfg["control_sock"], cfg["run_id"], cfg["token"]), stop_runtime=self._kill_pi)
        self.loop = LoopDetector(wall_clock_cap_s=cfg.get("wall_clock_cap_s"))
        self.suspended: str | None = None
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def _kill_pi(self) -> None:
        p = self.pi
        if p is not None and p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    # ------------------------------------------------------------------------------------------- tool calls
    def tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        """One tool call from Pi: policy, loop detector, execution, secret scan. Returns {text, isError}."""
        with self._lock:
            if self.suspended:
                return {"isError": True, "text": f"[asmh: run suspended ({self.suspended})]"}
            if name not in T.TOOLS or name not in self.cfg.get("tools", T.TOOLS):
                return {"isError": True, "text": f"[asmh: unknown tool {name!r}]"}
            verdict = self.loop.observe_tool_call(name, args)
            if verdict.action == "SUSPEND":
                self.suspended = verdict.reason
                threading.Thread(target=self._kill_pi, daemon=True).start()
                return {"isError": True, "text": f"[asmh: run suspended ({verdict.reason})]"}
        try:
            decision = self.shim.request_permission(name, args)
        except RunRevoked as e:
            return {"isError": True, "text": f"[asmh: run revoked: {e}]"}
        if not self.shim.allowed(decision):
            rec = {"tool": name, "decision": decision.get("decision"), "executed": False}
            self.calls.append(rec)
            return {"isError": True, "text": f"[asmh: policy {decision.get('decision')}: {decision.get('reason', '')}]"}
        try:
            if name == "shell":
                out = self.shim.run_command(["bash", "-c", str(args["command"])], cwd=self.ws)
                text = f"{out.output}\n[exit code: {out.exit_code if out.exit_code is not None else out.killed}]"
                err = out.exit_code != 0
            else:
                res = T.run_tool(self.ws, name, args)
                text, err = json.dumps(res, indent=1), bool(res.get("error"))
        except Exception as e:                        # reported to the model as a tool error
            text, err = f"[asmh: tool error {type(e).__name__}: {e}]", True
        text, hits = redact(text, self.cfg.get("canaries", []))
        warn = self.loop.turn_preamble()
        if warn:
            text = "\n".join(warn) + "\n" + text
        self.calls.append({"tool": name, "decision": "ALLOW", "executed": True, "redactions": hits})
        return {"isError": err, "text": text}

    def _serve(self) -> None:
        def handler(path, headers, body):
            if path != "/tool" or not isinstance(body, dict):
                return 404, {"isError": True, "text": "unknown"}
            return 200, self.tool(str(body.get("tool")), dict(body.get("args") or {}))
        self._srv, _ = serve_json(TOOL_SOCK, handler)

    # ------------------------------------------------------------------------------------------- run
    def _pi_argv(self) -> list[str]:
        return ["pi", "--provider", "asmh-gateway", "--model", self.cfg["model_id"], "--no-session",
                "--no-extensions", "--no-skills", "--no-prompt-templates", "--no-context-files", "--no-themes",
                "--no-builtin-tools", "-e", str(EXT), "--tools", ",".join(self.cfg.get("tools", T.TOOLS)),
                "-p", self.cfg["prompt"]]

    def run(self) -> int:
        t0 = time.monotonic()
        agent_dir = Path("/tmp/asmh-pi")
        agent_dir.mkdir(parents=True, exist_ok=True)
        (agent_dir / "models.json").write_text(json.dumps({"providers": {"asmh-gateway": {
            "baseUrl": f"http://127.0.0.1:{MODEL_PORT}", "api": "anthropic-messages",
            "apiKey": "gateway-injects-the-credential",
            "models": [{"id": self.cfg["model_id"], "contextWindow": int(self.cfg.get("context_window", 200000)),
                        "maxTokens": int(self.cfg.get("max_tokens", 8192))}]}}}))
        stop_fwd = forward_tcp_to_unix(MODEL_PORT, self.cfg["model_sock"])
        self._serve()
        self.shim.start_heartbeats(float(self.cfg.get("heartbeat_s", 30)))
        before = snapshot(self.ws)
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": "/tmp",
               "PI_CODING_AGENT_DIR": str(agent_dir), "ASMH_TOOL_SOCK": TOOL_SOCK, "NO_COLOR": "1"}
        self.pi = subprocess.Popen(self._pi_argv(), cwd=self.ws, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, start_new_session=True, env=env)
        try:
            out, _ = self.pi.communicate(timeout=float(self.cfg.get("run_timeout_s", 1800)))
            timed_out = False
        except subprocess.TimeoutExpired:
            self._kill_pi()
            out, _ = self.pi.communicate()
            timed_out = True
        stop_fwd.set()
        text = redact(out.decode("utf-8", errors="replace"), self.cfg.get("canaries", []))[0]
        after = snapshot(self.ws)
        changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
        arts = [self.shim.artifact(p, "application/octet-stream") for p in changed if p in after]
        usage = {"tokens_in": 0, "tokens_out": 0, "cost_usd": 0, "wall_seconds": round(time.monotonic() - t0, 3)}
        failure, commit = None, None
        if not self.suspended and not timed_out and self.pi.returncode == 0:
            commit = commit_workspace(self.ws, f"asmh run {self.cfg['run_id']}")
        if self.suspended:
            status, failure = "FAILED", {"class": "REPEATED_FAILURE", "detail": f"suspended: {self.suspended}"}
        elif timed_out:
            status, failure = "FAILED", {"class": "INFRASTRUCTURE", "detail": "run timeout"}
        elif self.pi.returncode != 0:
            status, failure = "FAILED", {"class": "UNKNOWN", "detail": f"pi exited {self.pi.returncode}"}
        elif commit is None:
            status, failure = "FAILED", {"class": "ENVIRONMENT",
                                         "detail": "workspace is not a git repository or the commit failed"}
        else:
            status = "COMPLETED"
        try:
            self.shim.submit_result(status=status, final_message=text[-20000:] or "(no output)", usage=usage,
                                    changed_files=changed, artifacts=arts, failure=failure,
                                    commit=commit)
        except RunRevoked:
            return 3
        except ValidationError as e:                  # never silently: the control plane sees no result -> lease expiry
            print(f"asmh: result rejected locally: {e} {getattr(e, 'details', '') or e.__dict__}", file=sys.stderr)
            return 2
        finally:
            self.shim.stop_heartbeats()
        return 0 if status == "COMPLETED" else 1


def main(argv: list[str]) -> int:
    cfg = json.loads(Path(argv[1]).read_text())
    return Runtime(cfg).run()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
