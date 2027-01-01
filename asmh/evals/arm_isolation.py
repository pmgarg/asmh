"""MicroVM isolation of comparison-arm agent sessions (S2.7.6 / FR-EV-19, checkpoint 21 owner conditions 1, 2, 5, 7).

The paired baseline of a slice runs its agent sessions in the same isolation the ASMH arm's agent runs have: one fresh
Firecracker microVM per session on B's `MicrovmRuntime` (pinned Firecracker and kernel, the read-only image, no network
device ever, B's IsolationRecorder). It is not ASMH's lifecycle: no execution_run, no adapter, no context management, no
restart. It gives a session exactly the tools every arm has, on the workspace the arm's own mechanism chose:

* `start(run_id)`: the harness listens on one Unix socket in a directory of the session, then boots the VM named by the
  session's run id. In it runs only `asmh/evals/arm_guest.py`, with the session's workspace (rw), that program (ro) and
  the socket directory. The recorder admits the VM only for an OPEN `record:arm_session`.
* tools: each decided tool call is one request over that socket, executed in the VM. The model is not reachable from the VM:
  the session's model calls are made by the harness through its budgeted gateway (asmh.evals.arm_runner `_converse`), so
  the VM needs, and has, no egress at all.
* `finish()`: the VM exits, its workspace drive is copied back to the host directory and the record is EXITED; only then
  does the harness read the workspace. A VM that crashed, was tampered with or never exited is a harness failure.
* the harness's visible tests run in a VM of their own (`run` of a sandbox never started), where the session's processes
  never were.

QUALIFIED is true only on B's own MicrovmRuntime with its recorder: a container runtime (the $0 proof of these mechanics)
or any other launcher is UNQUALIFIED, so it carries no paid route and qualifies no result.
"""
from __future__ import annotations

import base64
import os
import shutil
import socket
import time
from pathlib import Path
from typing import Any, Sequence

from asmh.core.api import holes, open_to_owner, workdirs
from asmh.evals import arm_guest
from asmh.evals.arm_guest import IsolationRefused, recv_frame, send_frame
from asmh.evals.arm_runner import IsolationUnavailable, SessionEnded, _special, drop_holes
from asmh.security.api import MicrovmRuntime

WORKSPACE, TOOLS_DIR, SOCK_DIR, SOCK = "/arm/workspace", "/arm/tools", "/arm/sock", "tools.sock"
BOOT_S, EXIT_S, GRACE_S = 180.0, 180.0, 30.0


class MicrovmSessionIsolation:
    def __init__(self, runtime: Any, image: str, root: Path | str, *, tmp_mib: int = 64, memory: str = "1g"):
        self.runtime, self.image, self.root = runtime, image, Path(root).resolve()
        self.tmp_mib, self.memory = int(tmp_mib), memory
        (self.root / "ws").mkdir(parents=True, exist_ok=True)
        self.tools = self.root / "tools"
        self.tools.mkdir(exist_ok=True)
        shutil.copyfile(arm_guest.__file__, self.tools / "arm_guest.py")
        self.tools.chmod(0o755)

    @property
    def QUALIFIED(self) -> bool:
        return type(self.runtime) is MicrovmRuntime and self.runtime.recorder is not None

    @property
    def CLASS(self) -> str:
        return "MICROVM" if self.QUALIFIED else "UNQUALIFIED_SESSION_RUNTIME"

    def workspace(self, key: str, source: Path) -> Path:
        dest = self.root / "ws" / key
        if dest.exists():
            raise IsolationRefused(f"workspace {key} exists already")
        open_to_owner(source)                               # what an agent closed against its own user (V-YDD-03)
        shutil.copytree(source, dest, symlinks=True, ignore=_special, copy_function=holes.copy_file)
        return dest

    def open(self, key: str, workspace: Path, *, masked: Sequence[str]) -> "SessionVm":
        return SessionVm(self, Path(workspace).resolve(), tuple(masked))

    def flags(self, workspace: Path) -> list[str]:
        return ["--network", "none", "--read-only", "--tmpfs", f"/tmp:rw,size={self.tmp_mib}m,mode=1777", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", self.memory,
                "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{workspace}:{WORKSPACE}:rw", "-w", WORKSPACE]


class SessionVm:
    root = Path(WORKSPACE)

    def __init__(self, iso: MicrovmSessionIsolation, workspace: Path, masked: tuple[str, ...]):
        self.iso, self.workspace, self.masked = iso, workspace, masked
        self.name = self.run_id = None
        self.state = "NEW"                                  # NEW -> RUNNING -> FINISHED | ENDED
        self.conn: socket.socket | None = None
        self.ended_by_command = False
        self.not_kept: str | None = None                    # why the session's work was not taken over: its own doing
        self.sockets: Path | None = None

    def exposed_host_paths(self) -> list[str]:
        return [os.path.realpath(self.workspace), os.path.realpath(self.iso.tools)]

    def isolation(self) -> dict[str, Any]:
        return {"class": self.iso.CLASS, "qualified": self.iso.QUALIFIED, "network": "none (no device)",
                "image": self.iso.image, "processes": "one sandbox per session; what a command leaves running is killed when "
                "it returns", "filesystem": "the image read-only, the session's workspace, a private /tmp",
                "masked": sorted(self.masked), "available": True}

    # ---- the session's sandbox
    def start(self, run_id: str) -> None:
        if self.state != "NEW":
            raise IsolationUnavailable(f"a session sandbox starts once ({self.state})")
        # its own short directory: a VM's channel sockets must fit an AF_UNIX path
        self.sockets = workdirs.make("arm")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(self.sockets / SOCK))
            os.chmod(self.sockets / SOCK, 0o600)
            srv.listen(1)
            srv.settimeout(1.0)
            self.run_id, self.name, self.state = run_id, self.iso.runtime.name_for(run_id), "RUNNING"
            ok, why = self.iso.runtime.start_detached(
                self.name, self.iso.image, ["python3", "-I", f"{TOOLS_DIR}/arm_guest.py", f"{SOCK_DIR}/{SOCK}", WORKSPACE],
                [*self.iso.flags(self.workspace), "-v", f"{self.iso.tools}:{TOOLS_DIR}:ro", "-v", f"{self.sockets}:{SOCK_DIR}:rw"])
            if not ok:
                raise IsolationUnavailable(f"the session's sandbox did not start: {why}"[:1000])
            deadline = time.monotonic() + BOOT_S
            while self.conn is None:
                try:
                    self.conn, _ = srv.accept()
                except TimeoutError:
                    if time.monotonic() > deadline or not self.iso.runtime.running(self.name):
                        raise IsolationUnavailable("the session's sandbox ended or never answered after its start") from None

    def _ask(self, wait_s: float, /, **req: Any) -> Any:
        if self.state != "RUNNING" or self.conn is None:
            raise IsolationUnavailable(f"the session's sandbox is not running ({self.state})")
        self.conn.settimeout(wait_s + GRACE_S)
        try:
            got = self._exchange(req)
        except (OSError, ValueError) as e:                  # the VM or its tool program is gone, or answers nonsense
            if self._a_command_ended_it():
                self.ended_by_command = True
                raise SessionEnded("a command ended or stopped the sandbox's tool program: the session is over") from e
            raise IsolationUnavailable(f"the session's sandbox stopped answering: {type(e).__name__}: {e}") from e
        if "refused" in got:
            raise IsolationRefused(str(got["refused"]))
        if "os_error" in got:
            n, text, name = got["os_error"]
            raise OSError(n, text, name)
        if "error" in got or "out" not in got:
            raise ValueError(str(got.get("error") or "no answer")[:2000])
        return got["out"]

    def _exchange(self, req: dict[str, Any]) -> dict[str, Any]:
        send_frame(self.conn, req)
        return recv_frame(self.conn)

    def read(self, path: str) -> str:
        return str(self._ask(GRACE_S, op="read", path=path))

    def write(self, path: str, content: str) -> None:
        self._ask(GRACE_S, op="write", path=path, content=content)

    def put(self, path: str, data: bytes) -> None:
        self._ask(GRACE_S, op="put", path=path, data=base64.b64encode(data).decode())

    def list(self, path: str) -> list[str]:
        return [str(x) for x in self._ask(GRACE_S, op="list", path=path)]

    def run(self, argv: Sequence[str], timeout: float) -> tuple[int, str]:
        if self.state == "NEW":                             # the harness's own command, in a sandbox of its own
            code, out = self.iso.runtime.run_once(self.iso.image, list(argv), [
                *self.iso.flags(self.workspace), "-e", f"HOME={WORKSPACE}", "-e", "PYTHONDONTWRITEBYTECODE=1"], timeout + BOOT_S)
            if code == 125:                                 # the runtime's own: the command never ran
                raise IsolationUnavailable(f"the sandbox could not run the command: {out[-500:]}")
            return code, out
        code, out = self._ask(timeout, op="run", argv=list(argv), timeout=float(timeout))
        return int(code), str(out)

    def _a_command_ended_it(self) -> bool:
        """The tool program runs as the session's own user, so ``pkill python`` or ``kill -9 -1`` of a command ends it, and ``kill -STOP`` stops
        it (P0D-01, V-YB-05). Nobody but a command can send it a signal in there. The sandbox then ends by itself and says so: its first process
        ends one that was stopped (asmh/security/guest/agent_init.py); of a container the launcher is asked. A sandbox the host stopped or lost
        leaves no such exit code: that stays a failure of the harness."""
        rt = self.iso.runtime
        if getattr(rt, "suspended", None) is not None and rt.suspended(self.name, "arm_guest.py"):
            rt.stop(self.name, 0)
            return True
        deadline = time.monotonic() + EXIT_S
        while self.iso.runtime.running(self.name):
            if time.monotonic() > deadline:
                return False
            time.sleep(0.1)
        status = self.iso.runtime.status(self.name) or {}
        code = status.get("exit_code")
        return not status.get("error") and isinstance(code, int) and (code < 0 or 128 < code < 193)

    def finish(self) -> None:
        """The session's work is over: the VM exits by itself, its workspace is on the host and its record has ended."""
        if not self.ended_by_command:
            try:
                self._ask(GRACE_S, op="exit")
            except SessionEnded:                            # what an earlier command left behind ended it since: its workspace is whole
                pass
        rt, deadline = self.iso.runtime, time.monotonic() + EXIT_S
        while rt.running(self.name):
            if time.monotonic() > deadline:
                raise IsolationUnavailable("the session's sandbox did not exit")
            time.sleep(0.1)
        if self.iso.QUALIFIED:                              # a container has no such record, and never qualifies
            status = rt.status(self.name) or {}
            record = (rt.recorder.current(self.run_id)[0] or {}).get("status")
            in_order = self.ended_by_command or status.get("exit_code") == 0       # by a command: its exit code was read in run()
            self.not_kept = status.get("not_kept")          # the only error of a run that ended in order
            if status.get("error") and not self.not_kept or not in_order or record != "EXITED":
                raise IsolationUnavailable(f"the session's microVM did not end in order: {status}, record {record}")
        else:
            self.not_kept = drop_holes(self.workspace)
        self.state = "FINISHED"
        self._release()

    def abort(self) -> None:
        if self.state == "RUNNING":
            self.state = "ENDED"
            self._release()

    def _release(self) -> None:
        if self.conn is not None:
            self.conn.close()
        if self.name is not None:
            self.iso.runtime.remove(self.name)
        if self.sockets is not None:
            shutil.rmtree(self.sockets, ignore_errors=True)


__all__ = ["MicrovmSessionIsolation", "SessionVm", "WORKSPACE"]
