"""OPA policy decision point (DD-03; LLD C04.1; K6 section 4).

`OpaServer` runs the pinned OPA binary as a local server on 127.0.0.1 over a private, verified copy of a bundle's
policy and data (never the caller's directory), and answers `query(input)` within a hard deadline (250 ms by default).
Every failure (process not running, connection refused, timeout, HTTP error, missing or malformed result) raises
`PdpError`; the engine turns it into DENY `fail_closed`.

The deadline is ABSOLUTE per query (checkpoint 27, NFR-PF-01 "slower decisions time out to deny"): every connect,
send and read on the query's socket may wait only for what is left of it. A socket timeout alone bounds each read, so a
decision point answering a byte at a time held a decision for seconds.
"""
from __future__ import annotations

import ctypes
import http.client
import json
import os
import signal
import socket
import subprocess
import threading
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import Unavailable
from asmh.security.api import tool_path

QUERY_PATH = "/v1/data/asmh/main/decision"
DEFAULT_TIMEOUT_S = 0.250


class PdpError(Exception):
    """The decision point did not produce a usable decision (timeout, error, unavailable)."""


class _DeadlineSocket(socket.socket):
    """A TCP socket whose every send and receive waits at most until `deadline` (time.monotonic())."""
    deadline = 0.0

    def _arm(self) -> None:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("decision point deadline passed")
        self.settimeout(left)

    def recv_into(self, *a: Any, **kw: Any) -> int:
        self._arm()
        return super().recv_into(*a, **kw)

    def recv(self, *a: Any, **kw: Any) -> bytes:
        self._arm()
        return super().recv(*a, **kw)

    def send(self, *a: Any, **kw: Any) -> int:
        self._arm()
        return super().send(*a, **kw)

    def sendall(self, *a: Any, **kw: Any) -> None:
        self._arm()
        return super().sendall(*a, **kw)


class _DeadlineConnection(http.client.HTTPConnection):
    """Keep-alive HTTP connection to the local decision point whose socket obeys the current query's deadline."""
    deadline = 0.0

    def set_deadline(self, deadline: float) -> None:
        self.deadline = deadline
        if isinstance(self.sock, _DeadlineSocket):
            self.sock.deadline = deadline

    def connect(self) -> None:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("decision point deadline passed")
        s = _DeadlineSocket(socket.AF_INET, socket.SOCK_STREAM)
        s.deadline = self.deadline
        try:
            s.settimeout(left)
            s.connect((self.host, self.port))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except BaseException:
            s.close()
            raise
        self.sock = s


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# The kernel ends a server when the THREAD that started it ends, so one thread that lasts as long as this process starts them all.
_LIBC = ctypes.CDLL(None)


def _new_starter() -> None:
    global _STARTER
    _STARTER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="asmh-opa-starter")


_new_starter()
os.register_at_fork(after_in_child=_new_starter)


def _end_with_starter() -> None:
    _LIBC.prctl(1, signal.SIGKILL)                              # PR_SET_PDEATHSIG


def _end(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.kill()
        proc.wait()


class OpaServer:
    def __init__(self, serve_dir: Path, *, timeout_s: float = DEFAULT_TIMEOUT_S, startup_s: float = 10.0):
        self.serve_dir = Path(serve_dir)
        self.timeout_s = timeout_s
        self._local = threading.local()
        opa = tool_path("opa")
        self.port = _free_port()
        paths = [str(self.serve_dir / "policy"), str(self.serve_dir / "data.json")]
        self._proc = _STARTER.submit(
            subprocess.Popen, [opa, "run", "--server", "--disable-telemetry", "--log-level", "error",
             "--addr", f"127.0.0.1:{self.port}", *paths],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.serve_dir)}, preexec_fn=_end_with_starter).result()
        # the registry stops servers explicitly; a server whose owner is dropped, or whose process ends first (a cancelled job), is ended
        # here, and by the kernel when the process is killed: it has an empty environment, so nothing else would find it (CORE-02, V-UD-03)
        weakref.finalize(self, _end, self._proc)
        deadline = time.monotonic() + startup_s
        while True:
            if self._proc.poll() is not None:
                err = self._proc.stderr.read().decode("utf-8", "replace")[-500:] if self._proc.stderr else ""
                raise Unavailable(f"OPA exited during start-up: {err}")
            try:
                if self._get("/health?bundles=false") == 200:
                    break
            except OSError:
                pass
            if time.monotonic() > deadline:
                self.stop()
                raise Unavailable("OPA did not become healthy")
            time.sleep(0.02)

    def _get(self, path: str) -> int:
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.0)
        try:
            c.request("GET", path)
            return c.getresponse().status
        finally:
            c.close()

    def _conn(self) -> http.client.HTTPConnection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = _DeadlineConnection("127.0.0.1", self.port, timeout=self.timeout_s)
            self._local.conn = c
        return c

    def alive(self) -> bool:
        return self._proc.poll() is None

    def query(self, inp: Mapping[str, Any], *, timeout_s: float | None = None) -> dict[str, Any]:
        if not self.alive():
            raise PdpError("decision point not running")
        body = json.dumps({"input": inp}, separators=(",", ":")).encode("utf-8")
        t = self.timeout_s if timeout_s is None else timeout_s
        start = time.monotonic()
        c = self._conn()
        c.timeout = t
        try:
            if isinstance(c, _DeadlineConnection):
                c.set_deadline(start + t)                 # absolute: connect, send and every read share it
            elif c.sock is not None:
                c.sock.settimeout(t)
            c.request("POST", QUERY_PATH, body=body, headers={"Content-Type": "application/json"})
            resp = c.getresponse()
            data = resp.read()
        except (OSError, http.client.HTTPException) as e:
            c.close()
            self._local.conn = None
            raise PdpError(f"decision point unreachable or timed out: {type(e).__name__}") from e
        if time.monotonic() - start > t:
            raise PdpError("decision point exceeded its deadline")
        if resp.status != 200:
            raise PdpError(f"decision point returned HTTP {resp.status}")
        try:
            result = json.loads(data)["result"]
        except (ValueError, KeyError, TypeError) as e:
            raise PdpError("decision point returned no result") from e
        if not isinstance(result, dict):
            raise PdpError("decision point result is not an object")
        return result

    def stop(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
        if self._proc.stderr:
            self._proc.stderr.close()


def opa_run(args: list[str], cwd: Path, timeout_s: float = 120) -> subprocess.CompletedProcess:
    return subprocess.run([tool_path("opa"), *args], cwd=cwd, capture_output=True, timeout=timeout_s,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(cwd)})


__all__ = ["OpaServer", "PdpError", "opa_run", "DEFAULT_TIMEOUT_S"]
