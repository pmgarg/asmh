"""OPA policy decision point (DD-03; LLD C04.1; K6 section 4).

`OpaServer` runs the pinned OPA binary as a local server on 127.0.0.1 over a private, verified copy of a bundle's
policy and data (never the caller's directory), and answers `query(input)` within a hard deadline (250 ms by default).
Every failure (process not running, connection refused, timeout, HTTP error, missing or malformed result) raises
`PdpError`; the engine turns it into DENY `fail_closed`.
"""
from __future__ import annotations

import http.client
import json
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import Unavailable
from asmh.security.api import tool_path

QUERY_PATH = "/v1/data/asmh/main/decision"
DEFAULT_TIMEOUT_S = 0.250


class PdpError(Exception):
    """The decision point did not produce a usable decision (timeout, error, unavailable)."""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class OpaServer:
    def __init__(self, serve_dir: Path, *, timeout_s: float = DEFAULT_TIMEOUT_S, startup_s: float = 10.0):
        self.serve_dir = Path(serve_dir)
        self.timeout_s = timeout_s
        self._local = threading.local()
        opa = tool_path("opa")
        self.port = _free_port()
        paths = [str(self.serve_dir / "policy"), str(self.serve_dir / "data.json")]
        self._proc = subprocess.Popen(
            [opa, "run", "--server", "--disable-telemetry", "--log-level", "error",
             "--addr", f"127.0.0.1:{self.port}", *paths],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.serve_dir)})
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
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout_s)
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
            if c.sock is not None:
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

    def __del__(self) -> None:  # best effort; the registry stops servers explicitly
        try:
            if getattr(self, "_proc", None) is not None and self._proc.poll() is None:
                self._proc.kill()
        except Exception:  # noqa: BLE001 - interpreter shutdown
            pass


def opa_run(args: list[str], cwd: Path, timeout_s: float = 120) -> subprocess.CompletedProcess:
    return subprocess.run([tool_path("opa"), *args], cwd=cwd, capture_output=True, timeout=timeout_s,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(cwd)})


__all__ = ["OpaServer", "PdpError", "opa_run", "DEFAULT_TIMEOUT_S"]
