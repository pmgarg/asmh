"""Separate product runtime and lifecycle checks (S1.18.1, S1.18.2; FR-VR-32, FR-VR-36, FR-VR-39; LLD C13.23).

The verification controller validates the EXACT subject in a product sandbox of its own:

* BUILD runs the manifest's build command on the frozen candidate snapshot in the isolated runner (no network) and records the
  artifact digest; the development build skips packaging and uses the source snapshot itself. Owner decision 8 (FR-VR-14): the
  snapshot is mounted READ-ONLY at /ws and the build writes only into its own output folder /out (``$ASMH_BUILD_OUT``); the
  manifest's ``build.artifact`` is a path relative to that output folder. A build that writes into the source fails (EROFS);
  every container that mounts the snapshot mounts it read-only and the snapshot is re-hashed after the build and the install;
* INSTALL runs the install script COMMITTED in the frozen revision in a FRESH product container (P09 §2.1);
* START launches the product, READY and HEALTH probe it, DEPENDENCIES checks every dependency the manifest declares PLUS every one
  the running product reports (RV12-APV-a);
* the product container and its dependencies sit on a per-session INTERNAL Docker network (DENY_EXCEPT_DECLARED: the only peers are
  the declared dependencies; no route to the signing service, the control plane or the internet); it runs as an unprivileged user,
  all capabilities dropped, no Docker socket, no mount of any agent workspace;
* a separate adapter container on the same network drives the product through its public interface (API calls, restart) and only the
  controller writes observations;
* with ``browser_image`` (S1.18.3, FR-VR-35) a browser adapter container (headless Chromium, ``asmh/verify/images/browser``,
  same hardening, same internal network) loads every page the journeys and the explorer observe and returns a full-page
  screenshot (digest checked against its bytes), the requests the browser made, console errors and the live DOM. It is evidence:
  the observation the oracles judge is unchanged.

``act(action) -> observation`` is the adapter contract the oracles and session logic use (same shape as the reference kernel's
``SimProduct.act``). Dependency services come from the controller's environment configuration (:class:`ServiceSpec`), never from
the manifest, which is untrusted data.
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import json
import shutil
import subprocess
import threading
import time
import urllib.parse
import uuid
from collections import Counter
from html.parser import HTMLParser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping

from asmh.core.api import workdirs
from asmh.core.api import ValidationError
from asmh.core.api import bounded, hand_back, holes
from asmh.verify import leftovers
from asmh.verify import product_deps as PD
from asmh.verify.jcs_values import readable
from asmh.verify.oracles import AWAITING_REVIEW, NO_DATABASE, UNDECIDED, pending_review_reasons
from asmh.verify.product_vm import CandidateOutputTooLarge, HostEngine, ran_on
from asmh.verify.service import (RUNNER_IMAGE, ExecutorUnavailable, FrozenCandidate, candidate_view,
                                 snapshot_problems, tree_view_problems)

PHASES = ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES")
PRODUCT_USER = "10001:10001"
INSTALL_ROOT = "/tmp/product"
LOG_FILE = "/tmp/product.log"
PID_FILE = "/tmp/product.pid"
INSTALL_TIMEOUT_S = 600
HARDENING = ("--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "512m",
             "--user", PRODUCT_USER)
BROWSER_IMAGE = "asmh-browser-adapter:dev"   # asmh/verify/images/browser (pinned Playwright + Chromium); build.sh builds it
BROWSER_LIMITS = ("--memory", "1g", "--shm-size", "256m")

# Bodies are parsed whole (W4-D1: parsing a 4,000-character prefix silently lost rows and controls); what is STORED in an
# observation is only an excerpt. A body over MAX_BODY is marked truncated and never parsed as a page (fail closed).
MAX_BODY = 4 * 1024 * 1024
EXCERPT = 4000

# File reader run inside the product container (CR-0017 part 1): JSON in (argv[1]), JSON out. The real path must stay
# under the install root after every symlink is resolved; a missing or oversized file is a FAIL, never a PASS.
_FILE = r"""
import hashlib, json, os, sys
q = json.loads(sys.argv[1])
root = os.path.realpath(q["root"])
p = os.path.realpath(os.path.join(root, q["path"]))
if not p.startswith(root + os.sep):
    print(json.dumps({"status": "FAIL", "error": "the path resolves outside the install target"})); sys.exit(0)
if not os.path.isfile(p):
    print(json.dumps({"status": "FAIL", "error": "no such file under the install target"})); sys.exit(0)
size = os.path.getsize(p)
if size > q["max"]:
    print(json.dumps({"status": "FAIL", "error": "file larger than the read limit", "size": size})); sys.exit(0)
b = open(p, "rb").read()
out = {"status": "PASS", "digest": "sha256:" + hashlib.sha256(b).hexdigest(), "size": len(b)}
if q.get("contains") is not None:
    out["contains"] = q["contains"] in b.decode("utf-8", "replace")
print(json.dumps(out))
"""

# HTTP client run inside the adapter container: one request, JSON in (argv[1]), JSON out
_HTTP = "import json, sys, time, urllib.request, urllib.error\n" + inspect.getsource(readable) + r"""
def ask(r):
    t0 = time.monotonic()
    data = None if r.get("body") is None else json.dumps(r["body"]).encode()
    req = urllib.request.Request(r["url"], data=data, method=r.get("method", "GET"), headers={"Content-Type": "application/json"})
    out = {}
    try:
        with urllib.request.urlopen(req, timeout=r.get("timeout", 5)) as resp:
            out["code"], raw = resp.status, resp.read(r["max"] + 1)
    except urllib.error.HTTPError as e:
        out["code"], raw = e.code, e.read(r["max"] + 1)
    except Exception as e:
        out["code"], raw, out["status"] = None, b"", "DOWN"; out["error"] = type(e).__name__
        c = getattr(e, "reason", None) if isinstance(getattr(e, "reason", None), BaseException) else e
        out["cause"] = type(c).__name__ + (f" (errno {c.errno})" if getattr(c, "errno", None) else "")
    out["latency_ms"] = round((time.monotonic() - t0) * 1000, 3); out["cost_ms"] = out["latency_ms"]
    if len(raw) > r["max"]: raw, out["truncated"] = raw[:r["max"]], True
    text = raw.decode("utf-8", "replace")
    try: out["body"] = readable(json.loads(text))
    except Exception: out["text"] = text
    return out
for line in sys.stdin:
    print(json.dumps(ask(json.loads(line))), flush=True)
"""

# S2.4.4: a client of the product's own TCP protocol, run inside the adapter container: ONE connection, each message sent and
# its answer (one line) read before the next. No messages: only whether the product accepts a connection (readiness).
_TCP = r"""
import json, socket, sys, time
r = json.loads(sys.argv[1]); t0 = time.monotonic(); got = []; out = {"status": "PASS"}
try:
    with socket.create_connection((r["host"], r["port"]), timeout=r["timeout"]) as s:
        f = s.makefile("rb")
        for m in r["send"]:
            s.sendall(m.encode() + b"\n")
            line = f.readline(r["max"])
            if not line:
                got.append(None)            # it closed the connection instead of answering: an observation, never a missing one
                break
            got.append(line.decode("utf-8", "replace").rstrip("\r\n"))
except OSError as e:
    out = {"status": "DOWN", "error": type(e).__name__}
out["latency_ms"] = round((time.monotonic() - t0) * 1000, 3); out["cost_ms"] = out["latency_ms"]
if r["send"]: out["message"] = got
print(json.dumps(out))
"""


def _stored(o: dict) -> dict:
    """An HTTP observation as stored: a non-JSON body only as a short excerpt with its full length."""
    if isinstance(o.get("text"), str) and len(o["text"]) > EXCERPT:
        o = dict(o, text=o["text"][:EXCERPT], text_chars=len(o["text"]))
    return o


def file_digest(p: Path) -> str:
    return "sha256:" + bounded.sha256(p).hexdigest()


@dataclass(frozen=True)
class ServiceSpec:
    """A dependency service the controller's environment provides (trusted configuration, not the manifest)."""
    name: str
    image: str
    command: tuple[str, ...]
    port: int
    health_path: str = "/health"
    files: Path | None = None            # read-only directory mounted at /svc


# Browser driver run inside the browser adapter container: one headless Chromium for the session, which loads each page it is asked for
# in a NEW context (no cookie, storage or cache of an earlier page) and returns what the browser saw (the requests it made, console
# errors, forms and displayed record ids of the live DOM) and a full-page PNG screenshot with its digest. One JSON line in, one out.
_SHOT = r"""
import base64, hashlib, json, sys
from playwright.sync_api import sync_playwright
def capture(pg, out):
    # On a busy host the browser itself can refuse one capture ("Unable to capture screenshot"). That says nothing about the page,
    # so the same loaded page is captured again, twice at most, and the number is kept. Any other error stands at once.
    for n in range(3):
        try:
            return pg.screenshot(full_page=True, type="png")
        except Exception as e:
            if n == 2 or "Unable to capture screenshot" not in str(e):
                raise
            out["capture_retries"] = n + 1
            pg.wait_for_timeout(500)
def shoot(b, r):
    out = {"requests": [], "console_errors": [], "browser": "chromium " + b.version}
    cx = b.new_context(viewport={"width": 1280, "height": 800})
    try:
        pg = cx.new_page()
        pg.on("request", lambda q: out["requests"].append({"method": q.method, "url": q.url}))
        pg.on("console", lambda m: m.type == "error" and out["console_errors"].append(m.text[:300]))
        resp = pg.goto(r["url"], wait_until="load", timeout=int(r.get("timeout_ms", 10000)))
        out["code"] = resp.status if resp else None
        out["dom"] = pg.eval_on_selector_all("form", "fs => fs.map(f => ({id: f.id || null, action: f.getAttribute('action'), "
                                             "fields: Array.from(f.elements).filter(e => e.name && !['submit','button'].includes(e.type)).map(e => e.name)}))")
        out["rows"] = pg.eval_on_selector_all("[data-record-id]", "es => es.map(e => e.getAttribute('data-record-id'))")
        png = capture(pg, out)
        out["png"] = base64.b64encode(png).decode(); out["digest"] = "sha256:" + hashlib.sha256(png).hexdigest()
    except Exception as e:
        out["error"] = type(e).__name__ + ": " + str(e)[:300]
    finally:
        cx.close()
    return out
with sync_playwright() as p:
    b = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
    for line in sys.stdin:
        print(json.dumps(shoot(b, json.loads(line))), flush=True)
    b.close()
"""


def require_running(on, container: str) -> None:
    """The controller's own container still runs a command: without it, silence says nothing about the product."""
    try:
        r = on.docker("exec", container, "true", timeout=60)
    except subprocess.TimeoutExpired:
        r = None
    if r is None or r.returncode != 0:
        raise ExecutorUnavailable(f"the controller's own container {container} does not run commands any more")


def _ended(p) -> int | None:
    try:
        return p.wait(1)
    except subprocess.TimeoutExpired:
        return None


class _GuestProcess:
    """One controller driver (``_HTTP`` or ``_SHOT``) kept running in its adapter container for the whole session: starting a
    process per request took most of a session's time. An answer that does not come within ``timeout`` or is not one JSON
    object (of at most ``bounded.MAX_OUTPUT`` bytes) ends the process (so a late answer can never be read as the next request's) and
    is no observation; the next request starts a new one. The driver and its container are the controller's: a container that ended by
    itself is no fault of the product."""

    def __init__(self, runtime, container: str, python: str, code: str):
        self.runtime, self.container, self._cmd, self._p = runtime, container, [python, "-I", "-c", code], None
        self.why = ""                                # of the last request without an answer: what became of it

    def ask(self, request: Mapping, timeout: float) -> dict | None:
        if self._p is None or self._p.poll() is not None:
            self.close()
            self._p = self.runtime.popen("exec", "-i", self.container, *self._cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL)
        p, late, line = self._p, threading.Event(), b""

        def expire():
            late.set()
            p.kill()
        t = threading.Timer(timeout, expire)
        t.start()
        try:
            p.stdin.write(json.dumps(dict(request)).encode() + b"\n")
            p.stdin.flush()
            line = p.stdout.readline(bounded.MAX_OUTPUT)
            got = json.loads(line)
            if late.is_set() or not isinstance(got, dict):
                raise ValueError("no answer")
            return got
        except (OSError, ValueError):
            self.why = (f"the controller's driver gave no answer within {timeout:g} s" if late.is_set() else
                        "the controller's driver gave an answer that is not one whole JSON object" if line else
                        f"the controller's driver ended (exit status {_ended(p)})")
            self.close()
            self.runtime.require_alive()         # a lost microVM is no observation of the product
            require_running(self.runtime, self.container)
            return None
        finally:
            t.cancel()

    def close(self) -> None:
        p, self._p = self._p, None
        if p is not None:
            p.kill()
            p.wait()
            p.stdin.close()
            p.stdout.close()


@dataclass
class ProductSandbox:
    """One fresh product runtime for one session. Use as a context manager; ``act`` is the adapter."""
    snapshot: FrozenCandidate
    manifest: Mapping
    services: Mapping[str, ServiceSpec]
    packaged: bool = True
    image: str = RUNNER_IMAGE
    browser_image: str | None = None        # BROWSER adapter (S1.18.3): every rendered page is also loaded in Chromium and captured
    engine: object = field(default_factory=HostEngine)      # where the containers run (asmh.verify.product_vm)
    session: str = field(default_factory=lambda: "pvs-" + uuid.uuid4().hex[:12])
    _run_on: object = None                  # the engine's session: a fresh microVM, or this machine's Docker engine
    _work: Path | None = None
    _net: str | None = None
    _product: str | None = None
    _adapter: str | None = None
    _browser: str | None = None
    _driver: _GuestProcess | None = None
    _caller: _GuestProcess | None = None
    _seen: dict | None = None
    _silent: dict | None = None             # of the last request without an answer in this step: the network's error and the time
    _deps: dict[str, str] = field(default_factory=dict)
    artifact: str | None = None
    artifact_path: Path | None = None
    log: list[dict] = field(default_factory=list)
    # B's section 9: B's DependencyController.install (the verifier's port, CP16-04). The candidate's admitted
    # dependencies (asmh.deps.json) are installed by the controller outside the product and mounted read-only; the
    # startup and CLI commands get them through product_deps.with_dependencies. None: a candidate that declares
    # dependencies fails INSTALL (fail closed); one that declares none is unaffected
    dependencies: object = None
    _installed: object = None
    _src_digests: dict | None = None

    # ------------------------------------------------------------------ setup and teardown
    def __enter__(self) -> "ProductSandbox":
        wanted = {s.image for n, s in self.services.items() if n in self._dependency_names()}
        self._run_on = self.engine.open([self.image, *([self.browser_image] if self.browser_image else []), *sorted(wanted)])
        try:
            self.image = self._run_on.image(self.image, "product runtime image")
            if self.browser_image:
                self.browser_image = self._run_on.image(self.browser_image, "browser adapter image")
            self._work = Path(workdirs.make("pv"))
            self._net = f"asmh-pv-{self.session}"
            self._docker("network", "create", "--internal", "--label", f"asmh.product-session={self.session}", *leftovers.labels(),
                         self._net, check=True)
            self._adapter = self._run_idle("adapter", [])
            if self.browser_image:
                self._browser = self._run_idle("browser", [], image=self.browser_image, extra=BROWSER_LIMITS)
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _docker(self, *args: str, timeout: int = 120, check: bool = False) -> subprocess.CompletedProcess:
        """``check``: the controller's own work, whose failure is never the candidate's. Everything else runs in or on the candidate's
        containers: a command that does not end, while the engine runs the controller's containers, is the candidate's fault and
        comes back as the failure it is (VM-01), so that the builder is told."""
        try:
            r = self._run_on.docker(*args, timeout=timeout)
        except subprocess.TimeoutExpired:
            if check:
                raise ExecutorUnavailable(f"docker {args[0]} did not end within {timeout} s") from None
            require_running(self._run_on, self._adapter)
            r = subprocess.CompletedProcess(args, bounded.TIMED_OUT, b"", f"did not end within {timeout} s".encode())
        if check and r.returncode != 0:
            raise ExecutorUnavailable(f"docker {args[0]} failed: {r.stderr.decode(errors='replace')[-500:]}")
        return r

    def close(self) -> None:
        on, self._run_on = self._run_on, None
        if on is None:
            return
        try:
            for g in (self._driver, self._caller):
                if g is not None:
                    g.close()
            for c in [self._product, self._adapter, self._browser, *self._deps.values()]:
                if c and not on.ends_with_it:
                    on.docker("rm", "-f", c, timeout=60)
            if self._net and not on.ends_with_it:
                on.docker("network", "rm", self._net, timeout=60)
        finally:
            on.close()
            if self._work:
                workdirs.release(self._work)
            self._driver = self._caller = self._product = self._adapter = self._browser = self._net = None
            self._deps = {}

    def _run_idle(self, role: str, mounts: list[str], alias: str | None = None, image: str | None = None,
                  command: tuple[str, ...] = ("sleep", "infinity"), env: Mapping[str, str] | None = None,
                  extra: tuple[str, ...] = ()) -> str:
        name = f"asmh-pv-{self.session}-{role}"
        args = ["run", "-d", "--name", name, "--network", self._net, "--label", f"asmh.product-session={self.session}",
                "--label", f"asmh.role={role}", *leftovers.labels(), *HARDENING, *extra, *mounts]
        if alias:
            args += ["--network-alias", alias]
        for k, v in (env or {}).items():
            args += ["-e", f"{k}={v}"]
        self._docker(*args, image or self.image, *command, check=True)
        return name

    # ------------------------------------------------------------------ adapter contract
    def act(self, action: Mapping) -> dict:
        op = action.get("op")
        t0 = time.monotonic()
        handler = {"build": self._build, "install": self._install, "start": self._start, "probe": self._probe, "api": self._api,
                   "restart": self._restart, "logs": self._logs, "sitemap": self._sitemap, "page": self._page, "click": self._click,
                   "db": self._db, "cli": self._cli, "file": self._file}.get(op)
        self._seen, self._took, self._silent = None, {}, None
        obs = handler(action) if handler else {"status": "UNKNOWN", "error": f"unknown operation {op!r}"}
        if self._silent and obs.get("status") in ("DOWN", "FAIL"):      # no answer is judged as before; the record says what the network said
            obs = {**obs, "unanswered": self._silent}
        if action.get("timed"):                    # V-PA-02: the adapter's own measurement, for a check that judges time; every
            obs = {**obs, **self._took}            # other caller gets the reduced answer the expected-state model compares whole
        if op in ("build", "install", "start"):
            obs.setdefault("t_ms", round((time.monotonic() - t0) * 1000, 3))
        entry = {"action": dict(action), "observation": obs}
        if self._seen is not None:
            entry["browser"] = self._seen          # evidence only: the observation the journeys judge is unchanged
        self.log.append(entry)
        return obs

    def _shoot(self, route: str) -> dict:
        """Load ``route`` in the browser adapter: screenshot (PNG, base64, sha256 digest), requests, console errors, live DOM."""
        if self._driver is None:
            self._driver = _GuestProcess(self._run_on, self._browser, "python3", _SHOT)
        seen = self._driver.ask({"url": self._url(route), "timeout_ms": 30000}, timeout=90)       # a busy host is no missing page
        if seen is None:
            return {"route": route, "error": "browser adapter produced no observation", "cause": self._driver.why}
        png = seen.get("png")
        if png:
            if "sha256:" + hashlib.sha256(base64.b64decode(png)).hexdigest() != seen.get("digest"):
                return {"route": route, "error": "screenshot digest does not match its bytes"}
        return {"route": route, **seen}

    def _readiness(self) -> Mapping:
        r = self.manifest.get("readiness")
        return r if isinstance(r, Mapping) else {}

    def _url(self, path: str) -> str:
        return f"http://product:{int(self._readiness().get('port', 8080))}{path}"

    def _http(self, url: str, method: str = "GET", body=None, timeout: float = 5) -> dict:
        if self._caller is None:
            self._caller = _GuestProcess(self._run_on, self._adapter, "python", _HTTP)
        got = self._caller.ask({"url": url, "method": method, "body": body, "timeout": timeout, "max": MAX_BODY}, int(timeout) + 30)
        return self._timed(got if got is not None else {"code": None, "status": "DOWN", "error": "adapter produced no observation", "cause": self._caller.why})

    def _timed(self, o: dict) -> dict:
        if o.get("status") == "DOWN":              # why: the network error or what became of the driver, never a word of the product
            self._silent = {k: o[k] for k in ("error", "cause", "latency_ms") if o.get(k) is not None}
        o.pop("cause", None)
        self._took = {k: o[k] for k in ("latency_ms", "cost_ms") if k in o}
        return o

    def _tcp(self, send=(), timeout: float = 5) -> dict:
        """The messages ``send`` on one TCP connection to the product's port; ``message`` is the list of its answers."""
        r = self._docker("exec", self._adapter, "python", "-I", "-c", _TCP, json.dumps(
            {"host": "product", "port": int(self._readiness().get("port", 8080)), "send": list(send), "timeout": timeout,
             "max": MAX_BODY}), timeout=int(timeout) * (len(send) + 1) + 30)
        try:
            return self._timed(json.loads(r.stdout.decode().strip().splitlines()[-1]))
        except (ValueError, IndexError):
            require_running(self._run_on, self._adapter)
            return {"status": "DOWN", "error": "adapter produced no observation"}

    def _speaks_tcp(self) -> bool:
        """The QA-attested manifest says the product's port speaks its own TCP protocol: ``readiness.transport: "TCP"``. It has no
        HTTP health answer, so ready and healthy mean that the port accepts a connection."""
        return self._readiness().get("transport") == "TCP"

    def _ready(self, path: str, timeout: float = 5) -> dict:
        return self._tcp(timeout=timeout) if self._speaks_tcp() else self._http(self._url(path), timeout=timeout)

    def _build(self, _a) -> dict:
        b = self.manifest.get("build") if isinstance(self.manifest.get("build"), Mapping) else {}
        if not self.packaged:
            self.artifact_path = self.snapshot.root          # the frozen snapshot itself (read-only, never copied)
            self.artifact = "dev:" + self.snapshot.digest
            return {"status": "PASS", "artifact": self.artifact}
        cmd, out = b.get("command"), b.get("artifact")
        if not isinstance(cmd, list) or not all(isinstance(x, str) for x in cmd) or not isinstance(out, str) \
                or out.startswith("/") or ".." in out.split("/"):
            return {"status": "FAIL", "error": "build needs a command list and a relative artifact path"}
        # owner decision 8 (FR-VR-14): the candidate read-only at /ws; the build's separate output folder at /out
        src, want = candidate_view(self.snapshot, self._work / "build-src")
        bout = self._work / "build-out"
        bout.mkdir()
        bout.chmod(0o777)
        limit, t0 = int(b.get("timeout_s", 300)), time.monotonic()
        r = self._docker("run", "--rm", "--network", "none", *HARDENING, *self._run_on.mount(src, "/ws", ro=True),
                    *self._run_on.mount(bout, "/out", ro=False), "-w", "/ws", "-e", "HOME=/tmp", "-e", "ASMH_BUILD_OUT=/out",
                    "-e", "PYTHONPYCACHEPREFIX=/out/pycache",
                    self.image, "timeout", "-s", "KILL", str(limit), *cmd, timeout=limit + 60)
        late = _late(t0, limit, "the build command must end by itself")
        why = self._run_on.view_problems(src) + tree_view_problems(src, want) + snapshot_problems(self.snapshot)
        if why:
            raise ValidationError(why[0])
        try:
            self._run_on.collect(bout)
        except CandidateOutputTooLarge as e:
            return {"status": "FAIL", "exit": r.returncode, "error": f"the build output cannot be kept: {e}"}
        # a build under `umask 077` closed its own output to this user (V-YDD-01); a folder that became a link is refused too, and not the
        # candidate's fault: it is the controller's own, no build can replace it
        closed = hand_back(bout)
        if closed:
            raise ExecutorUnavailable(f"the build output could not be read: {closed}")
        art = bout / out
        # the artifact is a regular file INSIDE the output folder (a build-made symlink is never followed out of it)
        inside = not any(p.is_symlink() for p in [art, *art.parents] if p.is_relative_to(bout))
        if r.returncode != 0 or not inside or not art.is_file():
            return {"status": "FAIL", "exit": r.returncode, "tail": (r.stdout + r.stderr).decode(errors="replace")[-1000:]
                    + late + ("" if inside else "\nthe artifact path leaves the build output folder through a symlink")}
        dist = self._work / "artifact"
        dist.mkdir()
        self.artifact_path = dist / art.name
        holes.copy_for_all(art, self.artifact_path)
        self.artifact = file_digest(self.artifact_path)
        return {"status": "PASS", "artifact": self.artifact}

    def _install(self, _a) -> dict:
        if self.artifact_path is None:
            return {"status": "NOT_RUN"}
        script = (self.manifest.get("install") or {}).get("script")
        # owner decision 8: the candidate as committed, mounted read-only (for this session's product container)
        src = self._work / "src"
        if self._src_digests is None:
            src, self._src_digests = candidate_view(self.snapshot, src)
        if not isinstance(script, str) or not (src / script).is_file():
            return {"status": "FAIL", "error": f"install script {script!r} is not committed in the frozen revision"}
        try:      # the admitted dependencies, installed by B's controller outside the product (fail closed)
            self._installed = PD.install_declared(src, self.snapshot.files, self.dependencies, self._work / "deps",
                                                  subject=dict(PD.INSTALL_SUBJECT,
                                                               product_validation_session=self.session))
        except ValidationError as e:
            return {"status": "FAIL", "class": PD.FAILURE, "error": str(e)[-600:]}
        arg = "/src" if not self.packaged else f"/artifact/{self.artifact_path.name}"
        mount = self._run_on.mount
        mounts = mount(src, "/src", ro=True) + ([] if not self.packaged else mount(self.artifact_path.parent, "/artifact", ro=True))
        if self._installed.admissions:
            self._installed.place(self._work / "product-deps")
            mounts += mount(self._work / "product-deps" / PD.DEPS_DIR, f"{PD.PRODUCT_DEPS_ROOT}/{PD.DEPS_DIR}", ro=True)
        for name in self._dependency_names():
            spec = self.services.get(name)
            if spec is not None and name not in self._deps:
                m = mount(spec.files, "/svc", ro=True) if spec.files else []
                self._deps[name] = self._run_idle(f"dep-{name}", m, alias=name, image=self._run_on.image(spec.image), command=spec.command)
        self._product = self._run_idle("product", mounts, alias="product")
        t0 = time.monotonic()
        r = self._docker("exec", self._product, "timeout", "-s", "KILL", str(INSTALL_TIMEOUT_S), "sh", f"/src/{script}", arg, INSTALL_ROOT,
                         timeout=INSTALL_TIMEOUT_S + 60)
        why = self._run_on.view_problems(src) + tree_view_problems(src, self._src_digests) + snapshot_problems(self.snapshot)
        if why:
            raise ValidationError(why[0])
        return {"status": "PASS" if r.returncode == 0 else "FAIL", "exit": r.returncode,
                "tail": (r.stdout + r.stderr).decode(errors="replace")[-1000:]
                + ("" if r.returncode == 0 else _late(t0, INSTALL_TIMEOUT_S, "the install script must end; startup.command starts the product"))}

    def _cli(self, a) -> dict:
        """CR-0017 part 1: run a CLI command DECLARED in the manifest (interfaces.cli, by name; never argv from the step)
        in the product container, as the product's runtime user, in the install target, under the command's timeout.
        {artifact} is the installed artifact (or the source tree of a development build), {target} the install target,
        {source} the frozen source tree (read-only; a repository script such as install.sh: run 34, a relative
        "install.sh" resolved in the install target, where no such file is, and the journey failed with exit 2)."""
        from asmh.verify.manifest import CLI_MAX_TIMEOUT_S, cli_command_errors, cli_commands
        if self._product is None:
            return {"status": "DOWN", "error": "no product container"}
        cmd = cli_commands(self.manifest).get(a.get("name"))
        if cmd is None or cli_command_errors({"interfaces": {"cli": [cmd]}}):
            return {"status": "FAIL", "error": f"CLI command {a.get('name')!r} is not declared in the manifest"}
        art = "/src" if not self.packaged else f"/artifact/{self.artifact_path.name}" if self.artifact_path else "/src"
        argv = [x.replace("{artifact}", art).replace("{target}", INSTALL_ROOT).replace("{source}", "/src")
                for x in cmd["argv"]]
        t = min(int(cmd.get("timeout_s", 120)), CLI_MAX_TIMEOUT_S)
        r = self._docker("exec", "--user", PRODUCT_USER, "-w", INSTALL_ROOT, self._product, "timeout", "-s", "KILL", str(t),
                    *self._with_deps(argv), timeout=t + 30)
        return {"status": "PASS" if r.returncode == 0 else "FAIL", "exit": r.returncode,
                "tail": (r.stdout + r.stderr).decode(errors="replace")[-1000:]}

    def _file(self, a) -> dict:
        """CR-0017 part 1: read a file under the install target inside the product container (after resolving every
        symlink, the real path must stay under the target): its digest, size and, when asked, whether it contains a
        fragment. Never a path outside the target."""
        from asmh.verify.manifest import _safe_relpath
        if self._product is None:
            return {"status": "DOWN", "error": "no product container"}
        path = a.get("path")
        if not _safe_relpath(path):
            return {"status": "FAIL", "error": f"path {path!r} is not relative to the install target"}
        r = self._docker("exec", "--user", PRODUCT_USER, self._product, "python", "-I", "-c", _FILE,
                    json.dumps({"root": INSTALL_ROOT, "path": path, "contains": a.get("contains"), "max": MAX_BODY}),
                    timeout=60)
        try:
            return json.loads(r.stdout.decode().strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"status": "FAIL", "error": "the file read produced no observation"}

    def _start_env(self) -> dict:
        s = self.manifest.get("startup") if isinstance(self.manifest.get("startup"), Mapping) else {}
        env = {str(k): str(v) for k, v in (s.get("env") or {}).items()}
        env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        return env

    def _launch(self) -> None:
        s = self.manifest.get("startup") if isinstance(self.manifest.get("startup"), Mapping) else {}
        cmd = " ".join(_q(x) for x in self._with_deps(s.get("command") or []))
        envs = []
        for k, v in self._start_env().items():
            envs += ["-e", f"{k}={v}"]
        self._docker("exec", "-d", "-w", INSTALL_ROOT, *envs, self._product, "sh", "-c",
                f"echo $$ > {PID_FILE}; exec {cmd} >> {LOG_FILE} 2>&1", timeout=60)

    def _with_deps(self, argv) -> list[str]:
        """The product command with its admitted dependencies importable (unchanged without any)."""
        return PD.with_dependencies([str(x) for x in argv], self._installed, root=PD.PRODUCT_DEPS_ROOT)

    def _alive(self) -> bool:
        r = self._docker("exec", self._product, "sh", "-c", f"test -s {PID_FILE} && kill -0 $(cat {PID_FILE})", timeout=30)
        return r.returncode == 0

    def _wait_started(self) -> dict:
        timeout = float(self._readiness().get("timeout_s", 20))
        path = self._readiness().get("ready_path", "/ready")
        end = time.monotonic() + timeout
        time.sleep(0.3)
        while time.monotonic() < end:
            if not self._alive():
                return {"status": "FAIL", "crash": True, "tail": self._tail()}
            o = self._ready(path, timeout=2)
            if o.get("code") == 200 or self._speaks_tcp() and o.get("status") == "PASS":
                return {"status": "PASS"}
            time.sleep(0.3)
        return {"status": "PASS" if self._alive() else "FAIL", "ready_timeout": True}

    def _start(self, _a) -> dict:
        s = self.manifest.get("startup") if isinstance(self.manifest.get("startup"), Mapping) else {}
        if self._product is None or not isinstance(s.get("command"), list) or not s["command"]:
            return {"status": "FAIL", "error": "no product container or no startup command"}
        self._launch()
        return self._wait_started()

    def _restart(self, _a) -> dict:
        """Restart the product process (the container's disk is kept): durable state must survive."""
        if self._product is None:
            return {"status": "DOWN"}
        self._docker("restart", "-t", "2", self._product, timeout=90)
        self._launch()
        o = self._wait_started()
        return {**o, "status": "PASS" if o.get("status") == "PASS" and not o.get("ready_timeout") else "FAIL"}

    def _probe(self, a) -> dict:
        what, r = a.get("what"), self._readiness()
        if self._product is None:
            return {"status": "FAIL"}
        if what in ("ready", "health"):
            if self._speaks_tcp():
                return {"status": "PASS" if self._ready("").get("status") == "PASS" else "FAIL"}
            o = self._http(self._url(r.get(f"{what}_path", f"/{what}")))
            return {"status": "PASS" if o.get("code") == 200 else "FAIL", "code": o.get("code")}
        if what == "dependencies" and self._speaks_tcp():
            return {"dependencies": [], "report": {}}         # nothing on the wire reports one: a declared one stays UNKNOWN
        if what == "dependencies":
            o = self._http(self._url(r.get("dependencies_path", "/dependencies")))
            deps = (o.get("body") or {}).get("dependencies") if isinstance(o.get("body"), dict) else None
            return {"dependencies": sorted(deps) if isinstance(deps, dict) else [], "report": deps if isinstance(deps, dict) else {}}
        if what == "dependency":
            return self._dependency(str(a.get("name")))
        return {"status": "UNKNOWN"}

    def _dependency(self, name: str) -> dict:
        """PASS only when the product itself reports the dependency UP and the controller reaches it from the product network."""
        report = self._probe({"what": "dependencies"}).get("report") or {}
        spec = self.services.get(name)
        if spec is None:
            return {"status": "UNKNOWN", "reason": f"the environment provides no service {name!r}"}
        reach = self._http(f"http://{name}:{spec.port}{spec.health_path}", timeout=3).get("code") == 200
        state = report.get(name)
        if state is None:
            return {"status": "UNKNOWN", "reason": f"the product does not report dependency {name!r}", "reachable": reach}
        ok = str(state).upper() == "UP" and reach
        return {"status": "PASS" if ok else "FAIL", "reported": state, "reachable": reach}

    def _dependency_names(self) -> list[str]:
        return sorted({d.get("name") for d in self.manifest.get("dependencies") or [] if isinstance(d, Mapping) and d.get("name")})

    def _api(self, a) -> dict:
        if self._product is None:
            return {"status": "DOWN", "code": None}
        if a.get("name") is not None and a.get("path") is None:
            return self._named(str(a["name"]), a.get("body"))
        if self._speaks_tcp():
            send = a.get("send")
            if not isinstance(send, list) or not send or not all(isinstance(m, str) and "\n" not in m for m in send):
                return {"status": "UNKNOWN", "error": "the product speaks its own TCP protocol: an api step sends a list of "
                                                      "one-line messages"}
            o = self._tcp(send)
            return dict(o, crash=True) if o.get("status") == "DOWN" and not self._alive() else o
        path = str(a.get("path") or "/")
        if not path.startswith("/"):
            return {"status": "UNKNOWN", "error": "api path must start with /"}
        o = _stored(self._http(self._url(path), str(a.get("method") or "GET").upper(), a.get("body")))
        if o.get("status") == "DOWN" and not self._alive():
            o["crash"] = True
        return o

    def _sitemap(self, _a) -> dict:
        if self._speaks_tcp():
            return {"api": [], "pages": []}
        o = self._http(self._url(self._readiness().get("sitemap_path", "/sitemap")))
        b = o.get("body") if isinstance(o.get("body"), dict) else {}
        self._served = b
        return {"api": [x for x in b.get("api") or [] if isinstance(x, dict)], "pages": [x for x in b.get("pages") or [] if isinstance(x, str)]}

    # ------------------------------------------------------------------ operations by name, pages and controls (S1.18.3)
    def _binding(self, name: str) -> dict | None:
        """HTTP binding of an operation: the APPROVED manifest's first, then what the running product serves (a floor, not a limit)."""
        for src in (((self.manifest.get("interfaces") or {}).get("api") or []), (getattr(self, "_served", {}) or {}).get("api") or []):
            for o in src:
                if isinstance(o, Mapping) and o.get("name") == name and isinstance(o.get("http"), Mapping):
                    return dict(o, http=dict(o["http"]))
        return None

    def _named(self, name: str, body) -> dict:
        """An operation called by name through its HTTP binding; the answer is reduced to the protocol of the expected-state model
        (create -> id, list/search -> items + records, get/read -> record), ids as strings. Nothing else is passed on, so a part
        of the product's answer that the model does not compare can never be mistaken for a compared one."""
        op = self._binding(name)
        if op is None:
            return {"code": 404, "error": f"no HTTP binding for operation {name!r}"}
        h, kind = op["http"], op.get("kind")
        path = str(h.get("path") or "/")
        body = dict(body) if isinstance(body, Mapping) else body
        if "{id}" in path:
            rid = (body or {}).pop("id", None) if isinstance(body, dict) else None
            if rid is None:
                return {"code": 400, "error": "operation needs an id"}
            path = path.replace("{id}", urllib.parse.quote(str(rid), safe=""))
        method = str(h.get("method") or ("GET" if kind in ("list", "get", "read", "search", "health") else "POST")).upper()
        if method == "GET" and isinstance(body, dict) and body:
            path += "?" + urllib.parse.urlencode(body)
            body = None
        raw = self._http(self._url(path), method, body if method != "GET" else None)
        if raw.get("status") == "DOWN":
            return {"status": "DOWN", "code": None}
        code, b, idf = raw.get("code"), raw.get("body"), str(h.get("id_field") or "id")
        if code is None or code >= 400:
            return {"code": code, "error": (b or {}).get("error") if isinstance(b, dict) else raw.get("text", "")[:200]}
        if kind in ("list", "search"):
            items = _dig(b, h.get("list_field") or "items")
            if not isinstance(items, list) or not all(isinstance(r, dict) and idf in r for r in items):
                return {"code": code, "error": "list answer has no records"}
            recs = {str(r[idf]): r for r in items}
            twice = sorted(i for i, n in Counter(str(r[idf]) for r in items).items() if n > 1)
            return {"code": code, "items": sorted(recs), "records": recs, **({"twice": twice} if twice else {})}
        if kind in ("get", "read"):
            rec = _dig(b, h.get("record_field")) if h.get("record_field") else b
            return {"code": code, "record": rec} if isinstance(rec, dict) else {"code": code, "error": "detail answer has no record"}
        out = {"code": code}
        if isinstance(b, dict) and b.get(idf) is not None:
            out["id"] = str(b[idf])
        return out

    def _page_routes(self) -> dict:
        r = dict((self.manifest.get("interfaces") or {}).get("page_routes") or {})
        for k, v in ((getattr(self, "_served", {}) or {}).get("routes") or {}).items():
            r.setdefault(k, v)
        return r

    def _render(self, page: str):
        route = self._page_routes().get(page)
        if not isinstance(route, str) or not route.startswith("/"):
            return None, {"status": "FAIL", "error": f"page {page!r} has no route"}
        raw = self._http(self._url(route))
        if raw.get("status") == "DOWN":
            return None, {"status": "DOWN"}
        if (raw.get("code") or 0) >= 400:
            return None, {"status": "FAIL", "code": raw.get("code")}
        if raw.get("truncated"):
            return None, {"status": "FAIL", "error": f"page {page!r} is larger than {MAX_BODY} bytes: not parsed"}
        doc = _HtmlPage()
        doc.feed(raw.get("text") or "")
        doc.close()
        return doc, None

    def _page(self, a) -> dict:
        """A rendered page as the user sees it: its controls (forms: id, fields, the operation their action calls) and the record
        ids it displays (elements with data-record-id)."""
        if self._product is None:
            return {"status": "DOWN"}
        doc, err = self._render(str(a.get("page")))
        if err:
            return err
        if self._browser:
            self._seen = self._shoot(self._page_routes()[str(a.get("page"))])
        out = {"status": "PASS", "controls": [{"id": f["id"], "kind": "form", "op": self._op_for(f), "fields": list(f["fields"])}
                                              for f in doc.forms if f.get("id")]}
        if doc.rows:
            out["rows"] = list(doc.rows)
        if doc.twice:
            out["twice"] = sorted(doc.twice)
        if again := {r: n for r, n in doc.shown().items() if n > 1 and r not in doc.twice}:
            out["shown_again"] = again
        return out

    def _op_for(self, form) -> str | None:
        act_, meth = form.get("action"), str(form.get("method") or "GET").upper()
        if not act_:
            return None
        for src in (((self.manifest.get("interfaces") or {}).get("api") or []), (getattr(self, "_served", {}) or {}).get("api") or []):
            for o in src:
                h = o.get("http") if isinstance(o, Mapping) else None
                if isinstance(h, Mapping) and h.get("path") == act_ and str(h.get("method") or "POST").upper() == meth:
                    return o.get("name")
        return None

    def _click(self, a) -> dict:
        """Submit a control the way its page does: the form's own action and method with the given field values (JSON). A form
        with no action issues no request (network empty); the adapter records the request it saw."""
        if self._product is None:
            return {"status": "DOWN"}
        cid = a.get("control")
        page = next((p for p, ctl in ((self.manifest.get("interfaces") or {}).get("pages") or {}).items()
                     if any(isinstance(c, Mapping) and c.get("id") == cid for c in ctl or [])), None)
        pages = [page] if page else []
        pages += [p for p in self._page_routes() if p not in pages]
        form = None
        for p in pages:
            doc, err = self._render(p)
            if err and err.get("status") == "DOWN":
                return {"status": "DOWN"}
            form = next((f for f in (doc.forms if doc else []) if f.get("id") == cid), None)
            if form:
                break
        if form is None:
            return {"status": "PASS", "network": [], "error": "no such control"}
        if not form.get("action"):
            return {"status": "PASS", "network": []}
        body = {k: v for k, v in (a.get("body") or {}).items() if k in form["fields"]} if isinstance(a.get("body"), Mapping) else {}
        for f in form["fields"]:
            if f not in body and isinstance(a.get("body"), Mapping) and a["body"]:
                body[f] = ""                                   # a field the user left empty is sent empty, as a browser would
        raw = self._http(self._url(form["action"]), str(form.get("method") or "POST").upper(), body)
        if raw.get("status") == "DOWN":
            return {"status": "DOWN", "network": [{"op": self._op_for(form), "code": None}], "crash": not self._alive()}
        resp = {"code": raw.get("code")}
        b = raw.get("body")
        if isinstance(b, dict) and b.get("id") is not None:
            resp["id"] = str(b["id"])
        return {"status": "PASS" if (raw.get("code") or 500) < 400 else "FAIL", "network": [{"op": self._op_for(form), "code": raw.get("code")}],
                "response": resp}

    def _db(self, a) -> dict:
        """Read-only white-box view of the durable store (controller only; corroborates, never passes a criterion alone)."""
        st = ((self.manifest.get("environment") or {}).get("store") or {}) if isinstance(self.manifest.get("environment"), Mapping) else {}
        ent = (st.get("entities") or {}).get(a.get("entity")) if isinstance(st.get("entities"), Mapping) else None
        if st.get("kind") != "sqlite" or not isinstance(ent, Mapping) or self._product is None:
            return {"status": "FAIL", "error": "no readable durable store declared for this entity"}
        q = {"path": st.get("path"), "table": ent.get("table"), "id": ent.get("id", "id")}
        r = self._docker("exec", self._product, "python", "-I", "-c", _DB, json.dumps(q), timeout=60)
        try:
            out = json.loads(r.stdout.decode().strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"status": "FAIL", "error": "store read failed"}
        if out.get("error"):
            return {"status": "FAIL", "error": out["error"], **({"path": q["path"]} if out["error"] == NO_DATABASE else {})}
        recs = {str(k): v for k, v in out["records"].items()}
        return {"status": "PASS", "rows": sorted(recs), "records": recs}

    def _tail(self) -> str:
        r = self._docker("exec", self._product, "sh", "-c", f"tail -c 2000 {LOG_FILE} 2>/dev/null", timeout=30)
        return r.stdout.decode(errors="replace")

    def _logs(self, _a) -> dict:
        return {"lines": self._tail().splitlines()[-50:]} if self._product else {"lines": []}

    # ------------------------------------------------------------------ separation evidence (FR-VR-39)
    def separation(self) -> dict:
        """Observed (docker inspect), not declared: the product container's network is internal and private to this session, it
        runs unprivileged with no capabilities, no Docker socket and only the read-only frozen snapshot and artifact mounted."""
        def inspect(c):
            r = self._docker("inspect", c, timeout=60)
            return json.loads(r.stdout)[0] if r.returncode == 0 else {}
        net = json.loads(self._docker("network", "inspect", self._net, timeout=60).stdout or "[{}]")[0]
        p = inspect(self._product) if self._product else {}
        mounts = [{"dest": m.get("Destination"), "rw": m.get("RW")} for m in p.get("Mounts") or []]
        hc = p.get("HostConfig") or {}
        members = sorted(c.get("Name") for c in (net.get("Containers") or {}).values())
        allowed = sorted([f"asmh-pv-{self.session}-product", f"asmh-pv-{self.session}-adapter"]
                         + ([f"asmh-pv-{self.session}-browser"] if self._browser else [])
                         + [f"asmh-pv-{self.session}-dep-{n}" for n in self._deps])
        browser = None
        if self._browser:
            b = inspect(self._browser)
            bh = b.get("HostConfig") or {}
            browser = {"user": (b.get("Config") or {}).get("User"), "cap_drop": bh.get("CapDrop"), "privileged": bh.get("Privileged"),
                       "mounts": [m.get("Destination") for m in b.get("Mounts") or []],
                       "networks": sorted((b.get("NetworkSettings") or {}).get("Networks") or {})}
        return {**ran_on(self._run_on), "network_internal": bool(net.get("Internal")), "network_members": members, "members_expected": members == allowed,
                "user": (p.get("Config") or {}).get("User"), "cap_drop": hc.get("CapDrop"), "privileged": hc.get("Privileged"),
                "mounts": mounts, "docker_socket": any("docker.sock" in str(m["dest"]) for m in mounts),
                "writable_mounts": [m["dest"] for m in mounts if m["rw"]],
                "networks": sorted((p.get("NetworkSettings") or {}).get("Networks") or {}),
                **({"browser": browser} if browser is not None else {})}


_DB = r"""
import json, os, sqlite3, sys
q = json.loads(sys.argv[1])
if not os.path.exists(q["path"]):
    print(json.dumps({"error": "no database at this path"})); sys.exit(0)
try:
    db = sqlite3.connect("file:" + q["path"] + "?mode=ro", uri=True); db.row_factory = sqlite3.Row
    tbl = q["table"]
    if not tbl.replace("_", "").isalnum(): raise ValueError("table name")
    rows = [dict(r) for r in db.execute(f'SELECT * FROM "{tbl}"')]
    print(json.dumps({"records": {str(r[q["id"]]): r for r in rows}}, default=lambda b: "hex:" + b.hex()))
except Exception as e:
    print(json.dumps({"error": type(e).__name__}))
"""


def _late(t0: float, limit: float, rule: str) -> str:
    """What to add to the output of a command that ran since ``t0`` and reached its time limit ("": it did not)."""
    return f"\nended after {int(limit)} s: {rule}" if time.monotonic() - t0 >= limit else ""


def _dig(obj, path):
    cur = obj
    for p in str(path or "").split(".") if path else []:
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


class _HtmlPage(HTMLParser):
    """Forms (id, action, method, input/select/textarea names) and displayed record ids (data-record-id) of a rendered page.

    ``twice``: the records of which a table or a list shows the same row again right behind the first: the same tag, attributes and content, with
    no other row, heading or group row between them. That is the only doubling of a page that is certain, so the only one that fails a product.

    The limit (V-F1-2, V-F1-3): every other page that shows a record more than once is no verdict. Cards, links, rows whose class changes,
    a list that is there twice as a whole: a right page may show a record under two headings, and the page does not say which it is.
    :meth:`shown` counts them, and the person who reviews the product is asked whether it is intended. An id alone proves nothing: a
    row, its buttons and its cells may all carry it, so what stands inside one row or box counts again only when it is the same again.
    What a page nested deeper than :data:`DEEPEST` shows below that depth is in neither."""

    ROWS_OF = {"tr": ("table", "tbody", "thead", "tfoot"), "li": ("ul", "ol", "menu")}
    BOXES = ("tr", "li", "article", "section", "div")
    DEEPEST = 200               # a page nested deeper is searched for rows no further: the work stays in proportion to its length
    VOID = ("area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr")
    ENDED_BY = {"tr": ("td", "th", "tr"), "td": ("td", "th"), "th": ("td", "th"), "li": ("li",)}         # an end tag may be left out

    def __init__(self):
        super().__init__()
        self.twice: set[str] = set()
        self._too_deep = False
        self._places: dict[str, Counter] = {}                   # record id -> where it is shown: (the box round it, what is shown)
        self._open: list[dict] = [{"tag": "", "id": None, "box": 0, "text": [], "before": None}]
        self._boxes = 0
        self.forms: list[dict] = []
        self.rows: list[str] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        while self._open[-1]["tag"] in self.ENDED_BY.get(tag, ()):
            self._shut()
        if len(self._open) > self.DEEPEST:
            self._too_deep = True
        if not self._too_deep:
            rid, up = a.get("data-record-id"), self._open[-1]
            if rid is not None and any(e["id"] == rid for e in self._open):
                rid = None                                      # a part of what already shows this record
            self._boxes += tag in self.BOXES
            self._say(f"<{tag} {sorted(attrs, key=str)}>")
            self._open.append({"tag": tag, "id": rid, "box": self._boxes if tag in self.BOXES else up["box"], "text": [],
                               "start": (tag, tuple(sorted(attrs, key=str))), "before": None})
            if tag in self.VOID:
                self._shut()
        if a.get("data-record-id") is not None:
            self.rows.append(str(a["data-record-id"]))
        if tag == "form":
            self._form = {"id": a.get("id"), "action": a.get("action"), "method": a.get("method") or "GET", "fields": []}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form is not None and a.get("name") \
                and a.get("type") not in ("submit", "button"):
            self._form["fields"].append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        if not self._too_deep and any(e["tag"] == tag for e in self._open[1:]):
            while self._shut() != tag:
                pass

    def handle_data(self, data):
        if not self._too_deep:
            self._say(data)
            if data.strip():
                self._open[-1]["before"] = None

    def _say(self, data):
        for e in self._open:
            if e["id"] is not None:
                e["text"].append(data)

    def _shut(self) -> str:
        e = self._open.pop()
        up, row = self._open[-1], None
        if e["id"] is not None:
            row = (e["start"], " ".join("".join(e["text"]).split()))
            if row[1] and row == up["before"] and up["tag"] in self.ROWS_OF.get(e["tag"], ()):
                self.twice.add(str(e["id"]))
            self._places.setdefault(str(e["id"]), Counter())[(e["box"], row)] += 1
        up["before"] = row
        return e["tag"]

    def shown(self) -> dict[str, int]:
        """How often the page shows each record: the boxes that show it, or the same again within one of them."""
        return {r: max(len({box for box, _ in p}), *p.values()) for r, p in sorted(self._places.items())}

    def close(self):
        super().close()
        while len(self._open) > 1 and not self._too_deep:
            self._shut()


def _q(s) -> str:
    s = str(s)
    return "'" + s.replace("'", "'\"'\"'") + "'"


def sandbox_isolated(sep: Mapping, session: str) -> list[str]:
    """Problems with the observed separation (empty -> isolated as FR-VR-39 requires)."""
    p = []
    if not sep.get("network_internal"):
        p.append("product network is not internal")
    if not sep.get("members_expected"):
        p.append(f"unexpected containers on the product network: {sep.get('network_members')}")
    if sep.get("networks") != [f"asmh-pv-{session}"]:
        p.append(f"product container joined other networks: {sep.get('networks')}")
    if sep.get("user") != PRODUCT_USER:
        p.append("product runs as a privileged user")
    if sep.get("cap_drop") != ["ALL"] or sep.get("privileged"):
        p.append("product container keeps capabilities")
    if sep.get("docker_socket") or sep.get("writable_mounts"):
        p.append("product container has a Docker socket or a writable host mount")
    b = sep.get("browser")
    if b is not None:
        if b.get("networks") != [f"asmh-pv-{session}"]:
            p.append(f"browser adapter joined other networks: {b.get('networks')}")
        if b.get("cap_drop") != ["ALL"] or b.get("privileged") or b.get("user") != PRODUCT_USER or b.get("mounts"):
            p.append("browser adapter is not hardened (capabilities, user or mounts)")
    return p


# ------------------------------------------------------------------ lifecycle, checks and comparison
def run_lifecycle(act: Callable[[dict], dict], manifest: Mapping) -> dict:
    """Build, install, start, readiness, health and every dependency (declared plus reported), through act() only; a later phase runs
    only after the earlier one PASSED (same order and semantics as the reference kernel)."""
    ph = {}
    ph["BUILD"] = act({"op": "build"}).get("status", "UNKNOWN")
    ph["INSTALL"] = act({"op": "install"}).get("status", "UNKNOWN") if ph["BUILD"] == "PASS" else "NOT_RUN"
    ph["START"] = act({"op": "start"}).get("status", "UNKNOWN") if ph["INSTALL"] == "PASS" else "NOT_RUN"
    ph["READY"] = act({"op": "probe", "what": "ready"}).get("status", "UNKNOWN") if ph["START"] == "PASS" else "NOT_RUN"
    ph["HEALTH"] = act({"op": "probe", "what": "health"}).get("status", "UNKNOWN") if ph["READY"] == "PASS" else "NOT_RUN"
    if ph["HEALTH"] == "PASS":
        declared = {d["name"] for d in manifest.get("dependencies") or [] if isinstance(d, Mapping) and d.get("name")}
        names = sorted(declared | set(act({"op": "probe", "what": "dependencies"}).get("dependencies") or []))
        deps = [act({"op": "probe", "what": "dependency", "name": n}).get("status", "UNKNOWN") for n in names]
        ph["DEPENDENCIES"] = "FAIL" if "FAIL" in deps else ("PASS" if all(x == "PASS" for x in deps) else "UNKNOWN")
    else:
        ph["DEPENDENCIES"] = "NOT_RUN"
    return ph


def runtime_verdict(obs: Mapping, manifest: Mapping) -> dict:
    """Verdict over the parts of a session this module runs (lifecycle and checks): PASS only if every phase PASSED and every
    mandatory check of the manifest ran and PASSED; a definite failure is FAIL; anything missing or not run is UNVERIFIABLE. The
    full session verdict (journeys and exploration, S1.18.3) adds to these reasons and never removes one."""
    reasons, definite = [], False
    ph = obs.get("phases") or {}
    for p in PHASES:
        if ph.get(p) != "PASS":
            reasons.append(f"phase {p}: {ph.get(p, 'MISSING')}")
            definite |= ph.get(p, "MISSING") not in UNDECIDED             # from the verdicts, never from a reason's text (FR-06-2)
    ran = {c.get("id"): c for c in obs.get("checks") or []}
    for c in manifest.get("checks") or []:
        if not c.get("mandatory", True):
            continue
        r = ran.get(c.get("id"))
        if r is None:
            reasons.append(f"check {c.get('id')}: MISSING")
        elif r.get("verdict") != "PASS":
            definite |= r.get("verdict") not in UNDECIDED
            reasons.append(f"check {c.get('id')}: {'NOT_RUN (UNVERIFIABLE)' if r.get('verdict') == 'UNVERIFIABLE' else r.get('verdict')} "
                           f"{r.get('reason', '')}")
    pending = pending_review_reasons(obs.get("checks"), reasons)
    return {"verdict": "PASS" if not reasons else ("FAIL" if definite else "UNVERIFIABLE"), "reasons": reasons,
            **({AWAITING_REVIEW: pending} if pending else {})}


def awaiting_review_only(session: Mapping) -> bool:
    """cp30 (V06): True when a session is UNVERIFIABLE and EVERY one of its reasons is a mandatory check waiting on a requested
    human review (the verdict's ``awaiting_review`` reasons, set by run_checks from the controller's judge port only). Such a
    session is undecided, not failed: it never PASSes, and it is validated again once the human decided. A definite failure, an
    empty or absent mark, or any other reason (also next to a pending review) is False (fail closed)."""
    reasons = [str(r) for r in session.get("reasons") or []]
    pending = {str(r) for r in session.get("awaiting_review") or []}
    return session.get("verdict") == "UNVERIFIABLE" and bool(reasons) and bool(pending) and set(reasons) <= pending


def compare_sessions(baseline: Mapping, candidate: Mapping, kind: str) -> list[dict]:
    """PACKAGING (development build vs packaged release) or INTEGRATION (candidate alone vs merged tree): anything that passed in the
    baseline and does not pass in the candidate is a mandatory defect, with both sessions' reasons as reproduction.

    cp30 (V06): a candidate that is not PASS only because a human review of ITS source is still requested (the merge target
    moved after the candidate's own tree was reviewed: the merge tree is a new snapshot and needs its own review) has not
    regressed; it is undecided (`awaiting_review_only`). No defect is reported for it: a ticket would need a human to close it
    and stall the merge, while the session itself stays UNVERIFIABLE (nothing merges) and is run again once the review is
    decided. Any other non-PASS reason is still a regression."""
    if baseline["verdict"] == "PASS" and candidate["verdict"] != "PASS" and not awaiting_review_only(candidate):
        return [{"class": "PACKAGING_DIFFERENCE" if kind == "PACKAGING" else "REGRESSION_AFTER_INTEGRATION", "where": kind.lower(),
                 "reproduction": {"baseline": list(baseline["reasons"]), "candidate": list(candidate["reasons"])}, "mandatory": True,
                 "route": "IMPLEMENTATION_REPAIR"}]
    return []


def lifecycle_defects(phases: Mapping) -> list[dict]:
    out = []
    if phases.get("START") == "FAIL":
        out.append({"class": "START_FAILURE", "where": "startup", "route": "IMPLEMENTATION_REPAIR", "mandatory": True,
                    "reproduction": [{"op": "build"}, {"op": "install"}, {"op": "start"}]})
    if phases.get("DEPENDENCIES") == "FAIL":
        out.append({"class": "DEPENDENCY_UNREACHABLE", "where": "dependencies", "route": "ARCHITECTURE_REDESIGN", "mandatory": True,
                    "reproduction": [{"op": "probe", "what": "dependency"}]})
    return out
