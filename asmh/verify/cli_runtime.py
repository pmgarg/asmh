"""Product runtime for command-line and native products (S2.7.4 groundwork; FR-VR-32, FR-VR-36, FR-VR-39; LLD C13.24 item 2
"Runtime adapters (... CLI ...) launch and drive the product and record trusted observations"; vertical slice 2, profile CLI_TOOL).

:class:`CliSandbox` is the CLI adapter behind the same ``act(action) -> observation`` contract as the web product sandbox, so the
lifecycle (:func:`asmh.verify.product_runtime.run_lifecycle`), the obligation checks (:func:`asmh.verify.oracles.run_checks`,
channel CLI) and the session logic run unchanged:

* BUILD runs the manifest's build command in a toolchain container with no network, no capabilities, an unprivileged user and
  resource limits; the candidate is mounted READ-ONLY and the build writes only into ``$ASMH_BUILD_OUT`` (owner decision 8,
  FR-VR-14); the packaged build's artifact is the manifest's ``build.artifact`` file in that folder (digest recorded); the
  development build keeps the output folder instead;
* INSTALL runs the install script COMMITTED in the frozen revision in a FRESH container (P09 §2.1) into an empty prefix: with
  ``ARTIFACT`` (the package) for the packaged build, ``DEV_TREE`` (the candidate) and ``DEV_BUILD`` (its build output) for the development build;
* START, READY and HEALTH run the manifest's startup / readiness / health commands; a CLI product has no network dependency, so a
  declared dependency is UNKNOWN (the session is UNVERIFIABLE, never PASS);
* ``cli`` runs one command of the installed product, DECLARED in the manifest (``interfaces.cli``: {name, argv, timeout_s}, the
  CR-0017 contract the registry checks and the web product sandbox runs: argv[0] is a file under ``{target}``, the install
  prefix); the action's ``args`` are appended to that argv; it runs in a fresh container
  with stdin, through a measuring runner compiled by the controller: wall time (``latency_ms``, ``cost_ms``), peak memory
  (``mem_mb``), exit code, signal and timeout are measured INSIDE the container, so container start-up never counts as product
  time; stdout is returned whole up to ``MAX_OUTPUT`` (larger output is marked truncated and has no ``stdout``, so an oracle on it
  is UNVERIFIABLE) and parsed as JSON when it is JSON;
* a crash (signal) or a timeout is ``status: DOWN`` with ``crash`` / ``timed_out`` (RUNTIME_ERROR and TIME_LIMIT failure classes);
* ``restart`` is a no-op PASS (every command already runs in a fresh process and container) and ``sitemap`` reports no web surface.

Only the controller calls ``act``; every action and observation is appended to ``log``. :func:`cli_runner` adapts the sandbox to
``ProductValidationService(runner=...)`` so a CLI product gets the same sessions, tickets and gate items as a web product.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from asmh.core.api import workdirs
from asmh.core.api import bounded, hand_back, holes
from asmh.verify import journeys as J
from asmh.verify.jcs_values import encode, readable
from asmh.verify.product_vm import CandidateOutputTooLarge, HostEngine, ran_on
from asmh.core.api import ValidationError
from asmh.verify.service import (ExecutorUnavailable, FrozenCandidate, candidate_view, snapshot_problems,
                                 tree_view_problems)

# gcc 14.4 (Debian bookworm based), pinned by digest; override only with another digest-pinned image
CXX_IMAGE = os.environ.get("ASMH_CXX_IMAGE",
                           "gcc@sha256:ae5dd864170e7b0829922d8f25a9bf69443d304ef2b86aef6f86b858a4899779")
PRODUCT_USER = "10001:10001"
LIMITS = ("--memory", "2g", "--memory-swap", "2g", "--cpus", "2", "--pids-limit", "256")
HARDENING = ("--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--ipc", "none",
             "--user", PRODUCT_USER)


def given_back(folder: Path, what: str) -> None:
    """Before this process reads ``folder``, which the product's own user wrote: a build or an installation under ``umask 077`` closed it to every
    other user (V-YDD-01). A machine that cannot open it says nothing about the product."""
    why = hand_back(folder)
    if why:
        raise ExecutorUnavailable(f"{what} could not be read: {why}")


_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}\Z")           # a locally built image named by its content id is pinned too
MAX_OUTPUT = 1024 * 1024
EXCERPT = 4000
DEFAULT_TIMEOUT_MS = 10_000
BUILD_TIMEOUT_S = 900

# Measuring runner: fork/exec the product command with stdin/stdout/stderr files, kill it at the deadline, report wall time,
# peak RSS of the child, exit status, signal and timeout as one JSON line. Compiled by the controller, never by the product.
RUNNER_C = r"""
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static double ms(struct timespec a, struct timespec b) { return (b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6; }
/* the kernel's peak of this container's memory group: every process of the command, waited for or not */
static long peak_kb(void) {
  const char *at[] = {"/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/memory/memory.max_usage_in_bytes"};
  for (int k = 0; k < 2; k++) {
    long long v = -1; FILE *f = fopen(at[k], "r");
    if (!f) continue;
    if (fscanf(f, "%lld", &v) != 1) v = -1;
    fclose(f);
    if (v > 0) return (long)(v / 1024);
  }
  return -1;
}
int main(int argc, char **argv) {
  if (argc < 6) return 120;
  long limit = atol(argv[1]); struct timespec a, b; int st = 0, timed = 0;
  clock_gettime(CLOCK_MONOTONIC, &a);
  pid_t p = fork();
  if (p == 0) {
    int i = open(argv[2], O_RDONLY), o = open(argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0644), e = open(argv[4], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (i < 0 || o < 0 || e < 0) _exit(126);
    dup2(i, 0); dup2(o, 1); dup2(e, 2); execv(argv[5], argv + 5); _exit(127);
  }
  for (;;) {
    pid_t r = waitpid(p, &st, WNOHANG);
    if (r == p) break;
    clock_gettime(CLOCK_MONOTONIC, &b);
    if (ms(a, b) > limit) { kill(p, SIGKILL); waitpid(p, &st, 0); timed = 1; break; }
    usleep(500);
  }
  clock_gettime(CLOCK_MONOTONIC, &b);
  printf("{\"wall_ms\": %.3f, \"peak_kb\": %ld, \"exited\": %d, \"exit_code\": %d, \"signal\": %d, \"timed_out\": %d}\n",
         ms(a, b), peak_kb(), WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1, WIFSIGNALED(st) ? WTERMSIG(st) : 0, timed);
  return 0;
}
"""


def _digest_file(p: Path) -> str:
    return "sha256:" + bounded.sha256(p).hexdigest()


def _written(p: Path) -> tuple[bytes, bool]:
    """What the product wrote into ``p``: (at most ``bounded.MAX_OUTPUT`` bytes, whether there is more). It could put anything there: a
    link, a pipe or a folder in its place is never followed or read and counts as nothing written."""
    f = bounded.open_file(p)
    if f is None:
        return b"", False
    with f:
        got = f.read(bounded.MAX_OUTPUT + 1)
    return got[:bounded.MAX_OUTPUT], len(got) > bounded.MAX_OUTPUT


def _drop(p: Path) -> None:
    if p.is_dir() and not p.is_symlink():
        workdirs.remove_tree(p)
    else:
        p.unlink(missing_ok=True)


def _rel(p) -> bool:
    return isinstance(p, str) and bool(p) and not p.startswith("/") and ".." not in p.split("/")


@dataclass
class CliSandbox:
    """One product session of a command-line product (see the module docstring)."""
    snapshot: FrozenCandidate
    manifest: Mapping
    packaged: bool = True
    image: str = CXX_IMAGE
    engine: object = field(default_factory=HostEngine)      # where the containers run (asmh.verify.product_vm)
    session: str = field(default_factory=lambda: "cli-" + uuid.uuid4().hex[:12])
    log: list = field(default_factory=list)
    artifact: str | None = None
    mutant: object = None            # level 3 (asmh.verify.native_verify): the controller's one mutated file
    # decision 7 (asmh.verify.cxx_profile): {"self_spec": compiler switches, "env": {...}}; every gcc driver of the session then
    # adds the switches after the command's own ones, and sanitizer reports are written to the session's ``san`` folder. With "recorder"
    # (a script) every compiler program starts through it and it writes to /cc, the session's ``cc`` folder, until ``take_records``
    instrument: Mapping | None = None
    _run_on: object = None           # the engine's session: a fresh microVM, or this machine's Docker engine
    _image: str | None = None        # ``image`` as that engine names it
    _spec_path: str | None = None
    _recording: bool = False
    _work: Path | None = None
    _src_digests: dict | None = None
    _installed: bool = False
    _stderr_tail: list = field(default_factory=list)

    # ------------------------------------------------------------------ setup
    def __enter__(self) -> "CliSandbox":
        self._run_on = self.engine.open([self.image])
        try:
            self._image = self._run_on.image(self.image, "CLI product image")
            self._set_up()
        except BaseException:
            self.close()
            raise
        return self

    def _set_up(self) -> None:
        self._work = workdirs.make("cli")
        for d in ("tool", "out", "prefix", "io"):
            (self._work / d).mkdir()
        os.chmod(self._work, 0o755)
        os.chmod(self._work / "tool", 0o777)
        (self._work / "tool" / "runner.c").write_text(RUNNER_C)
        r = self._run(["gcc", "-O2", "-o", "/tool/runner", "/tool/runner.c"], [("tool", "/tool", False)], timeout=120)
        if r.returncode != 0 or not (self._work / "tool" / "runner").exists():
            raise ExecutorUnavailable(f"measuring runner did not compile: {r.stderr.decode(errors='replace')[-300:]}")
        if self.instrument is not None:
            self._instrument()
        # owner decision 8 (FR-VR-14): every container sees the candidate read-only; a build writes only into /out
        _src, self._src_digests = candidate_view(self.snapshot, self._work / "src", mutant=self.mutant)
        for d in ("out", "prefix", "io"):
            os.chmod(self._work / d, 0o777)

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        on, self._run_on = self._run_on, None
        if on is not None:
            on.close()
        if self._work is not None:
            workdirs.release(self._work)

    def _instrument(self) -> None:
        """Make the image's own compiler specs with the controller's switches in ``self_spec`` (the driver appends them to every
        command line, whatever path or build tool starts it). The candidate cannot write the file: it is mounted read-only."""
        r = self._run(["sh", "-c", "gcc -print-libgcc-file-name && gcc -dumpspecs"], [], timeout=60)
        head, _, specs = r.stdout.decode(errors="replace").partition("\n")
        mark = "*self_spec:\n"
        if r.returncode != 0 or not head.startswith("/usr/") or specs.count(mark) != 1:
            raise ExecutorUnavailable("the toolchain image gives no compiler specs to instrument")
        old = specs.split(mark, 1)[1].split("\n", 1)[0]
        recorder = self.instrument.get("recorder")
        if recorder is not None:
            (self._work / "recorder").write_text(recorder)
            os.chmod(self._work / "recorder", 0o755)
            self.folder("cc")
            old, self._recording = old + " -wrapper /asmh-cc", True
        specs = re.sub(re.escape(mark) + r"[^\n]*", lambda _m: mark + f"{old} {self.instrument['self_spec']}".strip(), specs, count=1)
        (self._work / "specs").write_text(specs)
        os.chmod(self._work / "specs", 0o644)
        (self._work / "san").mkdir()
        os.chmod(self._work / "san", 0o777)
        self._spec_path = head.rsplit("/", 1)[0] + "/specs"

    def take_records(self, last: bool = False) -> Path:
        """What the recorder wrote until now, in a folder that no container started from now on can write to. ``last``: nothing more is recorded,
        and no container sees a folder for it."""
        done = self._work / f"cc-{uuid.uuid4().hex[:8]}"
        (self._work / "cc").rename(done)
        self._recording = not last
        if not last:
            self.folder("cc")
        return done

    def folder(self, name: str) -> Path:
        """An empty folder of the session that a container may write to."""
        (self._work / name).mkdir()
        os.chmod(self._work / name, 0o777)
        return self._work / name

    def _run(self, cmd: list[str], mounts: list[tuple[str, str, bool]], timeout: int = 120, env: Mapping | None = None,
             workdir: str | None = None, trees: Mapping[str, Path] | None = None) -> subprocess.CompletedProcess:
        """``mounts``: (folder of the session, path in the container, read-only). ``trees``: other frozen trees, by their place, read-only.
        A command that reached ``timeout`` (exit code 124), wrote too much or left too much is a failed command, with the reason in ``stderr``;
        a machine that runs no container any more is ExecutorUnavailable, whatever the command did."""
        name, on, writable = f"asmh-{self.session}-{uuid.uuid4().hex[:6]}", self._run_on, []
        args = ["run", "--rm", "--name", name, *HARDENING, *LIMITS, "--tmpfs", "/tmp"]

        def mount(path: Path, dest: str, ro: bool) -> None:
            args.extend(on.mount(path, dest, ro=ro))
            if not ro:
                writable.append(path)
        for sub, dest, ro in mounts:
            mount(self._work / sub, dest, ro)
        for dest, root in sorted((trees or {}).items()):
            mount(Path(root).resolve(), dest, True)
        if self._spec_path is not None:
            mount(self._work / "specs", self._spec_path, True)
            mount(self._work / "san", "/san", False)
            if self.instrument.get("recorder") is not None:
                mount(self._work / "recorder", "/asmh-cc", True)
                if self._recording:
                    mount(self._work / "cc", "/cc", False)
            env = {**(env or {}), **self.instrument.get("env", {})}
        for k, v in (env or {}).items():
            args += ["-e", f"{k}={v}"]
        if workdir:
            args += ["-w", workdir]
        try:
            r = on.docker(*args, self._image, *cmd, timeout=timeout)
        except subprocess.TimeoutExpired:
            self._require_running()
            r = subprocess.CompletedProcess(cmd, bounded.TIMED_OUT, b"", f"timed out: it did not end within {timeout} s".encode())
        for path in writable:
            try:
                on.collect(path)
            except CandidateOutputTooLarge as e:
                return subprocess.CompletedProcess(cmd, r.returncode or bounded.OUTPUT_LIMIT, r.stdout,
                                                   r.stderr + f"\nwhat it left behind cannot be kept: {e}".encode())
        return r

    def _require_running(self) -> None:
        """The machine still runs a container of this image: else a time limit says nothing about the candidate."""
        try:
            ok = self._run_on.docker("run", "--rm", *HARDENING, *LIMITS, self._image, "true", timeout=120).returncode == 0
        except subprocess.TimeoutExpired:
            ok = False
        if not ok:
            raise ExecutorUnavailable("CLI product sandbox: the machine runs no container any more")

    # ------------------------------------------------------------------ act
    def act(self, action: Mapping) -> dict:
        op = action.get("op")
        handler = {"build": self._build, "install": self._install, "start": self._start, "probe": self._probe,
                   "cli": self._cli, "restart": lambda a: {"status": "PASS", "stateless": True}, "logs": self._logs,
                   "sitemap": lambda a: {"api": [], "pages": []}}.get(op)
        obs = handler(action) if handler else {"status": "UNKNOWN", "error": f"unknown operation {op!r} for a CLI product"}
        self.log.append({"action": dict(action), "observation": {k: v for k, v in obs.items() if k != "lines"}})
        return obs

    def output(self, name: str) -> Path:
        """A path in the build's output folder, as the controller sees it."""
        return self._work / "out" / name

    def run_on_source(self, cmd: list[str], *, timeout: int, out: str = "out",
                      env: Mapping | None = None, data: str | None = None) -> subprocess.CompletedProcess:
        """Run a command of the product on its READ-ONLY source (owner decision 8), writing only into ``$ASMH_BUILD_OUT``; the
        controller re-checks the tree and the frozen candidate afterwards. ``out``: another output folder of the session, so
        a run beside the build leaves the build as it is. ``data``: a folder of the session mounted read-only at /test-data."""
        if not (self._work / out).exists():
            (self._work / out).mkdir()
            os.chmod(self._work / out, 0o777)
        mounts = [("src", "/src", True), (out, "/out", False), *([(data, "/test-data", True)] if data else [])]
        r = self._run(list(cmd), mounts, timeout=timeout, workdir="/src",
                      env={**(env or {}), "HOME": "/tmp", "ASMH_BUILD_OUT": "/out", **({"ASMH_TEST_DATA": "/test-data"} if data else {})})
        src = self._work / "src"
        why = self._run_on.view_problems(src) + tree_view_problems(src, self._src_digests) + snapshot_problems(self.snapshot)
        if why:
            raise ValidationError(why[0])
        return r

    def _build(self, _a) -> dict:
        b = self.manifest.get("build") if isinstance(self.manifest.get("build"), Mapping) else {}
        cmd = b.get("command")
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
            return {"status": "FAIL", "error": "build.command must be an argument list"}
        r = self.run_on_source(list(cmd), timeout=BUILD_TIMEOUT_S)
        out = {"status": "PASS" if r.returncode == 0 else "FAIL", "exit_code": r.returncode,
               "tail": (r.stdout + r.stderr).decode(errors="replace")[-EXCERPT:]}
        if r.returncode != 0:
            return out
        if self.packaged:
            art = b.get("artifact")
            bout = self._work / "out"
            given_back(bout, "the build output")
            p = bout / art if _rel(art) else None
            # a regular file inside the output folder: a link the build made is never followed out of it
            if p is None or any(q.is_symlink() for q in [p, *p.parents] if q.is_relative_to(bout)) \
                    or not p.is_file():
                return dict(out, status="FAIL", error=f"build produced no artifact {art!r} in its output folder "
                                                      "($ASMH_BUILD_OUT; the source tree is read-only)")
            holes.copy_for_all(p, self._work / "io" / "artifact")
            self.artifact = _digest_file(p)
        else:
            self.artifact = "dev:" + self.snapshot.commit
        out["artifact"] = self.artifact
        return out

    def _install(self, _a) -> dict:
        scr = (self.manifest.get("install") or {}).get("script") if isinstance(self.manifest.get("install"), Mapping) else None
        if not _rel(scr) or not (Path(self.snapshot.root) / scr).is_file():
            return {"status": "FAIL", "error": "install script is not committed in the frozen revision"}
        env = {"PREFIX": "/opt/product"}
        mounts = [("prefix", "/opt/product", False)]
        if self.packaged:
            env["ARTIFACT"] = "/artifact/artifact"
            mounts += [("io", "/artifact", True)]
        else:
            env.update(DEV_TREE="/dev-tree", DEV_BUILD="/dev-build")
            mounts += [("src", "/dev-tree", True), ("out", "/dev-build", True)]
        # the script comes from the FROZEN snapshot
        shutil.copyfile(Path(self.snapshot.root) / scr, self._work / "tool" / "install.sh")
        r = self._run(["sh", "/tool/install.sh"], mounts + [("tool", "/tool", True)], timeout=300, env=env)
        self._installed = r.returncode == 0
        return {"status": "PASS" if self._installed else "FAIL", "exit_code": r.returncode,
                "tail": (r.stdout + r.stderr).decode(errors="replace")[-EXCERPT:]}

    def _command(self, name) -> tuple[list[str] | None, int | None, str | None]:
        """(argv inside the container, declared timeout in ms, None) or (None, None, why not). The declaration is the CR-0017
        one, re-checked here with the registry's own rule; argv[0] must name a file under the install prefix, so a manifest
        cannot run a tool of the toolchain image as if it were the product, and ``{artifact}`` / ``{source}`` (not mounted in
        this sandbox) are refused instead of reaching the product as literal text."""
        from asmh.verify.manifest import cli_command_errors, cli_commands
        cmd = cli_commands(self.manifest).get(name)
        if cmd is None:
            return None, None, f"no CLI command {name!r} declared"
        bad = cli_command_errors({"interfaces": {"cli": [cmd]}})
        if bad:
            return None, None, bad[0]
        head = cmd["argv"][0]
        if not head.startswith("{target}/") or not _rel(head[len("{target}/"):]):
            return None, None, f"CLI command {name!r}: argv[0] must be a file under {{target}} (the installed product)"
        if any(t in a for a in cmd["argv"] for t in ("{artifact}", "{source}")):
            return None, None, f"CLI command {name!r}: {{artifact}} and {{source}} are not available to an installed CLI product"
        return [a.replace("{target}", "/opt/product") for a in cmd["argv"]], int(cmd.get("timeout_s", 0)) * 1000 or None, None

    def _exec(self, name: str, args, stdin: str = "", timeout_ms: int | None = None) -> dict:
        if not self._installed:
            return {"status": "DOWN", "error": "product not installed"}
        argv, declared_ms, why = self._command(name)
        if argv is None:
            return {"status": "FAIL", "error": why}
        if not isinstance(args, list) or not all(isinstance(x, str) for x in args):
            return {"status": "FAIL", "error": "args must be a list of strings"}
        tmo = timeout_ms or (self.manifest.get("resource_budgets") or {}).get("cli_timeout_ms") or declared_ms
        if declared_ms and tmo:
            tmo = min(int(tmo), declared_ms)               # an action never outlives the declared timeout
        return self._measure(argv[0], [*argv[1:], *args], stdin if isinstance(stdin, str) else "", tmo)

    def _measure(self, path: str, args: list[str], stdin: str, timeout_ms=None) -> dict:
        """Run ``path args`` once in a fresh container through the measuring runner (product prefix and /tool read-only)."""
        tmo = int(timeout_ms or DEFAULT_TIMEOUT_MS)
        io = self._work / "io"
        tag = uuid.uuid4().hex[:8]
        (io / f"in-{tag}").write_text(stdin)
        os.chmod(io / f"in-{tag}", 0o644)
        r = self._run(["/tool/runner", str(tmo), f"/io/in-{tag}", f"/io/out-{tag}", f"/io/err-{tag}", path, *args],
                      [("prefix", "/opt/product", True), ("tool", "/tool", True), ("io", "/io", False)],
                      timeout=tmo // 1000 + 60)
        names = [io / f"{f}-{tag}" for f in ("in", "out", "err")]
        if r.returncode in (bounded.TIMED_OUT, bounded.OUTPUT_LIMIT):    # not the runner's own codes: the command outlived it, or left too much
            for p in names:
                _drop(p)
            return {"status": "DOWN", "exit_code": None, "signal": 0, "timed_out": r.returncode == bounded.TIMED_OUT, "crash": False,
                    "error": r.stderr.decode(errors="replace")[-500:]}
        try:
            meta = json.loads(r.stdout.decode().strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"status": "UNKNOWN", "error": "measuring runner produced no observation",
                    "tail": r.stderr.decode(errors="replace")[-500:]}
        (raw_out, more), (raw_err, more_err) = _written(names[1]), _written(names[2])
        for p in names:
            _drop(p)
        crash = bool(meta["signal"]) and not meta["timed_out"]
        o = {"exit_code": meta["exit_code"], "signal": meta["signal"], "timed_out": bool(meta["timed_out"]), "crash": crash,
             "latency_ms": meta["wall_ms"], "cost_ms": meta["wall_ms"], "mem_mb": round(meta["peak_kb"] / 1024, 3) if meta["peak_kb"] > 0 else None,
             "stdout_digest": "sha256:" + hashlib.sha256(raw_out).hexdigest(), "stderr": raw_err.decode(errors="replace")[-EXCERPT:]}
        o["status"] = "DOWN" if crash or o["timed_out"] else ("PASS" if meta["exit_code"] == 0 else "FAIL")
        if more or more_err:                       # never a PASS; the digest is that of the part that was read
            o.update(status="FAIL" if o["status"] == "PASS" else o["status"], error=bounded.FLOODED.removeprefix("ended: "))
        if len(raw_out) > MAX_OUTPUT:
            o["truncated"] = True
        else:
            o["stdout"] = raw_out.decode(errors="replace")
            try:
                o["json"] = readable(json.loads(o["stdout"]))
            except (ValueError, RecursionError):
                pass
        if raw_err:
            self._stderr_tail = (self._stderr_tail + o["stderr"].splitlines())[-200:]
        return o

    def _named(self, key: str) -> Mapping:
        return self.manifest.get(key) if isinstance(self.manifest.get(key), Mapping) else {}

    def _start(self, _a) -> dict:
        s = self._named("startup")
        o = self._exec(str(s.get("command_name") or "main"), list(s.get("args") or []), str(s.get("stdin") or ""))
        return dict(o, status="PASS" if o.get("status") == "PASS" else ("FAIL" if o.get("status") != "UNKNOWN" else "UNKNOWN"))

    def _probe(self, a) -> dict:
        what = a.get("what")
        if what == "dependencies":
            return {"status": "PASS", "dependencies": []}
        if what == "dependency":
            return {"status": "UNKNOWN", "error": "a CLI product sandbox has no dependency services (UNVERIFIABLE, never PASS)"}
        spec = self._named("readiness") if what == "ready" else (self.manifest.get("monitoring") or {}).get("health") \
            if isinstance(self.manifest.get("monitoring"), Mapping) else None
        spec = spec if isinstance(spec, Mapping) and spec.get("command_name") else self._named("startup")
        o = self._exec(str(spec.get("command_name") or "main"), list(spec.get("args") or []), str(spec.get("stdin") or ""))
        return {"status": "PASS" if o.get("status") == "PASS" else "FAIL", "exit_code": o.get("exit_code")}

    def _cli(self, a) -> dict:
        # a check names its command in ``command``, a journey step (journeys.run_journeys) in ``name``
        o = self._exec(str(a.get("command") or a.get("name") or "main"), a.get("args") or [], a.get("stdin") or "",
                       a.get("timeout_ms"))
        return dict(o, exit=o["exit_code"]) if "exit_code" in o else o

    def _logs(self, _a) -> dict:
        return {"status": "PASS", "lines": list(self._stderr_tail)}

    def has_installed(self, path: str) -> bool:
        """Whether the installed prefix holds a file at ``path``; a link counts by itself and is resolved only in the container. Where the
        installation closed a folder to everybody but the product's user, that user looks: the modes are the product's and stay."""
        if not (self._installed and _rel(path)):
            return False
        p = self._work / "prefix" / path
        try:
            return p.is_symlink() or p.is_file()
        except PermissionError:
            return self._run(["sh", "-c", '[ -h "$1" ] || [ -f "$1" ]', "sh", f"/opt/product/{path}"], [("prefix", "/opt/product", True)], timeout=60).returncode == 0

    def export_prefix(self, dest: Path) -> Path:
        """Copy the installed prefix out of the session (for controller tools such as the ABI analyzer); symlinks are kept. The last thing a
        session does: what the installation closed is opened for the copy."""
        given_back(self._work / "prefix", "the installed product")
        shutil.copytree(self._work / "prefix", dest, symlinks=True, copy_function=holes.copy_file)
        return dest

    def separation(self) -> dict:
        return {**ran_on(self._run_on), "runtime": "CLI_PRODUCT_SANDBOX", "network": "none", "cap_drop": ["ALL"], "user": PRODUCT_USER,
                "no_new_privileges": True, "docker_socket": False, "image": self.image,
                "mounts_read_only": ["/opt/product", "/tool"], "agent_workspace_mounted": False}


def cli_isolated(sep: Mapping) -> list[str]:
    """Problems with a CLI sandbox's recorded separation (empty: isolated as FR-VR-39 requires)."""
    p = []
    if sep.get("network") != "none":
        p.append("CLI product has network access")
    if sep.get("cap_drop") != ["ALL"] or sep.get("user") != PRODUCT_USER or not sep.get("no_new_privileges"):
        p.append("CLI product keeps privileges")
    if sep.get("docker_socket") or sep.get("agent_workspace_mounted"):
        p.append("CLI product can reach the Docker socket or an agent workspace")
    if "@sha256:" not in str(sep.get("image")) and not _IMAGE_ID.match(str(sep.get("image"))):
        p.append("CLI product image is not pinned by digest")
    return p


def cli_runner(image: str | None = None, judge=None, extend=None, engine=None, names=None, timing=None):
    """``ProductValidationService(runner=cli_runner())``: one session of a CLI product -> (obs, verdict, separation, artifact, log)."""
    def run(snapshot: FrozenCandidate, manifest: Mapping, packaged: bool):
        kw = {**({"image": image} if image else {}), **({"engine": engine} if engine is not None else {})}
        with CliSandbox(snapshot, manifest, packaged=packaged, **kw) as sb:
            t0 = time.monotonic()
            obs = J.validate(manifest, sb.act, judge, names=names, timing=None if timing is None else timing(snapshot, manifest))
            if extend is not None:                    # phase 2: exploratory job and regression replay on the same product
                extend(obs, sb.act, manifest)
            v = J.derive_product_verdict(obs, manifest)
            sep = dict(sb.separation(), session_s=round(time.monotonic() - t0, 3))
            problems = cli_isolated(sep)
            if problems:
                v = {"verdict": "UNVERIFIABLE" if v["verdict"] == "PASS" else v["verdict"],
                     "reasons": v["reasons"] + [f"CLI sandbox separation NOT_RUN: {x}" for x in problems]}
            return obs, v, sep, sb.artifact, encode(list(sb.log))     # boundary inputs (NaN, 2**63) keep a JCS digest
    return run
