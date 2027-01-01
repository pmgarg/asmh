"""A repository's own commands (S2.1.1) in the verifier's isolated executor: the discovery's `CommandRunner` (asmh.repo.discovery)."""
from __future__ import annotations

import copy
import hashlib
import json
import shlex
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import workdirs
from asmh.repo.api import RunOutcome
from asmh.verify.service import ExecutorUnavailable


PYTHON_PROGRAMS = frozenset({"python", "python3", "pytest", "uv", "poetry", "hatch"})
OTHER_PROGRAMS = {"npm": "node", "npx": "node", "yarn": "node", "pnpm": "node", "node": "node", "go": "go", "cargo": "rust",
                  "mvn": "java", "./mvnw": "java", "gradle": "java", "./gradlew": "java"}
CXX_SOURCES = (".c", ".cc", ".cpp", ".cxx")


def toolchain_of(argvs: Iterable[Sequence[str]], root: str | Path) -> str:
    """Which toolchain the commands need: "cxx" for CMake, or for a make build of a repository with C or C++ sources and no
    Python command; "node", "go", "rust" or "java" when every command is one of that language (no toolchain is built for those: they
    are unavailable, by name); else "python"."""
    programs = {next((x for x in (a[3:] if a[:2] == ["env", "-C"] else a)), "") for a in map(list, argvs)}
    if programs & {"cmake", "ctest"}:
        return "cxx"
    if "make" in programs and not programs & PYTHON_PROGRAMS and any(
            p.suffix in CXX_SOURCES for p in Path(root).rglob("*") if ".git" not in p.parts):
        return "cxx"
    if programs and programs <= set(OTHER_PROGRAMS):
        return OTHER_PROGRAMS[min(programs)]
    return "python"


# the image's Python is read-only: the repository is installed into an environment of the session that sees the image's packages
_PYTHON_ENV = (
    'python -m venv --without-pip "$o/venv"',
    'python -c "import site, sys; print(\\"\\n\\".join(p for p in sys.path if p.endswith(\\"-packages\\")))" > "$o/image.pth"',
    'mv "$o/image.pth" "$("$o/venv/bin/python" -c "import sysconfig; print(sysconfig.get_path(\\"purelib\\"))")/image.pth"',
    'printf \'#!/bin/sh\\nexec python -m pytest "$@"\\n\' > "$o/venv/bin/pytest"; chmod +x "$o/venv/bin/pytest"',
    'export PATH="$o/venv/bin:$PATH" VIRTUAL_ENV="$o/venv"',
)


def session_script(argvs: Sequence[Sequence[str]], timeout_s: int, *, python: bool = True) -> str:
    """The POSIX shell session that runs the commands one after the other on ONE scratch copy of the read-only tree, so a test
    finds what the install and the build made. Per command: its exit code, start and end time and the end of its output, as
    files of the build's output folder. Without network: a dependency that is not in the image makes the command fail."""
    lines = ['o="$ASMH_BUILD_OUT/session"', 'mkdir -p "$o/src" "$o/home" "$o/res"', 'cp -R /ws/. "$o/src" || exit 90',
             'cd "$o/src" || exit 90',
             # the tree carries no Git history: a version derived from tags has none to read
             'export HOME="$o/home" PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 '
             'SETUPTOOLS_SCM_PRETEND_VERSION=0.0.0', *(_PYTHON_ENV if python else ())]
    for n, argv in enumerate(argvs):
        lines += [f'date +%s > "$o/res/{n}.start"',
                  f'timeout -s KILL {int(timeout_s)} {shlex.join(argv)} > "$o/log" 2>&1 < /dev/null; c=$?',
                  f'date +%s > "$o/res/{n}.end"; tail -c 1500 "$o/log" > "$o/res/{n}.log"; echo "$c" > "$o/res/{n}.exit"']
    return "\n".join(lines + ["exit 0"])


class ExecutorCommandRunner:
    """The discovery's `CommandRunner` over the plane's isolated executor (C19): the job tree is mounted read-only and
    network-less, exactly as a candidate build, and all commands run in one sandbox on a scratch copy in the build's output
    folder. ``toolchains``: {"cxx" | "python": executor, or the ExecutorUnavailable that says why there is none}; a toolchain it does
    not name is unavailable. None: ``executor`` runs every repository. ``isolation_for`` is the class the executor that would run reports; `validate` runs nothing on a class
    that is not a microVM. An exit code is what the repository's own command returned; a missing one is a failure.

    An image name is a mutable tag. Its content id is read once, when the runner is composed (at its first use when the image was not
    there yet), and every later run and check uses that id, never the tag: one record holds the outcomes of one image. A microVM executor
    boots a private copy of its rootfs. :meth:`content_id` lets the index job see that the record in force is of another one."""

    def __init__(self, executor: Any, toolchains: Mapping[str, Any] | None = None):
        self.executor, self.toolchains = executor, dict(toolchains) if toolchains is not None else None
        self._pinned: dict[str, tuple[Any, dict[str, str]]] = {}             # kind -> (executor of the image id, {image, image_id})
        self._rootfs: dict[str, str] = {}
        for kind, ex in (self.toolchains or {}).items():
            try:
                self._pin(kind, ex)
            except (ExecutorUnavailable, OSError, subprocess.SubprocessError):
                continue                                                     # named by :meth:`toolchain` when it is needed

    def _pin(self, kind: str, ex: Any) -> tuple[Any, dict[str, str]]:
        if kind in self._pinned:
            return self._pinned[kind]
        tag = getattr(ex, "image", None)
        if tag is None:
            return ex, {}
        got = ex.identity().get("image_id")
        if not got:
            raise ExecutorUnavailable(f"the image {tag} has no content id")
        pinned = copy.copy(ex)
        pinned.image = got
        self._pinned[kind] = pinned, {"image": tag, "image_id": got}
        return self._pinned[kind]

    def content_id(self, kind: str) -> str | None:
        """The content id of the image or rootfs this runner runs ``kind`` with; None: there is none now."""
        ex = self.executor if self.toolchains is None else self.toolchains.get(kind)
        if ex is None or isinstance(ex, Exception):
            return None
        try:
            if (rootfs := getattr(ex, "trial_rootfs", None)) is not None:
                if kind not in self._rootfs:
                    with Path(rootfs).open("rb") as f:
                        self._rootfs[kind] = "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()
                return self._rootfs[kind]
            return self._pin(kind, ex)[1].get("image_id")
        except (ExecutorUnavailable, OSError, subprocess.SubprocessError):
            return None

    def _of(self, kind: str) -> Any:
        got = self.executor if self.toolchains is None else self.toolchains.get(kind)
        if got is None:
            raise ExecutorUnavailable(f"this deployment has no {kind} discovery toolchain")
        if isinstance(got, Exception):
            raise got
        return self._pin(kind, got)[0]

    def executor_for(self, argvs, root) -> Any:
        return self._of(toolchain_of(argvs, root))

    def toolchain(self, argvs, root) -> dict[str, Any]:
        return self.toolchain_named(toolchain_of(argvs, root))

    def toolchain_named(self, kind: str) -> dict[str, Any]:
        """What would run commands of ``kind``: {kind, and the image or rootfs the executor's identity names}, or {kind, unavailable: why}."""
        out: dict[str, Any] = {"kind": kind}
        try:
            got = self._of(kind).identity()
        except (ExecutorUnavailable, OSError, subprocess.SubprocessError) as e:
            return {**out, "unavailable": f"{e}"[:400] or type(e).__name__}
        got = {**got, **self._pinned.get(out["kind"], (None, {}))[1]}         # the name the deployment gave, beside the id
        return {**out, **{k: str(got[k]) for k in ("image", "image_id", "trial_rootfs", "isolation") if got.get(k)}}

    def isolation_for(self, argvs, root) -> str:
        return str(self.executor_for(argvs, root).identity().get("isolation") or "UNDECLARED")

    def run_all(self, argvs, *, cwd: str, commit: str, timeout_s: int) -> list[RunOutcome]:
        argvs = [list(a) for a in argvs]
        ex = self.executor_for(argvs, cwd)
        ident = ex.identity()
        isolation, content = str(ident.get("isolation") or "UNDECLARED"), str(ident.get("image_id") or ident.get("trial_rootfs") or "")
        with workdirs.held("disc") as tmp:
            ws, out = Path(tmp) / "ws", Path(tmp) / "out"
            shutil.copytree(cwd, ws, symlinks=True, ignore=shutil.ignore_patterns(".git"))
            ws.chmod(0o755)                     # the job's checkout folder is private to this user; the sandbox is another one
            try:
                r = ex.build(ws, ["sh", "-c", session_script(
                    argvs, timeout_s, python=toolchain_of(argvs, cwd) == "python")], timeout_s * len(argvs) + 60, out)
                return [replace(self._outcome(out / "session" / "res", n, r, isolation), toolchain=content) for n in range(len(argvs))]
            finally:
                if (release := getattr(ex, "release", None)) is not None and out.exists():
                    release(out)                          # the sandbox identity's files, so the scratch folder can go

    def run(self, argv, *, cwd: str, commit: str, timeout_s: int) -> RunOutcome:
        return self.run_all([argv], cwd=cwd, commit=commit, timeout_s=timeout_s)[0]

    @staticmethod
    def _outcome(res: Path, n: int, r: Any, isolation: str) -> RunOutcome:
        def read(name: str) -> str:
            p = res / f"{n}.{name}"
            # a repository's command can write here: a link is not followed, and what is read is bounded
            if res.is_symlink() or res.parent.is_symlink() or p.is_symlink() or not p.is_file():
                return ""
            with p.open("rb") as f:
                return f.read(4096).decode("utf-8", "replace").strip()
        code, log = read("exit"), read("log")
        known = code.isdigit() and not r.timed_out
        start, end = read("start"), read("end")
        body = json.dumps({"exit": code, "timed_out": r.timed_out, "log": log}).encode()
        failed = not known or int(code) != 0
        return RunOutcome(int(code) if known else -1, float(int(end) - int(start)) if start.isdigit() and end.isdigit()
                          else 0.0, "sha256:" + hashlib.sha256(body).hexdigest(), isolation,
                          bool(r.timed_out) or code == "137", (log or r.log_tail)[-600:] if failed else "")


__all__ = ["ExecutorCommandRunner", "session_script", "toolchain_of"]
