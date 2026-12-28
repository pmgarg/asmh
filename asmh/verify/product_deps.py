"""Admitted product dependencies in the verifier's build environment (review CP16-04, with B's dependency controller).

A candidate declares its third-party dependencies only in ``asmh.deps.json`` (B's ``asmh-deps/1``: entries
``{name, version, sha256, admission_id}``). The verifier never fetches anything: before the first isolated step it asks
B's controller to install each named admission (``DependencyController.install(admission_id, target, subject=,
purpose="product", declared=)``, which re-establishes the admission's current authority, compares the entries the
candidate lists under it and installs exactly its hash-pinned closure from the controller's wheelhouse), on the
controller's host, into a directory outside the candidate. The verification controller's service is handed the wheels
and checks them against the same entries itself (asmh.verify.controller_phase2.handed). Every
step's read-only tree then gets a copy of those directories under ``.asmh-deps/<n>`` (placed by the controller before
the job; owner decision 8: the tree is read-only and mounted read-only) and they join the test pythonpath.

The rebuild and the black-box service get them too (B's section 9 scenario; before, only the candidate's own tests and
in-process protected tests saw them, so a service importing an admitted package failed level 2 on every executor):
``with_dependencies(argv, deps)`` rewrites the step's command, executor-independently (the workspace is ``/ws`` in the
container and in the microVM guest alike). A Python command keeps every interpreter option the product gave (``-I``
included, which ignores PYTHONPATH) and runs its script or module through a fixed bootstrap that puts the admitted
directories where the interpreter puts PYTHONPATH: behind the script's own directory, so that a package never takes the
place of a module of the product (V-XDD-02), and before the standard library; any other command gets
``PYTHONPATH`` through ``env``. No admission: the command is unchanged.

Fail closed: a declaration without an installer composed, an unreadable declaration, a refused install, or a candidate
that ships its own ``.asmh-deps`` is a FAIL of the build step (class INSTALL_FAILED), so no level runs. The
verifier microVM and the product build sandbox have no network either way.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Outage, ValidationError

DEPS_FILE = "asmh.deps.json"
DEPS_FORMAT = "asmh-deps/1"
DEPS_DIR = ".asmh-deps"
FAILURE = "INSTALL_FAILED"     # recovery.RULE_FAILURE_LABELS -> DEPENDENCY_RESOLUTION
# K6 subject of the verifier's installs (the verification controller as a service)
INSTALL_SUBJECT = {"principal": "asmh-verification-controller", "kind": "service", "role": "verification_controller"}

Installer = Callable[..., Any]     # B's DependencyController.install(admission_id, target, *, subject, purpose, declared)


def declared_closures(root: Path) -> dict[str, tuple[tuple[str, str, str], ...]]:
    """{admission id: the (name, version, sha256) listed under it} of the candidate's ``asmh.deps.json`` ({} when it declares none)."""
    f = Path(root) / DEPS_FILE
    if f.is_symlink():
        raise ValidationError(f"{DEPS_FILE} is a symlink")
    if not f.exists():
        return {}
    try:
        doc = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as e:
        raise ValidationError(f"{DEPS_FILE} is not a {DEPS_FORMAT} document ({e!r})") from None
    return _closures(doc)


def _closures(doc: Any) -> dict[str, tuple[tuple[str, str, str], ...]]:
    try:
        entries = doc["dependencies"]
        if doc.get("format") != DEPS_FORMAT or not isinstance(entries, list):
            raise ValueError("format")
        out: dict[str, set] = {}
        for e in entries:
            if not all(isinstance(e[k], str) and e[k] for k in ("name", "version", "sha256", "admission_id")):
                raise ValueError("an entry's name, version, sha256 and admission_id are texts")
            out.setdefault(e["admission_id"], set()).add((re.sub(r"[-_.]+", "-", e["name"]).lower(), e["version"], e["sha256"]))
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ValidationError(f"{DEPS_FILE} is not a {DEPS_FORMAT} document ({e!r})") from None
    return {k: tuple(sorted(out[k])) for k in sorted(out)}


def declared_versions(content: bytes | None) -> dict[str, str]:
    """{package: version} of an ``asmh.deps.json`` (None: the commit has none). A package named with two versions has none that can be told."""
    if content is None:
        return {}
    out: dict[str, set[str]] = {}
    try:
        doc = json.loads(content.decode("utf-8", "replace"))
    except (ValueError, RecursionError) as e:
        raise ValidationError(f"{DEPS_FILE} is not a {DEPS_FORMAT} document ({e!r})") from None
    for closure in _closures(doc).values():
        for name, version, _sha in closure:
            out.setdefault(name, set()).add(version)
    return {name: next(iter(v)) for name, v in out.items() if len(v) == 1}


@dataclass(frozen=True)
class InstalledDependencies:
    root: Path                         # controller-side directory holding one install per admission
    admissions: tuple[str, ...]
    reports: tuple[Any, ...]

    @property
    def pythonpath(self) -> tuple[str, ...]:
        return tuple(f"{DEPS_DIR}/{n}" for n in range(len(self.admissions)))

    def place(self, workspace: Path) -> None:
        """Copy the installs into a step's workspace (fresh per step)."""
        if not self.admissions:
            return
        dst = Path(workspace) / DEPS_DIR
        for n in range(len(self.admissions)):
            shutil.copytree(self.root / str(n), dst / str(n), symlinks=True)
        # owner decision 8 (FR-VR-14): readable by the step's unprivileged user and writable by no other uid (before,
        # 0o777/0o666 so the step could write bytecode into it); the verifier then makes the whole tree read-only and
        # every container mounts it read-only. Bytecode and build output go to the build's own output folder.
        for dirpath, dirnames, filenames in os.walk(dst):
            for x in dirnames + filenames:
                q = Path(dirpath) / x
                if not q.is_symlink():
                    q.chmod(0o755 if q.is_dir() or q.stat().st_mode & 0o111 else 0o644)
        dst.chmod(0o755)


NONE = InstalledDependencies(Path("/nonexistent"), (), ())

GUEST_ROOT = "/ws"                                  # the step's workspace inside every executor
PRODUCT_DEPS_ROOT = "/opt/asmh-product"             # product validation: <root>/.asmh-deps mounted read-only
# interpreter options that take a separate argument (python --help)
_ARG_OPTIONS = frozenset({"-W", "-X", "--check-hash-based-pycs"})
# run the product's script / module exactly as the interpreter would with the admitted directories in PYTHONPATH.
# argv[1] = JSON {paths, kind: script|module, target, safe_path}; argv[2:] = the product's own arguments.
DEPS_BOOT = (
    "import json, os, runpy, sys\n"
    "c = json.loads(sys.argv[1])\n"
    # -c prepended '' unless -P/-I (safe_path): replace it by what the original command would have prepended
    "own = [] if c['safe_path'] else [os.path.dirname(os.path.abspath(c['target'])) if c['kind'] == 'script' "
    "else os.getcwd()]\n"
    "if not c['safe_path']:\n"
    "    del sys.path[0]\n"
    "sys.path[:0] = own + list(c['paths'])\n"
    "sys.argv = [c['target']] + sys.argv[2:]\n"
    "(runpy.run_path(c['target'], run_name='__main__') if c['kind'] == 'script' else "
    "runpy.run_module(c['target'], run_name='__main__', alter_sys=True))\n")


def _is_python(word: str) -> bool:
    name = os.path.basename(word)
    return name == "python" or (name.startswith("python3") and all(ch.isdigit() or ch == "." for ch in name[7:]))


def with_dependencies(argv: list[str] | tuple[str, ...], deps: "InstalledDependencies | None", *,
                      root: str | None = None) -> list[str]:
    """The step command with the admitted dependencies importable (see the module docstring). Unchanged without any.
    ``root`` is where the step sees the directory holding ``.asmh-deps`` (the workspace; product validation mounts it
    at PRODUCT_DEPS_ROOT)."""
    argv = list(argv)
    if deps is None or not deps.admissions or not argv:
        return argv
    root = GUEST_ROOT if root is None else root
    paths = [f"{root}/{p}" for p in deps.pythonpath]
    if not _is_python(argv[0]):
        return ["env", "PYTHONPATH=" + ":".join(paths), *argv]
    opts, i = [], 1
    while i < len(argv) and argv[i].startswith("-") and argv[i] not in ("-", "-c", "-m"):
        opts.append(argv[i])
        if argv[i] in _ARG_OPTIONS and i + 1 < len(argv):
            opts.append(argv[i + 1])
            i += 1
        i += 1
    if i >= len(argv) or argv[i] in ("-", "-c"):
        # an inline program or stdin: nothing to bootstrap, the environment carries the path (not with -I/-E)
        return ["env", "PYTHONPATH=" + ":".join(paths), *argv]
    if argv[i] == "-m":
        if i + 1 >= len(argv):
            return argv
        kind, target, rest = "module", argv[i + 1], argv[i + 2:]
    else:
        kind, target, rest = "script", argv[i], argv[i + 1:]
    safe = any(o in ("-I", "-P") or (o.startswith("-") and not o.startswith("--") and o not in _ARG_OPTIONS
                                     and ("I" in o[1:] or "P" in o[1:])) for o in opts)
    conf = json.dumps({"paths": paths, "kind": kind, "target": target, "safe_path": safe}, sort_keys=True)
    return [argv[0], *opts, "-c", DEPS_BOOT, conf, *rest]


def install_declared(candidate_root: Path, files: Mapping[str, str], install: Installer | None, target: Path, *,
                     subject: Mapping[str, Any]) -> InstalledDependencies:
    """Install the admitted closures the candidate declares. Raises ValidationError (with the reason) on any refusal."""
    if any(p == DEPS_DIR or p.startswith(DEPS_DIR + "/") for p in files):
        raise ValidationError(f"the candidate ships {DEPS_DIR}/: installed dependencies come only from the controller")
    closures = declared_closures(candidate_root)
    ids = list(closures)
    if not ids:
        return NONE
    if install is None:
        raise ValidationError(f"{DEPS_FILE} declares admissions {ids} but no dependency installer is composed")
    target = Path(target)
    target.mkdir(parents=True, exist_ok=False)
    reports = []
    for n, aid in enumerate(ids):
        try:
            reports.append(install(aid, target / str(n), subject=dict(subject), purpose="product", declared=closures[aid]))
        except (Outage, OSError):
            raise           # SW2-04: the package index or this machine failed, not the product: waited out, never a FAIL
        except AsmhError as e:
            raise ValidationError(f"admission {aid} was not installed: {type(e).__name__}: {e}"[:600]) from None
    return InstalledDependencies(target, tuple(ids), tuple(reports))


__all__ = ["DEPS_DIR", "FAILURE", "GUEST_ROOT", "INSTALL_SUBJECT", "PRODUCT_DEPS_ROOT", "InstalledDependencies",
           "declared_closures", "install_declared", "with_dependencies"]
