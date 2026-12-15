"""Admitted product dependencies in the verifier's build environment (review CP16-04, with B's dependency controller).

A candidate declares its third-party dependencies only in ``asmh.deps.json`` (B's ``asmh-deps/1``: entries
``{name, version, sha256, admission_id}``). The verifier never fetches anything: before the first isolated step it asks
B's controller to install each named admission (``DependencyController.install(admission_id, target, subject=,
purpose="product")``, which re-establishes the admission's current authority and installs exactly its hash-pinned
closure from the controller's wheelhouse), on the controller's host, into a directory outside the candidate. Every
step's workspace then gets a copy of those directories under ``.asmh-deps/<n>`` and they join the test pythonpath.

Fail closed: a declaration without an installer composed, an unreadable declaration, a refused install, or a candidate
that ships its own ``.asmh-deps`` is a FAIL of the build step (class INSTALL_FAILED), so no level runs. The
verifier microVM and the product build sandbox have no network either way.
"""
from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, ValidationError

DEPS_FILE = "asmh.deps.json"
DEPS_FORMAT = "asmh-deps/1"
DEPS_DIR = ".asmh-deps"
FAILURE = "INSTALL_FAILED"     # recovery.RULE_FAILURE_LABELS -> DEPENDENCY_RESOLUTION
# K6 subject of the verifier's installs (the verification controller as a service)
INSTALL_SUBJECT = {"principal": "asmh-verification-controller", "kind": "service", "role": "verification_controller"}

Installer = Callable[..., Any]     # B's DependencyController.install(admission_id, target, *, subject, purpose)


def declared_admissions(root: Path) -> list[str]:
    """The admission ids ``asmh.deps.json`` of the candidate names ([] when it declares none)."""
    f = Path(root) / DEPS_FILE
    if not f.is_file() or f.is_symlink():
        if f.is_symlink():
            raise ValidationError(f"{DEPS_FILE} is a symlink")
        return []
    try:
        doc = json.loads(f.read_text(encoding="utf-8"))
        entries = doc["dependencies"]
        if doc.get("format") != DEPS_FORMAT or not isinstance(entries, list):
            raise ValueError("format")
        ids = sorted({str(e["admission_id"]) for e in entries})
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ValidationError(f"{DEPS_FILE} is not a {DEPS_FORMAT} document ({e!r})") from None
    return ids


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
        # same modes as the rest of the step's workspace (the step runs as an unprivileged user: bytecode, builds)
        for dirpath, dirnames, filenames in os.walk(dst):
            for x in dirnames + filenames:
                q = Path(dirpath) / x
                if not q.is_symlink():
                    q.chmod(0o777 if q.is_dir() else 0o666)
        dst.chmod(0o777)


NONE = InstalledDependencies(Path("/nonexistent"), (), ())


def install_declared(candidate_root: Path, files: Mapping[str, str], install: Installer | None, target: Path, *,
                     subject: Mapping[str, Any]) -> InstalledDependencies:
    """Install the admitted closures the candidate declares. Raises ValidationError (with the reason) on any refusal."""
    if any(p == DEPS_DIR or p.startswith(DEPS_DIR + "/") for p in files):
        raise ValidationError(f"the candidate ships {DEPS_DIR}/: installed dependencies come only from the controller")
    ids = declared_admissions(candidate_root)
    if not ids:
        return NONE
    if install is None:
        raise ValidationError(f"{DEPS_FILE} declares admissions {ids} but no dependency installer is composed")
    target = Path(target)
    target.mkdir(parents=True, exist_ok=False)
    reports = []
    for n, aid in enumerate(ids):
        try:
            reports.append(install(aid, target / str(n), subject=dict(subject), purpose="product"))
        except (AsmhError, OSError) as e:
            raise ValidationError(f"admission {aid} was not installed: {type(e).__name__}: {e}"[:600]) from None
    return InstalledDependencies(target, tuple(ids), tuple(reports))


__all__ = ["DEPS_DIR", "FAILURE", "INSTALL_SUBJECT", "InstalledDependencies", "declared_admissions",
           "install_declared"]
