"""Hash-pinned dependency installation (review 13 P07; FR-RL-01..05, LLD C19.5; policy obligation
`install_by_recorded_sha256` of asmh.deps).

The deps policy allows a `dep.add` only with an exact version, an approved registry and a recorded sha256, and
attaches two obligations: `dependency_admission` (asmh/security/admission.py decides the whole resolved closure) and
`install_by_recorded_sha256`. This module is how the second obligation is met: it installs exactly the admitted
closure, every artifact checked against its recorded sha256 by the installer itself (`--require-hashes`), from the
controller's wheelhouse only (`--no-index`, no network), binaries only (no build scripts), without dependency
resolution (`--no-deps`), and then checks that what landed in the target is exactly the closure and that no installed
distribution requires anything outside it.

Refused before anything runs: a closure that is not ALLOW in full (ASK never authorises installation), a dependency
without a recorded sha256 or exact version, an ecosystem other than pypi (npm installs by lockfile integrity are not
in phase 1). Refused by the installer: any artifact whose bytes differ from the recorded hash.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from email.parser import Parser
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError

_SHA = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
_EXACT = re.compile(r"^(?:[0-9]+!)?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*(?:(?:a|b|rc)(?:0|[1-9][0-9]*))?"
                    r"(?:\.post(?:0|[1-9][0-9]*))?(?:\.dev(?:0|[1-9][0-9]*))?$")
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


class InstallRefused(PolicyDenied):
    """The closure was not installed (nothing is left in the target)."""


@dataclass(frozen=True)
class InstallReport:
    target: str
    installed: tuple[tuple[str, str, str], ...]      # (normalised name, version, sha256) per artifact
    command: tuple[str, ...]
    requirements_sha256: str


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def _installer() -> list[str]:
    uv = shutil.which("uv")
    if uv:
        return [uv, "pip", "install", "--no-cache"]
    raise InstallRefused("no hash-enforcing installer (uv) is available: refusing to install (fail closed)")


def _locked(resolved: Sequence[Mapping[str, Any]], admissions: Iterable[Any]) -> list[tuple[str, str, str]]:
    if not resolved:
        raise ValidationError("empty resolved closure")
    allowed = {(_norm(a.name), a.version) for a in admissions if a.decision == "ALLOW"}
    out, seen = [], set()
    for d in resolved:
        eco, name, ver = d.get("ecosystem"), _norm(d.get("name") or ""), str(d.get("version") or "")
        if eco != "pypi":
            raise InstallRefused(f"{name}: ecosystem {eco!r} has no hash-pinned installer in phase 1")
        if not name or not _EXACT.match(ver):
            raise InstallRefused(f"{name or '?'}: no exact version ({ver!r})")
        m = _SHA.match(str(d.get("sha256") or ""))
        if not m:
            raise InstallRefused(f"{name}=={ver}: no recorded sha256")
        if (name, ver) not in allowed:
            raise InstallRefused(f"{name}=={ver}: not ALLOW in the admission of this closure (ASK never authorises)")
        if name in seen:
            raise InstallRefused(f"{name}: appears twice in the closure")
        seen.add(name)
        out.append((name, ver, m.group(1)))
    return out


def _dist_infos(target: Path) -> dict[str, tuple[str, list[str]]]:
    out = {}
    for di in target.glob("*.dist-info"):
        meta = Parser().parsestr((di / "METADATA").read_text(encoding="utf-8", errors="replace"))
        reqs = [r for r in meta.get_all("Requires-Dist") or [] if "extra ==" not in r.replace('"', "").replace("'", "")]
        out[_norm(meta["Name"])] = (str(meta["Version"]), reqs)
    return out


def install_admitted(resolved: Sequence[Mapping[str, Any]], admissions: Iterable[Any], *, wheelhouse: Path,
                     target: Path, python: str | None = None, timeout_s: float = 300) -> InstallReport:
    """Install the admitted closure into `target` (a new or empty directory) from `wheelhouse`, the directory where
    the controller downloaded the artifacts it admitted. Raises InstallRefused and leaves `target` empty on any
    refusal."""
    locked = _locked(resolved, admissions)
    target = Path(target)
    if target.exists() and any(target.iterdir()):
        raise ValidationError(f"install target {target} is not empty")
    lines = [f"{n}=={v} --hash=sha256:{h}\n" for n, v, h in locked]
    with tempfile.TemporaryDirectory(prefix="asmh-install-") as tmp:
        req = Path(tmp, "requirements.txt")
        req.write_text("".join(lines))
        cmd = [*_installer(), "--require-hashes", "--no-deps", "--no-index", "--only-binary", ":all:",
               "--find-links", str(wheelhouse), "--target", str(target), "--python", python or _python(),
               "-r", str(req)]
        env = {k: v for k, v in os.environ.items() if not k.startswith(("UV_", "PIP_"))}
        r = subprocess.run(cmd, capture_output=True, timeout=timeout_s, env=env, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            shutil.rmtree(target, ignore_errors=True)
            raise InstallRefused("hash-pinned install failed: " + r.stderr.decode("utf-8", "replace")[-600:])
    got = _dist_infos(target)
    want = {n: v for n, v, _ in locked}
    problems = []
    if {n: v for n, (v, _) in got.items()} != want:
        problems.append(f"installed {sorted(got)} differs from the closure {sorted(want)}")
    for n, (_, reqs) in got.items():
        for r_ in reqs:
            m = _REQ_NAME.match(r_)
            if m and _norm(m.group(1)) not in want:
                problems.append(f"{n} requires {m.group(1)}, which is not in the admitted closure")
    if problems:
        shutil.rmtree(target, ignore_errors=True)
        raise InstallRefused("; ".join(problems))
    return InstallReport(str(target), tuple(locked), tuple(cmd[:-1] + ["<requirements>"]),
                         hashlib.sha256("".join(lines).encode()).hexdigest())


def _python() -> str:
    import sys
    return sys.executable
