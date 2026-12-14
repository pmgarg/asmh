"""Admission-bound, hash-pinned dependency installation (review 13 P07, review 14 M07; FR-RL-01..05, LLD C19.5;
deps.rego obligations `dependency_admission` and `install_by_recorded_sha256`).

Authority runs one way, controller to installer, through committed state only:

1. The `dep.add` request is decided by the policy engine (a `policy.decided` event, ALLOW).
2. The controller fetches the facts itself and decides the resolved closure (asmh/security/admission.py).
   `bind_closure` binds every decision to its exact artifact: ecosystem, normalised name, exact version, sha256,
   source, plus the admission policy digest and the whole closure.
3. `EngineDependencyAdmissions.record` refuses anything that is not ALLOW for the full closure. It also refuses a
   policy decision that is not an ALLOW `dep.add` in the same project for exactly one closure member's
   (name, version, hash, registry). It then writes the bound admission as `record:dependency_admission`, with its
   own digest, through the hash-chained engine, as the admission service.
4. `install_admitted(admission_id, ...)` takes only that id. It reloads the record, re-verifies it, and installs
   exactly its artifacts:
   - each artifact is checked against the admitted sha256 by the installer itself (`--require-hashes`);
   - only from the controller's wheelhouse (`--no-index`, no network);
   - binaries only;
   - no dependency resolution (`--no-deps`).
   It refuses before running when the wheelhouse lacks an admitted artifact, or when an artifact requires a
   distribution outside the closure. After running, it checks that what landed is exactly the closure.

No hash, name or closure is accepted from the caller of the installer. Agent shells cannot install packages at all,
except their own workspace code without dependencies (deny floor, asmh/policy/floor.py `_install_reason`).
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from email.parser import Parser
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, new_id, record_digest

_SHA = re.compile(r"^sha256:[0-9a-f]{64}$")
_EXACT = re.compile(r"^(?:[0-9]+!)?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*(?:(?:a|b|rc)(?:0|[1-9][0-9]*))?"
                    r"(?:\.post(?:0|[1-9][0-9]*))?(?:\.dev(?:0|[1-9][0-9]*))?$")
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
ADMISSION_RECORD = "dependency_admission"
ADMISSION_ACTOR = {"id": "asmh-dependency-admission", "kind": "service"}


class InstallRefused(PolicyDenied):
    """The closure was not admitted or not installed (nothing is left in the target)."""


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name)).lower()


@dataclass(frozen=True)
class AdmittedArtifact:
    ecosystem: str
    name: str
    version: str
    sha256: str
    source: str

    def as_dict(self) -> dict[str, str]:
        return {"ecosystem": self.ecosystem, "name": self.name, "version": self.version, "sha256": self.sha256,
                "source": self.source}


@dataclass(frozen=True)
class ClosureAdmission:
    """One admission decision bound to its exact closure. `digest` covers every other field."""
    project_id: str
    decision: str
    artifacts: tuple[AdmittedArtifact, ...]
    rules: tuple[str, ...]
    admission_policy_digest: str
    policy_decision_id: str

    def body(self) -> dict[str, Any]:
        return {"project_id": self.project_id, "decision": self.decision,
                "artifacts": [a.as_dict() for a in self.artifacts], "rules": list(self.rules),
                "admission_policy_digest": self.admission_policy_digest,
                "policy_decision_id": self.policy_decision_id}

    @property
    def digest(self) -> str:
        return record_digest(self.body())

    @classmethod
    def from_body(cls, d: Mapping[str, Any]) -> "ClosureAdmission":
        return cls(str(d["project_id"]), str(d["decision"]),
                   tuple(AdmittedArtifact(**{k: str(a[k]) for k in ("ecosystem", "name", "version", "sha256",
                                                                       "source")}) for a in d["artifacts"]),
                   tuple(str(r) for r in d["rules"]), str(d["admission_policy_digest"]),
                   str(d["policy_decision_id"]))


def bind_closure(resolved: Sequence[Mapping[str, Any]], admissions: Sequence[Any], *, project_id: str,
                 admission_policy: Mapping[str, Any], policy_decision_id: str) -> ClosureAdmission:
    """Bind admit_closure's decisions to the exact resolved closure they were made for. Each decision must be about
    that entry's exact artifact (ecosystem, name, version, sha256, source). The closure takes the worst decision."""
    if not resolved or len(resolved) != len(admissions):
        raise ValidationError("the admission must decide every member of a non-empty resolved closure")
    arts, rules = [], []
    for d, a in zip(resolved, admissions):
        art = AdmittedArtifact(str(d.get("ecosystem") or ""), _norm(d.get("name") or ""), str(d.get("version") or ""),
                               str(d.get("sha256") or ""), str((d.get("source") or {}).get("registry") or ""))
        got = AdmittedArtifact(a.ecosystem, _norm(a.name), a.version, a.sha256, a.source)
        if got != art:
            raise ValidationError(f"admission {got} was not made for the resolved artifact {art}")
        arts.append(art)
        rules += [f"{art.name}:{r}" for r in a.rules]
    if len({a.name for a in arts}) != len(arts):
        raise ValidationError("a closure holds one version of each distribution")
    decs = {a.decision for a in admissions}
    worst = "DENY" if "DENY" in decs else "ASK" if "ASK" in decs else "ALLOW"
    return ClosureAdmission(project_id, worst, tuple(arts), tuple(rules), record_digest(dict(admission_policy)),
                            policy_decision_id)


class EngineDependencyAdmissions:
    """Admissions as committed, hash-chained records of the control plane (`record:dependency_admission`), written
    only by the admission service and read back verified by the installer."""

    def __init__(self, engine: Any, *, project_id: str):
        self.engine, self.project_id = engine, project_id

    def _policy_decision(self, u: Any, ca: ClosureAdmission) -> str | None:
        ev = u.events.find(ca.policy_decision_id, ca.policy_decision_id)
        if ev is None or ev.type != "policy.decided":
            return "no policy decision with this id"
        p = ev.payload
        if ev.envelope.get("project_id") != ca.project_id:
            return "the policy decision is for another project"
        if p.get("action_type") != "dep.add" or p.get("decision") != "ALLOW":
            return f"the policy decision is {p.get('action_type')} {p.get('decision')}, not an ALLOW of dep.add"
        params = ((p.get("input_redacted") or {}).get("action") or {}).get("params")
        if not isinstance(params, Mapping) or record_digest(dict(params)) != p.get("params_digest"):
            return "the policy decision's logged parameters do not match its params digest"
        asked = (_norm(params.get("name") or ""), str(params.get("version")), str(params.get("hash")),
                 str(params.get("registry")))
        if asked not in {(a.name, a.version, a.sha256, a.ecosystem) for a in ca.artifacts}:
            return "the policy decision is not for an artifact of this closure (name, version, hash, registry)"
        return None

    def record(self, ca: ClosureAdmission) -> str:
        if ca.project_id != self.project_id:
            raise InstallRefused("admission for another project")
        if ca.decision != "ALLOW":
            raise InstallRefused(f"closure decision {ca.decision}: only a full ALLOW authorises installation "
                                 f"(ASK never does) {list(ca.rules)[:10]}")
        _locked_checks(ca.artifacts)
        with self.engine.store.read() as u:
            why = self._policy_decision(u, ca)
        if why:
            raise InstallRefused(f"admission refused: {why}")
        aid = new_id("dep")
        self.engine.put_record(ADMISSION_RECORD, aid, {**ca.body(), "digest": ca.digest}, project_id=self.project_id,
                               actor=dict(ADMISSION_ACTOR), idempotency_key=f"admit:{ca.digest}")
        return aid

    def load(self, admission_id: str) -> ClosureAdmission:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{ADMISSION_RECORD}", admission_id)
            if p is None:
                raise InstallRefused(f"no admission {admission_id}")
            data = dict(p.data)
            try:
                ca = ClosureAdmission.from_body(data)
            except (KeyError, TypeError) as e:
                raise InstallRefused(f"admission {admission_id} is malformed: {e!r}") from e
            if data.get("digest") != ca.digest or p.version != 1:
                raise InstallRefused(f"admission {admission_id} does not match its digest (or was rewritten)")
            ev = u.events.find(admission_id, f"admit:{ca.digest}")
            if ev is None or dict(ev.envelope.get("actor") or {}) != ADMISSION_ACTOR:
                raise InstallRefused(f"admission {admission_id} was not written by the admission service")
            if ca.project_id != self.project_id or data.get("project_id") != self.project_id:
                raise InstallRefused("admission for another project")
            if ca.decision != "ALLOW":
                raise InstallRefused(f"admission {admission_id} is {ca.decision}")
            why = self._policy_decision(u, ca)
        if why:
            raise InstallRefused(f"admission {admission_id}: {why}")
        _locked_checks(ca.artifacts)
        return ca


@dataclass(frozen=True)
class InstallReport:
    admission_id: str
    admission_digest: str
    target: str
    installed: tuple[tuple[str, str, str], ...]      # (normalised name, version, sha256) per artifact
    command: tuple[str, ...]


def _locked_checks(arts: Iterable[AdmittedArtifact]) -> None:
    for a in arts:
        if a.ecosystem != "pypi":
            raise InstallRefused(f"{a.name}: ecosystem {a.ecosystem!r} has no admission-bound installer in phase 1")
        if not a.name or not _EXACT.match(a.version):
            raise InstallRefused(f"{a.name or '?'}: no exact version ({a.version!r})")
        if not _SHA.match(a.sha256):
            raise InstallRefused(f"{a.name}=={a.version}: no recorded sha256")


def _installer() -> list[str]:
    uv = shutil.which("uv")
    if uv:
        return [uv, "pip", "install", "--no-cache"]
    raise InstallRefused("no hash-enforcing installer (uv) is available: refusing to install (fail closed)")


def _requires(meta_text: str) -> list[str]:
    meta = Parser().parsestr(meta_text)
    out = []
    for r in meta.get_all("Requires-Dist") or []:
        if "extra ==" in r.replace('"', "").replace("'", ""):
            continue
        m = _REQ_NAME.match(r)
        if m:
            out.append(_norm(m.group(1)))
    return out


def _wheelhouse_artifacts(wheelhouse: Path, arts: Sequence[AdmittedArtifact]) -> list[str]:
    """Problems before anything runs: an admitted artifact missing from the wheelhouse, or one that requires a
    distribution outside the closure."""
    by_hash: dict[str, Path] = {}
    for f in sorted(Path(wheelhouse).glob("*.whl")):
        by_hash.setdefault("sha256:" + hashlib.sha256(f.read_bytes()).hexdigest(), f)
    names, problems = {a.name for a in arts}, []
    for a in arts:
        f = by_hash.get(a.sha256)
        if f is None:
            problems.append(f"{a.name}=={a.version}: no artifact with the admitted hash in the wheelhouse")
            continue
        with zipfile.ZipFile(f) as z:
            metas = [n for n in z.namelist() if n.endswith(".dist-info/METADATA") and n.count("/") == 1]
            if len(metas) != 1:
                problems.append(f"{f.name}: not one METADATA")
                continue
            text = z.read(metas[0]).decode("utf-8", "replace")
        meta = Parser().parsestr(text)
        if (_norm(meta["Name"] or ""), str(meta["Version"])) != (a.name, a.version):
            problems.append(f"{f.name}: is {meta['Name']} {meta['Version']}, not the admitted {a.name} {a.version}")
        problems += [f"{a.name} requires {r}, which is not in the admitted closure" for r in _requires(text)
                     if r not in names]
    return problems


def install_admitted(admission_id: str, *, admissions: EngineDependencyAdmissions, wheelhouse: Path, target: Path,
                     python: str | None = None, timeout_s: float = 300) -> InstallReport:
    """Install exactly the artifacts of the committed admission `admission_id` into `target` (a new or empty
    directory) from `wheelhouse`, the directory where the controller downloaded the artifacts it admitted. Raises
    InstallRefused and leaves `target` empty on any refusal."""
    ca = admissions.load(admission_id)
    target = Path(target)
    if target.exists() and any(target.iterdir()):
        raise ValidationError(f"install target {target} is not empty")
    problems = _wheelhouse_artifacts(Path(wheelhouse), ca.artifacts)
    if problems:
        raise InstallRefused("; ".join(problems))
    lines = [f"{a.name}=={a.version} --hash={a.sha256}\n" for a in ca.artifacts]
    with tempfile.TemporaryDirectory(prefix="asmh-install-") as tmp:
        req = Path(tmp, "requirements.txt")
        req.write_text("".join(lines))
        cmd = [*_installer(), "--require-hashes", "--no-deps", "--no-index", "--only-binary", ":all:",
               "--find-links", str(wheelhouse), "--target", str(target), "--python", python or sys.executable,
               "-r", str(req)]
        env = {k: v for k, v in os.environ.items() if not k.startswith(("UV_", "PIP_"))}
        r = subprocess.run(cmd, capture_output=True, timeout=timeout_s, env=env, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            shutil.rmtree(target, ignore_errors=True)
            raise InstallRefused("hash-pinned install failed: " + r.stderr.decode("utf-8", "replace")[-600:])
    got = {}
    for di in target.glob("*.dist-info"):
        meta = Parser().parsestr((di / "METADATA").read_text(encoding="utf-8", errors="replace"))
        got[_norm(meta["Name"])] = str(meta["Version"])
    want = {a.name: a.version for a in ca.artifacts}
    if got != want:
        shutil.rmtree(target, ignore_errors=True)
        raise InstallRefused(f"installed {sorted(got.items())} differs from the admitted closure {sorted(want.items())}")
    return InstallReport(admission_id, ca.digest, str(target),
                         tuple((a.name, a.version, a.sha256) for a in ca.artifacts),
                         tuple(cmd[:-1] + ["<requirements>"]))
