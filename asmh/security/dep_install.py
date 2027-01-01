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
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from email.parser import Parser
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import quotas, workdirs
from asmh.core.api import PolicyDenied, ValidationError, new_id, record_digest, thaw

_SHA = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_EXACT = re.compile(r"^(?:[0-9]+!)?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*(?:(?:a|b|rc)(?:0|[1-9][0-9]*))?"
                    r"(?:\.post(?:0|[1-9][0-9]*))?(?:\.dev(?:0|[1-9][0-9]*))?\Z")
_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
ADMISSION_RECORD = "dependency_admission"
REVOCATION_RECORD = "dependency_admission_revocation"
TEST_SCOPE = "test_only"       # owner decision 6: a source archive placed for the test command, never installed into anything
SCOPES = ("product", "scratch_experiment", TEST_SCOPE)
SOURCE_ECOSYSTEM = "other"
SOURCE_PIN = re.compile(r"^[0-9a-f]{40}\.[0-9a-f]{40}\Z")      # "<commit>.<tree>" (git object ids)
REVOKERS = frozenset({"owner", "security_approver"})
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
    """One admission decision bound to its exact closure. `digest` covers every other field.

    Review 15 CP15-07: `decision` is ALLOW, or ASK with the authority that makes an ASK installable: `approvals` names
    the granted approvals, ("admission", id) for an ASK closure (scope dep.admit / dependency-closure / view_digest)
    and ("policy", id) for an ASK policy decision (the PEP's scope dep.add / target / params digest). `view_digest` is
    the digest of the exact dependency view the controller decided (closure, registry facts, per-artifact decisions,
    admission policy digest, scope)."""
    project_id: str
    decision: str
    artifacts: tuple[AdmittedArtifact, ...]
    rules: tuple[str, ...]
    admission_policy_digest: str
    policy_decision_id: str
    view_digest: str = ""
    approvals: tuple[tuple[str, str], ...] = ()
    # Re-review CP16-04 (A-R3-4): what the admission is for, product or scratch_experiment. A scratch admission
    # never installs into a product and never passes the merge-boundary check.
    scope: str = "product"

    def body(self) -> dict[str, Any]:
        return {"project_id": self.project_id, "decision": self.decision, "scope": self.scope,
                "artifacts": [a.as_dict() for a in self.artifacts], "rules": list(self.rules),
                "admission_policy_digest": self.admission_policy_digest,
                "policy_decision_id": self.policy_decision_id, "view_digest": self.view_digest,
                "approvals": [list(x) for x in self.approvals]}

    @property
    def digest(self) -> str:
        return record_digest(self.body())

    def approval(self, kind: str) -> str | None:
        ids = [i for k, i in self.approvals if k == kind]
        return ids[0] if len(ids) == 1 else None

    @classmethod
    def from_body(cls, d: Mapping[str, Any]) -> "ClosureAdmission":
        return cls(str(d["project_id"]), str(d["decision"]),
                   tuple(AdmittedArtifact(**{k: str(a[k]) for k in ("ecosystem", "name", "version", "sha256",
                                                                       "source")}) for a in d["artifacts"]),
                   tuple(str(r) for r in d["rules"]), str(d["admission_policy_digest"]),
                   str(d["policy_decision_id"]), str(d["view_digest"]),
                   tuple((str(k), str(i)) for k, i in d["approvals"]), str(d["scope"]))


def bind_closure(resolved: Sequence[Mapping[str, Any]], admissions: Sequence[Any], *, project_id: str,
                 admission_policy: Mapping[str, Any], policy_decision_id: str, view_digest: str = "",
                 approvals: Sequence[tuple[str, str]] = (), scope: str = "product") -> ClosureAdmission:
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
    if scope not in SCOPES:
        raise ValidationError(f"admission scope is one of {SCOPES}")
    return ClosureAdmission(project_id, worst, tuple(arts), tuple(rules), record_digest(dict(admission_policy)),
                            policy_decision_id, view_digest, tuple((str(k), str(i)) for k, i in approvals), scope)


ADMIT_SCOPE = ("dep.admit", "dependency-closure")      # (action, target) of an ASK closure's approval; params = view
ASK_ROLES = frozenset({"owner", "security_approver"})    # APPROVER_ROLES["ASK"]


def _utc(ts: str) -> datetime:
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def granted_problem(u: Any, approval_id: str | None, *, project_id: str, action: str, target: str,
                    params_digest: str, binds_digest: str, now: datetime) -> str | None:
    """None when `approval_id` is a GRANTED, unexpired approval decided by a human ASK approver for exactly this
    (project, action, target, params digest) and binds digest; otherwise why not."""
    if not approval_id:
        return "no approval named"
    p = u.projections.get("approval", approval_id)
    if p is None:
        return f"no approval {approval_id}"
    d = p.data
    sc = d.get("scope") or {}
    if p.state != "GRANTED":
        return f"approval {approval_id} is {p.state}, not GRANTED"
    if (d.get("project_id"), sc.get("action"), sc.get("target"), sc.get("params_digest")) != (
            project_id, action, target, params_digest):
        return f"approval {approval_id} is for another scope"
    if d.get("binds_digest") != binds_digest:
        return f"approval {approval_id} binds another state"
    if d.get("kind") != "ASK" or d.get("required_role") not in ASK_ROLES:
        return f"approval {approval_id} is not an ASK approval of a security approver or owner"
    ap = d.get("approver") or {}
    if ap.get("kind") != "human":
        return f"approval {approval_id} was not decided by a human"
    try:
        if _utc(d["expires_at"]) <= now:
            return f"approval {approval_id} has expired"
    except (KeyError, ValueError):
        return f"approval {approval_id} has no valid expiry"
    return None


class EngineDependencyAdmissions:
    """Admissions as committed, hash-chained records of the control plane (`record:dependency_admission`), written
    only by the admission service and read back verified by the installer. Every check runs again at `load`, so an
    approval that was revoked, went stale or expired since the admission was recorded stops the install."""

    def __init__(self, engine: Any, *, project_id: str, clock: Any = _now, human_roles: Any = None):
        """`human_roles(person)`: what the person may do in this project; then the role a caller names is not believed (`revoke`)."""
        self.engine, self.project_id, self.clock, self.human_roles = engine, project_id, clock, human_roles

    def _policy_decision(self, u: Any, ca: ClosureAdmission) -> str | None:
        ev = u.events.find(ca.policy_decision_id, ca.policy_decision_id)
        if ev is None or ev.type != "policy.decided":
            return "no policy decision with this id"
        p = ev.payload
        if ev.envelope.get("project_id") != ca.project_id:
            return "the policy decision is for another project"
        if p.get("action_type") != "dep.add" or p.get("decision") not in ("ALLOW", "ASK"):
            return f"the policy decision is {p.get('action_type')} {p.get('decision')}, not an ALLOW or ASK of dep.add"
        # checkpoint 30 (checkpoint 29 review R2b): the raw record is a grant only as the FINAL settled decision (the
        # policy module's shared resolver): one superseded by its platform DENY (its COMMIT ended after its deadline:
        # never answered), unresolved, or with any record under its superseding decision id, authorises nothing
        from asmh.policy.api import settled_authority_refusal   # asmh.policy imports asmh.security.api: import late
        why = settled_authority_refusal(u, ev)
        if why:
            return why
        action = (p.get("input_redacted") or {}).get("action") or {}
        params = action.get("params")
        if not isinstance(params, Mapping) or record_digest(dict(params)) != p.get("params_digest"):
            return "the policy decision's logged parameters do not match its params digest"
        asked = (_norm(params.get("name") or ""), str(params.get("version")), str(params.get("hash")),
                 str(params.get("registry")))
        if asked not in {(a.name, a.version, a.sha256, a.ecosystem) for a in ca.artifacts}:
            return "the policy decision is not for an artifact of this closure (name, version, hash, registry)"
        if (params.get("scope") == "SCRATCH") != (ca.scope == "scratch_experiment"):
            return "the policy decision is for the other scope (a scratch decision never admits a product dependency)"
        if p.get("decision") == "ASK":
            why = granted_problem(u, ca.approval("policy"), project_id=ca.project_id, action="dep.add",
                                  target=str(action.get("target")), params_digest=str(p.get("params_digest")),
                                  binds_digest=record_digest({"policy_bundle_digest": p.get("bundle_digest")}),
                                  now=self.clock())
            if why:
                return f"the policy decision is ASK and its grant does not authorise this install: {why}"
        return None

    def _authority(self, u: Any, ca: ClosureAdmission) -> str | None:
        if ca.decision == "ALLOW":
            if ca.approval("admission") is not None:
                return "an ALLOW closure carries no admission approval"
        elif ca.decision == "ASK":
            if not _SHA.match(ca.view_digest):
                return "an ASK closure needs the digest of its dependency view"
            why = granted_problem(u, ca.approval("admission"), project_id=ca.project_id, action=ADMIT_SCOPE[0],
                                  target=ADMIT_SCOPE[1], params_digest=ca.view_digest,
                                  binds_digest=self._admission_binds(u, ca), now=self.clock())
            if why:
                return f"ASK closure without a current granted review of its exact view: {why}"
            if ca.scope == TEST_SCOPE and u.projections.get("approval", ca.approval("admission")).data.get("required_role") != "owner":
                return "a source archive (unknown licence or facts) needs the owner's recorded decision"
        else:
            return f"closure decision {ca.decision} never authorises installation"
        if {k for k, _ in ca.approvals} - {"policy", "admission"} or len(ca.approvals) != len(set(ca.approvals)):
            return "unknown or repeated approvals"
        return self._policy_decision(u, ca)

    @staticmethod
    def _admission_binds(u: Any, ca: ClosureAdmission) -> str:
        """The admission review binds the policy bundle the dep.add was decided under (as the PEP's ASK does)."""
        ev = u.events.find(ca.policy_decision_id, ca.policy_decision_id)
        bundle = None if ev is None else ev.payload.get("bundle_digest")
        return record_digest({"policy_bundle_digest": bundle})

    def record(self, ca: ClosureAdmission, *, view: Mapping[str, Any] | None = None,
               evidence: Mapping[str, Any] | None = None, requester: Mapping[str, Any] | None = None) -> str:
        """`requester`: the K6 subject whose dep.add was decided at admission; install and the merge boundary
        re-enforce dep.add for this recorded subject, never for whoever calls them."""
        if ca.project_id != self.project_id:
            raise InstallRefused("admission for another project")
        if ca.decision not in ("ALLOW", "ASK"):
            raise InstallRefused(f"closure decision {ca.decision}: never installable {list(ca.rules)[:10]}")
        if view is not None and record_digest(dict(view)) != ca.view_digest:
            raise InstallRefused("the dependency view does not match the admission's view digest")
        _locked_checks(ca.artifacts, ca.scope)
        with self.engine.store.read() as u:
            why = self._authority(u, ca)
        if why:
            raise InstallRefused(f"admission refused: {why}")
        if ca.scope not in SCOPES:
            raise InstallRefused(f"admission scope {ca.scope!r} is not one of {SCOPES}")
        aid = new_id("dep")
        self.engine.put_record(ADMISSION_RECORD, aid, {**ca.body(), "digest": ca.digest,
                                                       **({"view": dict(view)} if view is not None else {}),
                                                       **({"evidence": dict(evidence)} if evidence else {}),
                                                       **({"requester": dict(requester)} if requester else {})},
                               project_id=self.project_id, actor=dict(ADMISSION_ACTOR),
                               idempotency_key=f"admit:{ca.digest}")
        return aid

    def requester(self, admission_id: str) -> dict[str, Any]:
        """The subject recorded at admission (after `load` established the record's authority)."""
        self.load(admission_id)
        with self.engine.store.read() as u:
            req = u.projections.get(f"record:{ADMISSION_RECORD}", admission_id).data.get("requester")
        if not req:
            raise InstallRefused(f"admission {admission_id} records no requester: its dep.add cannot be re-checked")
        return thaw(req)

    def load(self, admission_id: str) -> ClosureAdmission:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{ADMISSION_RECORD}", admission_id)
            if p is None:
                raise InstallRefused(f"no admission {admission_id}")
            data = dict(p.data)
            try:
                ca = ClosureAdmission.from_body(data)
            except (KeyError, TypeError, ValueError) as e:
                raise InstallRefused(f"admission {admission_id} is malformed: {e!r}") from e
            if data.get("digest") != ca.digest or p.version != 1:
                raise InstallRefused(f"admission {admission_id} does not match its digest (or was rewritten)")
            if "view" in data and record_digest(thaw(data["view"])) != ca.view_digest:
                raise InstallRefused(f"admission {admission_id}: its view does not match its view digest")
            ev = u.events.find(admission_id, f"admit:{ca.digest}")
            if ev is None or dict(ev.envelope.get("actor") or {}) != ADMISSION_ACTOR:
                raise InstallRefused(f"admission {admission_id} was not written by the admission service")
            if ca.project_id != self.project_id or data.get("project_id") != self.project_id:
                raise InstallRefused("admission for another project")
            rv = u.projections.get(f"record:{REVOCATION_RECORD}", admission_id)
            if rv is not None:
                raise InstallRefused(f"admission {admission_id} was revoked: {rv.data.get('reason')}")
            why = self._authority(u, ca)
        if why:
            raise InstallRefused(f"admission {admission_id}: {why}")
        _locked_checks(ca.artifacts, ca.scope)
        return ca


    @quotas.one_act
    def revoke(self, admission_id: str, *, reason: str, by: Mapping[str, Any]) -> None:
        """Revoke an admission for good (a separate immutable record; the admission itself is never rewritten).
        `by`: a human owner or security_approver, or the admission service itself (a policy or fact change)."""
        kind, role = str(by.get("kind") or ""), str(by.get("role") or "")
        if not ((kind == "human" and role in REVOKERS) or dict(by) == ADMISSION_ACTOR):
            raise PolicyDenied("an admission is revoked by an owner or security approver, or the admission service")
        if kind == "human" and self.human_roles is not None and role not in self.human_roles(by.get("id")):
            raise PolicyDenied(f"{by.get('id')} does not have the role {role} in project {self.project_id}")
        if not str(reason).strip():
            raise ValidationError("a revocation states its reason")
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{ADMISSION_RECORD}", admission_id)
            if p is None or p.data.get("project_id") != self.project_id:
                raise InstallRefused(f"no admission {admission_id} in project {self.project_id}")
        self.engine.put_record(REVOCATION_RECORD, admission_id,
                               {"admission_id": admission_id, "reason": str(reason)[:500],
                                "revoked_by": {"id": str(by.get("id")), "kind": kind, "role": role},
                                "revoked_at": self.clock().strftime("%Y-%m-%dT%H:%M:%SZ")},
                               project_id=self.project_id, actor=dict(ADMISSION_ACTOR),
                               idempotency_key=f"revoke:{admission_id}", expected_version=0)


@dataclass(frozen=True)
class InstallReport:
    admission_id: str
    admission_digest: str
    target: str
    installed: tuple[tuple[str, str, str], ...]      # (normalised name, version, sha256) per artifact
    command: tuple[str, ...]


def _locked_checks(arts: Iterable[AdmittedArtifact], scope: str = "product") -> None:
    for a in arts:
        if (a.ecosystem == SOURCE_ECOSYSTEM) != (scope == TEST_SCOPE):
            raise InstallRefused(f"{a.name}: a source archive is admitted with scope {TEST_SCOPE} only, and nothing else is")
        if a.ecosystem == SOURCE_ECOSYSTEM:
            if not a.name or not SOURCE_PIN.match(a.version) or not _SHA.match(a.sha256):
                raise InstallRefused(f"{a.name or '?'}: a source archive is pinned by commit, tree and sha256")
            continue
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


def _requires(meta_text: str, env: Mapping[str, str], extras: Iterable[str] = ()) -> list[tuple[str, tuple[str, ...]]]:
    """(distribution, extras asked of it) for everything the artifact needs in the target environment when `extras` of it are
    requested (markers evaluated). A requirement or marker the evaluator does not understand counts as needed (fail closed)."""
    from asmh.security.pep508 import eval_marker, parse_requirement, requirement_extras
    meta = Parser().parsestr(meta_text)
    out = []
    for r in meta.get_all("Requires-Dist") or []:
        try:
            name, _spec, marker = parse_requirement(r)
            if marker is not None and not any(eval_marker(marker, {**env, "extra": x}) for x in (tuple(extras) or ("",))):
                continue
            asked = requirement_extras(r)
        except ValidationError:
            m = _REQ_NAME.match(r)
            name, asked = _norm(m.group(1)) if m else r, ()
        out.append((name, asked))
    return out


def _target_environment(python: str | None) -> dict[str, str]:
    from asmh.security.pep508 import default_environment
    if python is None:
        v = sys.version_info
        return default_environment(f"{v.major}.{v.minor}", f"{v.major}.{v.minor}.{v.micro}")
    r = subprocess.run([python, "-I", "-c", "import sys; v = sys.version_info; print(v.major, v.minor, v.micro)"],
                       capture_output=True, text=True, timeout=30, check=False)
    if r.returncode != 0:
        raise InstallRefused(f"target interpreter {python} does not run")
    ma, mi, mc = r.stdout.split()
    return default_environment(f"{ma}.{mi}", f"{ma}.{mi}.{mc}")


MAX_METADATA = 16 * 1024 * 1024


def wheel_metadata(wheel: Path) -> str | None:
    """The text of the wheel's one METADATA file. None: it does not have exactly one. InstallRefused: it is larger than the limit when
    unpacked (the size is the archive's own statement, and zipfile unpacks no more than that)."""
    with zipfile.ZipFile(wheel) as z:
        metas = [i for i in z.infolist() if i.filename.endswith(".dist-info/METADATA") and i.filename.count("/") == 1]
        if len(metas) != 1:
            return None
        if metas[0].file_size > MAX_METADATA:
            raise InstallRefused(f"{Path(wheel).name}: its METADATA is larger than the limit")
        return z.read(metas[0]).decode("utf-8", "replace")


def admitted_wheels(wheelhouse: Path, arts: Sequence[AdmittedArtifact]) -> tuple[dict[str, tuple[Path, str]], list[str]]:
    """({name: (the wheel with the artifact's hash, its METADATA)}, the problems: none has the hash, or it is another package)."""
    by_hash: dict[str, Path] = {}
    for f in sorted(Path(wheelhouse).glob("*.whl")):
        by_hash.setdefault("sha256:" + hashlib.sha256(f.read_bytes()).hexdigest(), f)
    problems, found = [], {}
    for a in arts:
        f = by_hash.get(a.sha256)
        if f is None:
            problems.append(f"{a.name}=={a.version}: no artifact with the admitted hash in the wheelhouse")
            continue
        try:
            text = wheel_metadata(f)
        except zipfile.BadZipFile:
            text = None
        if text is None:
            problems.append(f"{f.name}: not one METADATA")
            continue
        meta = Parser().parsestr(text)
        if (_norm(meta["Name"] or ""), str(meta["Version"])) != (a.name, a.version):
            problems.append(f"{f.name}: is {meta['Name']} {meta['Version']}, not the admitted {a.name} {a.version}")
        found[a.name] = (f, text)
    return found, problems


def _wheelhouse_artifacts(wheelhouse: Path, arts: Sequence[AdmittedArtifact],
                          env: Mapping[str, str] | None = None) -> list[str]:
    """Problems before anything runs: an admitted artifact missing from the wheelhouse, or one that requires a
    distribution outside the closure."""
    env = env if env is not None else _target_environment(None)
    found, problems = admitted_wheels(wheelhouse, arts)
    names, texts = {a.name for a in arts}, {n: text for n, (_f, text) in found.items()}
    # SEC-10: every member's own requirements, and those of each extra another member asks of it
    todo, seen = [(n, ()) for n in texts], set()
    while todo:
        n, extras = todo.pop()
        if (n, extras) in seen or n not in texts:
            continue
        seen.add((n, extras))
        for r, asked in _requires(texts[n], env, extras):
            if r not in names:
                problems.append(f"{n} requires {r}, which is not in the admitted closure")
            todo.append((r, asked))
    return list(dict.fromkeys(problems))


def install_admitted(admission_id: str, *, admissions: EngineDependencyAdmissions, wheelhouse: Path, target: Path,
                     python: str | None = None, timeout_s: float = 300) -> InstallReport:
    """Install exactly the artifacts of the committed admission `admission_id` into `target` (a new or empty
    directory) from `wheelhouse`, the directory where the controller downloaded the artifacts it admitted. Raises
    InstallRefused and leaves `target` empty on any refusal."""
    ca = admissions.load(admission_id)
    if ca.scope == TEST_SCOPE:
        raise InstallRefused(f"admission {admission_id} is a source archive for tests: it is never installed")
    target = Path(target)
    if target.exists() and any(target.iterdir()):
        raise ValidationError(f"install target {target} is not empty")
    problems = _wheelhouse_artifacts(Path(wheelhouse), ca.artifacts, _target_environment(python))
    if problems:
        raise InstallRefused("; ".join(problems))
    lines = [f"{a.name}=={a.version} --hash={a.sha256}\n" for a in ca.artifacts]
    with workdirs.held("install") as tmp:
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
    links = sorted(str(p.relative_to(target)) for p in target.rglob("*") if p.is_symlink())
    if links:                     # the tree is copied into sandboxes and microVM drives: it must be self-contained
        shutil.rmtree(target, ignore_errors=True)
        raise InstallRefused(f"installed tree contains symlinks (not self-contained): {links[:5]}")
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


def hand_over_wheels(admission_id: str, *, admissions: EngineDependencyAdmissions, wheelhouse: Path, target: Path) -> InstallReport:
    """The wheels of the committed admission themselves in ``target``, for a process that installs them where it runs and checks each against
    the candidate's commit (the verification controller's service: asmh.security.wheel_files)."""
    ca = admissions.load(admission_id)
    if ca.scope == TEST_SCOPE:
        raise InstallRefused(f"admission {admission_id} is a source archive for tests: it is never installed")
    found, problems = admitted_wheels(Path(wheelhouse), ca.artifacts)
    if problems:
        raise InstallRefused("; ".join(problems))
    target = Path(target)
    target.mkdir(parents=True, exist_ok=False)
    for f, _text in found.values():
        shutil.copyfile(f, target / f.name)
    return InstallReport(admission_id, ca.digest, str(target), tuple((a.name, a.version, a.sha256) for a in ca.artifacts), ())


def listed_problem(ca: ClosureAdmission, listed: Iterable[Sequence[str]]) -> str | None:
    """Why the (name, version, sha256) a candidate lists under the admission are not its artifacts, None if they are. Compared, never used."""
    has, named = {(a.name, a.version, a.sha256) for a in ca.artifacts}, {tuple(e) for e in listed}
    return None if has == named else (f"the candidate lists other packages than its admission has: missing {sorted(has - named)[:5]}, "
                                      f"not admitted {sorted(named - has)[:5]}")
