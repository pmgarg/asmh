"""The production dependency controller (review 15 CP15-07; FR-RL-01 with draft.6 amendments A-P17-1, A-R2-4,
A-R4-2; LLD C19.5; deps.rego obligations `dependency_admission` and `install_by_recorded_sha256`).

One path, from a requested lockfile to installed files, with no fact, hash or decision taken from the requester:

1. **Registry facts from the approved registry.** `PypiRegistry` talks to the approved PyPI registry or proxy (PyPI
   JSON API). For every locked (name, exact version) it fetches existence, the published files and their sha256,
   licence, advisories (PyPI `vulnerabilities`: OSV MAL-* = malicious; an advisory without a severity makes the
   vulnerability fact unknown, so the decision is ASK, never ALLOW) and the first upload time. It downloads the chosen
   wheel into the controller's own wheelhouse and hashes the bytes. Binary wheels only (no install-time scripts).
2. **The closure is checked, not trusted.** Each wheel's own Requires-Dist (environment markers evaluated for the
   target interpreter) must be satisfied by exactly one locked member, and every locked member must be reachable from
   the root. Anything else is refused.
3. **Policy.** `dep.add` of the root artifact (name, exact version, registry sha256, registry) goes through the PEP.
   ALLOW proceeds. ASK proceeds only with a GRANTED approval for exactly that scope under the active bundle (the PEP's
   own FR-POL-08 path). Otherwise the PEP creates the request and the controller reports APPROVAL_REQUIRED.
4. **Admission.** `admit_closure` decides every member under the approved admission policy. DENY refuses. ASK needs a
   GRANTED human review (kind ASK, role security_approver) of the digest of the exact dependency view: closure,
   per-artifact facts, decisions and rules, admission policy digest, scope (A-R2-4). Any change in the facts gives a
   new view and needs a new review.
5. **Record.** `EngineDependencyAdmissions.record` re-checks every authority above and commits
   `record:dependency_admission` with the view.
6. **Install.** `install(admission_id, target)` first re-establishes current authority. It re-fetches the facts and
   re-decides the closure, which must give the same decision and, for an ASK, the same view. It re-enforces `dep.add`
   under the active bundle. The recorded approvals must still be granted and unexpired. Only then does it call
   `install_admitted` on the controller's wheelhouse: hash-pinned, no index, no dependency resolution, and the
   installed set checked against the closure.
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from email.parser import Parser
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, record_digest, thaw
from asmh.security.admission import OrgContext, admit_closure
from asmh.security.dep_install import (ADMIT_SCOPE, EngineDependencyAdmissions, InstallRefused, InstallReport,
                                       _EXACT, _norm, bind_closure, install_admitted)
from asmh.security.pep508 import (default_environment, eval_marker, parse_requirement, satisfies,  # noqa: F401
                                  version_key)

CONTROLLER_ACTOR = {"id": "asmh-dependency-controller", "kind": "service"}
NA = "NOT_APPLICABLE"
_SHA_HEX = re.compile(r"^[0-9a-f]{64}$")


# ------------------------------------------------------------------------------------------------ registry
def _wheel_tags(filename: str) -> tuple[str, str, str] | None:
    if not filename.endswith(".whl"):
        return None
    parts = filename[:-4].split("-")
    return (parts[-3], parts[-2], parts[-1]) if len(parts) >= 5 else None


def wheel_supported(filename: str, env: Mapping[str, str]) -> bool:
    t = _wheel_tags(filename)
    if t is None:
        return False
    py, abi, plat = t
    major, minor = env["python_version"].split(".")[:2]
    pys = {"py3", f"py{major}{minor}", f"cp{major}{minor}"}
    abis = {"none", "abi3", f"cp{major}{minor}"}
    plats = {"any"} if env.get("platform_machine") != "x86_64" else {"any", "linux_x86_64"}
    ok_plat = any(p in plats or (p.startswith("manylinux") and p.endswith("_x86_64")
                                 and env.get("platform_machine") == "x86_64") for p in plat.split("."))
    return bool(set(py.split(".")) & pys) and bool(set(abi.split(".")) & abis) and ok_plat


@dataclass(frozen=True)
class FetchedArtifact:
    name: str
    version: str
    filename: str
    sha256: str
    path: Path
    requires: tuple[str, ...]
    facts: dict[str, Any]


class PypiRegistry:
    """The approved PyPI registry or proxy (`base_url`, e.g. https://pypi.org or the organisation's proxy), named
    `registry` in the organisation's approved registries. `opener(url) -> (status, bytes)` defaults to urllib with
    the process proxy settings."""

    ecosystem = "pypi"

    def __init__(self, base_url: str, *, registry: str, clock: Callable[[], datetime] = lambda: datetime.now(
            timezone.utc), opener: Callable[[str], tuple[int, bytes]] | None = None, timeout_s: float = 60):
        if not base_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValidationError("the approved registry is reached over HTTPS (or a local test registry)")
        self.base, self.registry, self.clock, self.timeout = base_url.rstrip("/"), registry, clock, timeout_s
        self.opener = opener or self._urlopen

    def _urlopen(self, url: str) -> tuple[int, bytes]:
        try:
            with urllib.request.urlopen(url, timeout=self.timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, b""

    def _json(self, path: str) -> dict[str, Any] | None:
        status, body = self.opener(self.base + path)
        if status == 404:
            return None
        if status != 200:
            raise PolicyDenied(f"registry {self.registry} answered {status} for {path} (facts unknown)")
        return json.loads(body)

    def fetch(self, name: str, version: str, wheelhouse: Path, env: Mapping[str, str]) -> FetchedArtifact | None:
        """Facts for (name, version) and the downloaded wheel; None when the name does not exist."""
        q = urllib.parse.quote(_norm(name))
        proj = self._json(f"/pypi/{q}/json")
        if proj is None:
            return None
        rel = self._json(f"/pypi/{q}/{urllib.parse.quote(version)}/json")
        info = (rel or {}).get("info") or {}
        files = [f for f in (rel or {}).get("urls") or [] if not f.get("yanked")]
        uploads = [f.get("upload_time_iso_8601") for fs in (proj.get("releases") or {}).values() for f in fs
                   if f.get("upload_time_iso_8601")]
        age = None
        if uploads:
            first = min(datetime.fromisoformat(u.replace("Z", "+00:00")) for u in uploads)
            age = (self.clock() - first).days
        wheels = sorted((f for f in files if f.get("packagetype") == "bdist_wheel"
                         and wheel_supported(f.get("filename", ""), env)),
                        key=lambda f: (_wheel_tags(f["filename"])[2] != "any", f["filename"]))
        vulns_raw = (rel or {}).get("vulnerabilities")
        if isinstance(vulns_raw, list):
            vulns_raw = [v for v in vulns_raw if not v.get("withdrawn")]          # withdrawn advisories do not count
        malicious = None if vulns_raw is None else any(str(v.get("id", "")).startswith("MAL-") or any(
            str(a).startswith("MAL-") for a in v.get("aliases") or []) for v in vulns_raw)
        vulns = None
        if vulns_raw is not None and all(v.get("severity") in ("LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL")
                                         for v in vulns_raw):
            vulns = [{"id": v.get("id"), "severity": v["severity"], "fixed_in": (v.get("fixed_in") or [None])[0]}
                     for v in vulns_raw]
        facts: dict[str, Any] = {"exists": True, "malicious": malicious, "first_publish_age_days": age,
                                 "publisher_verified": NA, "versions": {}}
        if rel is None or not wheels:
            # Version not published, or no wheel for the target: admission sees no version (DENY UNPINNED) or no
            # installable binary artifact (refused below).
            return FetchedArtifact(_norm(name), version, "", "", Path(), (), facts) if rel is None else \
                FetchedArtifact(_norm(name), version, "", "", Path(), (), {**facts, "no_wheel": True})
        w = wheels[0]
        digest = str((w.get("digests") or {}).get("sha256") or "")
        if not _SHA_HEX.match(digest):
            raise PolicyDenied(f"{name} {version}: the registry publishes no sha256 for {w['filename']}")
        lic = info.get("license_expression") or info.get("license") or None
        if isinstance(lic, str) and (len(lic) > 200 or "\n" in lic):
            lic = None                                        # a licence text, not an expression: unknown
        wheelhouse.mkdir(parents=True, exist_ok=True)
        dest = wheelhouse / Path(w["filename"]).name
        status, body = self.opener(w["url"])
        if status != 200:
            raise PolicyDenied(f"{name} {version}: download answered {status}")
        got = hashlib.sha256(body).hexdigest()
        if got == digest:
            dest.write_bytes(body)
        facts["downloaded_sha256"] = "sha256:" + got
        facts["versions"][version] = {"sha256": "sha256:" + digest, "licence": lic, "vulns": vulns,
                                      "install_scripts": False}
        requires: tuple[str, ...] = ()
        if got == digest:
            with zipfile.ZipFile(dest) as z:
                metas = [n for n in z.namelist() if n.endswith(".dist-info/METADATA") and n.count("/") == 1]
                if len(metas) != 1:
                    raise PolicyDenied(f"{w['filename']}: not exactly one METADATA")
                meta = Parser().parsestr(z.read(metas[0]).decode("utf-8", "replace"))
            if (_norm(meta["Name"] or ""), str(meta["Version"])) != (_norm(name), version):
                raise PolicyDenied(f"{w['filename']} is {meta['Name']} {meta['Version']}, not {name} {version}")
            requires = tuple(meta.get_all("Requires-Dist") or ())
        return FetchedArtifact(_norm(name), version, w["filename"], "sha256:" + digest, dest, requires, facts)


# ------------------------------------------------------------------------------------------------ the controller
@dataclass(frozen=True)
class DependencyOutcome:
    status: str                      # ADMITTED | APPROVAL_REQUIRED
    admission_id: str | None
    approval_id: str | None
    decision: str
    view_digest: str
    rules: tuple[str, ...]


class DependencyController:
    """`policy_input(subject, action_type, target, params) -> K6 input` is the control plane's input builder (the
    requester's subject, the project's context); `pep` the PolicyEnforcementPoint; `approvals` the ApprovalService;
    `admission_policy` the approved (verified) dependency admission policy document."""

    def __init__(self, engine: Any, *, project_id: str, pep: Any, approvals: Any, registry: PypiRegistry,
                 org: OrgContext, admission_policy: Mapping[str, Any], wheelhouse: Path,
                 policy_input: Callable[[Mapping[str, Any], str, str, Mapping[str, Any]], Mapping[str, Any]],
                 environment: Mapping[str, str] | None = None, clock: Callable[[], datetime] | None = None):
        if registry.registry not in org.approved_registries.get(registry.ecosystem, frozenset()):
            raise PolicyDenied(f"{registry.registry} is not an approved {registry.ecosystem} registry")
        self.engine, self.project_id, self.pep, self.approvals = engine, project_id, pep, approvals
        self.registry, self.org, self.doc = registry, org, dict(admission_policy)
        self.wheelhouse, self.policy_input = Path(wheelhouse), policy_input
        self.env = dict(environment or default_environment())
        kw = {} if clock is None else {"clock": clock}
        self.admissions = EngineDependencyAdmissions(engine, project_id=project_id, **kw)

    # ---- facts and closure
    def _closure(self, lock: Sequence[Mapping[str, str]], root: str) -> tuple[list[dict], list[FetchedArtifact]]:
        names = [_norm(e["name"]) for e in lock]
        if len(set(names)) != len(names) or _norm(root) not in names:
            raise ValidationError("the lock names each distribution once and includes the root")
        for e in lock:
            if not _EXACT.match(str(e.get("version") or "")):
                raise PolicyDenied(f"{e.get('name')}: {e.get('version')!r} is not one exact version")
        fetched = [self.registry.fetch(e["name"], str(e["version"]), self.wheelhouse, self.env) for e in lock]
        resolved = []
        for e, f in zip(lock, fetched):
            if f is not None and f.facts.get("no_wheel"):
                raise InstallRefused(f"{e['name']} {e['version']}: no binary wheel for the target environment "
                                     "(source builds run install-time code and are not installed)")
            resolved.append({"ecosystem": "pypi", "name": _norm(e["name"]), "version": str(e["version"]),
                             "sha256": f.sha256 if f is not None else "",
                             "source": {"kind": "registry", "registry": self.registry.registry}})
        if all(f is not None and f.sha256 for f in fetched):
            self._check_closure(_norm(root), {f.name: f for f in fetched})
        return resolved, fetched

    def _check_closure(self, root: str, by_name: Mapping[str, FetchedArtifact]) -> None:
        reached, todo = set(), [(root, ())]
        while todo:
            n, extras = todo.pop()
            if (n, extras) in reached:
                continue
            reached.add((n, extras))
            for text in by_name[n].requires:
                dep, spec, marker = parse_requirement(text)
                env_ok = marker is None or any(eval_marker(marker, {**self.env, "extra": x}) for x in (extras or ("",)))
                if not env_ok:
                    continue
                if dep not in by_name:
                    raise InstallRefused(f"{n} requires {text!r}, which is not in the locked closure")
                if spec and not satisfies(by_name[dep].version, spec):
                    raise InstallRefused(f"{n} requires {text!r}; the lock has {dep} {by_name[dep].version}")
                todo.append((dep, ()))
        extra = sorted(set(by_name) - {n for n, _ in reached})
        if extra:
            raise InstallRefused(f"locked members {extra} are not required by the root (not part of its closure)")

    def _view(self, resolved, fetched, admissions, scope: str) -> dict[str, Any]:
        def stable(f):
            facts = {k: v for k, v in (f.facts if f else {}).items() if k != "first_publish_age_days"}
            return facts
        return {"scope": scope, "admission_policy_digest": record_digest(self.doc),
                "closure": [{**r, "facts": stable(f), "decision": a.decision, "rules": list(a.rules)}
                            for r, f, a in zip(resolved, fetched, admissions)]}

    def _decide(self, lock, root, scope):
        resolved, fetched = self._closure(lock, root)
        by = {_norm(r["name"]): f for r, f in zip(resolved, fetched)}
        worst, admissions = admit_closure(resolved, lambda d: {"exists": False} if by[d["name"]] is None
                                          else by[d["name"]].facts, self.org, self.doc)
        view = self._view(resolved, fetched, admissions, scope)
        return resolved, admissions, worst, view

    # ---- policy
    def _policy(self, subject, root_entry) -> tuple[Mapping[str, Any] | None, str | None]:
        params = {"name": root_entry["name"], "version": root_entry["version"], "hash": root_entry["sha256"],
                  "registry": "pypi"}
        inp = self.policy_input(subject, "dep.add", root_entry["name"], params)
        box: list[Mapping[str, Any]] = []
        from asmh.policy.api import ApprovalRequired
        try:
            self.pep.enforce(inp, lambda a: a, decided=box.append)
        except ApprovalRequired as e:
            return None, e.extensions.get("approval_id")
        return box[-1], None

    def _admission_approval(self, view_digest: str, decision: Mapping[str, Any], subject) -> tuple[str | None, str]:
        """(granted id or None, pending/new request id)."""
        binds = {"policy_bundle_digest": decision["bundle"]["digest"]}
        from asmh.policy.api import binds_digest
        gid = self.approvals.find_grant(self.project_id, ADMIT_SCOPE[0], ADMIT_SCOPE[1], view_digest,
                                        binds_digest(binds))
        if gid:
            return gid, gid
        prior = self.approvals.scope_outcome(self.project_id, ADMIT_SCOPE[0], ADMIT_SCOPE[1], view_digest)
        if prior and prior[1] in ("DENIED", "EXPIRED"):
            raise InstallRefused(f"the review of this exact dependency view was {prior[1].lower()} "
                                 "(expiry counts as deny)")
        if prior:
            return None, prior[0]
        rid = self.approvals.request(
            project_id=self.project_id, kind="ASK", required_role="security_approver",
            scope={"action": ADMIT_SCOPE[0], "target": ADMIT_SCOPE[1], "params_digest": view_digest},
            binds=binds, subject=("policy_scope", view_digest), requested_by=dict(CONTROLLER_ACTOR),
            authors=[str(subject.get("principal") or "unknown")], expires_in_s=86400)
        return None, rid

    # ---- the two entry points
    def request(self, lock: Sequence[Mapping[str, str]], *, root: str, subject: Mapping[str, Any],
                scope: str = "product") -> DependencyOutcome:
        """Decide and, when every authority is in place, record the admission of the locked closure of `root`."""
        if scope not in ("product", "scratch_experiment"):
            raise ValidationError("scope is product or scratch_experiment (A-R3-4)")
        resolved, admissions, worst, view = self._decide(lock, root, scope)
        vd = record_digest(view)
        rules = tuple(f"{a.name}:{r}" for a in admissions for r in a.rules)
        if worst == "DENY":
            raise InstallRefused(f"admission DENY: {list(rules)[:10]}", view_digest=vd)
        root_entry = next(r for r in resolved if r["name"] == _norm(root))
        decision, pending = self._policy(subject, root_entry)
        if decision is None:
            return DependencyOutcome("APPROVAL_REQUIRED", None, pending, "ASK", vd, ("policy:dep.add",) + rules)
        approvals: list[tuple[str, str]] = []
        if decision["decision"] == "ASK":
            approvals.append(("policy", str(decision["approval_id"])))
        if worst == "ASK":
            gid, rid = self._admission_approval(vd, decision, subject)
            if gid is None:
                return DependencyOutcome("APPROVAL_REQUIRED", None, rid, "ASK", vd, rules)
            approvals.append(("admission", gid))
        ca = bind_closure(resolved, admissions, project_id=self.project_id, admission_policy=self.doc,
                          policy_decision_id=decision["decision_id"], view_digest=vd, approvals=approvals)
        aid = self.admissions.record(ca, view=view)
        return DependencyOutcome("ADMITTED", aid, dict(approvals).get("admission"), worst, vd, rules)

    def install(self, admission_id: str, target: Path, *, subject: Mapping[str, Any],
                python: str | None = None) -> InstallReport:
        """Install the admitted closure after re-establishing current authority (facts, policy, approvals)."""
        ca = self.admissions.load(admission_id)
        with self.engine.store.read() as u:
            view = thaw(u.projections.get("record:dependency_admission", admission_id).data.get("view") or {})
        lock = [{"name": a.name, "version": a.version} for a in ca.artifacts]
        root = view.get("root") or self._root_of(ca)
        resolved, admissions, worst, now_view = self._decide(lock, root, str(view.get("scope") or "product"))
        cur = {(r["name"], r["version"], r["sha256"]) for r in resolved}
        if cur != {(a.name, a.version, a.sha256) for a in ca.artifacts}:
            raise InstallRefused("the registry no longer publishes the admitted artifacts")
        if worst == "DENY" or (worst == "ASK" and ca.decision == "ALLOW"):
            raise InstallRefused(f"re-decided against current registry facts: {worst} "
                                 f"{[f'{a.name}:{r}' for a in admissions for r in a.rules][:10]}")
        if ca.decision == "ASK" and record_digest(now_view) != ca.view_digest:
            raise InstallRefused("the dependency view changed since it was reviewed: a new review is needed")
        root_entry = next(r for r in resolved if r["name"] == _norm(root))
        decision, pending = self._policy(subject, root_entry)
        if decision is None:
            raise InstallRefused(f"dep.add is not currently authorised (approval {pending} pending)")
        return install_admitted(admission_id, admissions=self.admissions, wheelhouse=self.wheelhouse,
                                target=target, python=python)

    def _root_of(self, ca) -> str:
        with self.engine.store.read() as u:
            ev = u.events.find(ca.policy_decision_id, ca.policy_decision_id)
        params = (((ev.payload.get("input_redacted") or {}).get("action") or {}).get("params") or {}) if ev else {}
        if not params.get("name"):
            raise InstallRefused("the admission's policy decision names no root dependency")
        return str(params["name"])
