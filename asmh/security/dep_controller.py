"""The production dependency controller (review 15 CP15-07; FR-RL-01 with draft.6 amendments A-P17-1, A-R2-4,
A-R4-2; LLD C19.5; deps.rego obligations `dependency_admission` and `install_by_recorded_sha256`).

One path, from a requested lockfile to installed files, with no fact, hash or decision taken from the requester:

1. **Registry facts from the approved registry.** `PypiRegistry` talks to the approved PyPI registry or proxy (PyPI
   JSON API). For every locked (name, exact version) it fetches existence, the published files and their sha256,
   licence, advisories (PyPI `vulnerabilities`: OSV MAL-* = malicious; an advisory without a severity makes the
   vulnerability fact unknown, so the decision is ASK, never ALLOW) and the first upload time. It downloads the chosen
   wheel into the controller's own wheelhouse and hashes the bytes. Binary wheels only (no install-time scripts).
2. **The closure is checked, not trusted.** Each wheel's own Requires-Dist (environment markers evaluated for the
   target interpreter, and the extras it asks of a member followed) must be satisfied by exactly one locked member, and
   every locked member must be reachable from the root. Anything else is refused.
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
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from email.parser import Parser
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from asmh.core.api import Outage, PolicyDenied, ValidationError, record_digest, shown_path, thaw
from asmh.security.admission import NA, OrgContext, admit_closure, licence_families
from asmh.security.dep_sources import GuardedFetcher, RegistrySource, json_answer, usable
from asmh.security.dep_install import (ADMIT_SCOPE, EngineDependencyAdmissions, InstallRefused, InstallReport,
                                       _EXACT, _norm, bind_closure, hand_over_wheels, install_admitted, listed_problem, wheel_metadata)
from asmh.security.pep740 import verify_provenance
from asmh.security.pep508 import (default_environment, eval_marker, parse_requirement, requirement_extras,  # noqa: F401
                                  satisfies, version_key)

CONTROLLER_ACTOR = {"id": "asmh-dependency-controller", "kind": "service"}
_SHA_HEX = re.compile(r"^[0-9a-f]{64}\Z")


# ------------------------------------------------------------------------------------------------ registry
def _wheel_tags(filename: str) -> tuple[str, str, str] | None:
    if not filename.endswith(".whl"):
        return None
    parts = filename[:-4].split("-")
    return (parts[-3], parts[-2], parts[-1]) if len(parts) >= 5 else None


def _stated_licence(info: Mapping[str, Any]) -> str | None:
    """What the registry says of the licence: the expression, else the free field with the classifiers where these name a restricted licence that the
    field does not (V-WDD-03). Only an expression can be permitted; of a licence text its beginning is kept, which is where it says its name.
    Classifiers stand side by side: the registry does not say whether one may choose between them or all hold (CR-0079 clause 4)."""
    lic = info.get("license_expression") or info.get("license")
    if isinstance(lic, str) and lic == info.get("license_expression") and lic.strip() and len(lic) <= 200 and "\n" not in lic:
        return lic
    lic = lic if isinstance(lic, str) and lic.strip() else None
    if lic and (len(lic) > 200 or "\n" in lic.strip()):
        lic = "licence text beginning: " + " ".join(lic[:2000].split())[:80]
    said = ", ".join(c for c in info.get("classifiers") or () if isinstance(c, str) and c.startswith("License ::") and c != "License :: OSI Approved")[:500]
    if not lic:
        return said or None
    return f"{lic} ({said})" if licence_families(said) - licence_families(lic) else lic


def _runs_on(py: str, abi: str, major: int, minor: int) -> bool:
    """PEP 425: whether CPython major.minor imports a wheel with this python tag and abi tag. A stable-ABI wheel (cp39-abi3) runs on
    every later minor version, a pure one (py3, py310) on its own and every later one. asmh/evals/trusted_manifest.py has the same
    rule in its own words, because it may import nothing (test_dep_controller compares the two)."""
    m = re.fullmatch(r"(py|cp)(\d)(\d*)", py)
    if m is None or int(m[2]) != major or int(m[3] or 0) > minor:
        return False
    if m[1] == "py":
        return abi == "none"
    return abi == "abi3" or (m[3] == str(minor) and abi in ("none", f"cp{major}{minor}"))


def wheel_supported(filename: str, env: Mapping[str, str]) -> bool:
    t = _wheel_tags(filename)
    if t is None:
        return False
    pys, abis, plat = t[0].split("."), t[1].split("."), t[2]
    major, minor = (int(x) for x in env["python_version"].split(".")[:2])
    plats = {"any"} if env.get("platform_machine") != "x86_64" else {"any", "linux_x86_64"}
    ok_plat = any(p in plats or (p.startswith("manylinux") and p.endswith("_x86_64")
                                 and env.get("platform_machine") == "x86_64") for p in plat.split("."))
    return ok_plat and any(_runs_on(py, abi, major, minor) for py in pys for abi in abis)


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
    """The approved PyPI registry or proxy, reached only at its approved endpoint configuration `source`
    (asmh/security/dep_sources.py `RegistrySource`: API base, artefact and CDN hosts, provenance kind) and only through
    `fetcher` (`GuardedFetcher`: every destination, redirect and resolved address checked before connecting). The
    download URLs in the registry metadata are destinations to check, never authority."""

    ecosystem = "pypi"

    def __init__(self, source: RegistrySource, *, clock: Callable[[], datetime] = lambda: datetime.now(
            timezone.utc), fetcher: GuardedFetcher | None = None):
        if not isinstance(source, RegistrySource) or source.ecosystem != "pypi":
            raise ValidationError("PypiRegistry needs the approved pypi RegistrySource of the registry")
        self.source, self.registry, self.clock = source, source.registry, clock
        self.fetcher = fetcher if fetcher is not None else GuardedFetcher(source)
        if self.fetcher.source != source:
            raise ValidationError("the fetcher is bound to another registry source")
        self.base = source.api

    def _json(self, path: str, accept: str = "application/json") -> dict[str, Any] | None:
        status, body, _ = self._get(self.base + path, api=True, accept=accept)
        if status == 404:
            return None
        if status != 200:
            raise PolicyDenied(f"registry {self.registry} answered {status} for {path} (facts unknown)")
        doc = json_answer(self.registry, path, body)
        if not isinstance(doc, dict):
            raise Outage(f"registry {self.registry}: the answer for {path} is not the registry's document")
        return doc

    def _get(self, url: str, *, api: bool, accept: str = "*/*") -> tuple[int, bytes, str]:
        """The fetcher's answer; SW2-04: a registry that does not answer usably now (no connection, a cut answer, 5xx, a
        rate limit) is an Outage. It is no fact about the dependency and no decision on it."""
        return usable(self.fetcher, self.registry, url, api=api, accept=accept)

    def _provenance(self, q: str, version: str, filename: str, sha_hex: str, pinned: str | None) -> dict[str, Any]:
        if self.source.provenance != "pep740":
            return {"publisher_verified": NA, "provenance": {"reason": "the registry publishes no provenance"}}
        try:
            prov = self._json(f"/integrity/{q}/{urllib.parse.quote(version)}/{urllib.parse.quote(filename)}"
                              "/provenance", accept="application/vnd.pypi.integrity.v1+json")
        except (PolicyDenied, ValueError) as e:
            return {"publisher_verified": None, "provenance": {"reason": f"provenance not fetched: {e}"[:300]}}
        res = verify_provenance(prov, filename=filename, sha256_hex=sha_hex, pinned_publisher=pinned)
        verified = res.verified
        if pinned is not None and verified is None:
            verified = False                     # the organisation pins a publisher: unproven provenance is a risk
        return {"publisher_verified": verified,
                "provenance": {"publishers": list(res.publishers), "reason": res.reason,
                               **({"pinned": pinned} if pinned else {})}}

    def fetch(self, name: str, version: str, wheelhouse: Path, env: Mapping[str, str], *,
              pinned_publisher: str | None = None) -> FetchedArtifact | None:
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
        lic = _stated_licence(info)
        wheelhouse.mkdir(parents=True, exist_ok=True)
        dest = wheelhouse / Path(w["filename"]).name
        status, body, _final = self._get(str(w.get("url") or ""), api=False)
        if status != 200:
            raise PolicyDenied(f"{name} {version}: download answered {status}")
        got = hashlib.sha256(body).hexdigest()
        if got == digest:
            dest.write_bytes(body)
        facts["downloaded_sha256"] = "sha256:" + got
        facts.update(self._provenance(q, version, Path(w["filename"]).name, got, pinned_publisher)
                     if got == digest else {"publisher_verified": None})
        facts["versions"][version] = {"sha256": "sha256:" + digest, "licence": lic, "vulns": vulns,
                                      "install_scripts": False}
        requires: tuple[str, ...] = ()
        if got == digest:
            text = wheel_metadata(dest)
            if text is None:
                raise PolicyDenied(f"{w['filename']}: not exactly one METADATA")
            meta = Parser().parsestr(text)
            if (_norm(meta["Name"] or ""), str(meta["Version"])) != (_norm(name), version):
                raise PolicyDenied(f"{w['filename']} is {meta['Name']} {meta['Version']}, not {name} {version}")
            requires = tuple(meta.get_all("Requires-Dist") or ())
        return FetchedArtifact(_norm(name), version, w["filename"], "sha256:" + digest, dest, requires, facts)


# ------------------------------------------------------------------------------------------------ the controller
SCRATCH_ONLY = "scratch_workspace_only"          # deps.rego states it only for a research run's scratch dependency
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

    review_role = "security_approver"          # who decides an ASK closure

    def __init__(self, engine: Any, *, project_id: str, pep: Any, approvals: Any, registry: PypiRegistry,
                 org: OrgContext, admission_policy: Mapping[str, Any], wheelhouse: Path,
                 policy_input: Callable[[Mapping[str, Any], str, str, Mapping[str, Any]], Mapping[str, Any]],
                 environment: Mapping[str, str] | None = None, clock: Callable[[], datetime] | None = None,
                 run_profile_of: Callable[[Any], str | None] | None = None, human_roles: Callable[[Any], Any] | None = None):
        """`run_profile_of(run id)`: the profile of the run's ACTIVE sandbox as its manager committed it (run_profile_of of
        research_route); without it no scratch dependency of a RESEARCH run passes the deny floor."""
        self.run_profile_of = run_profile_of
        if registry.registry not in org.approved_registries.get(registry.ecosystem, frozenset()):
            raise PolicyDenied(f"{registry.registry} is not an approved {registry.ecosystem} registry")
        approved = (org.registry_sources.get(registry.ecosystem) or {}).get(registry.registry)
        if approved is None or getattr(registry, "source", None) != approved:
            raise PolicyDenied(f"registry {registry.registry} is not reached at its approved endpoint configuration "
                               "(API, artefact and CDN hosts): refused")
        self.engine, self.project_id, self.pep, self.approvals = engine, project_id, pep, approvals
        self.registry, self.org, self.doc = registry, org, dict(admission_policy)
        self.wheelhouse, self.policy_input = Path(wheelhouse), policy_input
        self.env = dict(environment or default_environment())
        kw = {} if clock is None else {"clock": clock}
        self.admissions = EngineDependencyAdmissions(engine, project_id=project_id, human_roles=human_roles, **kw)

    # ---- facts and closure
    def _closure(self, lock: Sequence[Mapping[str, str]], root: str) -> tuple[list[dict], list[FetchedArtifact]]:
        names = [_norm(e["name"]) for e in lock]
        if len(set(names)) != len(names) or _norm(root) not in names:
            raise ValidationError("the lock names each distribution once and includes the root")
        for e in lock:
            if not _EXACT.match(str(e.get("version") or "")):
                raise PolicyDenied(f"{e.get('name')}: {e.get('version')!r} is not one exact version")
        approved = (self.org.registry_sources.get(self.registry.ecosystem) or {}).get(self.registry.registry)
        if approved is None or self.registry.source != approved:     # the organisation's config changed since
            raise PolicyDenied(f"registry {self.registry.registry}: its approved endpoint configuration changed")
        fetched = [self.registry.fetch(e["name"], str(e["version"]), self.wheelhouse, self.env,
                                       pinned_publisher=self.org.trusted_publishers.get(_norm(e["name"])))
                   for e in lock]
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

    def _needs(self, root: str, artifact: Callable[[str], FetchedArtifact | None]) -> Iterator[tuple[str, str, str, str]]:
        """Every requirement in force of `root` and of what it needs: (the package that asks, its words, the package asked, the
        specifier). `artifact(name)`: the locked artifact, or None for a package the lock does not have."""
        reached, todo = set(), [(root, ())]
        while todo:
            n, extras = todo.pop()
            if (n, extras) in reached:
                continue
            reached.add((n, extras))
            f = artifact(n)
            for text in f.requires if f is not None else ():
                dep, spec, marker = parse_requirement(text)
                if marker is None or any(eval_marker(marker, {**self.env, "extra": x}) for x in (extras or ("",))):
                    yield n, text, dep, spec
                    todo.append((dep, requirement_extras(text)))     # SEC-10: the extras asked of it need their packages too

    def lock_of(self, root: str, versions: Mapping[str, str]) -> list[str]:
        """The names among `versions` (name -> exact version) that `root` needs, itself included, by the wheels' own
        Requires-Dist. What `versions` does not have is left out: `request` then refuses the closure and names it."""
        got: dict[str, FetchedArtifact | None] = {}

        def artifact(n: str) -> FetchedArtifact | None:
            if n not in got:
                got[n] = self.registry.fetch(n, str(versions[n]), self.wheelhouse, self.env,
                                             pinned_publisher=self.org.trusted_publishers.get(n)) if n in versions else None
            return got[n]
        root = _norm(root)
        return sorted({root} | {dep for _, _, dep, _ in self._needs(root, artifact) if dep in versions})

    def _check_closure(self, root: str, by_name: Mapping[str, FetchedArtifact]) -> None:
        reached = {root}
        for n, text, dep, spec in self._needs(root, by_name.get):
            if dep not in by_name:
                raise InstallRefused(f"{n} requires {text!r}, which is not in the locked closure")
            if spec and not satisfies(by_name[dep].version, spec):
                raise InstallRefused(f"{n} requires {text!r}; the lock has {dep} {by_name[dep].version}")
            reached.add(dep)
        extra = sorted(set(by_name) - reached)
        if extra:
            raise InstallRefused(f"locked members {extra} are not required by the root (not part of its closure)")

    def _view(self, resolved, fetched, admissions, scope: str) -> dict[str, Any]:
        def stable(f):
            facts = {k: v for k, v in (f.facts if f else {}).items() if k != "first_publish_age_days"}
            return facts
        return {"scope": scope, "admission_policy_digest": record_digest(self.doc),
                "registry_source": self.registry.source.as_dict(),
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
    def _scratch(self, subject, scope: str) -> tuple[dict[str, str], dict[str, Any]]:
        """(the policy parameters, the floor's trusted facts) of a scratch admission: the scope of the admission itself and the
        committed profile of the requesting run. Nothing of it comes from the proposal. A product admission has neither."""
        if scope != "scratch_experiment":
            return {}, {}
        from asmh.policy.api import Confinement
        run = (subject or {}).get("run_id")
        profile = self.run_profile_of(run) if self.run_profile_of is not None and isinstance(run, str) else None
        return {"scope": "SCRATCH", **({"profile": profile} if profile else {})}, {"confinement": Confinement(run_profile=profile)}

    def _policy(self, subject, root_entry, scope: str) -> tuple[Mapping[str, Any] | None, str | None]:
        scratch, facts = self._scratch(subject, scope)
        params = {"name": root_entry["name"], "version": root_entry["version"], "hash": root_entry["sha256"],
                  "registry": self.registry.ecosystem, **scratch}
        inp = self.policy_input(subject, "dep.add", root_entry["name"], params)
        box: list[Mapping[str, Any]] = []
        from asmh.policy.api import ApprovalRequired
        try:
            self.pep.enforce(inp, lambda a: a, decided=box.append, **facts)
        except ApprovalRequired as e:
            return None, e.extensions.get("approval_id")
        # owner decision 10: the rule for research is in the signed bundle too. One that does not know it (every bundle before
        # that change) never states this obligation, and its ALLOW authorises nothing here
        if subject.get("task_kind") == "RESEARCH" and SCRATCH_ONLY not in (box[-1].get("obligations") or ()):
            raise PolicyDenied("dep.add of a research run: the active policy bundle has no rule for scratch experiment "
                               "dependencies (fail closed)", decision=dict(box[-1]))
        return box[-1], None

    def _admitted(self, subject: Mapping[str, Any], effect: Callable[[], Any], decision: Mapping[str, Any] | None):
        """Checkpoint 28 (CP27-02, FR-POL-08): the controller's real effect (the closure's admission record, an
        install) is admitted at the run's admission linearization point immediately before it runs (the PEP's
        `admitted_effect`: the final stop check and the in-flight registration as one step with the stop writer),
        not when the PEP returned: binding the closure, fetching and an admission review take time, and a stop of
        the requesting run committed meanwhile refuses the effect. A subject without a run admits as before."""
        return self.pep.admitted_effect({"subject": dict(subject or {})}, effect, decision)

    def _policy_current(self, subject, root_entry) -> str | None:
        """The merge-boundary form of `_policy`: `dep.add` decided again under the active bundle with the engine's
        `recheck` (the same pipeline, no decision-log write), because the merge boundary runs inside the I01 guard's
        committing transaction, where the store refuses a nested one; the MERGE transition records the outcome (its
        event, or `request.rejected` with these reasons). It authorises nothing and writes nothing: ALLOW passes; a
        MODIFY only if the modified action is this exact `dep.add`; an ASK only with an approval already GRANTED for
        this exact scope and binds (it never requests one); DENY and DEFER refuse. Returns the refusal, or None."""
        params = {"name": root_entry["name"], "version": root_entry["version"], "hash": root_entry["sha256"],
                  "registry": self.registry.ecosystem}
        inp = self.policy_input(subject, "dep.add", root_entry["name"], params)
        d = self.pep.engine.recheck(inp)
        a = inp["action"]
        if d["decision"] == "ALLOW":
            return None
        if d["decision"] == "MODIFY":
            m = d.get("modified_action") or {}
            if m.get("type") == a["type"] and m.get("target") == a["target"] and m.get("params") == a["params"]:
                return None
            return "dep.add is modified by the active policy: the admitted action is no longer the authorised one"
        if d["decision"] == "ASK":
            from asmh.policy.api import ask_binds, binds_digest
            gid = self.approvals.find_grant(inp["project"]["id"], a["type"], a["target"], a["params_digest"],
                                            binds_digest(ask_binds(d)))
            return None if gid else "dep.add needs an approval that is not granted"
        return f"dep.add is {d['decision']} under the active policy: {list(d.get('reasons') or [])[:5]}"

    def _admission_approval(self, view_digest: str, decision: Mapping[str, Any], subject,
                            view: Mapping[str, Any]) -> tuple[str | None, str]:
        """(granted id or None, pending/new request id). `view` is what `view_digest` names."""
        binds = {"policy_bundle_digest": decision["bundle"]["digest"]}
        from asmh.policy.api import asker, binds_digest
        gid = self.approvals.find_grant(self.project_id, ADMIT_SCOPE[0], ADMIT_SCOPE[1], view_digest,
                                        binds_digest(binds))
        if gid:
            return gid, gid
        # cp22 Fpolicy-02: a review asked under a superseded bundle is STALE, never "waiting" or a refusal now
        who, author = asker(subject), str(subject.get("principal") or "unknown")
        prior = self.approvals.scope_outcome(self.project_id, ADMIT_SCOPE[0], ADMIT_SCOPE[1], view_digest,
                                             binds_digest(binds), who)
        if prior and prior[1] == "EXPIRED" and self.approvals.may_ask_again(prior[0], who):   # CR-0081
            return None, self.approvals.ask_again(prior[0], asked_for=who, requested_by=dict(CONTROLLER_ACTOR), authors=[author])
        if prior and prior[1] in ("DENIED", "REVOKED", "EXPIRED"):
            raise InstallRefused(f"the review of this exact dependency view was {prior[1].lower()} "
                                 "(expiry counts as deny)")
        if prior:
            return None, self.approvals.wait_for(prior[0], who, author)          # V-TA-02: its expiry is this run's DENY too
        rid = self.approvals.request(
            project_id=self.project_id, kind="ASK", required_role=self.review_role,
            scope={"action": ADMIT_SCOPE[0], "target": ADMIT_SCOPE[1], "params_digest": view_digest},
            binds=binds, subject=("policy_scope", view_digest), requested_by=dict(CONTROLLER_ACTOR),
            authors=[author], expires_in_s=86400, asked_for=who)
        return None, rid

    # ---- the two entry points
    def request(self, lock: Sequence[Mapping[str, str]], *, root: str, subject: Mapping[str, Any],
                scope: str = "product", expected_sha256: Mapping[str, str] | None = None) -> DependencyOutcome:
        """Decide and, when every authority is in place, record the admission of the locked closure of `root`.
        `expected_sha256` (name -> "sha256:<hex>", e.g. an agent proposal's integrity hashes) is only checked: every
        member must be named and equal the sha256 of the artifact fetched from the approved registry, else refused
        before any decision is requested."""
        if scope not in ("product", "scratch_experiment"):
            raise ValidationError("scope is product or scratch_experiment (A-R3-4)")
        return self._request(lock, root=root, subject=subject, scope=scope, expected_sha256=expected_sha256)

    def _request(self, lock, *, root, subject, scope, expected_sha256) -> DependencyOutcome:
        resolved, admissions, worst, view = self._decide(lock, root, scope)
        if expected_sha256 is not None:
            want = {_norm(k): v for k, v in expected_sha256.items()}
            for r in resolved:
                if want.get(r["name"]) != r["sha256"]:
                    self._trail()
                    raise InstallRefused(f"{r['name']} {r['version']}: the proposed hash {want.get(r['name'])} is not "
                                         f"the registry's {r['sha256'] or 'unpublished artifact'}")
        vd = record_digest(view)
        rules = tuple(f"{a.name}:{r}" for a in admissions for r in a.rules)
        if worst == "DENY":
            raise InstallRefused(f"admission DENY: {list(rules)[:10]}", view_digest=vd)
        root_entry = next(r for r in resolved if r["name"] == _norm(root))
        decision, pending = self._policy(subject, root_entry, scope)
        if decision is None:
            return DependencyOutcome("APPROVAL_REQUIRED", None, pending, "ASK", vd, ("policy:dep.add",) + rules)
        approvals: list[tuple[str, str]] = []
        if decision["decision"] == "ASK":
            approvals.append(("policy", str(decision["approval_id"])))
        if worst == "ASK":
            gid, rid = self._admission_approval(vd, decision, subject, view)
            if gid is None:
                return DependencyOutcome("APPROVAL_REQUIRED", None, rid, "ASK", vd, rules)
            approvals.append(("admission", gid))
        ca = bind_closure(resolved, admissions, project_id=self.project_id, admission_policy=self.doc,
                          policy_decision_id=decision["decision_id"], view_digest=vd, approvals=approvals,
                          scope=scope)
        aid = self._admitted(subject, lambda: self.admissions.record(ca, view=view, evidence={"fetches": self._trail()},
                                                                     requester=subject), decision)
        return DependencyOutcome("ADMITTED", aid, dict(approvals).get("admission"), worst, vd, rules)

    def _trail(self) -> list[dict[str, Any]]:
        out = [dict(t) for t in self.registry.fetcher.trail]
        self.registry.fetcher.trail.clear()
        return out[-200:]

    def current(self, admission_id: str, *, subject: Mapping[str, Any], logged: bool = True) -> Any:
        """Re-establish the current authority of a committed admission, as at install and at the merge boundary:
        the record (written by the admission service, not rewritten, not revoked, approvals still granted and
        unexpired), the registry facts re-fetched now from the approved endpoints and re-decided (same artifacts, no
        new DENY, an ALLOW closure still ALLOW, an ASK closure still the reviewed view), and `dep.add` re-enforced under
        the active bundle for the requester recorded at admission (`subject` is the caller, used for nothing that
        grants authority). `logged=False` is the merge boundary's form (`_policy_current`: no write, so it can run
        inside the I01 guard's transaction); install always re-enforces through the PEP. Returns the
        ClosureAdmission; raises InstallRefused otherwise."""
        ca = self.admissions.load(admission_id)
        with self.engine.store.read() as u:
            view = thaw(u.projections.get("record:dependency_admission", admission_id).data.get("view") or {})
        lock = [{"name": a.name, "version": a.version, "sha256": a.sha256} for a in ca.artifacts]
        root = view.get("root") or self._root_of(ca)
        resolved, admissions, worst, now_view = self._decide(lock, root, ca.scope)
        self._trail()
        cur = {(r["name"], r["version"], r["sha256"]) for r in resolved}
        if cur != {(a.name, a.version, a.sha256) for a in ca.artifacts}:
            raise InstallRefused("the registry no longer publishes the admitted artifacts")
        if worst == "DENY" or (worst == "ASK" and ca.decision == "ALLOW"):
            raise InstallRefused(f"re-decided against current registry facts: {worst} "
                                 f"{[f'{a.name}:{r}' for a in admissions for r in a.rules][:10]}")
        if ca.decision == "ASK" and record_digest(now_view) != ca.view_digest:
            raise InstallRefused("the dependency view changed since it was reviewed: a new review is needed")
        root_entry = next(r for r in resolved if r["name"] == _norm(root))
        # dep.add is re-enforced for the subject recorded at admission (the requester), not for the caller: the
        # caller (D's verifier or integration controller) only asks whether that authority still holds
        requester = self.admissions.requester(admission_id)
        if not logged:
            refusal = self._policy_current(requester, root_entry)
            if refusal is not None:
                raise InstallRefused(f"dep.add is not currently authorised: {refusal}")
            return ca
        decision, pending = self._policy(requester, root_entry, ca.scope)
        if decision is None:
            raise InstallRefused(f"dep.add is not currently authorised (approval {pending} pending)")
        return ca

    def install(self, admission_id: str, target: Path, *, subject: Mapping[str, Any], purpose: str = "product",
                python: str | None = None, declared: Sequence[tuple[str, str, str]] | None = None, wheels: bool = False) -> InstallReport:
        """Install the admitted closure after re-establishing current authority (`current`). `purpose` is what the
        install is for: a product install (the product's build environment) needs a product-scope admission; a
        scratch admission (A-R3-4, research experiments) never installs into a product. `declared`: what a candidate
        lists under the admission, refused when it is anything else. `wheels`: the wheels themselves, not an installed tree (`hand_over_wheels`)."""
        if purpose not in ("product", "scratch_experiment"):
            raise ValidationError("purpose is product or scratch_experiment")
        ca = self.admissions.load(admission_id)
        if purpose == "product" and ca.scope != "product":
            raise InstallRefused(f"admission {admission_id} is a {ca.scope} admission: never a product install")
        if declared is not None and (why := listed_problem(ca, declared)):
            raise InstallRefused(f"admission {admission_id}: {why}")
        self.current(admission_id, subject=subject)

        def place() -> InstallReport:
            if wheels:
                return hand_over_wheels(admission_id, admissions=self.admissions, wheelhouse=self.wheelhouse, target=target)
            return install_admitted(admission_id, admissions=self.admissions, wheelhouse=self.wheelhouse, target=target, python=python)
        # checkpoint 28 (CP27-02): the install is admitted for the requester's run immediately before it runs
        return self._admitted(self.admissions.requester(admission_id), place, None)

    def revoke(self, admission_id: str, *, reason: str, by: Mapping[str, Any]) -> None:
        """Revoke a committed admission (a security approver's or the owner's decision, or the controller's on a
        policy or fact change). It never installs or passes a merge check again."""
        self.admissions.revoke(admission_id, reason=reason, by=by)

    def merge_check(self, tree: Path, *, subject: Mapping[str, Any],
                    accepted: Mapping[str, str] | None = None) -> list[str]:
        """The merge-boundary re-check (re-review CP16-04; D's integration controller calls it on the exact merge
        tree). The tree declares its third-party dependencies only in `asmh.deps.json`. Every entry must be covered,
        with the same name, version and sha256, by a product-scope admission of this project that is current now
        (`current`). A tree that declares dependencies any other way (a manifest of another tool or ecosystem) is
        refused: unsupported ecosystems fail closed. Returns the problems; empty means the dependencies may merge.

        ``accepted`` {path: git blob id}: the regular files of the existing repository the owner accepted at intake (phase 2). FR-RL-01
        admits every NEW OR CHANGED dependency; the npm declarations of a tree are neither when all of them are the accepted ones
        (:func:`_npm_as_accepted`). Any other manifest is refused as before, and `asmh.deps.json` is always checked."""
        return merge_dependency_problems(Path(tree), self, subject=subject, accepted=accepted)

    def _root_of(self, ca) -> str:
        with self.engine.store.read() as u:
            ev = u.events.find(ca.policy_decision_id, ca.policy_decision_id)
        params = (((ev.payload.get("input_redacted") or {}).get("action") or {}).get("params") or {}) if ev else {}
        if not params.get("name"):
            raise InstallRefused("the admission's policy decision names no root dependency")
        return str(params["name"])


# ------------------------------------------------------------------------------------------------ merge boundary
DEPS_FILE = "asmh.deps.json"
DEPS_FORMAT = "asmh-deps/1"
# Dependency declarations of other tools and ecosystems. None is mediated by the controller in phase 1, so a tree that
# carries one is refused (fail closed) instead of merging dependencies nobody admitted.
FOREIGN_MANIFESTS = frozenset({
    "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock", "setup.py", "setup.cfg", "environment.yml",
    "environment.yaml", "conda-lock.yml", "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
    "pnpm-lock.yaml", "bun.lockb", "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "Gemfile", "Gemfile.lock",
    "composer.json", "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts", "packages.config", "mix.exs",
    "pubspec.yaml", "Podfile", "vcpkg.json", "conanfile.txt", "conanfile.py", "deno.json", "deno.lock"})
# pip's own names, alone or as a part (requirements-dev.txt, dev-requirements.txt, requirements/dev.txt), and .NET projects
FOREIGN_RE = re.compile(r"(^|/)([^/]*[-_.])?(requirements|constraints)[^/]*\.(txt|in)$|(^|/)requirements(/[^/]+\.(txt|in))?$"
                        r"|\.(csproj|fsproj|vbproj)$")
_PIP_NAMES = frozenset({"requirements.txt", "requirements.in", "constraints.txt", "constraints.in"})
_FOREIGN_FOLDED = frozenset(n.casefold() for n in FOREIGN_MANIFESTS)


def _pip_reads(data: bytes) -> bool:
    """Whether pip could read this as a requirements file: pip stops at the first line that is neither a requirement, an
    option nor a path, so prose is no dependency declaration whatever its name (V-SB-10). pip reads other encodings too: what is
    not UTF-8 counts as one (V-RB-05)."""
    try:
        text = re.sub(r"\\\r?\n", " ", data.decode("utf-8-sig"))
    except UnicodeDecodeError:
        return True
    lines = [x for x in (re.sub(r"(^|\s)#.*$", "", raw).strip() for raw in text.splitlines()) if x]
    return bool(lines) and all(_pip_line(x) for x in lines)


def _pip_line(line: str) -> bool:
    # an option, a path that may hold spaces, one word (a name, path or address), a URL
    if line.startswith(("-", ".", "/")) or not re.search(r"\s", line) or "@" in line:
        return True
    try:
        _name, spec, _marker = parse_requirement(re.split(r"\s--", line)[0])
    except ValidationError:
        return False
    return not spec or re.fullmatch(r"\s*(~=|===?|!=|<=?|>=?)[^,]+(,\s*(~=|===?|!=|<=?|>=?)[^,]+)*,?\s*", spec) is not None


def foreign_manifest(path: str, read: Callable[[str], bytes | None] | None = None) -> bool:
    """Whether `path` declares dependencies of a tool the controller does not mediate. Read without regard to case: a
    package manager on a file system that ignores case takes `Package.json` for package.json (SEC-12). A pyproject.toml
    or asmh.deps.json in another case is one too: the checks read only the exact name. `read` gives the content of the
    text files whose name only resembles pip's (docs/non-functional-requirements.txt); without it, or when it cannot be read,
    such a file counts as a manifest."""
    folded = path.casefold()
    name, own = folded.rsplit("/", 1)[-1], path.rsplit("/", 1)[-1]
    if name in _FOREIGN_FOLDED or name in _PIP_NAMES or (name in ("pyproject.toml", DEPS_FILE) and own != name):
        return True
    if not FOREIGN_RE.search(folded):
        return False
    data = read(path) if read is not None and name.endswith((".txt", ".in")) else None
    return data is None or _pip_reads(data)


def _pyproject_problems(path: Path) -> list[str]:
    import tomllib
    try:
        d = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return [f"{path.name}: unreadable ({e})"]
    proj, tool = d.get("project") or {}, d.get("tool") or {}
    out = []
    if proj.get("dependencies") or proj.get("optional-dependencies") or d.get("dependency-groups"):
        out.append(f"{path.name} declares dependencies: declare them in {DEPS_FILE} (admitted by the controller)")
    if (d.get("build-system") or {}).get("requires"):
        out.append(f"{path.name} [build-system].requires fetches build dependencies outside the controller")
    if any(k in tool for k in ("poetry", "pdm", "uv", "hatch", "pixi")) and \
            any((tool.get(k) or {}).get(f) for k in tool for f in ("dependencies", "dev-dependencies", "sources",
                                                                    "index", "extra-index-url")):
        out.append(f"{path.name} configures another installer's dependencies or indexes")
    return out


# What decides which packages an npm, yarn, pnpm or bun install of the tree would take. Only this family can be judged as accepted: its
# manifests are data. A requirements file or a pyproject.toml can include any file, and a setup.py, a Gemfile or a Gradle build is a program.
_NPM_MANIFESTS = frozenset({"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"})
_NPM_FILES = _NPM_MANIFESTS | {"bun.lock", "bunfig.toml", ".npmrc", "npmrc", ".yarnrc", ".yarnrc.yml", ".yarnrc.yaml", "pnpm-workspace.yaml",
                               "pnpm-workspace.yml", ".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js", ".pnp.cjs", ".pnp.js", ".pnp.loader.mjs", "lerna.json",
                               "rush.json", "deno.json", "deno.jsonc", "deno.lock"}


def npm_file(path: str) -> bool:
    parts = path.lower().split("/")
    return parts[-1] in _NPM_FILES or parts[-1].endswith(".npmrc") or any(d in (".yarn", "node_modules") for d in parts[:-1])


def _npm_as_accepted(tree: Path, accepted: Mapping[str, str] | None) -> bool:
    """Every file that decides what an npm install of ``tree`` takes is there with the accepted content, and none was added or left out."""
    if not accepted:
        return False
    now = {r: p for p in tree.rglob("*") for r in [p.relative_to(tree).as_posix()]
           if (p.is_symlink() or p.is_file()) and not r.startswith(".git/") and npm_file(r)}
    return set(now) == {r for r in accepted if npm_file(r)} and all(_is_accepted(p, accepted[r]) for r, p in now.items())


def _is_accepted(p: Path, blob: str | None) -> bool:
    """p is a regular file with exactly the content of the git blob (sha1 or sha256 object ids)."""
    if not blob or p.is_symlink():
        return False
    data = p.read_bytes()
    return hashlib.new("sha256" if len(blob) == 64 else "sha1", b"blob %d\0" % len(data) + data).hexdigest() == blob


def merge_dependency_problems(tree: Path, ctl: "DependencyController", *, subject: Mapping[str, Any],
                              accepted: Mapping[str, str] | None = None) -> list[str]:
    problems: list[str] = []
    npm_unchanged = _npm_as_accepted(tree, accepted)
    for p in sorted(tree.rglob("*")):
        rel = Path(shown_path(str(p.relative_to(tree))))      # V-RD-04
        if ".git" in rel.parts or not p.is_file():
            continue
        if npm_unchanged and p.name in _NPM_MANIFESTS:
            continue                                             # not new and not changed since the owner accepted the repository
        if foreign_manifest(rel.as_posix(), lambda _p, p=p: p.read_bytes()):
            problems.append(f"{rel}: a dependency manifest the controller does not mediate (unsupported ecosystem "
                            f"or installer): refused")
        elif p.name == "pyproject.toml":
            problems += [f"{rel.parent / q}" if str(rel.parent) != "." else q for q in _pyproject_problems(p)]
    deps = tree / DEPS_FILE
    if not deps.is_file():
        return problems
    try:
        doc = json.loads(deps.read_text(encoding="utf-8"))
        entries = doc["dependencies"]
        if doc.get("format") != DEPS_FORMAT or not isinstance(entries, list):
            raise ValueError("format")
        want = {(_norm(e["name"]), str(e["version"]), str(e["sha256"])) for e in entries}
        ids = sorted({str(e["admission_id"]) for e in entries})
        if len(want) != len(entries):
            raise ValueError("duplicate entries")
    except (OSError, ValueError, KeyError, TypeError) as e:
        return problems + [f"{DEPS_FILE}: not a {DEPS_FORMAT} document ({e!r})"]
    covered: set[tuple[str, str, str]] = set()
    for aid in ids:
        try:
            ca = ctl.current(aid, subject=subject, logged=False)
        except (PolicyDenied, ValidationError) as e:
            problems.append(f"admission {aid} is not current: {e}"[:400])
            continue
        if ca.scope != "product":
            problems.append(f"admission {aid} is a {ca.scope} admission: never merged into a product")
            continue
        arts = {(a.name, a.version, a.sha256) for a in ca.artifacts}
        named = {(_norm(e["name"]), str(e["version"]), str(e["sha256"])) for e in entries if e["admission_id"] == aid}
        if named != arts:
            problems.append(f"admission {aid}: {DEPS_FILE} must list exactly its closure "
                            f"(missing {sorted(arts - named)[:5]}, not admitted {sorted(named - arts)[:5]})")
        covered |= arts & named
    extra = sorted(want - covered)
    if extra:
        problems.append(f"dependencies without a current product admission: {extra[:10]}")
    return problems
