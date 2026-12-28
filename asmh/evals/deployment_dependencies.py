"""The dependency path of a deployment (FR-RL-01, LLD C19.5; owner decision 6 of 2026-12-24, S2.7.4): what the production composition root
(asmh.evals.deployment.production_verification_plane_of) composes for a trial project from phase 2, so that a run can use an admitted
package and an admitted source archive.

The deployment's file ``$ASMH_DEPENDENCY_CONFIG`` (:data:`FORMAT`, outside the checkout, as the data-protection file; an example is
``tools/dependency_deployment.example.json``) names the organisation's registries with their endpoints, the repositories source archives may
come from, the exact archives a project's test command reads (commit, tree, sha256), the admission policy document and the wheelhouse. For
each project :func:`compose_dependencies` composes

* the dependency controller: agents' ``dependency.add`` proposals, the verifier's install port and the merge check of ``asmh.deps.json``;
* the source archive controller, when archives are named, and one admission request for each named archive. The owner decides that request
  on its packet; the plane's next round admits it (:meth:`DependencyStatus.work`) and :meth:`DependencyStatus.product_of` gives the test
  command the admission.

Nothing is refused silently. Each piece that is missing is a named problem in the status, and a project whose product needs it does not
get it: no file or a file in the checkout; a policy document that is not the ACTIVE, owner-approved entry of the register; a policy without
the source archive clause (CR-0057: version 5); no signed policy bundle in force; a bundle that denies the registry; an archive that
does not match its pin; a decision the owner has not taken or has denied. A product that names no archive runs as before.

Trust: the runner service's file (who can write it configures the deployment), the approved-policy register of this package, the signed
bundle and the approval records. The file grants nothing by itself: the policy document must hash to the register's digest, and an archive needs
the owner's decision on its exact facts. The two GitHub hosts and the package index are untrusted data."""
from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Collection, Iterator, Mapping

from asmh.core.api import AsmhError, Outage, ValidationError, documents
from asmh.security.api import GithubArchives, GuardedFetcher, OrgContext, PypiRegistry, RegistrySource, verified_policy

DEPENDENCY_ENV = "ASMH_DEPENDENCY_CONFIG"
FORMAT = "asmh-dependency-deployment/1"
SUBJECT = {"principal": "asmh-deployment", "kind": "service", "role": "deployment"}            # a K6 service, not an agent
_ARCHIVE = {"repository", "commit", "tree", "sha256"}
_KEYS = {"format", "admission_policy", "wheelhouse", "registries", "licence_profile", "source_archives"}

OUTAGE_RETRY_S = 30
RETRY_S = 300            # a request that failed (GitHub not reachable, a pin that does not match) is made again after this
log = logging.getLogger("asmh.deployment")


def _inside(path: Path, checkout: Path | str | None) -> bool:
    return checkout is not None and path.resolve().is_relative_to(Path(checkout).resolve())


def dependency_config(path: str | os.PathLike | None, *, checkout: Path | str | None) -> tuple[dict[str, Any] | None, list[str]]:
    """(the deployment's dependency file or None, its problems)."""
    if not path or not str(path).strip():
        return None, [f"OWNER: no dependency deployment file (${DEPENDENCY_ENV}, format {FORMAT})"]
    p = Path(path).expanduser()
    if _inside(p, checkout):
        return None, [f"${DEPENDENCY_ENV} names a file inside the dispatched checkout ({p}): the deployment's file lives outside it"]
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return None, [f"the dependency deployment file {p} is not readable JSON ({type(e).__name__})"]
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not set(doc) <= _KEYS:
        return None, [f"the dependency deployment file {p} is not {FORMAT} with only the keys {sorted(_KEYS)}"]
    out = []
    for k in ("admission_policy", "wheelhouse"):
        if not isinstance(doc.get(k), str) or not os.path.isabs(doc[k]):
            out.append(f"{k}: an absolute path")
    if not out and _inside(Path(doc["wheelhouse"]), checkout):
        out.append(f"wheelhouse ({doc['wheelhouse']}) lies inside the dispatched checkout")
    regs = doc.get("registries")
    if not isinstance(regs, dict) or set(regs) - {"pypi", "other"} or not all(isinstance(r, dict) and len(r) == 1 and all(
            isinstance(c, dict) for c in r.values()) for r in regs.values()) or "pypi" not in regs:
        out.append("registries: one approved registry with its endpoints for pypi, and one for other when archives are named")
    arch = doc.get("source_archives", [])
    if not isinstance(arch, list) or not all(isinstance(a, dict) and set(a) == _ARCHIVE and all(isinstance(v, str) for v in a.values())
                                             for a in arch) or len({json.dumps(a, sort_keys=True) for a in arch}) != len(arch):
        out.append(f"source_archives: distinct entries of exactly {sorted(_ARCHIVE)}")
    elif arch and "other" not in (regs if isinstance(regs, dict) else {}):
        out.append("source_archives need the registry other")
    return doc, out


@dataclass
class DependencyStatus:
    """What was composed for one project. ``problems``: the missing pieces of the package path; ``archive_problems``: of the archives
    (also those the owner still decides); ``approvals``: {repository: approval id the owner decides}."""
    project_id: str
    controller: Any = None
    archives: Any = None
    problems: list[str] = field(default_factory=list)
    archive_problems: list[str] = field(default_factory=list)
    approvals: dict[str, str] = field(default_factory=dict)
    _wanted: list[dict] = field(default_factory=list, repr=False)
    _admitted: dict[str, str] = field(default_factory=dict, repr=False)
    _last: dict[str, str] = field(default_factory=dict, repr=False)            # why the last request failed, and when it is made again
    _later: dict[str, float] = field(default_factory=dict, repr=False)
    _waits: dict[str, str] = field(default_factory=dict, repr=False)           # what a decision or an outage still holds, by repository
    _down: set[str] = field(default_factory=set, repr=False)
    _state_of: Callable[[str], str] | None = field(default=None, repr=False)

    def as_report(self) -> dict[str, Any]:
        return {"packages": self.controller is not None, "archives": self.archives is not None, "problems": list(self.problems),
                "archive_problems": list(self.archive_problems), "approvals": dict(self.approvals), "admitted": dict(self._admitted)}

    def work(self, project_id: str) -> list[dict[str, Any]]:
        """The plane's step of every round, before anything is verified: pick up what the owner decided on the archives."""
        if project_id != self.project_id or self.archives is None or len(self._admitted) == len(self._wanted):
            return []
        before = set(self._admitted)
        self.request_archives()
        return [{"action": "SOURCE_ARCHIVE_ADMITTED", "repository": r, "admission": self._admitted[r]} for r in sorted(set(self._admitted) - before)]

    def request_archives(self) -> None:
        """Ask for each named archive once; again only after the owner decided. Every answer that is no admission is a named problem."""
        if self.archives is None:
            return
        self.archive_problems, self._waits = [], {}
        for a in self._wanted:
            repo = a["repository"]
            if repo in self._admitted:
                continue
            waits = f"{repo}: the owner has not decided its admission yet (approval {self.approvals.get(repo)})"
            state = self._state_of(self.approvals[repo]) if repo in self.approvals else None
            if state == "REQUESTED":
                self.archive_problems.append(waits)
                self._waits[repo] = waits
                continue
            if state == "DENIED":
                self.archive_problems.append(f"{repo}: the owner denied its admission (approval {self.approvals[repo]})")
                continue
            if time.monotonic() < self._later.get(repo, 0):
                self.archive_problems.append(self._last[repo])
                self._waits.update({repo: self._last[repo]} if repo in self._down else {})
                continue
            self._down.discard(repo)
            try:
                out = self.archives.request([{"name": repo, "version": f"{a['commit']}.{a['tree']}"}], root=repo, subject=dict(SUBJECT),
                                            expected_sha256={repo: a["sha256"]})
            except (AsmhError, OSError) as e:
                down = isinstance(e, (Outage, OSError))                # its source or this machine: nothing was found out about the archive
                self._last[repo] = f"{repo}: not admitted: {e}"[:500]
                self._later[repo] = time.monotonic() + (OUTAGE_RETRY_S if down else RETRY_S)
                self.archive_problems.append(self._last[repo])
                if down:
                    self._down.add(repo)
                    self._waits[repo] = self._last[repo]
                continue
            if out.status == "ADMITTED":
                self._admitted[repo] = out.admission_id
            else:
                self.approvals[repo] = out.approval_id
                self._waits[repo] = f"{repo}: the owner has not decided its admission yet (approval {out.approval_id})"
                self.archive_problems.append(self._waits[repo])

    def waiting(self, product: Mapping | None) -> str | None:
        """Why a build of ``product`` is not verified now: an archive its test command reads waits for the owner or for its source. The build
        waits, counted; it is never judged without its data. An archive that is refused or denied is no wait: the suite says so."""
        native = (product or {}).get("native")
        if not self._waits or not isinstance(native, Mapping) or not native.get("test_command"):
            return None
        return "the test command's source archives: " + "; ".join(self._waits.values())

    def product_of(self, product_of: Callable[[str], Mapping]) -> Callable[[str], Mapping]:
        """The deployment's product configuration with the admissions its test command reads. An archive that is not admitted keeps its
        reason in the place of its admission, so the test command does not run and says why (never: runs without its data). It only
        reads: the plane asks inside open transactions, so the owner's decision is picked up by :meth:`work`."""
        def of(project_id: str) -> Mapping:
            product = product_of(project_id)
            native = product.get("native") if isinstance(product, Mapping) else None
            if project_id != self.project_id or not self._wanted or not isinstance(native, Mapping) or not native.get("test_command"):
                return product
            why = "; ".join(self.archive_problems) or "not composed"
            return {**product, "native": {**native, "test_archives": [
                self._admitted.get(a["repository"]) or f"for {a['repository']}: {why}" for a in self._wanted]}}
        return of


class ApprovedStack(Collection[str]):
    """S3.2.2 (FR-KN-02): the names of the approved stack, read from the owner's decision in force each time an admission asks; none before phase 3."""

    def __init__(self, cp: Any, project_id: str):
        self.cp, self.project_id = cp, project_id

    def _names(self) -> tuple[str, ...]:
        late = getattr(self.cp, "late", None)
        return () if late is None else late.stack_names(self.project_id)

    def __iter__(self) -> Iterator[str]:
        return iter(self._names())

    def __len__(self) -> int:
        return len(self._names())

    def __contains__(self, name: object) -> bool:
        return name in self._names()


def compose_dependencies(cp: Any, project_id: str, config_path: str | os.PathLike | None, *, checkout: Path | str | None,
                         fetchers: Mapping[str, GuardedFetcher] | None = None) -> DependencyStatus:
    """Compose the project's dependency and source archive controllers onto ``cp`` (module doc). ``fetchers``: per ecosystem, the guarded
    fetcher of a deployment with its own resolver or trust store (default: the system's); its endpoints are still the file's."""
    st = DependencyStatus(project_id)
    doc, st.problems = dependency_config(config_path, checkout=checkout)
    if getattr(cp, "policy_bundle_in_force", lambda: None)() is None:
        st.problems.append("OWNER: no signed policy bundle is in force (dependency requests fail closed)")
    if doc is not None and not st.problems:
        try:
            _compose(cp, st, doc, dict(fetchers or {}))
        except (AsmhError, OSError, ValueError, KeyError, TypeError) as e:
            (st.problems if st.controller is None else st.archive_problems).append(f"{e}"[:500] or type(e).__name__)
    st.request_archives() if not st.archive_problems else None
    for why in [*st.problems, *st.archive_problems]:
        log.warning("project %s: dependency path: %s", project_id, why)
    return st


def _compose(cp: Any, st: DependencyStatus, doc: Mapping[str, Any], fetchers: Mapping[str, GuardedFetcher]) -> None:
    policy = verified_policy(documents.read(doc["admission_policy"], "the admission policy"))
    sources = {eco: {name: RegistrySource.from_config(eco, name, cfg)} for eco, reg in doc["registries"].items() for name, cfg in reg.items()}
    wanted = list(doc.get("source_archives", []))
    org = OrgContext(approved_registries={eco: frozenset(s) for eco, s in sources.items()}, registry_sources=sources,
                     source_repositories=frozenset(a["repository"] for a in wanted), approved_stack=ApprovedStack(cp, st.project_id),
                     **({"profile": doc["licence_profile"]} if doc.get("licence_profile") else {}))
    (pypi,) = sources["pypi"].values()
    st.controller = cp.dependency_controller(st.project_id, registry=PypiRegistry(pypi, fetcher=fetchers.get("pypi")), org=org,
                                             admission_policy=policy, wheelhouse=Path(doc["wheelhouse"]) / st.project_id)
    if not wanted:
        return
    if len({a["repository"].lower() for a in wanted}) != len(wanted):
        raise ValidationError("source_archives: one archive for each repository")
    st._wanted, st._state_of = wanted, lambda rid: cp.approvals.record(rid)["state"]
    (other,) = sources["other"].values()
    st.archives = cp.source_archives(st.project_id, registry=GithubArchives([a["repository"] for a in wanted], source=other,
                                                                            fetcher=fetchers.get("other")), org=org,
                                     wheelhouse=Path(doc["wheelhouse"]) / st.project_id / "archives")


__all__ = ["DEPENDENCY_ENV", "DependencyStatus", "FORMAT", "compose_dependencies", "dependency_config"]
