"""What the control plane holds of the verification controller's service (asmh/verify/controller_service.py): stand-ins at the seams that
the verification plane has (asmh/sched/integration/plane.py). They ask; the service decides, runs and signs. None of them holds a protected
test's body, a sandbox or a signing certificate of the controller."""
from __future__ import annotations

import subprocess
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, NotFound, PolicyDenied, TreeRefused, Unavailable, ValidationError, agent_repository, record_digest
from asmh.security.api import call_raised
from asmh.verify import wire
from asmh.verify.controller_bodies import BODY_CALLS
from asmh.verify.controller_service import STORE
from asmh.verify.cxx_profile import no_result
from asmh.verify.product_runtime import BROWSER_IMAGE
from asmh.verify.service import RUNNER_IMAGE, ExecutorUnavailable, VerificationRun, VerificationStopped
from asmh.verify.signed_evidence import EvidencePublisher

FILES = frozenset({"install", "source_archive"})
ENDS = {"ExecutorUnavailable": ExecutorUnavailable, "VerificationStopped": VerificationStopped}


class VerificationService:
    """One open session: `call(name, body) -> body` is its connection (asmh.security.api.CallClient)."""

    def __init__(self, call: Callable[[str, bytes], bytes], project: str):
        self._call, self.project = call, project
        self.before: Callable[[str], None] = lambda _name: None              # shows what is approved (asmh.verify.approved_records.Presenter)
        self.executor = RemoteExecutor(self)

    def ask(self, name: str, **what: Any) -> Any:
        return wire.decode(self._call(name, wire.encode(what)))

    def candidate(self, pack: bytes) -> str:
        return wire.decode(self._call("candidate", pack))

    def job(self, kind: str, args: Mapping[str, Any], *, stop: Callable[[], bool] = lambda: False,
            answer: Callable[[Mapping[str, Any]], Any] | None = None) -> Any:
        """The result of one job. A service that is gone or was started again meanwhile lost it: an outage, never a result."""
        def ask(name: str, **what: Any) -> Any:
            try:
                return self.ask(name, **what)
            except (Unavailable, NotFound) as e:
                raise ExecutorUnavailable(f"the verification service lost this job: {e.detail}") from None
        number, said = ask("start", kind=kind, args=dict(args)), None
        while True:
            got = ask("poll", job=number, stop=bool(stop()), answer=said)
            said = None
            if got["state"] == "done":
                return got["value"]
            if got["state"] == "error":
                end = ENDS[got["error"]](got["detail"]) if got["error"] in ENDS else call_raised(got)
                raise ExecutorUnavailable(f"the verification service lost this job: {end.detail}") if isinstance(end, (Unavailable, NotFound)) else end
            if got["state"] == "ask":
                if answer is None:
                    raise PolicyDenied(f"the verification service asks a question that this job has no answer to ({got.get('kind')})")
                try:
                    said = {"number": got["number"], "value": answer(got)}
                except BaseException:
                    with suppress(AsmhError, ExecutorUnavailable):           # nobody will answer it: the job ends now
                        ask("poll", job=number, stop=True, answer=None)
                    raise

    def staging_way(self) -> bool:
        """Whether the owner configured this service a way to the staging environment of the project (CR-0137, proposed)."""
        return self.ask("staging_way") is True

    def release_standing(self, **what: Any) -> dict[str, Any]:
        """Its signed answer to one question of the deployer: which of its records about a release file are the newest that stand (controller_standing)."""
        return self.ask("release_standing", **what)

    def holdings(self) -> dict[str, Any]:
        """What the service keeps of the project: the items, the scopes whose key is there, which of them are undated, and the days that
        the deployment file names for them (controller_retention.holdings); no content."""
        return self.ask("holdings", project=self.project)

    def end_scope(self, scope: str, days: int, *, ask: bool = False) -> dict[str, Any]:
        """The service's receipt for the end of a retention scope whose period, by its own clock too, is over."""
        return self.ask("end_scope", project=self.project, scope=scope, days=days, ask=ask)

    def deletion_records(self) -> dict[str, Any]:
        """What the service knows of deletions, orders, legal holds and backups away (controller_records.fold)."""
        return self.ask("deletion_records")

    def record_end(self, record: str) -> None:
        """The key `record` is destroyed next; returns when the service has that on its disk."""
        self.ask("record_end", record=record)

    def legal_hold(self, operation: str, envelope: Mapping[str, Any], *, project: str, **order: Any) -> None:
        self.ask("legal_hold", operation=operation, envelope=dict(envelope), project=project, **order)

    def backups_gone(self, project: str, envelope: Mapping[str, Any], demonstration: Mapping[str, Any]) -> list[str]:
        return self.ask("backups_gone", project=project, envelope=dict(envelope), demonstration=dict(demonstration))

    def project_key(self, operation: str, envelope: Mapping[str, Any], *, project: str, **order: Any) -> dict[str, Any]:
        """The service's receipt for the owner's signed order to revoke, reinstate or shred the project's keys there (controller_orders)."""
        return self.ask("project_key", project=project, operation=operation, envelope=dict(envelope), **order)

    def revoke_evidence(self, envelope: Mapping[str, Any], target: Mapping[str, Any]) -> dict[str, Any]:
        """The revocation record that the owner's signed operation orders."""
        return self.ask("revoke_evidence", envelope=dict(envelope), evidence_id=target["evidence_id"], reason=target["reason"])

    def approvals(self) -> None:
        """Show the service what is approved now, whatever is asked of it next; refused with its reason when it does not take it."""
        self.before("approvals")

    def store(self, *, operator: Callable[[str], bool] | None = None) -> "RemoteStore":
        return RemoteStore(self, operator)


class RemoteExecutor:
    """Where the service runs candidates: its identity only. Nothing is run through it from here."""

    def __init__(self, service: VerificationService):
        self._service = service

    def identity(self) -> dict[str, Any]:
        try:
            return self._service.ask("identity")
        except AsmhError as e:
            raise ExecutorUnavailable(e.detail) from None


class _VacuityJob:
    """asmh.sched.turns.vacuity_run's job: run in the service, in the service's own sandboxes, whatever executor is named here."""

    def __init__(self, service: VerificationService, principal: Mapping, handle: str):
        self._service, self._principal, self.handle, self.number = service, dict(principal), handle, None

    def run(self, _executor: Any, *, port: int = 8080, timeout_s: int = 60, launch_env: Mapping[str, str] | None = None,
            pythonpath: Iterable[str] = (".",)) -> dict[str, Any]:
        got = self._service.job("vacuity", {"principal": self._principal, "handle": self.handle, "port": port, "timeout_s": timeout_s,
                                            "launch_env": launch_env, "pythonpath": list(pythonpath)})
        self.number = got["number"]
        return got["result"]


class RemoteStore:
    """The project's protected test store by its calls without a body (controller_service.STORE). Everything else is not there."""

    def __init__(self, service: VerificationService, operator: Callable[[str], bool] | None):
        self._service, self.project_id = service, service.project
        self.operator_allowed = operator or (lambda _project: False)

    def _ask(self, method: str, *args: Any, **kwargs: Any) -> Any:
        return self._service.ask("store", method=method, args=list(args), kwargs=kwargs)

    # the service holds a test against the requirement and the design that it knows to be approved, not against the caller's
    def admit(self, principal: Mapping, test: Mapping, body: bytes, *, purpose: str = "protected_test.submit", authored_by: Mapping | None = None,
              **_mine: Any) -> str:
        return self._ask("admit", principal, test, body, purpose=purpose, authored_by=authored_by)

    def analyse_test(self, principal: Mapping, handle: str, *, timing: Any = None, **_mine: Any) -> dict[str, Any]:
        """``timing``: the routers' port (asmh.verify.performance_calibration.TimingPort); its signed records cross, never the port."""
        return self._ask("analyse_test", principal, handle, timing=None if timing is None else timing.calibrations.handed())

    # what a signed requirement review or a design changes for the tests, the service does itself when it is shown
    def requirement_superseded(self, principal: Mapping, requirement_id: str) -> list[str]:
        return []

    def design_replaced(self, principal: Mapping, obligations: Iterable[Mapping], configuration: Iterable[Mapping] | None) -> list[str]:
        return []

    def tests_set_aside(self) -> list[dict[str, Any]]:
        """The tests that only the owner's signature takes out of the suite."""
        return self._service.ask("tests_set_aside")

    def vacuity_job(self, principal: Mapping, handle: str, purpose: str = "") -> _VacuityJob:
        return _VacuityJob(self._service, principal, handle)

    def record_vacuity(self, principal: Mapping, run: _VacuityJob, purpose: str = "") -> dict[str, Any]:
        if run.number is None:
            raise PolicyDenied("record_vacuity takes a vacuity job that has run")
        return self._service.ask("record_vacuity", number=run.number)

    def record_qualification_evidence(self, principal: Mapping, handle: str, evidence_ids: Iterable[str], *, candidate: str,
                                      evidence_problems: Callable[[list[str], str], list[str]], **kw: Any) -> list[str]:
        ids = list(evidence_ids)
        bad = list(evidence_problems(ids, candidate) or [])                  # against the evidence store, which is here
        if bad:
            raise PolicyDenied("the packet's evidence is not current evidence of this test for this candidate: " + "; ".join(map(str, bad))[:600])
        return self._ask("record_qualification_evidence", principal, handle, ids, candidate=candidate, **kw)


def _asked(name: str) -> Callable[..., Any]:
    def call(self: RemoteStore, *a: Any, **kw: Any) -> Any:
        return self._ask(name, *a, **kw)
    call.__name__ = name
    return call


for _name in sorted(STORE - {"record_qualification_evidence", "admit", "analyse_test"}):
    setattr(RemoteStore, _name, _asked(_name))


def _called(name: str) -> Callable[..., Any]:
    def call(self: RemoteStore, **arguments: Any) -> Any:
        return self._service.ask(name, **arguments)
    call.__name__ = name
    return call


for _name in sorted(BODY_CALLS):                                     # what a store with bodies here has no need of: its readers look for these
    setattr(RemoteStore, _name, _called(_name))


@dataclass
class RemoteVerifier:
    """VerifierService's `verify`, done by the service. `identity_of`: the environment pinned for the project; a run of any other is refused."""
    service: VerificationService
    store: Any
    identity_of: Callable[[], Mapping[str, Any]]
    semantic_review: Any = None
    tasks_of: Callable[[str], Mapping[str, Mapping]] | None = None           # the project's build tasks in force (build_jobs.live_tasks)
    deployed: Any = None                                                     # asmh.verify.controller_phase2_client.Deployed; None: phase 1

    @property
    def executor(self) -> RemoteExecutor:
        return self.service.executor

    def verify(self, *, repo: Path, commit: str, plan: Any, builder: Mapping, candidate_run: str | None, verifying_run: str,
               impact_report: Mapping | None = None, test_components: Mapping[str, str] | None = None,
               stop: Callable[[], bool] | None = None, release_scope: bool = False) -> VerificationRun:
        self.service.before("verify")
        pinned = record_digest(dict(self.identity_of()))
        repository, refused = None, None
        try:
            repository = self.service.candidate(commit_pack(repo, commit, plan.start_commit))
        except TreeRefused as e:
            refused = e.detail
        except Unavailable as e:
            raise ExecutorUnavailable(e.detail) from None

        def answer(question: Mapping[str, Any]) -> Any:
            if question["kind"] in FILES:
                return None if self.deployed is None else self.deployed.answer(question)
            if question["kind"] != "semantic_review" or self.semantic_review is None or question["project"] != plan.project_id:
                return None                                                  # no person to ask: UNVERIFIABLE, never a pass
            return self.semantic_review.bind(question["project"], question["candidate"])(question["check"], [])
        got = self.service.job("verify", {
            "repository": repository, "commit": commit, "plan": plan, "builder": builder, "candidate_run": candidate_run, "verifying_run": verifying_run,
            "impact_report": impact_report, "test_components": test_components,
            "release_scope": release_scope, "refused": refused, "deployed": self._deployed(),
            "tasks": self.tasks_of and self.tasks_of(self.service.project)}, stop=stop or (lambda: False), answer=answer)
        run = got["run"]
        if run.candidate.commit != commit or record_digest(dict(run.executor)) != pinned:
            raise Unavailable("the verification service answered for another candidate or environment than the one asked for")
        object.__setattr__(run, "number", got["number"])
        return run

    def _deployed(self) -> dict[str, Any]:
        return {"phase": 1, "installs": False} if self.deployed is None else self.deployed.named()

    def profile_checks(self, repo: Path, commit: str, plan: Any, accepted: str | None) -> dict[str, dict]:
        """asmh.verify.cxx_profile.profile_checks, done by the service."""
        self.service.before("profile_checks")
        try:
            return self.service.job("profile_checks", {"repository": packed(self.service, repo, commit, accepted), "commit": commit, "plan": plan,
                                                       "accepted": accepted, "deployed": self._deployed()}, answer=self.deployed.answer)
        except ExecutorUnavailable as e:
            return no_result(f"{type(e).__name__}: {e}")


class RemotePublisher(EvidencePublisher):
    """Evidence of a run of the service, signed there; stored here as every envelope is, after the store has verified it."""

    def __init__(self, service: VerificationService, store: Any, project_id: str, clock: Callable[[], str], policy_bundle: Any, verifier_version: str,
                 *, repo: Path | str | None = None, phase: int = 1, tasks_of: Callable[[str], Mapping[str, Mapping]] | None = None):
        super().__init__(None, store, project_id, clock, policy_bundle, verifier_version)
        self.service, self.repo = service, repo                              # `repo`: where the commits of the product evidence lie
        self.phase, self.tasks_of = phase, tasks_of                          # as RemoteVerifier has them

    def signed(self, run: Any, *, requirement_versions: Mapping[str, int], suite: Mapping[str, str], attempt_id: str | None = None) -> list:
        number = getattr(run, "number", None)
        if number is None:
            raise PolicyDenied("the verification service signs evidence for its own runs only")
        self.service.before("publish")
        try:
            return self.service.ask("publish", number=number, requirement_versions=dict(requirement_versions), suite=dict(suite), attempt_id=attempt_id,
                                    policy_bundle=self.bundle_in_force(), created_at=self.clock())
        except NotFound as e:                                                # V-P1A-03: as a job that it lost (`job`); the verification is done again
            raise ExecutorUnavailable(f"the verification service lost this run before its evidence was signed: {e.detail}") from None

    def publish_constraints(self, *, repo: Path | str, commit: str, target: str, shipped: str | None = None, **asked: Any) -> str:
        """The evidence of the service's own evaluation of a merge tree's constraints (asmh/verify/controller_constraints.py), stored. ``shipped``: of the
        tree of this later commit instead, which holds that merge."""
        self.service.before("constraint_evidence")
        return self.store.append_evidence(self.service.job("constraint_evidence", {
            "repository": packed(self.service, repo, commit, target) if shipped is None else packed(self.service, repo, shipped, commit),
            **({} if shipped is None else {"shipped": shipped}), "commit": commit, "target": target, "phase": self.phase,
            "tasks": self.tasks_of and self.tasks_of(self.project_id), "policy_bundle": self.bundle_in_force(), "created_at": self.clock(), **asked}))

    def publish_gate(self, *, gate: str, repo: Path | str, commit: str, other: str, **asked: Any) -> dict[str, Any]:
        """What the service finds for the items of a gate (asmh/verify/controller_gates.py): {outcomes: {item: outcome}, evidence: [ids], value}, its
        evidence stored. ``other``: the second commit that it needs, the target revision or the integrated commit."""
        self.service.before("gate_evidence")
        got = self.service.job("gate_evidence", {
            "gate": gate, "repository": packed(self.service, repo, commit, other), "commit": commit, "phase": self.phase,
            "tasks": self.tasks_of and self.tasks_of(self.project_id), "policy_bundle": self.bundle_in_force(), "created_at": self.clock(), **asked})
        return {"evidence": [self.store.append_evidence(e) for e in got["evidence"]], "outcomes": got["outcomes"], "value": got["value"]}

    def sign_merge(self, repo: Path | str, claim: Mapping[str, Any], accepted: Any = ()) -> dict[str, Any]:
        """The service's signed source provenance of one settled merge (asmh/verify/controller_source.py; CR-0131, proposed).
        ``accepted``: {packet, signed} of the owner's acceptance of every constraint."""
        self.service.before("source_provenance")
        return self.service.job("source_provenance", {"repository": packed(self.service, repo, claim["new"], claim["candidate"]), "claim": dict(claim),
                                                      "evidence": [self.store.envelope(i) for i in sorted(set(claim["gate_evidence"]))],
                                                      "tasks": self.tasks_of and self.tasks_of(self.project_id), "accepted": list(accepted)})

    def latest_merge(self, branch: str, repository: str, operation: str) -> dict[str, Any]:
        """Its signed answer which merge it signed last, for one operation of the asker (asmh.security latest_statement)."""
        return self.service.ask("latest_source", branch=branch, repository=repository, operation=operation)

    def publish_journey(self, *, requirement: Mapping[str, Any], candidate: str, candidate_digest: str, suite: Mapping[str, str], environment_digest: str,
                        obligation_id: str, logs_digest: str, details: str, attempt_id: str, manifest: Any = None, merged: str | None = None) -> str:
        """The service states what its own runs showed; the caller's ``details`` and ``logs_digest`` are not in the record."""
        if manifest is None or merged is None or self.repo is None:
            raise PolicyDenied("the verification service signs product evidence for a registered manifest, a merge tree and a known repository only")
        self.service.before("publish_journey")
        ask = dict(record=manifest.record, signed=manifest.signed, requirement=dict(requirement), candidate=candidate, candidate_digest=candidate_digest,
                   merged=merged, suite=dict(suite), environment_digest=environment_digest, obligation_id=obligation_id, attempt_id=attempt_id,
                   policy_bundle=self.bundle_in_force(), created_at=self.clock())
        try:
            envelope = self.service.ask("publish_journey", **ask)
        except NotFound:                                                     # the commit was never shown to this service
            self.service.ask("commit", repository=self.service.candidate(commit_pack(self.repo, candidate, None)), commit=candidate)
            envelope = self.service.ask("publish_journey", **ask)
        return self.store.append_evidence(envelope)


class RemoteProduct:
    """Where and how the service runs a whole product; stands at ProductValidation's `remote`."""

    def __init__(self, service: VerificationService):
        self.service = service

    def _environment(self, browser: bool) -> dict[str, Any]:
        try:
            return self.service.ask("product_environment", browser=browser)
        except AsmhError as e:
            raise ExecutorUnavailable(e.detail) from None

    def identity(self) -> dict[str, Any]:
        env = self._environment(False)
        return {**env["sandbox"], "isolation": env["isolation"]}

    def session_digests(self) -> dict[str, str]:
        """asmh.verify.product_timing.session_digests of the service's own sandboxes."""
        return self.service.ask("session_digests")

    def image_id(self, tag: str) -> str:
        env = self._environment(tag == BROWSER_IMAGE)
        return {env["image"] or RUNNER_IMAGE: env["image_id"], env["browser_image"]: env["browser_image_id"]}[tag]

    def run(self, repo: Path | str, commit: str, record: Mapping, signed: Mapping | None, *, packaged: bool, replay: bool,
            judge: Callable[[Mapping, list], Any] | None, browser: bool, phase2: Mapping | None = None,
            dependencies: Callable[..., Any] | None = None, release: Any = None) -> tuple:
        """``phase2``: asmh.verify.phase2_product.Phase2Product.plan of the session; ``dependencies``: what installs its admitted dependencies;
        ``release``: the release file that a packaged run installs (asmh.verify.product_validation.ReleaseUnderTest), with its bytes and its signed
        provenance, by which the service knows it."""
        if release is not None and packaged and (not release.file or release.provenance is None):
            raise ValidationError("the verification service validates a release file only with its bytes and its signed provenance")
        file = None if release is None or not packaged else {"digest": release.digest, "file": release.file, "provenance": dict(release.provenance)}
        def answer(question: Mapping[str, Any]) -> Any:
            if question["kind"] == "install" and dependencies is not None:
                from asmh.verify.controller_phase2_client import handed_over
                return handed_over(dependencies, question)
            return judge(question["check"], question["observations"]) if question["kind"] == "judged" and judge is not None else None
        self.service.before("product")
        return self.service.job("product", {
            "repository": packed(self.service, repo, commit), "commit": commit, "record": record, "signed": signed, "packaged": packaged, "replay": replay,
            "browser": browser, "judged": judge is not None, "phase2": phase2, "installs": dependencies is not None, "release": file}, answer=answer)


def packed(service: VerificationService, repo: Path | str, commit: str, start: str | None = None) -> str:
    """The name under which the service holds the commit (and ``start``) from now on."""
    try:
        return service.candidate(commit_pack(repo, commit, start))
    except Unavailable as e:
        raise ExecutorUnavailable(e.detail) from None


def commit_pack(repo: Path | str, commit: str, start: str | None) -> bytes:
    """The commit and all it stands on, as git's own pack; :class:`TreeRefused` when the repository is none that can be used."""
    with agent_repository(repo) as own:
        env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"}
        names = "\n".join(c for c in (commit, start) if c) + "\n"
        r = subprocess.run(["git", "-C", str(own.dir), "pack-objects", "--revs", "--stdout", "-q"], input=names.encode(), capture_output=True,
                           env=env, timeout=600)
    if r.returncode:
        raise ValidationError(f"the candidate's commit cannot be read from its repository: {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout


__all__ = ["RemoteExecutor", "RemoteProduct", "RemotePublisher", "RemoteStore", "RemoteVerifier", "VerificationService", "commit_pack", "packed"]
