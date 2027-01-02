"""Checkpoint 19 CP19-07 (D): the production composition of the verification and integration plane of one project.

Until now the verifier service, the evidence publisher, the build/system jobs, system verification, product validation,
the merge checks and the integration worker were wired together only in the test harness
(tests/dev/test_integration_flow.py), so the production call path of S1.9.1, S1.17.1, S1.18.1 and S1.18.4 existed only
there. :func:`verification_plane` is that wiring as production code, over a control plane (A's ControlPlane, duck-typed:
``engine``, ``clock.iso``, ``approvals``, ``protected_store_of``, ``verification``, ``integration_controller``,
``merge_adapter``, ``external_operations``) and the trusted ports only the composition root has. The test harness and
EXIT's production runner compose it the same way; conductor workers come from :meth:`VerificationPlane.workers`.

Nothing here decides anything: every decision stays in the component that owns it (verifier, publisher, B's evidence
guards, merge checks, integration controller, product validation). Every port is required unless marked optional, and a
missing port fails at composition, never at a gate (fail closed).

One plane per project. The control plane holds one VerificationController (``cp.verification`` registers the K2
verification.enqueue effect once), so a multi-project plane passes the controller in (``controller=``) and gives each
project its own verifier through ``verifier_of``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import ReadView, ValidationError
from asmh.sched.integration.controller import IntegrationController
from asmh.sched.turns import sandbox_worker
from asmh.sched.integration.worker import IntegrationWorker, merge_checks
from asmh.verify.api import (EnvironmentChange, EnvironmentCurrency, EvidencePublisher, HumanJudgedReview, ProductValidation,
                             RemoteProduct, RemotePublisher, RemoteVerifier, SystemVerification, VerifierService, build_jobs, product_qualification, system_evidence,
                             system_jobs, test_plan, verification_versions)
from asmh.verify.api import PRODUCT_SESSION_IMAGES, PlaneEngine, live_tasks

PLANE_FORMAT = "asmh-verification-plane/1"


@dataclass
class VerificationPlane:
    """The composed plane of one project (see the module doc). ``workers()`` gives the conductor's per-round workers."""
    project_id: str
    verifier: Any
    publisher: Any
    controller: Any
    build_job: Callable[[Mapping], Any]
    system: Any
    system_job: Callable[[str, Mapping], Any]
    product: Any = None
    versions: Callable[[str, Mapping], Any] | None = None
    system_evidence: Callable[[Any, str], Any] | None = None
    # CP20-02: D's complete-product qualification reader over the same ports as system_evidence (EXIT's qualification
    # test review binds its packet generations to it)
    product_qualification: Callable[[Any, str], Any] | None = None
    checks: Any = None
    # cp22 Fverify-07: the project's verification environment currency (live identity, pin, owner recovery)
    environment: Any = None
    environment_change: Any = None      # SW3-10: EnvironmentChange (the owner's question and its recovery)
    integration: IntegrationController | None = None
    worker: IntegrationWorker | None = None
    composed: dict = field(default_factory=dict)

    def workers(self) -> dict[str, Callable[[str], list]]:
        """{name: fn(project_id) -> actions} for one conductor round: verification of build tasks, system verification
        and, when merges are composed, the integration worker (merge requests, product validation, merge)."""
        # SW3-10: while the live environment is not the pinned one nothing is verified, so no worker counts a wait of its own;
        # the owner has the one question about it, and a granted one is recovered before the verification turn
        def turn(fn: Callable[[str], Any], ask: bool = False) -> Callable[[str], list]:
            def run(pid: str) -> list:
                change = self.environment_change
                said = change.step() if change is not None and ask else []
                return said if change is not None and change.blocked() else said + list(fn(pid))
            return sandbox_worker(run)

        # each runs sandboxes in its turn (candidate builds and suites, the system suite, the merge's product
        # validation): its turn is taken without the plane's mutation lock (asmh.sched.turns, CP19-01)
        out: dict[str, Callable[[str], list]] = {
            "verification": turn(lambda pid: self.controller.work(pid, build_job=self.build_job), ask=True),
            "system": turn(lambda pid: self.system.work(pid, system_job=self.system_job)),
        }
        if self.worker is not None:
            out["integration"] = turn(lambda pid: self.worker.work(pid))
        return out


def _need(**ports: Any) -> None:
    missing = sorted(k for k, v in ports.items() if v is None)
    if missing:
        raise ValidationError(f"verification plane: ports {missing} are required (fail closed)")


def _tasks_in_force(cp: Any, project_id: str) -> dict[str, dict]:
    with cp.store.read() as u:
        return live_tasks(ReadView(u), project_id)


def verification_plane(cp: Any, project_id: str, *, executor: Any = None, workdir: Path, evidence_producer: Any,
                       evidence_store_of: Callable[[str], Any], evidence_status: Callable[..., str],
                       policy: Mapping[str, str], harness_version: str,
                       product_of: Callable[[str], Mapping], repo_of: Callable[[Mapping], Any],
                       run_result_of: Callable[[str], Any], system_repo_of: Callable[[str], Any],
                       merges: bool = True, host: Any = None, repo_name: str | None = None,
                       protected_branches: Any = ("main",), policy_allows: Callable[[str, str], bool] | None = None,
                       human_roles: Callable[[str], Any] | None = None, qa_signers: Callable[[], Any] | None = None,
                       candidate_source_of: Callable[[str], Any] | None = None,
                       dependencies: Callable[..., Any] | None = None,
                       merge_ports: Mapping[str, Any] | None = None, controller: Any = None,
                       services_of: Callable[[str], Mapping] = lambda _pid: {},
                       dependency_lockfile: Path | None = None,
                       verification_config_of: Callable[[], Mapping] | None = None,
                       environment_ttl_s: float | None = None, service: Any = None) -> VerificationPlane:
    """Compose the plane of ``project_id`` on ``cp`` (module doc). ``policy`` = {"version", "digest"} of the policy
    bundle in force (the evidence binds it); ``repo_of(task data)`` the candidate repository of a build task;
    ``system_repo_of(pid)`` the integrated product repository; ``dependencies`` B's dependency controller install port
    (CP16-04). With ``merges`` the integration side is composed too: ``host`` (the product repository host),
    ``repo_name``, ``policy_allows``, ``human_roles`` (B's role records: QA and judged review are human) and
    ``qa_signers`` (the protected QA signer register) are then required.

    cp22 Fverify-07 (owner decision 2026-12-18, K3 sections 1 and 3): the verification environment is read LIVE from
    this composition (asmh.verify.env_currency.EnvironmentCurrency over ``executor``, ``dependency_lockfile`` (default:
    the verifier runner image's hash-pinned requirements) and ``verification_config_of`` (default: the verifier's
    configuration in force with ``harness_version``)), pinned for the project at its first verification, bound by every
    new evidence record (VerifierService ``identity_of``) and passed as ``environment_digest_of`` to every composed
    currency reader (task/T12 and merge versions, P12 system evidence, product qualification), so evidence of another
    environment reads STALE at every gate; ``environment_ttl_s`` bounds how long a read identity is reused.

    ``service`` (owner decision I of 2026-12-27, HLD section 8): the verification controller runs as a process of its own user
    (asmh.verify.api.VerificationService). The verifier, its executor, the protected store (``cp.verification_service``) and the evidence's
    signature are then the service's, and ``executor`` must not be given. Without it they are this process's own: development only."""
    if service is not None:
        if executor is not None:
            raise ValidationError("verification plane: with the verification controller's service, candidates run in the service's sandboxes only")
        if dependencies is not None:
            raise ValidationError("verification plane: the verification controller's service installs no product dependencies yet (fail closed)")
        if getattr(cp, "verification_service", None) is not service or service.project != project_id:
            raise ValidationError("verification plane: the control plane's protected tests are not this service's (fail closed)")
        executor = service.executor
    _need(executor=executor, workdir=workdir, evidence_producer=evidence_producer, evidence_store_of=evidence_store_of,
          evidence_status=evidence_status, policy=policy, harness_version=harness_version, product_of=product_of,
          repo_of=repo_of, run_result_of=run_result_of, system_repo_of=system_repo_of,
          protected_store_of=getattr(cp, "protected_store_of", None))
    if not isinstance(project_id, str) or not project_id:
        raise ValidationError("verification plane: a project id is required")
    if not policy.get("version") or not policy.get("digest"):
        raise ValidationError("verification plane: the policy bundle version and digest are required")
    store_of = cp.protected_store_of
    store = store_of(project_id)
    if store is None:
        raise ValidationError(f"verification plane: no protected test store for project {project_id} (fail closed)")
    # CP19-02 / A's ask: the composed TEST_REVIEW path runs the null-candidate vacuity check with the same isolated
    # executor the verifier uses, on the product's test interface port. Cold review N2-15: registered for THIS project
    # only (a shared control-plane field let one project's runs use another project's port and executor); the port is
    # read from this project's product configuration when the check runs (8080 until it declares one)
    def _vacuity_port(pid: str = project_id) -> int:
        prod = product_of(pid)
        return int(prod["service_port"]) if isinstance(prod, Mapping) and prod.get("service_port") is not None else 8080
    cp.register_vacuity(project_id, executor, _vacuity_port)
    cp.evidence_producers[project_id] = evidence_producer    # SW4-02: signs an owner's evidence revocation
    work = Path(workdir)
    (work / "verify").mkdir(parents=True, exist_ok=True)
    # S1.9.6 (checkpoint 19): level 4 falls back to a human semantic review (no calibrated judge before phase 4); with
    # no human role records there is no reviewer and level 4 stays UNVERIFIABLE (never PASS)
    semantic = HumanJudgedReview(cp.engine, cp.approvals, human_roles=human_roles) if human_roles is not None else None
    # a product session runs where the verifier does: with the microVM executor in a microVM of its own, and never elsewhere
    runs_on = PlaneEngine(executor, lambda: [
        *PRODUCT_SESSION_IMAGES, *sorted({s.image for s in (services_of(project_id) or {}).values()})]) if service is None else None
    env = EnvironmentCurrency(cp.engine, project_id, executor, lockfile=dependency_lockfile,
                              config_of=verification_config_of, harness_version=harness_version, clock=cp.clock.iso,
                              **({"ttl_s": environment_ttl_s} if environment_ttl_s is not None else {}))
    verifier = VerifierService(executor, store, work / "verify",
                               **({"dependencies": dependencies} if dependencies is not None else {}),
                               semantic_review=semantic, identity_of=env.verification_identity) if service is None else \
        RemoteVerifier(service, store, env.verification_identity, semantic, tasks_of=lambda pid: _tasks_in_force(cp, pid))
    # FR-POL-04: with a policy engine on the plane, every record binds the signed bundle in force when it is made (a
    # later activation is bound by later records); `policy` is used only by a plane without a policy engine
    in_force = getattr(cp, "policy_bundle_in_force", None) if getattr(cp, "policy_engine", None) is not None else None
    bundle_of = in_force if callable(in_force) else (lambda: {"version": policy["version"], "digest": policy["digest"]})
    publisher = EvidencePublisher(evidence_producer, evidence_store_of(project_id), project_id, cp.clock.iso,
                                  bundle_of, harness_version) if service is None else \
        RemotePublisher(service, evidence_store_of(project_id), project_id, cp.clock.iso, bundle_of, harness_version,
                        repo=getattr(host, "repo", None))
    vc = controller if controller is not None else cp.verification(verifier, publisher)
    if getattr(vc, "checkpoint", None) is None and getattr(cp, "checkpoints", None) is not None:
        vc.checkpoint = cp.checkpoints.write          # S1.3.1: VERIFICATION checkpoints of verifying tasks
    if hasattr(vc, "waits") and getattr(vc, "waits", None) is None:
        vc.waits = getattr(cp, "waits", None)        # checkpoint 23 B7: task verification waits are bounded too
    if isinstance(getattr(vc, "environment_problem_of", None), dict):
        vc.environment_problem_of[project_id] = env.problem     # Fverify-07: a changed environment waits, never routes
    build_job = build_jobs(cp.engine, repo_of=repo_of, product_of=product_of, protected_store_of=store_of,
                           run_result_of=run_result_of)
    system = SystemVerification(cp.engine, verifier, publisher, cp.clock.iso)
    # CP20-02 residual: K2 P11 (verification.failed) is stated by its source, this plane's system verification, through
    # the control plane's route (C03 drives the project lifecycle): a repairable FAIL of the current system request
    # sends the project back to IMPLEMENTATION with a PLANNING task; the guard re-reads the record (never by hand)
    system.on_failure = getattr(cp, "route_system_failure", None)
    # checkpoint 23 B7: UNVERIFIABLE (no K2 transition) is re-run once, then held and escalated by the control plane;
    # a request whose inputs stay missing is a bounded, durable wait
    system.on_limitation = getattr(cp, "route_system_limitation", None)
    system.on_stale = getattr(cp, "route_system_staleness", None)     # CORE2-09: a PASS that is no longer CURRENT
    system.waits = getattr(cp, "waits", None)
    # checkpoint 24 (S1.17.6, FR-VR-29): the release-scope run applies the project's risk-based test plan (risks from B's
    # RiskRegister, NFRs from asmh.req, the active executable domain profile read from committed project state) with the
    # environments this plane's runner reports: a domain-mandatory check whose environment is unavailable FAILS it
    profiles_of = getattr(cp, "active_profiles", None)
    if not callable(profiles_of):
        raise ValidationError("verification plane: the control plane offers no active_profiles reader (fail closed)")
    system.test_plan_of = lambda view, pid: test_plan.project_test_plan(cp.engine, view, pid, profiles_of(view, pid))
    system.environments_of = lambda: test_plan.runner_environments(executor)
    system_job = system_jobs(cp.engine, repo_of=system_repo_of, product_of=product_of, protected_store_of=store_of)
    policy_digest_of = (lambda _pid: (bundle_of() or {}).get("digest"))   # the bundle in force, as the records bind
    env_of = env.current_digest              # Fverify-07: the live, pinned environment, never the record's own
    plane = VerificationPlane(project_id, verifier, publisher, vc, build_job, system, system_job,
                              composed={"format": PLANE_FORMAT, "merges": bool(merges)}, environment=env)
    roles = human_roles or getattr(getattr(cp, "directory", None), "human_roles", None)
    if getattr(cp, "waits", None) is not None and roles is not None:
        plane.environment_change = EnvironmentChange(env, cp.waits, human_roles=roles)
    plane.versions = verification_versions(cp.engine, store_of, policy_digest_of=policy_digest_of,
                                           environment_digest_of=env_of)
    plane.system_evidence = system_evidence(evidence_store_of=evidence_store_of, protected_store_of=store_of,
                                            evidence_status=evidence_status, policy_digest_of=policy_digest_of,
                                            environment_digest_of=env_of)
    plane.product_qualification = product_qualification(evidence_store_of=evidence_store_of,
                                                        protected_store_of=store_of, evidence_status=evidence_status,
                                                        policy_digest_of=policy_digest_of,
                                                        confirmed_methods=cp.engine.confirmed_methods,
                                                        environment_digest_of=env_of)
    if not merges:
        _register_currency(cp, plane)
        return plane
    _need(host=host, repo_name=repo_name, policy_allows=policy_allows, human_roles=human_roles, qa_signers=qa_signers)
    (work / "product").mkdir(parents=True, exist_ok=True)
    pv = ProductValidation(cp.engine, cp.clock.iso, services_of=services_of, human_roles=human_roles,
                           workdir=work / "product", qa_signers=qa_signers,
                           owner_entries=cp.owner_entries,               # CR-0091: whether an owner is another person than a check's author
                           judge=HumanJudgedReview(cp.engine, cp.approvals, human_roles=human_roles),
                           publisher=publisher,                          # run 32 (CR-0018) CLI-only criteria evidence
                           dependencies=dependencies,                    # B section 9: PV installs admitted deps too
                           runs_on=runs_on, remote=RemoteProduct(service) if service is not None else None)
    system.product = pv                                                  # run 37: CLI-only criteria of the merge tree
    plane.product = pv
    if isinstance(getattr(cp, "products", None), dict):
        cp.products[project_id] = pv                                     # VER-04: the owner's decisions about its defect tickets
    # the product-validation suite is in force only in its own environment (B's suite_environments): P12 and the merge
    # checks read the CLI records with it
    plane.system_evidence = system_evidence(evidence_store_of=evidence_store_of, protected_store_of=store_of,
                                            evidence_status=evidence_status, policy_digest_of=policy_digest_of,
                                            environment_digest_of=env_of, product_suite_of=pv.product_suite)
    plane.product_qualification = product_qualification(evidence_store_of=evidence_store_of,
                                                        protected_store_of=store_of, evidence_status=evidence_status,
                                                        policy_digest_of=policy_digest_of,
                                                        confirmed_methods=cp.engine.confirmed_methods,
                                                        environment_digest_of=env_of,
                                                        product_suite_of=pv.product_suite)
    plane.versions = verification_versions(cp.engine, store_of, policy_digest_of=policy_digest_of,
                                           environment_digest_of=env_of, product_suite_of=pv.product_suite,
                                           product_suite_was=pv.product_suite_was)
    versions = plane.versions
    plane.checks = merge_checks(cp.engine, evidence_store_of=evidence_store_of, evidence_status=evidence_status,
                                current_versions_of=lambda pid, d: versions(pid, d), policy_allows=policy_allows,
                                policy_version=lambda: (bundle_of() or {}).get("version"), protected_store_of=store_of,
                                host_of=lambda _pid: host, product_validation_of=pv.merge_check,
                                # run 39 (CR-0017): prohibitions are decided by the human judged source review
                                **({"constraint_graph_of": pv.prohibition_review} | dict(merge_ports or {})))
    ctl = cp.integration_controller(host, plane.checks, project_id=project_id)
    plane.integration = ctl
    cp.external_operations({"MERGE": cp.merge_adapter(host, project_id=project_id, repo=repo_name,
                                                      protected=set(protected_branches))})
    plane.worker = IntegrationWorker(lambda pid: ctl if pid == project_id else None, verifier,
                                     job_of=lambda t: build_job({"subject": {"id": t}}), clock=cp.clock.iso, product=pv,
                                     waits=getattr(cp, "waits", None),               # checkpoint 23 B7
                                     publisher=publisher,      # CR-0030: merge-tree attempts with per-test evidence
                                     **({"candidate_source_of": candidate_source_of} if candidate_source_of else {}))
    _register_currency(cp, plane)
    return plane


def _register_currency(cp: Any, plane: Any) -> None:
    """Checkpoint 23 full review Fverify-03: the control plane's T12/T22/P10/P12 currency readers of this project are
    the plane's env-bound ones (never a free constructor kwarg that may read the record's own environment)."""
    reg = getattr(cp, "register_currency", None)
    if callable(reg):
        reg(plane.project_id, plane.versions, plane.system_evidence)


def currency_problem(cp: Any, plane: Any) -> str | None:
    """Why the control plane's currency readers of the plane's project are not the plane's readers bound to the
    plane's own live verification environment (None: they are). The qualified trial runner refuses on any."""
    env = getattr(plane, "environment", None)
    current = getattr(env, "current_digest", None)
    if current is None:
        return "the verification plane composes no live verification environment (Fverify-03)"
    port = (getattr(cp, "currency_ports", None) or {}).get(getattr(plane, "project_id", None))
    if port is None:
        return f"no currency readers of project {plane.project_id} are registered on the control plane (Fverify-03)"
    if port[0] is not plane.versions or port[1] is not plane.system_evidence:
        return (f"the control plane's currency readers of project {plane.project_id} are not its verification "
                "plane's (Fverify-03)")
    for name, fn in (("task/merge versions", plane.versions), ("system evidence", plane.system_evidence),
                     ("product qualification", getattr(plane, "product_qualification", None))):
        if getattr(fn, "environment_digest_of", None) != current:
            return (f"the {name} currency reader of project {plane.project_id} is not bound to the plane's live "
                    "verification environment (Fverify-03)")
    return None


__all__ = ["PLANE_FORMAT", "VerificationPlane", "currency_problem", "verification_plane"]
