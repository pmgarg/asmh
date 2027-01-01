"""System-level verification of a project in VERIFICATION (K2 P10 effect ``verification.enqueue(system)``, P12
``system_evidence_current``, P11 ``system_verification_failed``; LLD C13.2, C13.4).

* :class:`SystemVerification` serves the controller's project-subject verification requests (recorded by
  ``VerificationController.enqueue``; ``pending`` there lists task requests only). ``work(project_id, system_job=...)``
  runs, for each open request of a project that is still in VERIFICATION, the protected suite of EVERY in-scope criterion
  (all criteria of the project's APPROVED, non-stale requirements) against the integrated candidate, in the same isolated
  verifier as task verification, signs the evidence into B's store through the controller's publisher (K5 has no SYSTEM
  evidence scope: the records are CRITERION scope, one per obligation, bound to the integrated candidate), and records
  ``record:system_verification`` {request, candidate, candidate digest, environment and suite digests, evidence ids per
  obligation, criteria, outcome} as the controller. One record per request: a served request is never run twice.
  Run 37: the outcome follows the obligation rule (SR-10 over the expected obligations of the in-scope criteria, plus
  build PASS, no FAIL/ERROR, no gap), as T12 and the merge tree do; CLI-only criteria (CR-0018: no protected test) take
  their evidence from the CURRENT MERGE_CANDIDATE product-validation session of the integrated tree, signed for the
  integrated candidate (``product=ProductValidation``); none composed or none current -> UNVERIFIABLE with the reason.
* :func:`system_jobs` derives the run from committed state: candidate = the latest ``record:verified_baseline`` of the
  project (the merge commit the integration controller reconciled), else the candidate of the latest SUCCEEDED build task's
  verification job; repo, product configuration and protected store from the same ports as ``build_jobs``; the expected
  obligations, the CLI-only criteria and the level 2 criteria from the CURRENT design compilation (``system_scope``).
* :func:`system_evidence` is the reader for A's ``system_evidence_current`` port: ``(view, project_id) -> [outcome, ...]``
  from the LATEST system verification record, each evidence record re-read from B's store and kept as its signed outcome
  only while CURRENT for that candidate (otherwise its status: STALE, REVOKED, NOT_FOUND ...); no record -> [] (the guard
  refuses). A FAIL outcome on the latest record is what ``system_verification_failed`` reads (``system_failed``).
* :func:`system_failure` (CP20-02 residual): the latest FAIL of the current system request with its C13.10 rule-label
  diagnosis; A's P11 route (``SystemVerification.on_failure``, composed by the plane) fires K2 P11 from it and A's
  ``system_verification_failed`` guard re-reads it, so P11 is never stated by hand.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from asmh.arch.api import current_design_record
from asmh.core.api import RUNTIME_PHASE, AsmhError, Conflict, PolicyDenied, ReadView, new_id, record_digest, thaw
from asmh.verify.attempts import (attempt_mutation, attempt_regression, attempt_tests, executor_of, finish_attempt, level_selection, recover_attempts,
                                   start_attempt)
from asmh.verify.build_jobs import SUITE_ID, security_trigger, stated_contracts
from asmh.verify.environments import record_environment
from asmh.verify.jobs import CONTROLLER
from asmh.verify.methods import methods_awaited
from asmh.verify.obligations import cli_only_criteria, cli_only_obligation, derive_obligations, expected_obligations
from asmh.verify.service import VerificationPlan, without_level4
from asmh.verify.signed_evidence import PRODUCT_SUITE_ID
from asmh.verify.test_jobs import _compilation

SYSTEM_RECORD = "system_verification"
REQUEST_RECORD = "verification_request"
BASELINE_RECORD = "verified_baseline"
SYSTEM_BUILDER = {"id": "integration", "kind": "agent_role"}      # the integrated candidate is nobody's single run


def in_scope_criteria(view: Any, project_id: str) -> tuple[tuple[str, ...], dict[str, int]]:
    crits, versions = set(), {}
    for p in view.projections("requirement"):
        d = p.data
        if d.get("project_id") == project_id and p.state == "APPROVED" and not d.get("stale"):
            crits.update(c for c in d.get("criteria") or [] if isinstance(c, str))
            versions[p.entity_id] = int(d.get("version", 1))
    return tuple(sorted(crits)), versions


def integrated_candidate(view: Any, project_id: str) -> str | None:
    return integrated_baseline(view, project_id)[0]


def integrated_baseline(view: Any, project_id: str) -> tuple[str | None, str | None]:
    """(integrated candidate, its verified tree): the latest verified baseline's merge commit and tree; without a
    baseline, the candidate of the latest SUCCEEDED build task's verification job and no tree."""
    base = [thaw(p.data) for p in view.projections(f"record:{BASELINE_RECORD}") if p.data.get("project_id") == project_id]
    if base:
        b = max(base, key=lambda d: d["sequence"])
        return b.get("commit"), b.get("tree")
    done = [thaw(t.data) for t in view.projections("task") if t.data.get("project_id") == project_id
            and t.state == "SUCCEEDED" and t.data.get("kind") in ("IMPLEMENTATION", "REPAIR")
            and not t.data.get("nversion_group")]                 # S5.3.1: a candidate of a group is in the product only once it is merged
    jobs = [d["verification_job"] for d in done if isinstance(d.get("verification_job"), Mapping)
            and d["verification_job"].get("candidate") and d["verification_job"].get("verified_at")]
    return (max(jobs, key=lambda j: j["verified_at"])["candidate"] if jobs else None), None


def system_scope(compilation: Mapping, criteria: tuple[str, ...], *, phase: int = RUNTIME_PHASE) -> dict:
    """Run 37: what a system run must show for the in-scope ``criteria`` under the CURRENT design compilation.

    * cli_criteria: CLI-only criteria (CR-0018). They have no protected test, so level 2 never observes them; the
      product-validation journeys of the integrated tree are their evidence (ProductValidation.publish_system_cli_evidence);
    * expected: the SR-10 obligation set of the remaining criteria (every covering obligation mandatory, tier 2 needs
      controller observation), CLI-only obligations left out (same rule as a build task's T12 set);
    * level2: the criteria level 2 runs: the remaining in-scope criteria (a test is filed under one criterion of its
      obligation, so every served criterion of an expected obligation is run);
    * uncovered: in-scope criteria that are neither CLI-only nor covered by any obligation (design incomplete: never PASS);
    * obligation_criteria: per expected obligation, the in-scope served criteria it covers (evidence is signed for those a
      test of it exercised, E2E-04)."""
    cli = cli_only_criteria(compilation.get("interfaces"), phase=phase)
    cli_obs = {o["id"] for o in compilation.get("test_obligations") or [] if cli_only_obligation(o, cli)}
    served = tuple(c for c in criteria if c not in cli)
    expected = [e for e in expected_obligations(compilation, served) if e["id"] not in cli_obs]
    covers = {o["id"]: tuple(o.get("criteria") or ()) for o in compilation.get("test_obligations") or []}
    covered = {c for e in expected for c in covers.get(e["id"], ())}
    return {"cli_criteria": tuple(c for c in criteria if c in cli), "expected": expected, "level2": served,
            "uncovered": tuple(c for c in served if c not in covered),
            "obligation_criteria": {e["id"]: [c for c in covers.get(e["id"], ()) if c in served] for e in expected}}


def committed_system_expected(engine: Any, project_id: str) -> list[str] | None:
    """Fverify-02: the ids of the obligations a system verification of the project must verify, from committed state
    (system_scope of the CURRENT design compilation over the in-scope criteria: what system_jobs gives). None: no
    current valid design compilation (the strict rule of an old caller then applies)."""
    with engine.store.read() as u:
        view = ReadView(u)
        criteria, _versions = in_scope_criteria(view, project_id)
        comp, _why = _compilation(current_design_record(view, project_id))
    if comp is None:
        return None
    return sorted(e["id"] for e in system_scope(comp, criteria, phase=engine.deployed_phase)["expected"])


def system_jobs(engine: Any, *, repo_of: Callable[[str], Any], product_of: Callable[[str], Mapping | None],
                protected_store_of: Callable[[str], Any], phase: int = 1, timing: Any = None) -> Callable[[Mapping], dict | None]:
    """``fn(request) -> SystemVerification.verify kwargs | None`` (None: an input is missing; the request waits)."""
    def job(request: Mapping) -> dict | None:
        # an L02 request is about a release: its project is the one the controller recorded with it (`pending` serves only those)
        pid = request["project_id"] if request["subject"].get("machine") == "release" else request["subject"]["id"]
        with engine.store.read() as u:
            view = ReadView(u)
            criteria, versions = in_scope_criteria(view, pid)
            candidate, tree = integrated_baseline(view, pid)
            prj = view.projection("project", pid)
            comp, _why = _compilation(current_design_record(view, pid))
            security = security_trigger(view, pid, criteria, comp)
        repo, product, store = repo_of(pid), product_of(pid), protected_store_of(pid)
        if not criteria or not candidate or repo is None or not product or not product.get("build_command") \
                or store is None or comp is None:
            return None
        scope = system_scope(comp, criteria, phase=engine.deployed_phase)
        # CP22-05: every expected obligation still has a route under the CURRENT approved criteria
        from asmh.verify.capabilities import unrouted_obligations
        from asmh.verify.allowed_skips import mandatory_requirements
        from asmh.verify.native_verify import native_plan
        from asmh.verify.product_loop import criteria_texts
        with engine.store.read() as u:
            texts, mandatory = criteria_texts(ReadView(u), pid), mandatory_requirements(ReadView(u), pid)
        unrouted = unrouted_obligations(comp, [e["id"] for e in scope["expected"]], criteria_texts=texts, phase=phase, timing=timing)
        plan = VerificationPlan(
            task_id=request["request_id"], task_kind="SYSTEM", risk_class=(prj.data.get("risk_class") if prj else None) or "MEDIUM",
            security_relevant=security[0], security_reason=security[1], criteria=scope["level2"], build_command=tuple(product["build_command"]),
            pythonpath=tuple(product.get("pythonpath") or (".",)), timeout_s=int(product.get("timeout_s", 300)),
            service_command=tuple(product.get("service_command") or ()), service_port=int(product.get("service_port", 8080)),
            configuration=tuple(dict(c) for c in comp.get("configuration") or ()),      # CR-0020 declared settings
            service_port_setting=product.get("port_setting"),                        # run 38 (trusted product config)
            native=native_plan(product, phase, mandatory),
            obligation_criteria=tuple((o, tuple(cs)) for o, cs in sorted(scope["obligation_criteria"].items())),
            obligation_contracts=stated_contracts(comp))                            # S2.7.5 (used from phase 2)
        return {"candidate": candidate, "repo": repo, "plan": plan, "requirement_versions": versions,
                "suite": {"suite_id": SUITE_ID, "digest": store.suite_digest()}, "criteria": criteria, "tree": tree,
                "expected": scope["expected"], "cli_criteria": scope["cli_criteria"], "uncovered": scope["uncovered"],
                "obligation_criteria": scope["obligation_criteria"], "unrouted": unrouted}
    return job


@dataclass
class SystemVerification:
    timing = None                 # decision 9: the routers' `timing` port (set by the verification plane; None: refused)
    engine: Any
    verifier: Any                 # VerifierService (the controller's)
    publisher: Any                # EvidencePublisher of the project
    clock: Callable[[], str]
    product: Any = None           # ProductValidation (CLI-only criteria: publish_system_cli_evidence); None = none composed
    # CP20-02 residual (K2 P11 verification.failed): A's route, fn(project_id) -> action | None, run after every round
    # of this worker. It sends a project whose latest system verification FAILED with a repairable class back to
    # IMPLEMENTATION (ControlPlane.route_system_failure). None = not composed: a failure then only stops P12
    on_failure: Callable[[str], Any] | None = None
    # checkpoint 23 B7: A's route of a system result K2 has no transition for (UNVERIFIABLE: one automatic re-run, then
    # the owner's escalation and a project hold; ControlPlane.route_system_limitation), run after every round too
    on_limitation: Callable[[str], Any] | None = None
    # CORE2-09: A's route of a PASS whose evidence is no longer CURRENT (one automatic re-run per change of what is in
    # force, then the owner's escalation; ControlPlane.route_system_staleness), run after every round too
    on_stale: Callable[[str], Any] | None = None
    # checkpoint 23 B7: A's bounded waits (asmh.sched.waits.WaitBounds: observe/clear/held). A request whose inputs stay
    # missing is counted per request and escalated to the owner at the bound; once escalated it is not run until the
    # owner releases it (no accidental progress). None = not composed: the wait is reported only (old behaviour)
    waits: Any = None
    phase: int = 1                # the control plane's deployed phase: which verification routes exist
    # checkpoint 24 (S1.17.6, FR-VR-29): the project's risk-based test plan in force, (view, project id) ->
    # asmh.verify.test_plan.ProjectPlan (risks from B's RiskRegister, NFRs from asmh.req, the active executable domain
    # profile), and the environments the verification runner reports (() -> {name: bool}); composed by the verification
    # plane. A domain-mandatory check whose environment is unavailable FAILS the release-scope run, never skipped. None
    # = not composed (a plane always composes it)
    test_plan_of: Callable[[Any, str], Any] | None = None
    environments_of: Callable[[], Mapping[str, bool]] | None = None
    # owner decision 7 (phase 2): profile id -> fn(repo, candidate, plan) -> {check: {outcome, failure_class, detail}}, the
    # controller's own run of the profile's checks. A profile without one has no results (its checks are then never PASS)
    profile_checks: Mapping[str, Callable[[Any, str, Any], Mapping[str, Mapping]]] = field(default_factory=dict)
    # S2.2.3 (phase 2): (project id, repo, commit, attempt id, run) -> (worst outcome, problems, failures, rows) of every approved quality
    # target on the integrated candidate (GateControl.system_targets). None = not composed: a target that was routed to the
    # QUALITY gate then leaves the run UNVERIFIABLE (fail closed)
    quality_of: Callable[..., tuple] | None = None
    # phase 4: (view, release id) -> whether the release needs this verification of its commit now (asmh.sched.release_path). A project that
    # operates is not sent through VERIFICATION for a repair, so its L02 request asks for the run. None = not composed: no such request is served
    release_due: Callable[[Any, str], bool] | None = None
    _live: set = field(default_factory=set, init=False, repr=False)

    def _records(self, view: Any, project_id: str) -> list[dict]:
        return [thaw(p.data) | {"id": p.entity_id} for p in view.projections(f"record:{SYSTEM_RECORD}")
                if p.data.get("project_id") == project_id]

    def pending(self, project_id: str) -> list[dict]:
        """Open system requests that no record serves: of the project, while it is in VERIFICATION, and (phase 4) of a release that waits
        for the verification of its commit, while that commit is the integrated one."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            prj = view.projection("project", project_id)
            if prj is None or prj.state != "VERIFICATION" and self.release_due is None:
                return []

            def due(subject: Mapping) -> bool:
                if subject.get("machine") == "project":
                    return prj.state == "VERIFICATION"
                rel = view.projection("release", str(subject.get("id"))) if subject.get("machine") == "release" else None
                return (rel is not None and self.release_due is not None and rel.data.get("project_id") == project_id
                        and rel.data.get("source_commit") == integrated_candidate(view, project_id) and self.release_due(view, rel.entity_id) is True)
            served = {r["request_id"] for r in self._records(view, project_id)}
            out = [{"request_id": r.entity_id, **thaw(r.data)} for r in view.projections(f"record:{REQUEST_RECORD}")
                   if r.data.get("project_id") == project_id and r.entity_id not in served and due(r.data.get("subject") or {})]
        return sorted(out, key=lambda x: (x["enqueued_at"], x["request_id"]))

    def verify(self, project_id: str, request_id: str, *, candidate: str, repo: Any, plan: VerificationPlan,
               requirement_versions: Mapping[str, int], suite: Mapping[str, str], criteria: Iterable[str] | None = None,
               expected: Iterable[Mapping] | None = None, cli_criteria: Iterable[str] = (), uncovered: Iterable[str] = (),
               obligation_criteria: Mapping[str, Iterable[str]] | None = None, tree: str | None = None,
               unrouted: Iterable[str] = ()) -> dict:
        """Run the system suite on ``candidate`` and record the outcome (run 37: the obligation rule, as T12 and the merge
        tree apply it, not "a level 2 result for every criterion"):

        PASS only when the clean build PASSED, nothing in the run FAILED or ERRORED, there is no gap, the SR-10 derivation of
        ``expected`` from this run's controller observations is complete and every mandatory obligation PASSED, no in-scope
        criterion is ``uncovered``, every CLI-only criterion has signed product-validation evidence of this candidate
        (``product.publish_system_cli_evidence``), and some evidence was signed. FAIL when a result or an obligation FAILED.
        Otherwise UNVERIFIABLE, with the reasons recorded (``problems``). Without ``expected`` (an old caller) the whole run
        must PASS and every criterion needs a level 2 result (the strict rule)."""
        expected = None if expected is None else [dict(e) for e in expected]      # read twice (judge, CP22-05)
        with self.engine.store.read() as u:
            if any(r["request_id"] == request_id for r in self._records(ReadView(u), project_id)):
                raise Conflict(f"system verification request {request_id} is already served")
        # checkpoint 23 full review Fverify-02: with a current design, the expected obligation set is the one derived
        # from committed state (system_scope over the in-scope criteria), whatever the caller passes; an absent,
        # partial or padded set is refused before any attempt, and the committed set is re-routed in full below
        committed = committed_system_expected(self.engine, project_id)
        if committed is not None:
            from asmh.verify.build_jobs import expected_set_problem
            mismatch = expected_set_problem(expected, committed)
            if mismatch:
                raise PolicyDenied(f"system verification refused: {mismatch} (Fverify-02: the committed set is "
                                   "verified, never a caller's)")
        aid = start_attempt(self.engine, project_id, subject={"kind": "system_request", "id": request_id},
                            run_id=None, candidate=candidate, clock=self.clock)          # review CP16-01
        self._live.add(aid)
        run, ids = None, None
        try:
            # checkpoint 24 (FR-VR-07): the system verification is the release scope (K2 P12): the FULL applicable
            # suite runs, every candidate test at level 1 plus the protected suite of every in-scope criterion
            run = self.verifier.verify(repo=repo, commit=candidate, plan=plan, builder=SYSTEM_BUILDER,
                                       candidate_run=None, verifying_run=new_id("run"), release_scope=True)
            ids = self.publisher.publish(run, requirement_versions=requirement_versions, suite=suite,
                                         attempt_id=aid, obligation_criteria=obligation_criteria)
        except BaseException as e:
            finish_attempt(self.engine, project_id, aid, "ABORTED", clock=self.clock, reason=f"{type(e).__name__}: {e}",
                           executor=executor_of(run), evidence_ids=ids)
            raise
        finally:
            self._live.discard(aid)
        record_environment(self.engine, project_id, dict(run.executor))
        finish_attempt(self.engine, project_id, aid, "EXECUTED", clock=self.clock, executor=dict(run.executor),
                       evidence_ids=ids, outcome=run.outcome, tests=attempt_tests(run),
                       regression=attempt_regression(run), mutation=attempt_mutation(run),             # checkpoint 24: FR-VR-07
                       levels=level_selection(run))                                                    # VER-06
        crit = tuple(criteria) if criteria is not None else tuple(plan.criteria)
        outcome, problems, cli_ids, missing = self._judge(project_id, run, ids, plan, crit, expected, tuple(cli_criteria),
                                                          tuple(uncovered), tree)
        if expected is not None or committed is not None:
            # CP22-05: re-checked from committed state, whoever built the job (no alternate route); Fverify-02: over
            # the committed expected set
            from asmh.verify.build_jobs import current_unrouted
            oids = committed if committed is not None else [dict(e).get("id") for e in expected]
            unrouted = sorted(set(unrouted) | set(current_unrouted(self.engine, project_id, oids, phase=self.phase, timing=self.timing)))
        if tuple(unrouted):
            # CP22-05: an expected obligation with no route under the current approved criteria is never PASS
            problems = list(problems) + [f"obligations without a verification route (CP22-05): {list(unrouted)}"]
            outcome = "FAIL" if outcome == "FAIL" else "UNVERIFIABLE"
        plan_rec = None
        if self.test_plan_of is not None:
            # checkpoint 24 (FR-VR-29): the domain-mandatory checks of the plan in force decide too (module test_plan)
            from asmh.verify.test_plan import plan_problems
            with self.engine.store.read() as u:
                pp = self.test_plan_of(ReadView(u), project_id)
            envs = dict(self.environments_of() or {}) if self.environments_of is not None else {}
            run_checks = self.profile_checks.get(pp.profile) if pp.plan is not None else None
            found = dict(run_checks(repo, run.candidate.commit, plan)) if run_checks is not None else {}
            worst, pprobs, pfails, plan_rec = plan_problems(pp, envs, {c: r["outcome"] for c, r in found.items()})
            if found:
                plan_rec = {**plan_rec, "results": {c: dict(r) for c, r in sorted(found.items())}}
                pprobs = pprobs + [f"{c}: {r['detail']}"[:600] for c, r in sorted(found.items()) if r["outcome"] != "PASS"]
            if worst != "PASS":
                problems = list(problems) + pprobs
                outcome = "FAIL" if "FAIL" in (outcome, worst) else "UNVERIFIABLE"
        else:
            pfails = []
        qworst, qprobs, qfails, qrows = self.quality_of(project_id, repo, run.candidate.commit, aid, run) if self.quality_of is not None \
            else ("UNVERIFIABLE", self._unmeasured(project_id), [], [])
        if qprobs:                                    # one for every target that is not PASS
            problems, pfails = list(problems) + qprobs, pfails + qfails
            outcome = "FAIL" if "FAIL" in (outcome, qworst) else "UNVERIFIABLE"
        data = {"project_id": project_id, "request_id": request_id, "by": CONTROLLER["id"], "candidate": run.candidate.commit,
                "candidate_digest": run.candidate.digest, "environment_digest": record_digest(dict(run.executor)),
                "suite": dict(suite), "criteria": list(crit), "level2_criteria": list(plan.criteria),
                "cli_criteria": sorted(cli_criteria), "requirement_versions": dict(requirement_versions),
                "expected": sorted(e["id"] for e in expected or ()),
                "evidence": dict(sorted({**ids, **cli_ids}.items())), "criteria_without_evidence": missing,
                "gaps": list(run.gaps), "problems": problems, "outcome": outcome,
                # CP20-02 residual: the failure classes the controller itself observed, which the C13.10 rule labels
                # of system_failure diagnose for A's P11 route (no protected material: no test text or check name)
                "failures": sorted(({"level": r.level, "obligation_id": r.obligation_id, "criterion": r.criterion,
                                     "failure_class": r.failure_class} for r in run.results if r.outcome == "FAIL"),
                                   key=lambda f: (f["level"], str(f["obligation_id"]), str(f["criterion"]),
                                                  str(f["failure_class"])))
                + [{"level": 2, "obligation_id": f["obligation_id"], "criterion": None,
                    "failure_class": f["failure_class"]} for f in pfails],
                "verified_at": self.clock(), "attempt_id": aid,
                # checkpoint 24 (FR-VR-07): the release-scope regression run (scope, suite, per-test level 1 outcome)
                "regression": attempt_regression(run),
                "level_selection": level_selection(run),                                     # VER-06
                # checkpoint 24 (FR-VR-29): the test plan in force and its domain-mandatory check outcomes
                **({"test_plan": plan_rec} if plan_rec is not None else {}),
                **({"quality_targets": qrows} if qrows else {})}                       # S2.2.3: every target with its check and result
        rid = "art_" + request_id.split("_", 1)[-1]
        self.engine.put_record(SYSTEM_RECORD, rid, data, project_id=project_id, actor=dict(CONTROLLER),
                               idempotency_key=f"system:{request_id}")
        return data | {"id": rid}

    def _unmeasured(self, project_id: str) -> list[str]:
        from asmh.verify.quality_route import measured_by
        with self.engine.store.read() as u:
            view = ReadView(u)
            ids = sorted(p.entity_id for p in view.projections("requirement") if p.data.get("project_id") == project_id
                         and p.state == "APPROVED" and not p.data.get("stale") and measured_by(view, project_id, thaw(p.data)))
        return [f"QLT-1: requirement {i} was routed to the QUALITY gate, which this plane does not compose (fail closed)" for i in ids]

    def _judge(self, project_id: str, run: Any, ids: Mapping[str, str], plan: VerificationPlan, criteria: tuple,
               expected: Iterable[Mapping] | None, cli_criteria: tuple, uncovered: tuple, tree: str | None
               ) -> tuple[str, list[str], dict[str, str], list[str]]:
        """(outcome, problems, CLI evidence ids, in-scope criteria without supporting evidence). See ``verify``."""
        failed = sorted({f"{r.check}:{r.criterion or r.obligation_id or ''}" for r in run.results if r.outcome == "FAIL"})
        if expected is None:                                   # the strict rule (no design scope given)
            missing = sorted(set(criteria) - {r.criterion for r in run.results if r.level == 2 and r.obligation_id})
            problems = [f"no level 2 result for {missing}"] if missing else []
            outcome = ("PASS" if run.outcome == "PASS" and not missing and ids else
                       "FAIL" if run.outcome == "FAIL" else "UNVERIFIABLE")
            return outcome, problems + ([] if outcome == "PASS" else [f"run outcome {run.outcome}"]), {}, missing
        exp = [dict(e) for e in expected]
        problems = [f"FAILED: {failed}"] if failed else []
        errors = sorted({f"{r.check}:{r.criterion or r.obligation_id or ''}" for r in run.results if r.outcome == "ERROR"})
        if errors:
            problems.append(f"ERROR: {errors}")
        if without_level4(run.gaps):          # level 4 is decided on each task's candidate (checkpoint 19, S1.9.6)
            problems.append(f"gaps: {list(without_level4(run.gaps))}")
        if not any(r.level == 1 and r.check == "build" and r.outcome == "PASS" for r in run.results):
            problems.append("the clean build did not PASS")
        if uncovered:
            problems.append(f"in-scope criteria no test obligation covers (design incomplete): {list(uncovered)}")
        seen = run.observations({o: ids.get(o, f"system:{o}") for o in {r.obligation_id for r in run.results if r.obligation_id}})
        d = derive_obligations(exp, seen)
        if d.missing:
            problems.append(f"expected obligations not observed: {list(d.missing)}")
        if d.failing:
            problems.append(f"mandatory obligations not PASS: {list(d.failing)}")
        if not exp and not cli_criteria:
            problems.append("nothing to verify: no expected obligation and no CLI-only criterion (INV-14)")
        cli_ids: dict[str, str] = {}
        cli_missing: list[str] = []
        if cli_criteria:
            if self.product is None:
                why = [f"{c}: no product validation is composed for system verification" for c in cli_criteria]
            else:
                cli_ids, why = self.product.publish_system_cli_evidence(
                    project_id, tree=tree, candidate=run.candidate.commit, candidate_digest=run.candidate.digest,
                    criteria=cli_criteria)
            have = {k.partition("#")[2] for k in cli_ids}
            cli_missing = [c for c in cli_criteria if c not in have]
            problems += why
            if cli_missing:
                problems.append(f"CLI-only criteria without product-validation evidence: {cli_missing}")
        if not ids and not cli_ids:
            problems.append("no evidence was signed")
        observed = {e["id"] for e in exp} - set(d.missing)
        cover = {c for e in exp if e["id"] in observed for c in str(e.get("ref", "")).split(",") if c}
        missing = sorted((set(criteria) - set(cli_criteria) - cover) | set(cli_missing))
        # FR-07-4: an obligation that nothing decided (UNVERIFIABLE) is this verification's gap, not a failure of the product
        if failed or any(o["obligation_id"] in d.failing and o["outcome"] in ("FAIL", "ERROR") for o in seen):
            return "FAIL", problems, cli_ids, missing
        return ("PASS" if not problems else "UNVERIFIABLE"), problems, cli_ids, missing

    def recover(self, project_id: str) -> list[str]:
        """ABORT the project's STARTED system attempts that this controller does not run (crash recovery)."""
        return recover_attempts(self.engine, project_id, kind="system_request", live=set(self._live), clock=self.clock)

    def work(self, project_id: str, *, system_job: Callable[[Mapping], dict | None]) -> list[dict]:
        out = []
        self.recover(project_id)
        for r in self.pending(project_id):
            key = f"system-request:{r['request_id']}"
            if self.waits is not None and self.waits.held(project_id, key):
                out.append({"request": r["request_id"], "action": "HELD",
                            "reason": "the owner's escalation of this request's wait is open (not run until released)"})
                continue
            with self.engine.store.read() as u:
                unsigned = methods_awaited(ReadView(u), project_id, self.engine.confirmed_methods, phase=self.phase, timing=self.timing)
            if unsigned:               # the person's answer is open: no run whose result could not count
                out.append({"request": r["request_id"], "action": "AWAITING_HUMAN_REVIEW", "reason": unsigned})
                continue
            kw = system_job(r)
            if kw is None:
                out.append(self._waiting(project_id, key, r["request_id"], "an input of the system run is missing"))
                continue
            try:
                rec = self.verify(project_id, r["request_id"], **kw)
            except AsmhError as e:
                out.append(self._waiting(project_id, key, r["request_id"], f"{type(e).__name__}: {e}"))
                continue
            if self.waits is not None:
                self.waits.clear(project_id, key)
            out.append({"request": r["request_id"], "action": "VERIFIED", "outcome": rec["outcome"], "record": rec["id"]})
        for route in (self.on_failure, self.on_limitation, self.on_stale):
            if route is None:
                continue
            # every round, not only right after a FAIL: a crash between the record and P11 is routed on the next round
            # (the route fires at most once per record and only while the project is in VERIFICATION)
            routed = route(project_id)
            if routed:
                out.append(dict(routed))
        return out

    def _waiting(self, project_id: str, key: str, request_id: str, reason: str) -> dict:
        """Checkpoint 23 B7: a WAITING round of a system request, counted (durably) and escalated at the bound."""
        a = {"request": request_id, "action": "WAITING", "reason": reason}
        if self.waits is not None:
            b = self.waits.observe(project_id, key, reason, details={"system_request": request_id})
            a["bound"] = b
            if b["action"] != "WAIT_COUNTED":
                a["action"] = b["action"]
        return a


def _latest(view: Any, project_id: str) -> dict | None:
    recs = [thaw(p.data) | {"id": p.entity_id} for p in view.projections(f"record:{SYSTEM_RECORD}")
            if p.data.get("project_id") == project_id and p.data.get("by") == CONTROLLER["id"]]
    return max(recs, key=lambda d: (d["verified_at"], d["id"]), default=None)


def release_run(view: Any, project_id: str, commit: str) -> dict | None:
    """The latest verification of the whole product at exactly this commit, or None (FUN-1, RGR-1 and SEC-2 of a release)."""
    recs = [thaw(p.data) | {"id": p.entity_id} for p in view.projections(f"record:{SYSTEM_RECORD}")
            if p.data.get("project_id") == project_id and p.data.get("by") == CONTROLLER["id"] and p.data.get("candidate") == commit]
    return max(recs, key=lambda d: (d["verified_at"], d["id"]), default=None)


def latest_system_request(view: Any, project_id: str) -> str | None:
    """The project's latest project-subject verification request (P10 ``verification.enqueue(system)``): by enqueue time,
    then id, as ``system_failure`` orders them. None: the project was never sent to system verification."""
    reqs = [(str(r.data.get("enqueued_at") or ""), r.entity_id) for r in view.projections(f"record:{REQUEST_RECORD}")
            if r.data.get("project_id") == project_id and (r.data.get("subject") or {}).get("machine") == "project"]
    return max(reqs)[1] if reqs else None


def not_current_system_record(view: Any, project_id: str, rec: Mapping) -> list[str]:
    """cp22 Fverify-01 (K2 P12: system evidence of the release scope is PASS and CURRENT): why the system record ``rec``
    is not the verification of the project's product NOW, as coded outcomes ([] = it is). NOT_CURRENT_REQUEST: the
    project's latest system request is another one (the project re-entered VERIFICATION and the system worker has not
    served it yet; the worker serves recorded requests only, so a served record always has one).
    NOT_CURRENT_CANDIDATE: the integrated candidate (``integrated_baseline``: the latest verified baseline's merge
    commit, which names its tree) is another commit, or there is none."""
    out = []
    latest = latest_system_request(view, project_id)
    if latest is not None and latest != rec.get("request_id"):
        out.append("NOT_CURRENT_REQUEST")
    cand = integrated_candidate(view, project_id)
    if cand is None or cand != rec.get("candidate"):
        out.append("NOT_CURRENT_CANDIDATE")
    return out


def system_versions(view: Any, project_id: str, rec: Mapping, store: Any, policy_digest: str | None,
                    environment_digest: str | None, product_suite: tuple[str, str] | None = None):
    """CurrentVersions of a system record: the integrated candidate, the requirements, protected suite and policy in force,
    and (run 37) with ``product_suite`` = (ACTIVE manifest digest, product-validation environment digest) the product
    validation suite, current only in its own environment (B's suite_environments), for the CLI-only criteria records."""
    from asmh.thread.api import CurrentVersions
    _crit, versions = in_scope_criteria(view, project_id)
    suites = {SUITE_ID: store.suite_digest()} if store is not None else {}
    extra = {}
    if product_suite is not None:
        suites[PRODUCT_SUITE_ID] = product_suite[0]
        extra["suite_environments"] = {PRODUCT_SUITE_ID: product_suite[1]}
    return CurrentVersions(requirements=versions, source_commit=rec["candidate"],
                           artifact_digests=frozenset([rec["candidate_digest"]]), suites=suites,
                           # cp22 Fverify-07 / checkpoint 23 Fverify-03: the live environment (required), never the
                           # record's own one; None (unknown, or not the pinned one) leaves nothing current
                           environment_digest=environment_digest,
                           policy_bundle_digest=policy_digest, **extra)


def system_evidence(*, evidence_store_of: Callable[[str], Any], protected_store_of: Callable[[str], Any],
                    evidence_status: Callable[..., str], policy_digest_of: Callable[[str], str | None],
                    environment_digest_of: Callable[[], str | None] | None,
                    product_suite_of: Callable[[str], tuple[str, str] | None] | None = None
                    ) -> Callable[[Any, str], list[str]]:
    """Reader for A's ``system_evidence_current`` port: (view, project_id) -> outcomes of the latest system verification.
    Each cited evidence record counts with its signed outcome only while it verifies, is CURRENT (requirements in force,
    the integrated candidate, the protected suite and policy in force) and names that candidate; otherwise its status.
    A record whose criteria do not cover every in-scope criterion now, or that is not PASS itself, adds its outcome.
    Run 37: the CLI-only criteria records (suite PRODUCT_SUITE_ID) are current only with ``product_suite_of``
    (ProductValidation.product_suite) composed; without it they read STALE (fail closed)."""
    def outcomes(view: Any, project_id: str, commit: str | None = None) -> list[str]:
        """``commit`` (phase 4, a release): about the latest verification of exactly this commit, whatever was merged or asked since."""
        rec = _latest(view, project_id) if commit is None else release_run(view, project_id, commit)
        store = evidence_store_of(project_id)
        if rec is None or store is None:
            return []
        crit, _v = in_scope_criteria(view, project_id)
        out = [] if rec["outcome"] == "PASS" else [rec["outcome"]]
        # cp22 Fverify-01: the record must verify the CURRENT integrated candidate for the CURRENT system request (as
        # system_failure binds P11), never only its own candidate: a newer baseline or request makes it not current
        out += not_current_system_record(view, project_id, rec) if commit is None else []
        if set(crit) - set(rec["criteria"]):
            out.append("SCOPE_CHANGED")
        cur = system_versions(view, project_id, rec, protected_store_of(project_id), policy_digest_of(project_id),
                              environment_digest_of() if environment_digest_of is not None else None,
                              product_suite_of(project_id) if product_suite_of is not None else None)
        revoked = store.revoked_ids()
        for eid in rec["evidence"].values():
            try:
                e = store.get(eid)
            except AsmhError:
                out.append("NOT_FOUND")
                continue
            st = evidence_status(e, cur, revoked)
            out.append(e["result"]["outcome"] if st == "CURRENT" and e["subject"]["source_commit"] == rec["candidate"]
                       else st)
        return out if rec["evidence"] else out + ["NO_EVIDENCE"]
    def basis(view: Any, project_id: str) -> str | None:
        """CORE2-09: one digest over everything ``outcomes`` compares the latest record with. None: the live environment is
        unknown or not the pinned one, so nothing can be verified against it now."""
        rec = _latest(view, project_id)
        store = evidence_store_of(project_id)
        env = environment_digest_of() if environment_digest_of is not None else None
        if rec is None or store is None or env is None:
            return None
        product = product_suite_of(project_id) if product_suite_of is not None else None
        cur = system_versions(view, project_id, rec, protected_store_of(project_id), policy_digest_of(project_id), env, product)
        return record_digest({
            "criteria": sorted(in_scope_criteria(view, project_id)[0]), "candidate": integrated_candidate(view, project_id),
            "requirements": dict(cur.requirements), "suites": dict(cur.suites), "policy": cur.policy_bundle_digest,
            "environment": env, "product": list(product) if product is not None else None,
            "revoked": sorted(set(rec["evidence"].values()) & set(store.revoked_ids()))})
    outcomes.environment_digest_of = environment_digest_of      # Fverify-03: what the qualified runner checks
    outcomes.basis = basis
    return outcomes


def system_staleness(view: Any, project_id: str, outcomes: Callable[[Any, str], list[str]]) -> dict | None:
    """CORE2-09: the project's latest system verification when it PASSED, serves the latest system request, and its
    evidence is no longer all CURRENT (``outcomes``, the P12 reader): a protected test, policy bundle, verifier image,
    requirement or integrated candidate changed since, or evidence was revoked. K2 has no transition for it and nothing
    else runs a served request again. ``basis``: digest of what is in force now (None: unknown); ``rerun_basis``: the
    one for which this record itself was a re-run (None: it was not). None: nothing stale."""
    rec = _latest(view, project_id)
    if rec is None or rec["outcome"] != "PASS" or latest_system_request(view, project_id) != rec["request_id"]:
        return None
    bad = sorted({str(x) for x in outcomes(view, project_id)} - {"PASS"})
    if not bad:
        return None
    basis = getattr(outcomes, "basis", None)
    req = view.projection(f"record:{REQUEST_RECORD}", rec["request_id"])
    mine = req is not None and req.data.get("by") == CONTROLLER["id"]
    return {"record": rec["id"], "request_id": rec["request_id"], "candidate": rec.get("candidate"), "outcomes": bad,
            "basis": basis(view, project_id) if callable(basis) else None,
            "rerun_basis": req.data.get("rerun_basis") if mine else None}


def system_failure(view: Any, project_id: str) -> dict | None:
    """CP20-02 residual, for A's P11 route and its ``system_verification_failed`` guard: the project's LATEST system
    verification when it FAILED and serves the project's latest system request (a project that re-entered VERIFICATION
    since has a newer request, so an earlier failure never counts again), with the C13.10 diagnosis of the failure
    classes the controller recorded (RULE labels only: ``recovery.rule_labels`` then ``diagnosis.map_diagnosis``).
    ``failure_class`` is the diagnosed label when its recovery action is REPAIR, else None (not repairable: UNKNOWN,
    environment, policy ...). None when the latest record is not a FAIL of the current request."""
    from asmh.verify.diagnosis import map_diagnosis
    from asmh.verify.recovery import rule_labels
    rec = _latest(view, project_id)
    if rec is None or rec["outcome"] != "FAIL":
        return None
    if latest_system_request(view, project_id) != rec["request_id"]:
        return None
    classes = sorted({str(f["failure_class"]) for f in rec.get("failures") or () if isinstance(f, Mapping)
                      and f.get("failure_class")})
    diag = map_diagnosis(rule_labels(classes))
    return {"record": rec["id"], "request_id": rec["request_id"], "candidate": rec["candidate"],
            "failure_classes": classes, "diagnosis": diag,
            "failure_class": diag["label"] if diag["recovery_action"] == "REPAIR" else None}


def system_limitation(view: Any, project_id: str) -> dict | None:
    """Checkpoint 23 B7 (CR-DRAFT-D-system-verification-dead-end option A): the project's LATEST system verification
    when it is UNVERIFIABLE and serves the project's latest system request (K2 has no transition for it: P11 is for a
    repairable FAIL, P12 needs PASS). ``rerun_of``: the record whose automatic re-run this request is (None: the first
    run), read from the request record the verification controller wrote. None otherwise."""
    rec = _latest(view, project_id)
    if rec is None or rec["outcome"] != "UNVERIFIABLE":
        return None
    if latest_system_request(view, project_id) != rec["request_id"]:
        return None
    req = view.projection(f"record:{REQUEST_RECORD}", rec["request_id"])
    rerun_of = req.data.get("rerun_of") if req is not None and req.data.get("by") == CONTROLLER["id"] else None
    return {"record": rec["id"], "request_id": rec["request_id"], "candidate": rec.get("candidate"),
            "problems": [str(x)[:300] for x in (rec.get("problems") or ())][:10], "rerun_of": rerun_of}


def request_system_rerun(engine: Any, project_id: str, record_id: str, *, clock: Callable[[], str], reason: str,
                         generation: int = 0, basis: str | None = None) -> str:
    """Checkpoint 23 B7: a new project-subject verification request (as P10's ``verification.enqueue(system)`` records
    it) to run system verification again after record ``record_id``; deterministic id per (record, generation), created
    once (expected version 0: a concurrent second request is refused, never doubled). ``basis`` (CORE2-09): the digest of
    what is in force that the re-run answers. Returns the request id."""
    import hashlib
    rid = new_id("art", ms=0, rand=hashlib.sha256(f"rerun\x00{record_id}\x00{generation}".encode()).digest()[:10])
    with engine.store.read() as u:
        if u.projections.get(f"record:{REQUEST_RECORD}", rid) is not None:
            return rid
    try:
        engine.put_record(REQUEST_RECORD, rid, {"subject": {"machine": "project", "id": project_id}, "transition_id": "P10",
                                                "event_id": None, "scope": "system", "run_id": None,
                                                "enqueued_at": clock(), "by": CONTROLLER["id"], "reason": str(reason)[:300],
                                                "rerun_of": record_id, "rerun_generation": int(generation),
                                                **({"rerun_basis": basis} if basis else {})},
                          project_id=project_id, actor=dict(CONTROLLER), idempotency_key=f"system-rerun:{record_id}:{generation}")
    except Conflict:
        pass                                   # a concurrent route created it
    return rid


def system_failed(view: Any, project_id: str) -> bool:
    """For A's ``system_verification_failed`` (P11): the latest system verification FAILED (a repairable result)."""
    rec = _latest(view, project_id)
    return rec is not None and rec["outcome"] == "FAIL"


__all__ = ["SYSTEM_RECORD", "SystemVerification", "in_scope_criteria", "integrated_baseline", "integrated_candidate",
           "latest_system_request", "not_current_system_record", "request_system_rerun", "system_evidence", "system_failed", "system_failure",
           "system_jobs", "system_limitation", "system_scope", "system_staleness", "system_versions"]

