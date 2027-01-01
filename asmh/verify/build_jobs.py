"""The ``build_job`` port of VerificationController.work for IMPLEMENTATION and REPAIR tasks (C13.2, K2 T12).

``build_jobs(...)`` returns ``fn(request) -> verify_task keyword arguments | None`` derived from committed state only:

* candidate: the commit of the task's CURRENT run result (the builder run that moved it to VERIFYING); candidate_run = that
  run; verifying_run = a fresh run id of the controller's own job (separation, FR-VR-07);
* repo: ``repo_of(task data)`` (A: the increment workspace repository of the task);
* expected (C13.2): every test obligation of the CURRENT design compilation that covers one of the task's criteria; tier 2
  obligations require controller observation (CONTROLLER_OBSERVED evidence, black-box or controller-decided), every
  covering obligation is mandatory. A build task with criteria that no obligation covers gets an EMPTY expected set, which
  T12 refuses (INV-14: design incomplete), so it is returned rather than hidden;
* plan: task id, kind, risk class, criteria, the builder's claims (a K1 claim string supports exactly the one task
  criterion whose id it names; any other claim stays an unsupported-claim gap, which blocks T12), and the product's build and test interface from
  ``product_of(project_id)`` ({build_command, service_command, service_port, pythonpath, timeout_s}: the controller's
  trusted runtime configuration, never the candidate's);
* requirement_versions: the task's requirement refs, plus the current APPROVED version of the requirement of any criterion
  the plan adds from an expected obligation (run 31); the plan also names the obligations whose tests may run at all
  (``obligations``: the expected ones and those already verified on code it contains, never a later task's: VER-02); suite: {suite_id, digest} of the project's protected store.

Returns None (the worker reports WAITING, nothing recorded) while any input is missing: no run result with a commit, no
repo, no design compilation, no protected store or no product configuration.
"""
from __future__ import annotations

import re
from dataclasses import replace
from typing import Any, Callable, Iterable, Mapping

from asmh.arch.api import current_design_record
from asmh.core.api import RUNTIME_PHASE, PolicyDenied, ReadView, Unavailable, new_id, thaw
from asmh.verify import obligations as OBL
from asmh.verify.allowed_skips import mandatory_requirements
from asmh.verify.behaviour import expectations, with_machine
from asmh.verify.capabilities import unrouted_obligations
from asmh.verify.methods import methods_problem
from asmh.verify.native_verify import native_plan
from asmh.thread.api import CurrentVersions
from asmh.verify.obligations import cli_only_criteria
from asmh.verify.service import VerificationPlan
from asmh.verify.signed_evidence import PRODUCT_SUITE_ID, criterion_requirement
from asmh.verify.test_jobs import _compilation, suite_status

SUITE_ID = "protected"
BUILDER_KINDS = OBL.BUILDER_KINDS


def stated_contracts(comp: Mapping) -> tuple[tuple[str, Mapping], ...]:
    """(obligation id, contract) of the design's tier 2 obligations that state a behaviour in executable form."""
    return tuple(sorted(((o["id"], with_machine(o, comp.get("interfaces") or ())) for o in comp.get("test_obligations") or []
                         if o.get("tier") == 2 and expectations(o.get("contract"))), key=lambda x: x[0]))


def default_run_result(view: Any, task: Mapping, run_id: str) -> Mapping | None:
    """The K1 run result recorded on the task's current execution run (``result`` in its data), if any."""
    p = view.projection("execution_run", run_id) if run_id else None
    if p is None:
        return None
    d = thaw(p.data)
    r = d.get("result")
    return r if isinstance(r, Mapping) else None


def claims_of(result: Mapping, criteria) -> tuple[dict, ...]:
    """K1 claims are strings. A claim names the criterion it claims by its id (``req_<ULID>.AC<n>``); a claim that names
    none of the task's criteria cannot be supported by any result and stays a gap (C13.2 unsupported claims). An id ends where
    its number ends: a claim for ``.AC10`` does not name ``.AC1`` (SW1-14)."""
    out = []
    for c in result.get("claims") or []:
        text = str(c)
        named = [k for k in criteria if re.search(rf"(?<!\w){re.escape(k)}(?!\w)", text)]
        out.append({"text": text, "criterion": named[0] if len(named) == 1 else None})
    return tuple(out)


def verification_versions(engine: Any, store_of: Callable[[str], Any], *, policy_digest_of: Callable[[str], str | None],
                          environment_digest_of: Callable[[], str | None] | None,
                          product_suite_of: Callable[[str], tuple[str, str] | None] | None = None,
                          product_suite_was: Callable[[str, str], tuple[str, str] | None] | None = None
                          ) -> Callable[[str, Mapping], CurrentVersions]:
    """B's ``current_versions_of`` port from committed state (no test hook): (project_id, task data) -> CurrentVersions.

    * requirements: every APPROVED, non-stale requirement of the project at its version (a new version makes evidence
      bound to the old one STALE);
    * source_commit / artifact_digests: the frozen candidate the controller's verification job of the task's CURRENT run
      recorded (``verification_job``: candidate, candidate_digest); a job of another run counts as none;
    * suites: the protected store's digest NOW (a changed suite makes evidence STALE), not the digest the run recorded;
    * environment_digest: ``environment_digest_of()``, the live verification environment (EnvironmentCurrency
      .current_digest); REQUIRED (checkpoint 23 full review Fverify-03): never the digest the job recorded. None
      (passed explicitly) means no live environment is known: no evidence is current (fail closed);
      policy_bundle_digest: ``policy_digest_of(project_id)``.
    * product validation (run 32, CR-0018): ``product_suite_of(project_id)`` -> (ACTIVE manifest digest, product
      validation environment digest) or None (ProductValidation.product_suite): suite PRODUCT_SUITE_ID at that digest,
      current only in that environment (B's ``suite_environments``; K3 section 3), never in the verifier's.
    Anything unknown is left out, so B's evidence_status treats it as not current (fail closed)."""
    def versions(project_id: str, task_data: Mapping) -> CurrentVersions:
        d = thaw(task_data) or {}
        with engine.store.read() as u:
            reqs = {p.entity_id: int(p.data.get("version", 1)) for p in ReadView(u).projections("requirement")
                    if p.data.get("project_id") == project_id and p.state == "APPROVED" and not p.data.get("stale")}
        job = d.get("verification_job") if isinstance(d.get("verification_job"), Mapping) else {}
        mine = job.get("run_id") is not None and job.get("run_id") == d.get("current_run_id")
        store = store_of(project_id)
        env = environment_digest_of() if environment_digest_of is not None else None      # Fverify-03: never the job's
        suites = {SUITE_ID: store.suite_digest()} if store is not None else {}
        product = product_suite_of(project_id) if product_suite_of is not None else None
        extra = {}
        if product is not None:
            suites[PRODUCT_SUITE_ID] = product[0]
            extra["suite_environments"] = {PRODUCT_SUITE_ID: product[1]}
        return CurrentVersions(
            requirements=reqs, source_commit=job.get("candidate") if mine else None,
            artifact_digests=frozenset([job["candidate_digest"]]) if mine and job.get("candidate_digest") else frozenset(),
            suites=suites, environment_digest=env, policy_bundle_digest=policy_digest_of(project_id), **extra)

    def with_suites_of(project_id: str, cur: CurrentVersions, recorded: Mapping[str, Iterable[str]]) -> CurrentVersions:
        """``cur`` for a verified baseline whose evidence was recorded with the suites ``recorded`` (suite id -> digests). A test or a
        manifest added since says what the NEXT increment must meet, not that the baseline was verified wrongly, and that increment can
        only start from the baseline: so a suite that only grew, and an earlier registered manifest, stay in force for it. A suite whose
        tests were changed or taken away does not, nor does any other environment or policy."""
        suites, envs = dict(cur.suites), dict(cur.suite_environments or {})
        store = store_of(project_id)
        for d in recorded.get(SUITE_ID, ()):
            if store is not None and d != suites.get(SUITE_ID) and store.suite_grew_from(d):
                suites[SUITE_ID] = d
        for d in recorded.get(PRODUCT_SUITE_ID, ()):
            was = product_suite_was(project_id, d) if product_suite_was is not None and d != suites.get(PRODUCT_SUITE_ID) else None
            if was is not None:
                suites[PRODUCT_SUITE_ID], envs[PRODUCT_SUITE_ID] = was
        return replace(cur, suites=suites, suite_environments=envs)
    versions.with_suites_of = with_suites_of
    versions.environment_digest_of = environment_digest_of      # Fverify-03: what the qualified runner checks
    return versions


LIVE_EXCLUDED = ("CANCELLED", "INVALIDATED")


def live_tasks(view: Any, project_id: str) -> dict[str, dict]:
    """The project's tasks in force: {id: {kind, acceptance_criteria_refs, depends_on}}, all that says which obligation each one verifies."""
    return {t.entity_id: {"kind": t.data.get("kind"), **{k: list(t.data.get(k) or ()) for k in ("acceptance_criteria_refs", "depends_on")}}
            for t in view.projections("task") if t.data.get("project_id") == project_id and t.state not in LIVE_EXCLUDED}


def downstream_criteria(view: Any, task_id: str, project_id: str) -> set[str]:
    """Criteria realised by the live build tasks that depend, directly or transitively, on ``task_id``."""
    return OBL.downstream_criteria(live_tasks(view, project_id), task_id)


def task_expected(view: Any, compilation: Mapping, task_id: str, task: Mapping, *,
                  phase: int = RUNTIME_PHASE) -> list[dict]:
    """C13.2 required obligations of one build task (run 19, three IMPLEMENTATION tasks from the planner): the test
    obligations covering the task's OWN criteria. An obligation that also covers a criterion realised by a task that
    depends on this one (it comes later in the plan) is verified there, not here, so the first task is never held to
    behaviour its successors build. When that would leave the task with no obligation at all, nothing is dropped (an
    empty set is never verifiable, INV-14): such a plan has tasks that cannot be verified on their own."""
    return OBL.expected_of({**live_tasks(view, task["project_id"]), task_id: task}, compilation, task_id, phase=phase)


def regression_obligations(view: Any, compilation: Mapping, task_id: str, task: Mapping, *, phase: int = RUNTIME_PHASE) -> set[str]:
    """VER-02: the obligations other tasks already verified on code this run contains: those of the SUCCEEDED build tasks
    it depends on (directly or transitively: it was leased on their merged work) and, once the task itself SUCCEEDED (its
    merge tree), of every build task whose merge request is MERGED. Their tests filed under a criterion the run looks at
    stay in it as regression tests."""
    pid = task["project_id"]
    tasks = {t.entity_id: t for t in view.projections("task") if t.data.get("project_id") == pid}
    up, frontier = set(), set(task.get("depends_on") or ())
    while frontier:
        up |= frontier
        frontier = {x for t in frontier if t in tasks for x in tasks[t].data.get("depends_on") or ()} - up
    if task_id in tasks and tasks[task_id].state == "SUCCEEDED":
        up |= {m.data.get("task") for m in view.projections("record:merge_request")
               if m.data.get("project_id") == pid and m.data.get("status") == "MERGED"}
    return {e["id"] for t in sorted(x for x in up if x in tasks and x != task_id) if tasks[t].state == "SUCCEEDED"
            and tasks[t].data.get("kind") in BUILDER_KINDS
            for e in task_expected(view, compilation, t, thaw(tasks[t].data), phase=phase)}


def committed_task_expected(engine: Any, task_id: str) -> list[str] | None:
    """Checkpoint 23 full review Fverify-02: the ids of the obligations a build task must verify, derived from committed
    state (the task record and the project's CURRENT design compilation, task_expected: what build_jobs gives), never
    from a caller. None: not a build task, or no current valid design (the caller's set is then re-routed as given,
    and current_unrouted refuses every id without a design)."""
    with engine.store.read() as u:
        view = ReadView(u)
        t = view.projection("task", task_id)
        if t is None:
            return None
        d = thaw(t.data)
        if d.get("kind") not in BUILDER_KINDS:
            return None
        comp, _why = _compilation(current_design_record(view, d["project_id"]))
        if comp is None:
            return None
        return sorted(e["id"] for e in task_expected(view, comp, task_id, d, phase=engine.deployed_phase))


def expected_set_problem(given: Any, committed: list[str]) -> str | None:
    """Fverify-02: why a caller's expected obligation set is not the committed one (None: it is): absent, missing ids
    or extra ids."""
    if given is None:
        return f"no expected obligation set was given; the committed set is {committed}"
    ids = [dict(e).get("id") if isinstance(e, Mapping) else e for e in given]
    missing, extra = sorted(set(committed) - set(ids)), sorted({str(i) for i in ids} - set(committed))
    if missing or extra or len(ids) != len(set(ids)):
        return (f"the expected obligation set is not the one derived from committed state (missing {missing}, "
                f"extra {extra}, given {len(ids)} for {len(committed)} committed)")
    return None


def current_unrouted(engine: Any, project_id: str, obligation_ids: Any, *, phase: int = 1, timing: Any = None) -> list[str]:
    """CP22-05: the routing reasons of the listed obligations under the project's CURRENT design compilation and
    APPROVED criteria texts, read from committed state (never from a caller's arguments): what verify_task and
    SystemVerification.verify re-check, so a caller that builds its own job cannot skip the route rule. No current
    valid design: every listed obligation is unrouted (fail closed)."""
    ids = sorted(set(obligation_ids or ()))
    if not ids:
        return []
    from asmh.verify.product_loop import criteria_texts
    with engine.store.read() as u:
        view = ReadView(u)
        comp, why = _compilation(current_design_record(view, project_id))
        texts = criteria_texts(view, project_id)
        unsigned = methods_problem(view, project_id, engine.confirmed_methods, phase=phase, timing=timing) if comp is not None else None
    if comp is None:
        return [f"{o}: no current design compilation to route against ({why})" for o in ids]
    return [*unrouted_obligations(comp, ids, criteria_texts=texts, phase=phase, timing=timing), *([unsigned] if unsigned else [])]


def awaited_reviews_open(view: Any, task: Mapping) -> list[str]:
    """The approvals of the level 4 human semantic reviews the task's current run was set aside for that are still
    REQUESTED (failure_route._await_review); [] when none (decided, lapsed, or another run)."""
    sets = [x for x in task.get("superseded_obligation_sets") or [] if isinstance(x, Mapping)]
    last = sets[-1] if sets else {}
    if not last.get("awaiting_review") or last.get("run_id") != task.get("current_run_id"):
        return []
    out = []
    for w in last["awaiting_review"]:
        a = view.projection("approval", str(w.get("approval"))) if isinstance(w, Mapping) else None
        if a is not None and a.state == "REQUESTED":
            out.append(a.entity_id)
    return sorted(out)


def _models_in_force(view: Any, project_id: str) -> list[Mapping]:
    """The newest reviewed threat model and every model submitted after it that nobody has reviewed yet (V-IB-02): an open
    model adds what it names and never takes away what the reviewed one says. No review yet: every model."""
    from asmh.verify.threat_model import ThreatModelRegistry
    log = ThreatModelRegistry.from_view(view, project_id)._log
    submitted = {r.id: r.seq for r in reversed(log)}                    # a review is a second record of the same id
    reviewed = [r for r in log if r.reviewed_by is not None]
    done = {r.id for r in reviewed}
    newest = max(reviewed, key=lambda r: submitted[r.id], default=None)
    after = submitted[newest.id] if newest is not None else 0
    return ([newest.model] if newest is not None else []) + [r.model for r in log if r.id not in done and r.seq > after]


def security_trigger(view: Any, project_id: str, criteria: Any, comp: Mapping | None, interfaces: Any = ()) -> tuple[bool, str]:
    """LLD C13.4 "security-relevant change" (level 3) of the committed records: (whether verifying `criteria` is one, why or why
    not); the plan carries the sentence into the attempt's record. The rule is asmh/verify/security_relevance.py (VER-06)."""
    from asmh.req.api import security_answer
    from asmh.verify.security_relevance import relevance
    reqs: dict[str, Mapping] = {}
    parents: dict[str, Mapping] = {}
    for rid in sorted({criterion_requirement(c) for c in criteria or ()}):
        p = view.projection("requirement", rid)
        if p is None:
            continue
        reqs[rid] = thaw(p.data)
        ref = reqs[rid].get("parent") or (reqs[rid].get("derived_from") or {}).get("parent")
        up = view.projection("requirement", str((ref or {}).get("id") if isinstance(ref, Mapping) else ref or ""))
        if up is not None and up.data.get("project_id") == project_id:
            parents[rid] = thaw(up.data)
    answers = {rid: security_answer(view, project_id, rid, d) for rid, d in reqs.items()}
    return relevance(reqs, criteria or (), comp=comp, models=_models_in_force(view, project_id), answers=answers, interfaces=interfaces, parents=parents)


def sign_in_facts(view: Any, project_id: str, profiles: Any) -> dict[str, Any]:
    """CR-0132 point 3, from the committed records: {"needed": what asmh/verify/signed_in.py says of the approved requirements, the design and the
    threat models, "threat": {"models", "missing"}, for the verification controller's service, which has the first two itself, "sources": (requirements,
    design, models), as a person is asked about them when nothing is needed (asmh/verify/sign_in_review.py)}."""
    from asmh.req.api import security_answer
    from asmh.verify.signed_in import signed_in_interfaces
    from asmh.verify.threat_model import ThreatModelRegistry, needs_threat_model, requirements_digest
    reqs = {p.entity_id: thaw(p.data) for p in view.projections("requirement") if p.data.get("project_id") == project_id and p.state == "APPROVED"}
    answers = {r: security_answer(view, project_id, r, d) for r, d in reqs.items()}
    now, why = ThreatModelRegistry.from_view(view, project_id).current(requirements_digest(view, project_id))
    threat = {"models": [thaw(m) for m in _models_in_force(view, project_id)], "missing": why if now is None and needs_threat_model(profiles) else ""}
    design, _ = _compilation(current_design_record(view, project_id))
    return {"needed": signed_in_interfaces(reqs, answers, design, threat["models"], missing_model=threat["missing"]), "threat": threat,
            "sources": (reqs, design, threat["models"])}


def start_commit(engine: Any, task_id: str, project_id: str, candidate: str) -> str | None:
    """The commit a task's work began with: its recorded checkout of the verified baseline; in a project that never integrated (one
    shared development clone), the commit that was checked out there when the task was first leased (V-WB-03: C02's start tree;
    asmh.verify.regression.first_start_tree). None: nothing was recorded, or there was no commit yet: the commit before the candidate."""
    from asmh.adapters.api import increment_record
    from asmh.verify.regression import first_start_tree
    rec = increment_record(engine, task_id)
    if rec is not None:
        return str(rec["workspace_commit"])
    head = (first_start_tree(engine, project_id, task_id) or {}).get("head")
    return head if head != candidate else None


def build_jobs(engine: Any, *, repo_of: Callable[[Mapping], Any], product_of: Callable[[str], Mapping | None],
               protected_store_of: Callable[[str], Any],
               run_result_of: Callable[[Any, Mapping, str], Mapping | None] = default_run_result,
               phase: int = 1, timing: Any = None) -> Callable[[Mapping], dict | None]:
    def job(request: Mapping) -> dict | None:
        tid = request["subject"]["id"]
        with engine.store.read() as u:
            view = ReadView(u)
            t = view.projection("task", tid)
            if t is None:
                return None
            d = thaw(t.data)
            if d.get("kind") not in BUILDER_KINDS:
                return None
            run_id = d.get("current_run_id")
            result = run_result_of(view, d, run_id)
            comp, _why = _compilation(current_design_record(view, d["project_id"]))
            expected = task_expected(view, comp, tid, d, phase=engine.deployed_phase) if comp is not None else None
            regression = regression_obligations(view, comp, tid, d, phase=engine.deployed_phase) if comp is not None else set()
            approved = {p.entity_id: int(p.data.get("version", 1)) for p in view.projections("requirement")
                        if p.data.get("project_id") == d["project_id"] and p.state == "APPROVED" and not p.data.get("stale")}
            open_reviews = awaited_reviews_open(view, d)
            security = security_trigger(view, d["project_id"], d.get("acceptance_criteria_refs"), comp,
                                        [str(r.get("id") if isinstance(r, Mapping) else r) for r in d.get("interface_refs") or ()])
            mandatory = mandatory_requirements(view, d["project_id"])
            # CP22-05: every expected obligation still has a route under the CURRENT approved criteria (the same
            # texts P07, submit and the TEST_REVIEW analysis route with)
            if comp is not None and expected:
                from asmh.verify.product_loop import criteria_texts
                unrouted = unrouted_obligations(comp, [e["id"] for e in expected],
                                                criteria_texts=criteria_texts(view, d["project_id"]), phase=phase, timing=timing)
            else:
                unrouted = []
        if unrouted:
            # deterministic: the controller's bounded refusal (flow._verification_error: recorded, then T10
            # UNRECOVERABLE with the reason, escalated), never a PASS on tests admitted under an older routing
            raise PolicyDenied(f"verification refused: obligations without a verification route under the current "
                               f"approved criteria (CP22-05): {unrouted}")
        if open_reviews:
            # checkpoint 19 (S1.9.6): this run's level 4 waits for a human semantic review; verifying again before it
            # is decided would only ask the same question
            raise Unavailable(f"level 4 awaits the human semantic review (approvals {open_reviews})")
        if not isinstance(result, Mapping) or not result.get("commit") or comp is None:
            return None
        pid = d["project_id"]
        repo, product, store = repo_of(d), product_of(pid), protected_store_of(pid)
        if repo is None or not product or store is None or not product.get("build_command"):
            return None
        all_criteria = tuple(d.get("acceptance_criteria_refs") or ())
        # CR-0018: a CLI-only criterion has no protected test; the MERGE_CANDIDATE product-validation journey verifies it,
        # so level 2 does not look for one and a claim naming it is left to that journey (never a pass here)
        cli_only = cli_only_criteria(comp.get("interfaces"), phase=engine.deployed_phase)
        # VER-02: a criterion covered only by obligations left to a later task (task_expected) is verified there: like a
        # CLI-only one, level 2 does not look for a test of it here and a claim naming it is left to that task
        covered = [(o["id"], set(o.get("criteria") or ())) for o in comp.get("test_obligations") or []]
        mine = {e["id"] for e in expected or ()}
        deferred = {c for c in all_criteria if any(c in cs for _o, cs in covered)
                    and not any(c in cs for o, cs in covered if o in mine)} - set(cli_only)
        criteria = tuple(c for c in all_criteria if c not in cli_only and c not in deferred)
        # run 29: a protected test is filed under ONE criterion of its obligation; an expected obligation that also covers
        # a criterion of another task (TO-HEALTH: health + port) has its test filed there, so level 2, which selects
        # tests by criterion, must also run the obligation's other (served) criteria or the obligation is never observed
        covers = {o["id"]: tuple(o.get("criteria") or ()) for o in comp.get("test_obligations") or []}
        extra = sorted({c for e in expected or () for c in covers.get(e["id"], ())} - set(criteria) - set(cli_only))
        # run 31: evidence binds the version of the requirement its criterion belongs to. The task's refs pin its own
        # requirements; an added criterion of another requirement binds that requirement's current APPROVED version,
        # and one whose requirement is not APPROVED (draft, superseded, stale) is never run (fail closed: an obligation
        # left undecided by it is re-verified, then ends the task with the reason, never an endless wait)
        versions = {r["id"]: int(r["version"]) for r in d.get("requirement_refs") or []}
        unapproved = sorted({criterion_requirement(c) for c in extra} - set(versions) - set(approved))
        extra = [c for c in extra if criterion_requirement(c) not in unapproved]
        versions.update({criterion_requirement(c): approved[criterion_requirement(c)] for c in extra
                         if criterion_requirement(c) not in versions})
        criteria += tuple(extra)
        tier2 = [e["id"] for e in expected or () if e.get("requires_controller_observation")]
        if tier2 and hasattr(store, "obligation_status"):
            with engine.store.read() as u:      # E2E-04: and every criterion they serve has a test of its own
                st = suite_status(ReadView(u), pid, comp, store, tier2, purpose=f"level 2 inputs of task {tid}",
                                  phase=engine.deployed_phase)
            waiting = sorted(o for o in tier2 if st.get(o) != "READY")
            if waiting:
                # run 26 item 2: an obligation without a usable protected test is the test side's work (order_missing
                # orders or reworks it); verifying now would only miss it and end the builder's task
                raise Unavailable(f"protected tests not ready for obligations {waiting}: "
                                  f"{ {o: st.get(o, 'MISSING') for o in waiting} }")
        claims = tuple(c for c in claims_of(result, all_criteria) if c["criterion"] not in cli_only
                       and c["criterion"] not in deferred)
        # run 32: the criteria each expected obligation's evidence is signed for (all it covers in the approved design,
        # except CLI-only ones, which only the product-validation journey verifies (CR-0018), and those of requirements
        # with no APPROVED version); level 2 and the claim check judge a criterion by the same rule (cp58)
        ob_crit = {e["id"]: [c for c in covers.get(e["id"], ()) if c not in cli_only
                             and criterion_requirement(c) in versions] for e in expected or ()}
        plan = VerificationPlan(
            task_id=tid, task_kind=d["kind"], risk_class=d.get("risk_class", "MEDIUM"), criteria=criteria,
            build_command=tuple(product["build_command"]), pythonpath=tuple(product.get("pythonpath") or (".",)),
            timeout_s=int(product.get("timeout_s", 300)),
            claims=claims,
            service_command=tuple(product.get("service_command") or ()), service_port=int(product.get("service_port", 8080)),
            configuration=tuple(dict(c) for c in comp.get("configuration") or ()),      # CR-0020 declared settings
            service_port_setting=product.get("port_setting"),                        # run 38 (trusted product config)
            obligation_criteria=tuple((o, tuple(cs)) for o, cs in sorted(ob_crit.items())),
            native=native_plan(product, phase, mandatory),                           # S2.7.4 (None: a Python product)
            obligations=tuple(sorted(mine | regression)),
            security_relevant=security[0], security_reason=security[1],             # level 3 (VER-06)
            project_id=pid,                                                         # level 4 review binding
            obligation_contracts=stated_contracts(comp),                             # S2.7.5 (used from phase 2)
            start_commit=start_commit(engine, tid, pid, str(result["commit"])))     # CR-0088
        return {"candidate": result["commit"], "repo": repo, "plan": plan,
                "builder": {"id": d.get("role") or "builder", "kind": "agent_role"},
                "candidate_run": run_id, "verifying_run": new_id("run"),
                "expected": expected,
                "requirement_versions": versions,
                "obligation_criteria": ob_crit,
                "suite": {"suite_id": SUITE_ID, "digest": store.suite_digest()}}
    return job


__all__ = ["SUITE_ID", "security_trigger", "awaited_reviews_open", "current_unrouted", "build_jobs", "downstream_criteria",
           "regression_obligations", "task_expected", "claims_of", "default_run_result", "verification_versions"]
