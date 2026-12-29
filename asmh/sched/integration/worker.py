"""Merge path on committed state (S1.17.1 with S1.17.12; LLD C03.10, C03.13, C13.2; K2 I01).

``merge_checks(engine, ...)`` builds the integration controller's ``MergeChecks`` from committed state only, so the
controller's merge decision (at authorisation and again at the I01 claim) reads the same facts the K2 guards read:

* ``task``: the task's K2 state and the candidate the verification controller froze (``verification_job.candidate``);
* ``obligations``: ``verification_outcome`` over the task's ``obligation_set`` (recorded by the verification controller),
  every observation re-resolved in B's signed evidence store against the versions in force (review A08);
* ``evidence``: the signed records the obligation set cites, as {id, outcome, current, candidate, obligation_id};
  unreadable records are reported with ``current`` False and their reason;
* ``trajectory_open``: non-PASS trajectory-monitor verdicts the controller recorded on the task (``monitor_audit``), and
  for a builder task a current run without the controller's trusted audit (D's ``monitor_open``; a WAIT),
  plus, with the port ``platform_trajectory_of(task_id)`` (phase 2 S2.7.2, SR-26: the composition root's
  ``ControlPlane.trajectory_of``), the unreviewed MANDATORY trajectory-constraint FAILs over the controller event log;
* ``undeclared_dependencies``: the port ``undeclared_dependencies_of(task_id, candidate)`` (C19.5 dependency admission);
  without it, every dependency manifest the candidate changed against its merge base with the target counts as never
  admitted (fail closed; nothing changed = nothing undeclared); ``outside_code_of`` (from phase 2) adds the forms that are no manifest;
* ``constraint_graph``: the port ``constraint_graph_of(task_id, tree, commit, target)``; without it, a task whose requirements carry
  prohibitions gets "UNEVALUATED" (refused) and a task with none has no constraint graph (None). Phase 1 composes
  ``ProductValidation.prohibition_review`` (CR-0017: the human judged source review of this merge tree);
* ``product_validation``: the port ``product_validation_of(project_id)`` (D's ProductValidationService.merge_check);
  without it the check refuses unless every interface of the CURRENT design is of a kind a running product does not
  expose (library, numeric routine, data entity, state machine, configuration: nothing runnable to validate); a design
  that cannot be read refuses too;
* ``policy_allows`` / ``policy_version``: passed through (B's policy decision and version).

``IntegrationWorker(controller_of, verifier, job_of=..., clock=...).work(project_id)`` drives every merge request of the
project one step per round and returns one action per request:

* AWAITING_VERIFICATION, task SUCCEEDED: with ``candidate_source_of(task_id) -> workspace repository path`` (a builder in
  a sandbox without network or repository mount), first fetch exactly the requested commit into the host as the
  request's source branch (``IntegrationController.bring_candidate``: create-only ref, recorded on the request; a
  missing commit or a branch at another commit refuses the request); then verify the exact merge tree in the isolated executor (``verify_merge_tree``),
  record it on the request as the integration controller; with ``product`` (asmh.verify.product_loop.ProductValidation) and a
  design with runtime interfaces, wait for QA's runtime manifest, then run the MERGE_CANDIDATE product validation session of
  that merge tree (C13.24, K04); then ``authorise`` (MERGE intent) -> AUTHORISED, or REFUSED with the decision's reasons
  (a failing session, a CONFLICT merge tree);
* AUTHORISED: the MERGE intent is executed by A's side-effect executor; once it is CONFIRMED or RECONCILED, ``reconcile``
  -> MERGED (baseline recorded by the controller) or MISMATCH (incident); an ABORTED or MISMATCH intent is reported;
* anything else (task not SUCCEEDED, no verification job input yet, intent still in flight): WAITING with the reason;
  MERGED, MISMATCH and REFUSED requests are settled and produce nothing. Repeating a round changes nothing;
* an unexpected error of one request never keeps the later ones from being driven: a refusal is that request's WAITING reason
  (counted), and an infrastructure failure or a fault of the plane is raised once every request had its turn.
"""
from __future__ import annotations

import logging
import subprocess
from types import SimpleNamespace
from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record
from asmh.core.api import AsmhError, Conflict, Outage, PolicyDenied, ReadView, Unavailable, ValidationError, new_id, thaw
from asmh.req.api import tree_entries
from asmh.sched.integration import intake
from asmh.sched.integration.controller import (DEPENDENCY_MANIFESTS, DEPS_FILE, INTEGRATION_CONTROLLER,
                                               HOST_HUMAN_WAITS, WAIT, IntegrationController, MergeNotReady, MergeSuperseded, MergeChecks,
                                               is_dependency_manifest, refusal_kind)
from asmh.sched.nversion import Selector
from asmh.sched.parallel.integration import with_beside
from asmh.sched.waits import integration_incident_wait_key
from asmh.verify.api import CONTROLLER as VERIFY_CONTROLLER
from asmh.verify.api import MONITOR_AUDIT as MONITOR
from asmh.verify.api import (RUNTIME_INTERFACE_KINDS, ExecutorUnavailable, ProductValidation, resolved_observations, verification_outcome,
                             verify_merge_tree)
from asmh.verify.api import Reason, j03_undecided, measured_by, monitor_open
from asmh.verify.api import design_compilation as _compilation
from asmh.verify.api import gate_checks

log = logging.getLogger("asmh.sched.integration.worker")

CHECK_ERROR = "DEPENDENCY_CHECK_ERROR"      # checkpoint 24: the check could not run (a wait), not an undeclared package

INTENT_DONE = ("CONFIRMED", "RECONCILED")
# K6 subject of the merge-boundary dependency re-check (B's policy fixtures use the same shape for this controller)
MERGE_SUBJECT = {"principal": INTEGRATION_CONTROLLER["id"], "kind": "service", "role": "integration_controller"}
INTENT_FAILED = ("ABORTED", "MISMATCH")
RETURN_RECORD = "integration_return"     # a refused merge request whose SUCCEEDED task went back to planning (T20)
MAX_INTEGRATION_RETURNS = 2              # per project; past it the owner decides (ESCALATION_NEEDED)
# V-H2-02: a request that stopped after its commit reached the target branch -> the kind of its incident
AFTER_MERGE = {"MISMATCH": "MERGE_TREE_MISMATCH", "EVIDENCE_NOT_CURRENT": "MERGED_EVIDENCE_NOT_CURRENT"}
# SW3-04, V-H2-02: only the owner's decision moves such a request on
STOPPED = frozenset({"REFUSED", "INTENT_ABORTED", *AFTER_MERGE})
OUTSIDE_COMMIT = "CONFLICT with an outside commit"      # CORE2-10: first words of the refusal reason that names it
MAX_J03_RUNS = 3                         # cp22 Fverify-05: undecided merge-tree verifications per target revision
# checkpoint 23 B7: actions of a request that make no progress and are counted as its persistent wait
COUNTED_WAITS = frozenset({"WAITING", "INTENT_MISMATCH"})
TASK_ENDED_NOT_SUCCEEDED = frozenset({"FAILED_TERMINAL", "CANCELLED", "INVALIDATED", None})


def monitor_findings(task_data: Mapping) -> list[str]:
    """The non-PASS trajectory-monitor verdicts the verification controller recorded on the task (open findings)."""
    return [f"{e.get('run_id')}: {e.get('pattern_set')} {e.get('outcome')}" for e in task_data.get(MONITOR) or []
            if e.get("outcome") != "PASS"]


def _task(engine: Any, task_id: str):
    with engine.store.read() as u:
        return ReadView(u).projection("task", task_id)


def merge_checks(engine: Any, *, evidence_store_of: Callable[[str], Any], evidence_status: Callable[..., str],
                 current_versions_of: Callable[[str, Mapping], Any], policy_allows: Callable[[str, str], bool],
                 policy_version: Callable[[], str], protected_store_of: Callable[[str], Any] | None = None,
                 product_validation_of: Callable[[str], Callable[[str, str], tuple] | None] | None = None,
                 undeclared_dependencies_of: Callable[[str, str], list] | None = None,
                 constraint_graph_of: Callable[[str, str, str, str], str | None] | None = None,
                 host_of: Callable[[str], Any] | None = None, target_branch: str = "main",
                 dependency_check_of: Callable[[str], Callable[..., list] | None] | None = None,
                 dependency_subject: Mapping | None = None,
                 platform_trajectory_of: Callable[[str], list] | None = None,
                 quality_targets_of: Callable[..., list] | None = None,
                 outside_code_of: Callable[[Any, str, str], list] | None = None,
                 repository_host_of: Callable[[str], Any] | None = None,
                 licences: Callable[[str, str, str], list] | None = None) -> MergeChecks:
    """The integration controller's MergeChecks from committed state (see the module docstring). ``protected_store_of``
    is accepted for the composition root's symmetry; the suite in force reaches the checks through
    ``current_versions_of`` (D's verification_versions reads the same store)."""

    def data(task_id: str) -> dict | None:
        p = _task(engine, task_id)
        return None if p is None else dict(thaw(p.data), _state=p.state)

    def task(task_id: str) -> Mapping:
        d = data(task_id)
        if d is None:
            return {}
        job = d.get("verification_job") or {}
        cand = job.get("candidate") if job.get("by") == VERIFY_CONTROLLER["id"] else None
        # checkpoint 24 (S1.9.3 retry path): a verification job of an EARLIER run of the task is not the task's current
        # candidate: once the task was retried (T13, T14, a new run), the new run's candidate is not recorded until the
        # controller's job of that run is, so the new run's merge request waits instead of being closed SUPERSEDED
        # against the refused candidate it replaces (the earlier run's request is superseded once the new job names
        # another commit)
        run = d.get("current_run_id")
        if cand is not None and job.get("run_id") and run and job.get("run_id") != run:
            cand = None
        return {"state": d["_state"], "candidate": cand}

    def isolation(task_id: str) -> str:
        d = data(task_id) or {}
        job = d.get("verification_job") or {}
        return str(job.get("isolation") or "UNDECLARED") if job.get("by") == VERIFY_CONTROLLER["id"] else "UNDECLARED"

    def resolved(d: Mapping) -> tuple[dict | None, list[dict], str | None]:
        obs = d.get("obligation_set")
        if not isinstance(obs, Mapping) or obs.get("by") != VERIFY_CONTROLLER["id"]:
            return None, [], "no obligation set recorded by the verification controller"
        store = evidence_store_of(d["project_id"])
        cur = current_versions_of(d["project_id"], d)
        return obs, resolved_observations(obs.get("observed") or [], store, cur, candidate=obs.get("candidate"),
                                          evidence_status=evidence_status), None

    def obligations(task_id: str):
        d = data(task_id)
        if d is None:
            return SimpleNamespace(outcome="FAIL", reasons=(f"unknown task {task_id}",))
        obs, observed, why = resolved(d)
        if obs is None:
            return SimpleNamespace(outcome="FAIL", reasons=(why,))
        return verification_outcome(obs.get("expected") or [], observed, d.get("kind"),
                                    {"source_commit": obs.get("candidate")})

    def evidence(task_id: str) -> list:
        d = data(task_id)
        if d is None:
            return []
        obs, _o, _why = resolved(d)
        if obs is None:
            return []
        store = evidence_store_of(d["project_id"])
        cur = current_versions_of(d["project_id"], d)
        try:
            revoked = set(store.revoked_ids()) if store is not None else None
        except AsmhError:
            revoked = None
        out = []
        for o in obs.get("observed") or []:
            eid = o.get("evidence_id")
            if not eid:
                continue
            row = {"id": eid, "obligation_id": o.get("obligation_id"), "current": False, "candidate": None,
                   "outcome": None}
            if store is None or revoked is None:
                row["resolution"] = "no readable evidence store (fail closed)"
            else:
                try:
                    rec = store.get(eid)
                except AsmhError as e:
                    row["resolution"] = f"not signed evidence in the store ({type(e).__name__})"
                else:
                    st = evidence_status(rec, cur, revoked)
                    row.update(outcome=rec["result"]["outcome"], candidate=rec["subject"]["source_commit"],
                               criterion=(rec["subject"].get("requirement") or {}).get("criterion_id"),       # what it shows, and since when (CR-0122)
                               at=rec["created_at"], current=st == "CURRENT", status=st)
            out.append(row)
        return out

    def trajectory_open(task_id: str) -> list:
        # checkpoint 28: D's monitor_open also counts a builder task's CURRENT run without the verification
        # controller's trusted audit as open (the audit is written after T06; a missing one is never "no match")
        with engine.store.read() as u:
            view = ReadView(u)
            p = view.projection("task", task_id)
            if p is None:
                return [f"unknown task {task_id}"]
            out = list(monitor_open(view, p))
        return out + (list(platform_trajectory_of(task_id)) if platform_trajectory_of else [])

    def undeclared(task_id: str) -> list:
        t = task(task_id)
        cand = t.get("candidate")
        if cand is None:
            return [Reason(CHECK_ERROR, f"no frozen candidate for {task_id}: dependencies cannot be checked (fail closed)")]
        if undeclared_dependencies_of is not None:
            return list(undeclared_dependencies_of(task_id, cand))
        d = data(task_id) or {}
        host = host_of(d.get("project_id")) if host_of else None
        if host is None:
            return [Reason(CHECK_ERROR, "no dependency admission reader and no repository host composed (fail closed)")]
        try:
            changed = host.changed_paths(host.head(target_branch), cand)
            outside = list(outside_code_of(host, host.head(target_branch), cand)) if outside_code_of is not None else []
        except AsmhError as e:
            return [Reason(CHECK_ERROR, f"the candidate's changes cannot be read ({type(e).__name__}): fail closed")]
        # B's section 9: the ROOT asmh.deps.json is the one sanctioned declaration of admitted dependencies; when a
        # dependency controller is composed for the project it checks that file on the exact merge tree (dependencies
        # below), so it is not "undeclared". Every other manifest, and any nested asmh.deps.json, is still flagged;
        # without a controller the root declaration is flagged too (nothing could verify it: fail closed)
        checked = dependency_check_of is not None and dependency_check_of(d.get("project_id")) is not None
        return sorted(p for p in changed if is_dependency_manifest(p, host.file_reader(cand)) and not (checked and p == DEPS_FILE)) + outside

    def requirements(task_id: str) -> list[dict]:
        d = data(task_id) or {}
        with engine.store.read() as u:
            v = ReadView(u)
            return [thaw(p.data) for r in d.get("requirement_refs") or []
                    if (p := v.projection("requirement", r["id"])) is not None]

    def constraint_graph(task_id: str, tree: str, commit: str, target: str) -> str | None:
        if constraint_graph_of is not None:
            return constraint_graph_of(task_id, tree, commit, target)
        if any(r.get("prohibitions") for r in requirements(task_id)):
            return "UNEVALUATED (the task's requirements carry prohibitions and no constraint-graph evaluator is composed)"
        return None

    def product_validation(task_id: str, tree: str) -> tuple:
        d = data(task_id) or {}
        pid = d.get("project_id")
        check = product_validation_of(pid) if product_validation_of and pid else None
        if check is not None:
            return check(task_id, tree)
        with engine.store.read() as u:
            comp, why = _compilation(current_design_record(ReadView(u), pid)) if pid else (None, "unknown task")
        if comp is None:
            return False, f"product validation cannot be decided: {why} (fail closed)", None
        runtime = sorted({i.get("kind") for i in comp.get("interfaces") or []} & set(RUNTIME_INTERFACE_KINDS))
        if runtime or not comp.get("interfaces"):
            return False, (f"the design declares product interfaces {runtime} and no product validation is composed "
                           "(fail closed)"), None
        return True, "the current design declares no product interface: nothing runnable to validate", None

    def dependencies(task_id: str, tree: Any) -> list:
        """Review CP16-04: B's dependency controller on the EXACT merge tree (``dependency_check_of(pid)`` ->
        ``merge_check(tree_dir, subject=...)``; the controller exports the tree); [] = every declared dependency is
        admitted. The K6 subject is the integration controller's (``dependency_subject`` overrides it)."""
        pid = (data(task_id) or {}).get("project_id")
        check = dependency_check_of(pid) if pid else None
        if check is None:
            return [f"no dependency controller for project {pid!r}: the merge tree cannot be checked (fail closed)"]
        subject = dict(dependency_subject or MERGE_SUBJECT, task_id=task_id)
        return list(check(tree, subject=subject))

    def quality_targets(task_id: str, tree: str, merge_request: str | None = None) -> list:
        pid = (data(task_id) or {}).get("project_id")
        if quality_targets_of is not None:
            return list(quality_targets_of(pid, tree, task_id, merge_request))
        with engine.store.read() as u:
            v = ReadView(u)
            return [Reason("QUALITY_NOT_MEASURED", f"QLT-1: requirement {p.entity_id} was routed to the QUALITY gate, which "
                                                   "this plane does not compose (fail closed)")
                    for p in v.projections("requirement") if p.data.get("project_id") == pid and p.state == "APPROVED"
                    and measured_by(v, pid, thaw(p.data))]

    def repository_host(task_id: str, commit: str, target_revision: str) -> list:
        """S3.1.1: the pull request's own conditions; a project without a repository host has none."""
        adapter = repository_host_of((data(task_id) or {}).get("project_id"))
        return [] if adapter is None else list(adapter.review(task_id, commit, target_revision))

    return MergeChecks(task=task, host=repository_host if repository_host_of is not None else None, quality_targets=quality_targets, obligations=obligations, evidence=evidence, trajectory_open=trajectory_open,
                       undeclared_dependencies=undeclared, constraint_graph=constraint_graph,
                       product_validation=product_validation, policy_allows=policy_allows, policy_version=policy_version,
                       isolation=isolation, licences=licences,
                       dependencies=dependencies if dependency_check_of is not None else None)


class IntegrationWorker:
    """One round of the integration controller's own work for a project (see the module docstring).

    ``job_of(task_id)`` returns the verification inputs of the task's candidate ({plan, builder, candidate_run}, e.g.
    D's build_jobs output for {"subject": {"id": task_id}}) or None (WAITING)."""

    def __init__(self, controller_of: Callable[[str], IntegrationController | None], verifier: Any, *,
                 job_of: Callable[[str], Mapping | None], clock: Callable[[], str],
                 product: ProductValidation | None = None, candidate_source_of: Callable[[str], Any] | None = None,
                 waits: Any = None, publisher: Any = None,
                 mutation_scope_of: Callable[[str, str, Any], Mapping | None] | None = None,
                 repository_host_of: Callable[[str], Any] | None = None,
                 outdated_of: Callable[[str, str], str | None] | None = None):
        self.repository_host_of = repository_host_of      # S3.1.1: project -> RepositoryHostAdapter or None (the one merge_checks gets)
        # P2-IR03 (phase 2): why what the request's verification measured counts no more (another environment, design, requirement or protected test)
        self.outdated_of = outdated_of
        self.mutation_scope_of = mutation_scope_of        # owner decision 8 of 2026-12-24 (RepositoryUnderstanding.mutation_scope)
        self.controller_of, self.verifier, self.job_of, self.clock = controller_of, verifier, job_of, clock
        self.product, self.candidate_source_of = product, candidate_source_of
        # CR-0030 (FR-VR-09 integration baseline): the verification controller's evidence publisher of the project
        # (composed by the verification plane). With it every merge-tree verification is a recorded attempt with signed
        # per-test evidence (asmh.verify.integration verify_merge_tree); None: none is recorded (no integration
        # baseline for the tasks leased on the merge, fail closed)
        self.publisher = publisher
        # checkpoint 23 B7: A's bounded waits (asmh.sched.waits.WaitBounds). A request that keeps WAITING with no owner
        # ask open (a WAIT-class refusal, missing inputs, an intent that does not settle ...) is counted durably per
        # request and, at the bound (rounds or plane-clock time), the project is held and the owner gets ONE
        # escalation; the request is then not driven at all until the owner releases it (no accidental merge when the
        # condition clears by itself). None = not composed (waits are reported only, the old behaviour)
        self.waits = waits

    def _attest(self, ctl: IntegrationController, job: Mapping) -> dict:
        """CR-0030: the attempt and evidence inputs of verify_merge_tree (the task's verification job: requirement
        versions, suite, obligation criteria) when a publisher is composed; {} otherwise."""
        if self.publisher is None or ctl.engine is None or not job.get("requirement_versions") or not job.get("suite"):
            return {}
        return {"engine": ctl.engine, "publisher": self.publisher, "clock": self.clock,
                "requirement_versions": job["requirement_versions"], "suite": job["suite"],
                "obligation_criteria": job.get("obligation_criteria"), "approved_inputs": job.get("approved_inputs")}

    @staticmethod
    def _intent_state(engine: Any, intent_id: str) -> str | None:
        with engine.store.read() as u:
            p = u.projections.get("side_effect_intent", intent_id)
        return None if p is None else p.state

    def work(self, project_id: str) -> list[dict]:
        ctl = self.controller_of(project_id)
        if ctl is None:
            return [{"action": "WAITING", "reason": "no integration controller composed for the project"}]
        if self.publisher is not None and ctl.engine is not None:
            # CR-0030 (CP16-01 for merge-tree attempts): an integration attempt left STARTED by a crash is ABORTED (the
            # project's one integration worker runs its merge-tree verifications inside work(), so none is live here)
            from asmh.verify.api import recover_attempts
            recover_attempts(ctl.engine, project_id, kind="merge_request", clock=self.clock)
        out: list[dict] = self._host_refreshed(project_id)
        if ctl.engine is not None:
            out += intake.ask(ctl.engine, self.waits, ctl.host, project_id,                          # CR-0151
                              adapter=None if self.repository_host_of is None else self.repository_host_of(project_id))
        outage: BaseException | None = None
        # FR-02-1: a merge whose baseline is not written comes first, and while it is not, nothing else is merged: the next merge's
        # baseline would be older than this one, and work would start from a tree without it
        requests = ctl.project_requests()
        unwritten = {i for i, m in requests.items() if m.status == "MERGED" and ctl.baseline_missing(m)}
        merging = None
        for mr_id, mr in sorted(requests.items(), key=lambda x: (x[0] not in unwritten, x[0])):
            if merging is not None and (m := ctl.project_requests()[merging]).status == "MERGED" and ctl.baseline_missing(m):
                unwritten.add(merging)                  # merged in this round, and the baseline's write failed
            merging = mr_id if mr.status == "AUTHORISED" else None
            if unwritten and mr_id not in unwritten:
                break
            a = {"merge_request": mr_id, "task": mr.task}
            key = f"merge:{mr_id}"
            if self.waits is not None and mr.status in ("AWAITING_VERIFICATION", "AUTHORISED") \
                    and self.waits.held(project_id, key):
                out.append(dict(a, action="HELD", reason="the owner's escalation of this request's wait is open "
                                                         "(not driven until released)"))
                continue
            try:
                if mr.status == "AWAITING_VERIFICATION":
                    a.update(self._integrate(ctl, project_id, mr_id, mr))
                elif mr.status == "AUTHORISED":
                    a.update(self._settle(ctl, mr_id, mr))
                elif mr_id in unwritten:
                    ctl.record_baseline(mr)
                    unwritten.discard(mr_id)
                    a.update(action="MERGED", intent=mr.intent, merge_commit=mr.reconciliation.merge_commit)
                elif mr.status == "REFUSED" and self._return_unfinished(ctl, project_id, mr_id, mr):
                    # cp22 Fverify-08: a counted return whose T20 a crash interrupted is finished (not counted again)
                    a.update(self._refused(ctl, project_id, mr_id, mr, list(mr.refusal)))
                elif mr.status in STOPPED and (step := self._stopped(ctl, project_id, mr_id, mr, key)) is not None:
                    a.update(step)                      # SW3-04: the owner's decision on a stopped request
                else:
                    continue
            except Outage as e:             # SW2-04: as an outage of the plane's own tooling below
                outage = outage or e
                continue
            except Unavailable as e:
                # cp22 Fverify-07: a dependency of the decision (the verification environment's identity) cannot be
                # read: this request's decision is not taken this round (fail closed); the other requests and the
                # control plane go on
                a.update(action="WAITING", reason=f"Unavailable: {e.detail}")
            except (ExecutorUnavailable, OSError, subprocess.SubprocessError) as e:
                # an outage of the plane's own tooling: reported to the caller (the conductor waits it out) once the other
                # requests had their round; no wait of this request is counted for it
                outage = outage or e
                continue
            except Exception as e:  # noqa: BLE001 - SW2-05: contained to this request, counted, never a success
                # a refusal or a fault nobody foresaw on ONE request never blocks the others: it is this request's wait,
                # counted, and at the bound the owner is asked about it
                log.warning("merge request %s of project %s: %s: %s", mr_id, project_id, type(e).__name__, e,
                            exc_info=not isinstance(e, AsmhError))
                a.update(action="WAITING", reason=f"{type(e).__name__}: {e}"[:1000], error=type(e).__name__)
            try:
                out.append(self._bounded(project_id, key, a))
            except AsmhError as e:          # the wait could not be written this round: the next round counts it
                out.append(dict(a, bound_error=f"{type(e).__name__}: {e}"[:500]))
        if outage is not None:
            raise outage
        return out

    def _host_refreshed(self, project_id: str) -> list[dict]:
        """S3.1.1: commits that others put on the host's release branch are brought in once per round, before anything is integrated on it.
        A rewritten history is this project's counted wait (the owner is asked at the bound). An unreachable host stops nothing here: the
        pull request's own conditions then refuse the merge (HOST_UNREACHABLE)."""
        adapter = None if self.repository_host_of is None else self.repository_host_of(project_id)
        if adapter is None:
            return []
        try:
            got = dict(adapter.refresh())
        except (AsmhError, OSError, subprocess.SubprocessError) as e:
            log.warning("repository host of project %s: %s: %s", project_id, type(e).__name__, e)
            return [{"action": "HOST_NOT_READ", "reason": f"{type(e).__name__}: {e}"[:500]}]
        if got.get("action") == "REWRITTEN":
            return [self._bounded(project_id, "host:release-branch", {"action": "WAITING", "host": "REWRITTEN", "reason": got["reason"]})]
        if self.waits is not None:
            self.waits.clear(project_id, "host:release-branch")
        return [got] if got.get("action") == "OUTSIDE_COMMITS" else []

    def _delivered(self, ctl: IntegrationController, project_id: str, mr_id: str, mr, integrated: str | None) -> dict | None:
        """S3.1.1 (FR-IN-02): the verified candidate's branch and pull request on the repository host, with the ids of its requirements and
        its evidence. ``integrated``: the merge commit the integration verification ran on, which the pull request shows when the release branch
        moved on since the candidate began. None: done, or no host. A refusal about the candidate itself (a coded PLAN reason: the pull request was closed, the
        candidate changes the host's automation) sends the task back to planning; anything else is a wait of this request."""
        adapter = None if self.repository_host_of is None else self.repository_host_of(project_id)
        if adapter is None:
            return None
        t = _task(ctl.engine, mr.task)
        evidence = [e["id"] for e in ctl.checks.evidence(mr.task) if e.get("current") and e.get("candidate") == mr.requested_commit
                    and e.get("outcome") == "PASS"]
        try:
            adapter.deliver(mr.task, mr.requested_commit, requirement_ids=[r["id"] for r in t.data.get("requirement_refs") or []],
                            evidence_ids=evidence, integrated=integrated)
        except PolicyDenied as e:
            why = list((e.extensions or {}).get("issues") or [])
            if not why or any(refusal_kind(r) == WAIT for r in why):
                return {"action": "WAITING", "reason": f"the pull request may not be written: {e}"}
            cur = ctl._get(mr_id)
            cur.status, cur.refusal = "REFUSED", why
            ctl._put(cur, "refused")
            return self._refused(ctl, project_id, mr_id, cur, why)
        except Unavailable as e:                         # an outage of the host too: it is not one of the plane's own tooling
            return {"action": "WAITING", "reason": f"the pull request is not on the repository host as it has to be yet: {e.detail}"}
        except Conflict as e:                            # the release branch moved on, or somebody else moved the task's branch
            return {"action": "WAITING", "reason": f"the pull request does not fit the repository host's branches: {e}"}
        return None

    def _stopped(self, ctl: IntegrationController, project_id: str, mr_id: str, mr, key: str) -> dict | None:
        """SW3-04: one round of a request that stopped (REFUSED past its return bound, INTENT_ABORTED, or V-H2-02: MISMATCH
        or EVIDENCE_NOT_CURRENT after its commit reached the branch) while its task is still SUCCEEDED and unmerged. Nothing else moves such a task, so the owner's decision must reach it:

        * GRANTED (this request's own escalation, its binds digest compared by WaitBounds; the hold released), used once: a
          refused request gets one more return to planning (T20), a request stopped by an outside commit (CORE2-10) or by
          aborted intents is integrated again from the start. After the merge call (V-H2-02) the grant never declares the
          commit on the branch good: the candidate is integrated, verified and reconciled again on the branch as it is
          now, or, when its evidence is still not current, its task goes back to planning for a new build;
        * open or DENIED: nothing (the ask is pending, or listed by ``WaitBounds.denied``); a lapsed ask is asked again;
        * never asked (a stop between the refusal and the ask): asked now.

        None: nothing to do. A request whose task moved on is history, never driven."""
        if self.waits is None or ctl.engine is None:
            return None
        t = ctl.checks.task(mr.task) or {}
        if t.get("state") != "SUCCEEDED" or ctl.superseded(mr_id) is not None or any(
                o.status != "SUPERSEDED" and o.task == mr.task and i != mr_id and i > mr_id
                for i, o in ctl.project_requests().items()):
            return None
        aborted, kind = mr.status == "INTENT_ABORTED", AFTER_MERGE.get(mr.status)
        if aborted or kind:
            key = integration_incident_wait_key({"kind": kind or "MERGE_INTENT_ABORTED", "target_branch": mr.target_branch,
                                                 "intent": mr.intent, "merge_request": mr_id})
        dec = self.waits.owner_decision(project_id, key)
        if dec is not None and dec[0] == "GRANTED":
            stale = ctl.evidence_problems(mr) if mr.status == "EVIDENCE_NOT_CURRENT" else []
            if not stale and (aborted or kind or self._outside_conflict(mr)):
                ctl.reopen(mr_id, approval=dec[1])
                self.waits.dispose(project_id, key, approval=dec[1])
                return {"action": "OPENED_AGAIN", "approval": dec[1],
                        "reason": "the owner's decision: integrated again on the current target"}
            out = self._refused(ctl, project_id, mr_id, mr, stale or list(mr.refusal), granted=dec[1])
            if out["action"] == "RETURNED_TO_PLANNING":
                self.waits.dispose(project_id, key, approval=dec[1])
            return out
        if dec is not None or self.waits.held(project_id, key):
            return None
        if aborted:                                     # the incident's own ask: the project's incident port makes it
            ctl.open_incident({"kind": "MERGE_INTENT_ABORTED", "target_branch": mr.target_branch, "merge_request": mr_id,
                               "intent": mr.intent, "aborted_intents": len(ctl.aborted_intents(mr_id))})
            return {"action": "ESCALATED", "intent": mr.intent, "reason": "; ".join(mr.refusal)}
        if kind:                                        # opened with the finding itself (reconcile): asked there
            return None
        return self._refused(ctl, project_id, mr_id, mr, list(mr.refusal))

    @staticmethod
    def _outside_conflict(mr) -> bool:
        """The request was stopped by a conflict with a commit from outside (recorded with the refusal)."""
        return any(str(r).startswith(OUTSIDE_COMMIT) for r in mr.refusal)

    @staticmethod
    def _counted(a: Mapping) -> bool:
        """A round that did not move the request on (checkpoint 23 F-core-03 N1): a WAITING round, an intent that did
        not settle (INTENT_MISMATCH, INTENT_FAILED, ...) or a refused return that could not be recorded. Such a round
        counts toward the bound; it never resets it (an alternating WAITING / error subject is still escalated)."""
        act = str(a.get("action") or "")
        return act in COUNTED_WAITS or act.startswith("INTENT_") or (act == "REFUSED" and bool(a.get("return_error")))

    def _bounded(self, project_id: str, key: str, a: dict) -> dict:
        """Checkpoint 23 B7: count a silent wait of the request, escalate a spent return bound, clear on progress."""
        if self.waits is None:
            return a
        if a.get("action") in ("ESCALATION_NEEDED", "UNDECIDED"):
            b = self.waits.escalate(project_id, key, str(a.get("reason") or "integration return bound spent"),
                                    details={"merge_request": a.get("merge_request"), "task": a.get("task"),
                                             **({"session": a["session"]} if a.get("session") else {}),
                                             "reasons": [str(r)[:300] for r in a.get("reasons") or ()][:10]})
            return dict(a, bound=b, escalation=b.get("escalation"))
        if self._counted(a) and not a.get("owner_ask") and not a.get("task_bounded"):
            b = self.waits.observe(project_id, key, str(a.get("reason") or a.get("action")),
                                   details={"merge_request": a.get("merge_request"), "task": a.get("task")})
            a = dict(a, bound=b)
            if b["action"] != "WAIT_COUNTED":
                a["action"] = b["action"]
            return a
        self.waits.clear(project_id, key)
        return a

    def _run_again(self, project_id: str, key: str) -> str | None:
        """The undecided product session the owner's GRANTED escalation of this request names: it runs once more."""
        if self.waits is None or not self.waits.owner_granted(project_id, key):
            return None
        return (((self.waits.record(project_id, key) or {}).get("escalation") or {}).get("details") or {}).get("session")

    def _selector(self, ctl: IntegrationController) -> Selector:
        """The N-version selection with this controller's readers; a commit that is not in the host yet has no measurement."""
        def measure(commit: str) -> dict | None:
            try:
                return gate_checks.tree_sizes(tree_entries(ctl.host.repo, commit)) or None
            except ValidationError:
                return None
        return Selector(ctl.engine, clock=self.clock, evidence=ctl.checks.evidence, obligations=ctl.checks.obligations, measure=measure,
                        waits=self.waits)

    def _integrate(self, ctl: IntegrationController, project_id: str, mr_id: str, mr) -> dict:
        # cold review 4 N4-03: a request that is no longer for its task's current candidate is closed SUPERSEDED (no
        # T20, no integration return); only a refusal of the CURRENT candidate goes back to planning
        sup = self._superseded(ctl, mr_id)
        if sup is not None:
            return sup
        t = ctl.checks.task(mr.task) or {}
        if t.get("state") != "SUCCEEDED":
            # a task still in its own K2 lifecycle is bounded by it (attempts, leases, T15 escalation): not counted
            # here; an ended task (or none) leaves the request waiting for nothing, which is counted (B7)
            return {"action": "WAITING", "reason": f"task {mr.task} is {t.get('state')}, not SUCCEEDED",
                    "task_bounded": t.get("state") not in TASK_ENDED_NOT_SUCCEEDED}
        if self.candidate_source_of is not None and mr.fetched is None:
            src = self.candidate_source_of(mr.task)
            if src is None:
                return {"action": "WAITING", "reason": f"no workspace repository for task {mr.task} yet"}
            try:
                ctl.bring_candidate(mr_id, src)
            except PolicyDenied as e:
                sup = self._superseded(ctl, mr_id, refused=True)
                if sup is not None:
                    return sup
                return self._refused(ctl, project_id, mr_id, mr,
                                     list((e.extensions or {}).get("issues") or [str(e)]))
        group = self._selector(ctl).gate(project_id, mr.task)       # FR-TG-11, FR-TG-13: at most the selected candidate of a group is merged
        if group is not None and group["action"] == "NOT_SELECTED":
            ctl.supersede(mr_id, group["reason"])
            return {"action": "SUPERSEDED", "reasons": [group["reason"]]}
        if group is not None:
            return group
        cur = mr.integration
        head = ctl.host.head(mr.target_branch)
        rerun = cur is not None and cur.record["target_revision"] == head and j03_undecided(cur)
        if rerun and self._j03_runs(ctl, mr_id, head) >= MAX_J03_RUNS:
            # cp22 Fverify-05: the merge tree stayed undecided MAX_J03_RUNS times on this target revision: refused
            # like a failed merge tree (back to planning, bounded by MAX_INTEGRATION_RETURNS, then the owner decides)
            why = (f"J03: the merge tree stayed undecided in {MAX_J03_RUNS} verifications on target revision "
                   f"{str(head)[:12]} (run {cur.run_outcome})")
            mr.status, mr.refusal = "REFUSED", [why]
            ctl._put(mr, "refused")
            return self._refused(ctl, project_id, mr_id, mr, [why])
        if self.outdated_of is not None and cur is not None and cur.record["target_revision"] == head and cur.outcome == "PASS" \
                and (old := self.outdated_of(project_id, mr_id)):
            if self._j03_runs(ctl, mr_id, head) >= MAX_J03_RUNS:         # nothing against the candidate: a counted wait, then the owner is asked
                return {"action": "WAITING", "reason": f"QLT-1: the merge tree was verified {MAX_J03_RUNS} times on this target revision, and {old}"}
            rerun = True
        if cur is None or cur.record["target_revision"] != head or rerun:
            try:
                job = self.job_of(mr.task)
            except Outage:
                raise
            except Unavailable as e:
                return {"action": "WAITING", "reason": str(e)}
            if not job:
                return {"action": "WAITING", "reason": "no verification inputs for the candidate yet"}
            job = with_beside(ctl.engine, project_id, mr.task, job)      # FR-TG-09: the tests of BOTH sides on the merged tree (phase 5)
            # a re-verification of the same merge tree is a new version of its record (distinct digest, counted)
            iv = verify_merge_tree(ctl.host, self.verifier, project_id=project_id,
                                   version=1 + (self._j03_runs(ctl, mr_id, head) if rerun else 0), created_at=self.clock(),
                                   merge_request=mr_id, task_id=mr.task, candidate=mr.requested_commit,
                                   target_branch=mr.target_branch, plan=job["plan"], builder=job["builder"],
                                   candidate_run=job.get("candidate_run"), verifying_run=new_id("run"),
                                   expected=job.get("expected"), mutation_scope_of=self.mutation_scope_of,
                                   **self._attest(ctl, job))
            ctl.record_integration(mr_id, iv)
            cur = iv
        if self.product is not None and cur.outcome == "PASS" and self.product.runtime_interfaces(project_id):
            ok, why = self.product.manifest_ready(project_id)
            if not ok:
                return {"action": "WAITING", "reason": why}
            # a non-PASS session makes authorise refuse below (merge_check reads the same persisted session)
            s = self.product.validate_merge_tree(project_id, ctl.host, tree=cur.record["tree"],
                                                 target_revision=cur.record["target_revision"],
                                                 candidate=mr.requested_commit,
                                                 again=self._run_again(project_id, f"merge:{mr_id}"))
            # run 39 (CR-0017): a session left UNVERIFIABLE by a human source review still REQUESTED waits for the human
            # (authorise would refuse the request for good); once decided, validate_merge_tree runs the session again
            pending = self.product.awaiting_review(project_id, s)
            if pending:
                return {"action": "WAITING", "reason": f"awaiting the human judged review of the source (approvals "
                                                       f"{pending}) on merge-tree session {s.id}",
                        "owner_ask": list(pending)}          # an explicit human ask is open (bounded by its expiry)
            if (doubts := self.product.undecided(project_id, s)):      # V-XDD-01: the same session every round, so it is asked now
                return {"action": "UNDECIDED", "session": s.id, "reasons": doubts,
                        "reason": f"the product check of the merged tree is undecided (session {s.id}): {'; '.join(doubts)[:600]}. GRANTED runs "
                                  "it once more; before that QA can sign a runtime manifest that decides it (correction-packet.json)"}
            # run 32 (CR-0018): a PASSing session is the evidence of the task's CLI-only criteria (signed, per criterion)
            ids, why = self.product.publish_cli_evidence(project_id, s, candidate=mr.requested_commit, task_id=mr.task)
            note = {k: v for k, v in (("cli_evidence", ids), ("cli_evidence_missing", why)) if v}
        else:
            note = {}
        # a side-effect intent on the target that is not reconciled yet is a wait, not a reason to refuse this request
        # for good (authorise still refuses while it is open; the reconciler settles it)
        open_n = ctl.unreconciled_intents(mr.target_branch, mr_id)
        if open_n > 0:
            return {"action": "WAITING", "reason": f"{open_n} side-effect intents on {mr.target_branch} are not "
                                                   "reconciled yet (merge policy: reconcile first)", **note}
        if cur.outcome == "PASS" and (undelivered := self._delivered(ctl, project_id, mr_id, mr, cur.commit)) is not None:
            return {**undelivered, **note}
        try:
            iid = ctl.authorise(mr_id)
        except MergeNotReady as e:
            why = list((e.extensions or {}).get("issues") or [str(e)])
            people = {getattr(r, "code", None) for r in why} <= HOST_HUMAN_WAITS       # a person is asked on the host: not counted
            return {"action": "WAITING", "reason": "; ".join(why), **({"owner_ask": why} if people else {}), **note}
        except MergeSuperseded as e:
            return {"action": "SUPERSEDED", "reasons": list((e.extensions or {}).get("issues") or [str(e)]), **note}
        except PolicyDenied as e:
            # A's cp21 review: an authorisation refusal is final for this request (REFUSED: a reason inherent to the
            # candidate, N3-07), so the SUCCEEDED task goes back to planning with the reasons, like a refused candidate fetch (bounded, then the owner decides)
            return {**self._refused(ctl, project_id, mr_id, mr,
                                    list((e.extensions or {}).get("issues") or [str(e)])), **note}
        return {"action": "AUTHORISED", "intent": iid, **note}

    @staticmethod
    def _superseded(ctl: IntegrationController, mr_id: str, *, refused: bool = False) -> dict | None:
        """N4-03: close the request SUPERSEDED when it is no longer for its task's current candidate (see
        IntegrationController.superseded). ``refused``: bring_candidate already marked it REFUSED; it is re-marked
        SUPERSEDED with both reasons so the planner never reads it as a refusal of the task's candidate."""
        why = ctl.superseded(mr_id)
        if why is None:
            return None
        if refused:
            mr = ctl._get(mr_id)
            if mr is not None and mr.status == "REFUSED":
                mr.status, mr.refusal = "SUPERSEDED", [why, *mr.refusal]
                ctl._put(mr, "superseded")
        else:
            ctl.supersede(mr_id, why)
        return {"action": "SUPERSEDED", "reasons": [why]}

    def _refused(self, ctl: IntegrationController, project_id: str, mr_id: str, mr, reasons: list,
                 granted: str | None = None) -> dict:
        """Run 29: a merge request whose candidate commit could not be brought into the host after its task SUCCEEDED
        (the builder's workspace lacks it, or its branch was taken) never waits silently. The refusal is recorded on the
        task (``integration_refusal``: merge request and reasons, which the planner reads) and the task is invalidated by
        K2 T20, whose effect opens a PLANNING task for it (LLD C03.4). Bounded: at most MAX_INTEGRATION_RETURNS such
        returns per project; past that the request stays REFUSED and the action is ESCALATION_NEEDED (the owner
        decides); nothing is retried automatically. ``granted`` (SW3-04): the owner's GRANT of that escalation, which
        allows this one return (kept on its record, so it never uses up the project's own bound).

        CORE2-10: a CONFLICT with a commit that somebody else put on the target branch is not the builder's to solve: a
        new build starts from the last verified baseline, which does not hold that commit, and would conflict again. The
        owner is asked at the first such conflict; the GRANT integrates the same candidate again."""
        from asmh.core.api import Command
        out = {"action": "REFUSED", "reasons": reasons}
        if ctl.engine is None:
            return out
        mr = ctl._get(mr_id) or mr               # as recorded now (the integration verification of this very round)
        with ctl.engine.store.read() as u:
            view = ReadView(u)
            t = view.projection("task", mr.task)
            spent = sum(1 for r in view.projections(f"record:{RETURN_RECORD}") if r.data.get("project_id") == project_id
                        and not r.data.get("owner_approval"))
            done = any(r.data.get("merge_request") == mr_id for r in view.projections(f"record:{RETURN_RECORD}"))
        if t is None or t.state != "SUCCEEDED":
            return out
        if not done and granted is None and self.waits is not None and mr.integration is not None \
                and mr.integration.record.get("outcome") == "CONFLICT":
            outside = ctl.outside_commit(mr)
            if outside is not None and not self._outside_conflict(mr):
                cur = ctl._get(mr_id)
                cur.refusal = [f"{OUTSIDE_COMMIT} {outside[:12]} on {mr.target_branch}", *cur.refusal]
                ctl._put(cur, "outside-conflict")
                reasons = list(cur.refusal)
            if outside is not None or self._outside_conflict(mr):
                return dict(out, reasons=reasons, action="ESCALATION_NEEDED",
                            reason=f"the candidate conflicts with commit {str(outside)[:12]}, which was put on "
                                   f"{mr.target_branch} outside this project's merges; a new build cannot solve that. "
                                   "Take the commit off the branch (or have it changed so that it no longer conflicts), "
                                   "then GRANT: the same candidate is integrated and verified again")
        if not done and granted is None and spent >= MAX_INTEGRATION_RETURNS:
            return dict(out, action="ESCALATION_NEEDED",
                        reason=f"{spent} refused merge requests already went back to planning (bound "
                               f"{MAX_INTEGRATION_RETURNS}); the owner decides")
        try:
            # cp22 Fverify-08: the return is counted (its record) BEFORE T20 moves the task, so a crash in between
            # never returns a task uncounted; a counted return whose task is still SUCCEEDED finishes its T20 here
            # (the record's idempotency key and T20's make the replay a no-op)
            if not done:
                ctl.engine.put_record(RETURN_RECORD, new_id("art"), {"project_id": project_id, "merge_request": mr_id,
                                                                      "task": mr.task, "reasons": list(reasons)[:10],
                                                                      **({"owner_approval": granted} if granted else {})},
                                      project_id=project_id, actor=dict(INTEGRATION_CONTROLLER),
                                      idempotency_key=f"integration-return:{mr_id}")
            ctl.engine.record_data("task", mr.task, {"integration_refusal": {"merge_request": mr_id,
                                                                              "reasons": list(reasons)[:10]}},
                                   expected_version=t.version, project_id=project_id, actor=dict(INTEGRATION_CONTROLLER),
                                   note="integration controller: merge request refused after the task succeeded")
            t = _task(ctl.engine, mr.task)
            ctl.engine.transition(Command("task", mr.task, "T20", t.version, dict(INTEGRATION_CONTROLLER),
                                          f"integration-return:{mr_id}", project_id,
                                          guard_inputs={"changed": [mr.task, mr_id]}))
        except AsmhError as e:
            return dict(out, action="REFUSED", return_error=f"{type(e).__name__}: {e}")
        return dict(out, action="RETURNED_TO_PLANNING", transition="T20")

    @staticmethod
    def _j03_runs(ctl: IntegrationController, mr_id: str, head: str | None) -> int:
        """Merge-tree verifications recorded for request ``mr_id`` on target revision ``head`` (committed state)."""
        if ctl.engine is None:
            return 0
        with ctl.engine.store.read() as u:
            return sum(1 for p in u.projections.list("record:integration_verification")
                       if p.data.get("merge_request") == mr_id
                       and (p.data.get("record") or {}).get("target_revision") == head)

    @staticmethod
    def _return_unfinished(ctl: IntegrationController, project_id: str, mr_id: str, mr) -> bool:
        """A REFUSED request whose integration return is recorded (counted) while its task is still SUCCEEDED: the
        process stopped between the return record and T20."""
        if ctl.engine is None:
            return False
        with ctl.engine.store.read() as u:
            view = ReadView(u)
            t = view.projection("task", mr.task)
            done = any(r.data.get("merge_request") == mr_id and r.data.get("project_id") == project_id
                       for r in view.projections(f"record:{RETURN_RECORD}"))
        return done and t is not None and t.state == "SUCCEEDED"

    def _settle(self, ctl: IntegrationController, mr_id: str, mr) -> dict:
        st = self._intent_state(ctl.engine, mr.intent)
        if st in INTENT_DONE:
            rc = ctl.reconcile(mr_id)
            return {"action": "MERGED" if rc.status == "MATCH" else rc.status, "intent": mr.intent,
                    "merge_commit": rc.merge_commit, **({"reasons": list(rc.problems)} if rc.problems else {})}
        if st == "ABORTED":
            # cp22 Fverify-02: nothing merged; the request is authorised again under a new intent (bounded, then the
            # controller's incident escalates) instead of staying AUTHORISED on a dead intent for ever
            return ctl.intent_aborted(mr_id)
        if st in INTENT_FAILED:
            return {"action": "INTENT_" + st, "intent": mr.intent,
                    "reason": f"the MERGE intent is {st}: the side-effect executor did not merge"}
        return {"action": "WAITING", "intent": mr.intent, "reason": f"MERGE intent is {st}"}


__all__ = ["DEPENDENCY_MANIFESTS", "DEPS_FILE", "IntegrationWorker", "RUNTIME_INTERFACE_KINDS", "is_dependency_manifest",
           "merge_checks"]
