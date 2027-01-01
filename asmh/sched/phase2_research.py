"""Phase 2 composition of C09 research into the running control plane (S2.3.1, S2.3.2, S2.6.1, S2.6.2, S2.7.3, S2.7.10;
FR-RS-01, -02, -04, -06, -08, -11; LLD C09.1, C09.5, C09.10, C09.14 G03; K2 AUTH-4, T01, T03, P05).

`compose_research(cp)` returns a `ResearchPlane` when the plane's deployed phase is 2 or later, else None: a phase 1
plane has none of this and behaves as before. The plane composes:

* the research controller, broker (over B's ResearchEgress) and source catalog (`ResearchSettings`, deployment policy).
  Without settings the catalog is empty: every fetch is refused (default deny) and no source is ever PRIMARY;
* `step(project_id)`, run with the design stage at every conductor turn. Every action is derived from committed records
  and is idempotent, so a crash between two of them is repaired by the next step:
  1. the C09.1 depth selector: one `record:research_depth` per RESEARCH task, from controller-derived signals only;
     level and rule are written to the task (LLD C09.1) and the project's `research_depth`, the highest level;
  2. the independent claim check: a CLAIM_CHECK job ordered by the verification controller for each ledger and report
     version that needs one;
  3. when the run has ended and no claim check is open, the SPIKE and REPRODUCTION subtasks whose dependencies have accepted
     evidence get ONE experiment task, which runs under the `research_experiment` profile with its own experiment budget; a
     spike report it submits is replayed;
  4. the approval an unresolved outcome needs (level 1: RISK_ACCEPTANCE or REVIEW; plans get their REVIEW from the
     design-stage controller; from phase 5 a plan's RISK_ACCEPTANCE is asked here too); a source that cannot be read is an ASK to the owner (C09.10), and once they have supplied it a new
     task asks the same question;
  5. from phase 5 the next round of a level 2 or 3 research whose last round is checked and that can still find something (S5.2.1);
  6. the experiment budgets of ended runs are booked;
* the guards: T01 `capability_available` (no RESEARCH task starts before its depth is selected; level 2 or 3 keeps the
  EXPERT_REVIEW_ROUTE until phase 5) and `deps_succeeded` (a dependant of research also needs it RESOLVED);
* `claim_verdict.submit`, the QA decision on an uncalibrated check, the depth override and `fetch`.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping

from asmh.adapters.api import run_result_of
from asmh.arch.api import CapabilityRegister
from asmh.context.api import CONSUMES, contains_secret
from asmh.core.api import (quotas, Command, Conflict, GuardContext, NotFound, PolicyDenied, PreconditionFailed, ReadView,
                           ValidationError, new_id, record_digest, reserve_separate, separate_refused,
                           settle_separate, thaw)
from asmh.research import api as R
from asmh.sched.design_stage import adr_evidence, adr_refusal, artifact_binds, content_digest, granted_on
from asmh.sched.experiments import LIVE_RUN as WORKING_RUN, SPIKE_REPLAY, WAITING, WANTED, Experiments
from asmh.sched.leases import lease_of
from asmh.sched.paper_plane import ORDER as PAPER_ORDER, PaperPlane, denied_on
from asmh.sched.research_decisions import OPTIONAL_KEYS, ResearchDecisions, owner_catalog, requirement_tags
from asmh.sched.project import CONTROL_PLANE_PRINCIPAL
from asmh.sched.scheduler import SchedulerGuards
from asmh.sched.task_effects import resumable
from asmh.security.api import ResearchEgress, experiment_dependency_committers, experiment_plan_check, run_profile_of
from asmh.verify.api import CLAIM_CHECK_ORDER, ClaimCheckJobService

DEPTH = "research_depth"
DEPTH_REQUEST = "research_depth_request"
REPEAT = "research_repeat"          # one per research task whose question another task asks again (its `repeats`)
WITHHELD = "(withheld: it looks like it holds a secret)"
EXPERIMENT_BUDGET = "experiment_budget"
CONTROL_PLANE = dict(CONTROL_PLANE_PRINCIPAL)
TERMINAL_TASK = frozenset({"SUCCEEDED", "FAILED_TERMINAL", "CANCELLED", "INVALIDATED"})
TERMINAL_RUN = frozenset({"COMPLETED", "FAILED", "EXPIRED", "CANCELLED", "SUPERSEDED", "REJECTED"})
LIVE_RUN = frozenset({"RUNNING", "RESUMING"})
EXPERT_ROUTE = "EXPERT_REVIEW"
# what a task that goes on with a research task takes over from it
LIKE_ITS_RESEARCH = ("kind", "role", "risk_class", "authorization_basis", "requirement_refs", "acceptance_criteria_refs", "required_policies",
                     "workspace", "budget", "max_attempts", "data_class", "research_level", "research_rule", "route")
STATUS_RULE = {
    "SUPPORTED": "SUPPORTED by the independent check, may be used as a fact",
    "CONTESTED": "CONTESTED, eligible evidence disagrees: never state it as a fact; where you rely on it, label it contested",
    "CONTRADICTED": "CONTRADICTED by the evidence: do not rely on it",
    "UNSUPPORTED": "UNSUPPORTED, no eligible evidence: do not rely on it",
    "SOURCE_UNAVAILABLE": "SOURCE_UNAVAILABLE, not checkable: do not rely on it",
    "PROPOSED": "PROPOSED, not checked yet: do not rely on it"}
EXPERIMENT_RULE = (
    "The experiments of this research task, as the controller recorded them. REPLAYED_CONSISTENT says only that the reported commands "
    "give the same numbers again. It does not say that they compute them: read `commands` and `committed_files`. `copied_from` "
    "names committed files in which a reported number already stands; an empty list proves nothing (a number can be written in other "
    "ways, and `files_not_read` files were not searched). A command or a file that is withheld, or that the text below cuts off, shows "
    "nothing was computed. A number that the commands only copy, print or read back was not "
    "measured: what rests on it alone is NEUTRAL for a passage and UNSUPPORTED for a report statement.")
EXPERIMENT_CHARS = 60_000                 # of committed files, after all that is known of every experiment
PASSAGE_WINDOW = 1500                     # characters of the snapshot shown around a quote


@dataclass(frozen=True)
class ResearchSettings:
    """Deployment policy of research (a person decides it; absent = the refusing default).

    catalog: the curated source catalog; its domains are the fetch allow-list. extra_allow: further hosts, UNVERIFIED.
    require_owner_catalog: no research task starts before an owner's decision on the sources is in force (the evaluation projects:
    what may be read is the owner's word, not the script's). `catalog` and `extra_allow` are then only the proposal the owner's
    packet shows; nothing is read from them.
    approved_stack(project) -> names of the approved stack documents (rule 1 of C09.1).
    claim_check_budget: K5 budget of one claim-check job (default: the project's planning budget or budget).
    experiment_budget: K5 grant of one experiment task; without it no experiment is leased (G03).
    transport: the fetch transport (default B's ResearchEgress over the allow-list).
    replayer(project_id, spike report) -> {"rel_tol", "metrics"}: re-runs a spike instead of the default, which runs the
    reported commands again in a clean sandbox of the runtime (`ResearchPlane.experiments`). Neither: a spike stays CLAIMED.
    datasets(project_id) -> {sha256 digest: host file}: the approved datasets an experiment may read."""
    catalog: R.SourceCatalog = field(default_factory=R.SourceCatalog)
    extra_allow: tuple[str, ...] = ()
    require_owner_catalog: bool = False
    approved_stack: Callable[[str], Iterable[str]] = lambda _pid: ()
    indexed_repositories: Callable[[str], Iterable[str]] = lambda _pid: ()
    claim_check_budget: Mapping[str, Any] | None = None
    experiment_budget: Mapping[str, Any] | None = None
    transport: Callable[[str], tuple[int, str, bytes]] | None = None
    replayer: Callable[[str, Mapping[str, Any]], Mapping[str, Any]] | None = None
    datasets: Callable[[str], Mapping[str, Any]] = lambda _pid: {}


def compose_research(cp: Any) -> "ResearchPlane | None":
    return ResearchPlane(cp, cp.research_settings or ResearchSettings()) if cp.deployed_phase >= 2 else None


def _catalog_content(catalog: R.SourceCatalog, extra: Iterable[str]) -> dict[str, Any]:
    """The sources in the form an owner's decision has."""
    return {"catalog": {e.org: {"quality": e.quality, "domains": list(e.domains), "version_pattern": e.version_pattern,
                                **({"current_version": e.current_version} if e.current_version is not None else {})}
                        for e in catalog.entries}, "extra_allow": sorted(extra)}


def _claim_rows(ledger: Mapping[str, Any] | None, claims: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Claims with their status and the quotes on both sides."""
    urls = {s["source_id"]: (s.get("identity") or {}).get("url") for s in (ledger or {}).get("sources") or ()}
    return [{**{k: c[k] for k in ("id", "status", "statement", "materiality", "resolution") if c.get(k)},
             **{side: [{"url": urls.get(p["source_id"]), "quote": p.get("quote")} for p in c.get(side) or ()]
                for side in ("supporting", "contradicting") if c.get(side)}} for c in claims]


def depth_request_id(task_id: str, level: Any) -> str:
    return R.derived_id("art", f"{DEPTH_REQUEST}:{task_id}:{level}")


def depth_id(task_id: str) -> str:
    return R.derived_id("art", f"{DEPTH}:{task_id}")


def selected_level(view: Any, project_id: str, task_id: str) -> int | None:
    """The controller's selected depth of a RESEARCH task: `record:research_depth` (written only here). Absent, or of
    another task or project: None (unknown, never the automated route)."""
    p = view.projection(f"record:{DEPTH}", depth_id(task_id))
    if p is None or p.data.get("task_id") != task_id or p.data.get("project_id") != project_id:
        return None
    return p.data.get("level")


class ResearchDependencyGuards(SchedulerGuards):
    """deps_succeeded (T01, T02, T03): a RESEARCH dependency must also be RESOLVED (FR-RS-11): SUFFICIENT with its audit,
    or the approval its outcome needs, bound to its current content."""

    def __init__(self, resolved: Callable[[Any, str, str], tuple[bool, str]],
                 design_waits: Callable[[Any, str], str | None] | None = None,
                 discovery_waits: Callable[[Any, str], str | None] | None = None, **kw: Any):
        super().__init__(design_waits=design_waits, discovery_waits=discovery_waits, **kw)
        self.resolved = resolved

    def dependencies(self, ctx: GuardContext) -> list[str]:
        """A research task asked again (`repeats`) is stood for by the one that asks it now."""
        d = self._data(ctx)
        return [R.repeated_by(ctx.view, d.get("project_id", ""), x) for x in d.get("depends_on", [])]

    def deps_succeeded(self, ctx: GuardContext):
        ok, why = super().deps_succeeded(ctx)
        if not ok:
            return ok, why
        d = self._data(ctx)
        for dep in self.dependencies(ctx):
            p = ctx.view.projection("task", dep)
            if p.data.get("kind") == "RESEARCH":
                ok, why = self.resolved(ctx.view, d.get("project_id", ""), dep)
                if not ok:
                    return False, f"research dependency {dep} is not resolved: {why}"
        return True, ""


class ResearchPlane:
    LIKE = LIKE_ITS_RESEARCH

    def __init__(self, cp: Any, settings: ResearchSettings):
        self.cp, self.s = cp, settings
        # level 3 paper-to-code, from enabled phase 5 (asmh.sched.paper_plane); None: nothing of it exists
        self.paper: PaperPlane | None = PaperPlane(self) if cp._enabled_phase() >= 5 else None
        self.approvals = _StoreApprovals(cp)
        self._level2 = CapabilityRegister(deployed_phase=cp.deployed_phase, research_depth=lambda view, pid: 2)
        self._brokers: dict[str, tuple[Any, R.ResearchBroker]] = {}
        # the runtime's experiment stores and replay (asmh.adapters.experiments), set when a runtime is bound to the plane
        self.experiments: Any = None
        # what each experiment is now: the one place that says so (asmh.sched.experiments)
        self.stands = Experiments(clock=lambda: cp.clock.dt(), unpaid=self._unpaid, run_stands=lambda tid, view: cp.phase2.trajectory.stands(tid, view),
                                  replays=lambda: "REPORT" if self.s.replayer is not None else "FILES" if self.experiments is not None else None,
                                  refused=lambda view, t: cp.lapsed_questions.refused_stop(view, "task", t.entity_id),
                                  research=lambda view: self.ctl.on_view(view), paper=lambda: self.paper)
        # (run id, digest) -> the bytes a run uploaded under that digest (the runtime's output store)
        self.output_of: Callable[[str, str], bytes | None] = lambda _run_id, _digest: None

    # ================================================================== parts of the composition
    def controller(self, engine: Any) -> R.ResearchController:
        """ControlPlane.research_factory in phase 2."""
        return R.ResearchController(
            engine, catalog=lambda pid: self.sources(pid)[0], approvals=self.approvals,
            judge_route=self._judge_route, human_roles=self.cp.people,
            indexed_repositories=self.s.indexed_repositories, clock=self.cp.clock.dt, phase=self.cp.deployed_phase,
            selected_level=selected_level, report_body=lambda run_id, digest: self.output_of(run_id, digest),
            **({"reproduction": self.paper.reproduction} if self.paper is not None else {}),
            rounds_open=True, experiment_open=lambda pid, task_id, view: self._viewed(view, lambda v: self.stands.open(v, pid, task_id)))

    def _viewed(self, view: Any, read: Callable[[Any], Any]) -> Any:
        if view is not None:
            return read(view)
        with self.cp.store.read() as u:
            return read(ReadView(u))

    def _unpaid(self, view: Any, project_id: str, task: Any) -> tuple[str, bool] | None:
        """What `reserving` would say at the lease (a positive grant in force, and room for it in the project's budget): None, or why not and
        whether it is only the reservation of runs that work now. A run that is resumed has its budget."""
        run = view.projection("execution_run", task.data.get("current_run_id") or "")
        if run is not None and run.state == "SUSPENDED" and resumable(run.data) \
                and view.projection(f"record:{EXPERIMENT_BUDGET}", _budget_id(run.entity_id)) is not None:
            return None
        grant = thaw(self.granted(project_id, EXPERIMENT_BUDGET, view))
        if not isinstance(grant, dict) or not grant.get("cost_usd"):
            return "the owner has granted no budget for experiments", False
        no = separate_refused(view, project_id, grant)
        if not no:
            return None
        working = any(r.data.get("project_id") == project_id and r.state in WORKING_RUN for r in view.projections("execution_run"))
        if working and not separate_refused(view, project_id, grant, reserved=False):
            return "runs that work now hold the money of the project", True
        return "the project has no room for the budget of an experiment: " + "; ".join(no), False

    def experiment_over(self, view: Any, task: Any) -> str | None:
        """The scheduler's port: why this experiment task ends now."""
        return self.stands.over(view, task)

    def waits(self, project_id: str, at: datetime) -> dict[str, datetime]:
        """The conductor's port: what only the clock could end `at` that moment (a replay whose sandbox did not start)."""
        return self._viewed(None, lambda v: self.stands.waits(v, project_id, at))

    def plan_open(self, view: Any, project_id: str, plan_id: str) -> str | None:
        """Why the REVIEW of this plan is not asked yet: its research still works (V-TCC-02)."""
        task, ctl = R.plan_task(view, plan_id), self.ctl.on_view(view)
        if task is None or (why := ctl.open_work(project_id, task)):
            return None if task is None else why
        out = ctl.outcome(project_id, task) if ctl.automated else "EXPERT_REVIEW_REQUIRED"
        return None if out == "EXPERT_REVIEW_REQUIRED" else f"the outcome of its research is {out}: that asks for no REVIEW"

    def adr(self, view: Any, project_id: str, adr: Mapping[str, Any], part: str) -> list[str]:
        """S5.1.3: what the level 2 or 3 research an ADR cites asks of it. "DRAFT": what its author can mend; "WAITS": what others still cure; "ALL"."""
        ctl = self.ctl.on_view(view, self.cp._research_approvals(view))
        return ctl.adr_waits(project_id, adr) if part == "WAITS" else ctl.adr_problems(project_id, adr, draft=part == "DRAFT")

    def research_open(self, view: Any, project_id: str) -> str | None:
        """Why a claim of the project can still get another status: one of its researches works (FR-02-3)."""
        ctl = self.ctl.on_view(view)
        return next((why for t in R.research_task_ids(view, project_id) if (why := ctl.open_work(project_id, t))), None)

    @property
    def ctl(self) -> R.ResearchController:
        return self.cp.research

    @staticmethod
    def _judge_route(family: str, judge: Mapping) -> str:
        """capability-availability.yaml calibrated_judge (phase 4): before it every claim check is a human decision."""
        return "HUMAN_REVIEW"

    def sources(self, project_id: str) -> tuple[R.SourceCatalog, tuple[str, ...]]:
        """(curated catalog, further UNVERIFIED hosts) of a project, read at every use: the owner's signed decision when
        there is one (asmh.sched.research_decisions; one that does not verify allows nothing), else the deployment
        policy of `ResearchSettings`, unless that policy is to wait for the owner."""
        decided, c = owner_catalog(self.cp, project_id)
        if not decided and not self.s.require_owner_catalog:
            return self.s.catalog, tuple(self.s.extra_allow)
        return (R.SourceCatalog(), ()) if c is None else (R.SourceCatalog.from_mapping(c["catalog"]), tuple(c["extra_allow"]))

    def proposed_sources(self, project_id: str) -> dict[str, Any] | None:
        """What the owner is asked to decide when the project must wait for their decision and there is none: the sources the
        deployment proposes, in the form of a decision."""
        if not self.s.require_owner_catalog or owner_catalog(self.cp, project_id)[0]:
            return None
        return _catalog_content(self.s.catalog, self.s.extra_allow)

    def sources_wait(self, project_id: str, view: Any = None) -> str | None:
        """Why no research of this project may start yet: the owner's decision on its sources is required and none is in force."""
        if not self.s.require_owner_catalog:
            return None
        decided, content = owner_catalog(self.cp, project_id, view)
        if content is not None:
            return None
        return ("the owner's decision on the research sources does not verify now: sign it again" if decided
                else "the owner has not decided the research sources of this project yet")

    def granted(self, project_id: str, key: str, view: Any = None) -> Any:
        """`approved_stack`, `experiment_budget`, `requirement_tags` or `stack_catalogue` of the owner's decision in force (one that does not verify grants
        nothing); the deployment policy while the owner's decision leaves it out or there is none."""
        decided, c = owner_catalog(self.cp, project_id, view)
        if decided and c is None:
            return None
        if c is not None and key in c:
            return c[key]
        if key == "approved_stack":
            return tuple(self.s.approved_stack(project_id))
        return self.s.experiment_budget if key == "experiment_budget" else None            # the other two come from the owner alone

    def catalog_view(self, project_id: str) -> dict[str, Any]:
        """The sources in force, in the form an owner's decision has."""
        cat, extra = self.sources(project_id)
        return {**_catalog_content(cat, extra),
                **{k: thaw(v) if isinstance(v, Mapping) else list(v) for k in OPTIONAL_KEYS
                   if (v := self.granted(project_id, k))}}

    def broker(self, project_id: str) -> R.ResearchBroker:
        srcs = self.sources(project_id)
        held = self._brokers.get(project_id)
        if held is None or held[0] != srcs:
            catalog, extra = srcs
            allow = catalog.domains() | set(extra)
            transport = (self.s.transport or ResearchEgress(sorted(allow))) if allow else _no_transport
            held = self._brokers[project_id] = (srcs, R.ResearchBroker(self.cp.engine, transport, catalog,
                                                                      clock=self.cp.clock.dt, extra_allow=extra))
        return held[1]

    def run_profile(self) -> Callable[[Any], str | None]:
        """The profile a run was really launched with (B's sandbox record), read at use."""
        return lambda run: run_profile_of(self.cp.engine)(run)

    def dependency_guards(self, design_waits: Callable[[Any, str], str | None] | None = None,
                          discovery_waits: Callable[[Any, str], str | None] | None = None, **kw: Any) -> ResearchDependencyGuards:
        def resolved(view, project_id, task_id):
            return R.research_dependency(self.ctl, self.cp._research_approvals)(view, project_id, task_id)
        return ResearchDependencyGuards(resolved, design_waits, discovery_waits, **kw)

    def capability_guards(self, base: Callable[[GuardContext], tuple[bool, str]]) -> dict[str, Callable]:
        def capability_available(ctx: GuardContext) -> tuple[bool, str]:
            d = ctx.entity.data
            if ctx.arg != "task_kind" or d.get("kind") != "RESEARCH":
                return base(ctx)
            tid = str(d.get(R.RESEARCH_OF) or d.get(R.ROUND_OF) or ctx.entity.entity_id)
            lvl = selected_level(ctx.view, str(d.get("project_id")), tid)
            if type(lvl) is not int:
                return False, "C09.1: the controller has not selected the depth of this research task yet"
            if d.get(R.RESEARCH_OF) and ctx.command.transition_id == "T03" and (s := self.stands.of_task(ctx.view, ctx.entity)).state != WANTED:
                return False, f"this experiment is not leased now ({s.state}): {s.why}"
            if not d.get(R.RESEARCH_OF) and (why := self.sources_wait(str(d.get("project_id")), ctx.view)):
                return False, f"C09.15: {why}"
            return self._level2.capability_available(ctx) if lvl >= 2 else (True, "")
        return {"capability_available": capability_available}

    # ------------------------------------------------------------------ the experiment profile (G03)
    def profile_for(self, base: Callable[[Mapping], str | None]) -> Callable[[Mapping], str | None]:
        """T03's execution profile: `research_experiment` for the control plane's experiment task."""
        def profile(d: Mapping[str, Any]) -> str | None:
            return R.EXPERIMENT_PROFILE if d.get("kind") == "RESEARCH" and d.get(R.RESEARCH_OF) else base(d)
        return profile

    def reserving(self, create_run: Callable[[Any], None]) -> Callable[[Any], None]:
        """The T03 effect run.create_or_resume, then, for an experiment task, the reservation of its OWN experiment
        budget on the project account in the same transaction (one per run; a resumed run keeps its own). The grant is the one
        in force now: a decision signed after the task was made opens it, one withdrawn before the lease closes it. No grant,
        or no room for it: the lease is refused and nothing commits."""
        def effect(ctx: Any) -> None:
            create_run(ctx)
            t = ctx.view.projection("task", ctx.entity_id)
            if t is None or not t.data.get(R.RESEARCH_OF):
                return
            # the run this lease creates or resumes, by its fencing token (the effect's own patch of the task is written only
            # after the effect, so current_run_id still names the run before)
            (run_id,) = [r.entity_id for r in ctx.view.projections("execution_run") if r.data.get("task_id") == t.entity_id
                         and r.data.get("fencing_token") == t.data.get("lease_token")]
            if ctx.view.projection(f"record:{EXPERIMENT_BUDGET}", _budget_id(run_id)) is not None:
                return
            grant = thaw(self.granted(t.data["project_id"], EXPERIMENT_BUDGET, ctx.view))
            if not isinstance(grant, dict) or not grant.get("cost_usd"):
                raise PreconditionFailed(f"task {t.entity_id}: a research experiment needs its own positive budget (G03)")
            reserve_separate(ctx, t.data["project_id"], grant)
            ctx.put_entity(f"record:{EXPERIMENT_BUDGET}", _budget_id(run_id), "RECORDED",
                           {"run_id": run_id, "task_id": t.entity_id, "project_id": t.data["project_id"], "grant": grant,
                            "state": "RESERVED"}, 0)
        return effect

    def profile_checks(self) -> dict[str, Callable]:
        """SandboxManager(profile_checks=): the exact plan of a research_experiment sandbox against C09's rules and the
        budget T03 reserved for this run."""
        def budget_of(run_id: str) -> tuple[float, bool] | None:
            with self.cp.store.read() as u:
                p = u.projections.get(f"record:{EXPERIMENT_BUDGET}", _budget_id(run_id))
            if p is None or p.data.get("run_id") != run_id or p.data.get("state") != "RESERVED":
                return None
            return float(p.data["grant"]["cost_usd"]), False
        return {R.EXPERIMENT_PROFILE: experiment_plan_check(R.check_experiment_plan, R.ExperimentPlan, budget_of)}

    # ================================================================== the controller's step
    def step(self, project_id: str) -> list[str]:
        done = self.ctl.finish_claim_checks(project_id)
        for t in self._questions(project_id):
            for part in (self._depth, self._claim_check, self._experiment, self._round, self._approval):
                with self.cp.store.read() as u:
                    cur = u.projections.get("task", t.entity_id)
                done += part(project_id, cur)
        return done + self._replays(project_id) + self._book_experiments(project_id)

    def _research_tasks(self, project_id: str) -> list[Any]:
        with self.cp.store.read() as u:
            view = ReadView(u)
            return sorted((t for t in u.projections.list("task") if t.data.get("project_id") == project_id
                           and t.data.get("kind") == "RESEARCH" and t.state not in ("CANCELLED", "INVALIDATED")
                           and R.repeated_by(view, project_id, t.entity_id) == t.entity_id),
                          key=lambda t: t.entity_id)

    def _questions(self, project_id: str) -> list[Any]:
        """The research tasks themselves, without their experiments and rounds."""
        return [t for t in self._research_tasks(project_id) if not t.data.get(R.RESEARCH_OF) and not t.data.get(R.ROUND_OF)]

    # ------------------------------------------------------------------ 1. depth (C09.1)
    def signals(self, view: Any, project_id: str, task: Any) -> R.DepthSignals:
        """Controller-derived inputs only: APPROVED requirement versions, the project-level selector P03/P04 decide with
        (owner-approved discovery report and verified brownfield baseline), the committed profiles, the task's component and
        interface references, the approved stack (settings) and areas already covered by resolved research evidence."""
        pj = view.projection("project", project_id)
        reqs = [r for r in view.projections("requirement") if r.data.get("project_id") == project_id
                and r.state == "APPROVED"]
        guard = self.cp.engine.guards["research_required"].__self__
        cmd = Command("project", project_id, "P03", pj.version, CONTROL_PLANE, "research-depth", project_id)
        level, rule = guard.depth(GuardContext(view, cmd, "project", pj, self.cp.engine.k2.transition("P03"), None))
        feas = (pj.data.get("discovery_report") or {}).get("feasibility") or {} if rule == "feasibility" else {}
        numeric = sorted(set(pj.data.get("profile_ids") or ()) & R.NUMERIC_PROFILES)
        locators = {s.get("kind") for r in reqs for s in r.data.get("source_refs") or () if isinstance(s, Mapping)}
        ref = lambda x: str(x.get("id") if isinstance(x, Mapping) else x)              # noqa: E731
        areas = lambda d: {ref(x) for k in ("component_refs", "interface_refs") for x in d.get(k) or ()}  # noqa: E731
        ctl = self.ctl.on_view(view, self.cp._research_approvals(view))
        known = {a for t in view.projections("task") if t.data.get("project_id") == project_id
                 and t.data.get("kind") == "RESEARCH" and t.entity_id != task.entity_id and t.state == "SUCCEEDED"
                 and ctl.level1_linked(project_id, t.entity_id) and ctl.outcome(project_id, t.entity_id) == "SUFFICIENT"
                 for a in areas(t.data)}
        tags = requirement_tags(self.cp, project_id, view)                            # the owner's word, never an agent's field
        named = {ref(x) for x in task.data.get("requirement_refs") or ()} & {r.entity_id for r in reqs} or set(tags)
        stack = tuple(self.granted(project_id, "approved_stack", view) or ())
        if self.cp.late is not None:                                                  # S3.2.2: and the names of the owner's catalogue
            stack = tuple(sorted({*stack, *self.cp.late.stack_names(project_id, view)}))
        known_stack = {R.canon_name(n) for n in stack}
        asked = [p.data for p in view.projections("record:dependency_proposal")              # admitted for the product, asked for by name:
                 if p.data.get("direct") is True and p.data.get("status") == "ADMITTED"]     # what such a package needs itself is no choice
        packages = {str(d.get("name")) for d in asked if (t := view.projection("task", str(d.get("task_id")))) is not None
                    and t.data.get("project_id") == project_id}
        return R.DepthSignals(
            dependencies_outside_stack=tuple(sorted(n for n in packages if R.canon_name(n) not in known_stack)),
            major_decision=any("MAJOR" in tags.get(r, ()) for r in named),
            approved_requirements=tuple({"id": r.entity_id, "version": r.data.get("version"),
                                         **({"novel_algorithm": True} if "NOVEL_ALGORITHM" in tags.get(r.entity_id, ()) else {}),
                                         "source_refs": thaw(r.data.get("source_refs") or [])} for r in reqs),
            domain_profile=numeric[0] if numeric else "", numeric_claim_to_reproduce=bool(locators & {"TABLE", "FIGURE"}),
            new_product=level >= 2 and rule == "new_product", feasibility_technical=feas.get("technical"),
            research_needed=tuple(str(x) for x in feas.get("research_needed") or ()),
            touched_areas=tuple(sorted(areas(task.data))), approved_stack=stack,
            researched_areas=tuple(sorted(known)))

    def _derive(self, view: Any, project_id: str, task: Any) -> dict[str, Any]:
        d = R.select_depth(self.signals(view, project_id, task)).as_record()
        if d["level"] < 1:                    # a research task exists: its question is owed an answer with evidence
            d.update(level=1, rule="research_task")
        return d

    def _depth(self, project_id: str, task: Any) -> list[str]:
        if task.state in TERMINAL_TASK:
            return []
        rid = depth_id(task.entity_id)
        with self.cp.store.read() as u:
            view = ReadView(u)
            derived, prior = self._derive(view, project_id, task), view.projection(f"record:{DEPTH}", rid)
            others = [p.data.get("level", 0) for p in view.projections(f"record:{DEPTH}")
                      if p.data.get("project_id") == project_id and p.entity_id != rid]
            pj = view.projection("project", project_id)
        old = thaw(prior.data) if prior is not None else {}
        level, rule, override = derived["level"], derived["rule"], old.get("override")
        if override and override["signals_digest"] == derived["signals_digest"]:
            level, rule = override["level"], override["rule"]             # a human's decision on exactly these signals
        else:
            override = None
        if task.state != "PENDING" and task.state != "BLOCKED" and not override:
            level, rule = max((level, rule), (int(old.get("level", 0)), str(old.get("rule"))), key=lambda x: x[0])
        body = {"task_id": task.entity_id, "level": level, "rule": rule, "derived": derived, "override": override}
        done = []
        if {k: old.get(k) for k in body} != body:
            self._put(DEPTH, rid, body, project_id, prior)
            done.append(f"research depth {level} ({rule}) {task.entity_id}")
        route = EXPERT_ROUTE if level >= 2 and (not self.ctl.automated or self.ctl.expert_route(project_id, task.entity_id)) else None
        want = {"research_level": level, "research_rule": rule, "route": route}
        if {k: task.data.get(k) for k in want} != want:
            self.cp.engine.record_data("task", task.entity_id, want, expected_version=task.version, project_id=project_id,
                                       actor=CONTROL_PLANE, note="C09.1: selected research depth")
        top = max([level, *others])
        if pj.data.get("research_depth") != top:
            self.cp.engine.record_data("project", project_id, {"research_depth": top, "research_rule": rule},
                                       expected_version=pj.version, project_id=project_id, actor=CONTROL_PLANE,
                                       note="C09.1: highest selected research depth")
        return done

    def register_jobs(self, jobs: Any, project_id: str, every: float) -> None:
        """The owner's signed research decisions (catalogue, depth), where the plane has a decision directory."""
        if self.cp.requirement_review_dir is not None:
            jobs.register("research_decisions", every, lambda: self.decisions_step(project_id))

    def decisions_step(self, project_id: str) -> list[str]:
        """Apply the owner's signed research decisions that wait and write the packet the next one is signed from (the
        maintenance job, and a conductor's human turn: a trial that waits only for one must not wait for the job's hour)."""
        if self.cp.requirement_review_dir is None:
            return []
        return ResearchDecisions(self.cp, self.cp.requirement_review_dir).step(project_id)

    def human_needs(self, project_id: str) -> list[dict[str, Any]]:
        """What only a person can decide now, for a trial that would else end as stalled: the sources research must wait for
        (C09.15) and the claim checks (SR-12)."""
        with self.cp.store.read() as u:
            rows = [p for p in u.projections.list(f"record:{R.CLAIM_CHECK}")
                    if p.data.get("project_id") == project_id and p.data.get("status") == "AWAITING_HUMAN"]
        root = self.cp.requirement_review_dir
        packet = None if root is None else str(ResearchDecisions(self.cp, root).directory(project_id) / "packet.json")
        cli = lambda cmd, name: (f"copy {packet} to your own machine; there: python tools/reviewer_cli.py {cmd} --packet packet.json "  # noqa: E731
                                 f"--credential-file <your key> --out {name}; copy only {name} back beside the packet")
        out = []
        why = self.sources_wait(project_id)
        if why and any(not t.data.get(R.RESEARCH_OF) and t.state not in TERMINAL_TASK for t in self._research_tasks(project_id)):
            out.append({"kind": "RESEARCH_SOURCES", "why": why, "packet": packet, "action":
                        f"projects/{project_id}/research-sources" if packet is None else
                        "write the sources you accept to catalog.yaml (packet.json proposes some under catalog.proposed); "
                        + cli("research-catalog --catalog catalog.yaml", "catalog.json")})
        for t in self._questions(project_id):
            if t.state not in TERMINAL_TASK or self.ctl.outcome(project_id, t.entity_id) != "SOURCE_UNAVAILABLE":
                continue
            rec = self.ctl.resolution_subject(project_id, t.entity_id)
            if rec is not None and self._asked("ASK", rec.entity_id, *self._binds(rec)) == "DENIED":
                out.append({"kind": "RESEARCH_SOURCE_DENIED", "task_id": t.entity_id, "pages": self.pages_missed(project_id, t.entity_id), "action":
                            "the source this research needs was not supplied: change the project's scope (requirement change path), nothing "
                            "resolves this research (C09.10)"})
        for p in sorted(rows, key=lambda p: p.entity_id):
            job = (p.data.get("checker") or {}).get("job_id")
            out.append({"kind": "CLAIM_CHECK", "job_id": job, "check_id": p.entity_id, "packet": packet, "action":
                        "give this control plane a review directory (requirement_review_dir): only the signed packet decides a claim check "
                        "(CR-0067)" if packet is None else
                        cli(f"claim-check --job {job} --verdict PASS|FAIL --rationale TEXT", "claim-check.json")})
        return out if self.paper is None else out + self.paper.human_needs(project_id)

    @quotas.one_act
    def set_depth(self, task_id: str, level: int, actor: Mapping[str, Any]) -> dict[str, Any]:
        """C09.1 override by an authenticated human. Raising applies at once. Lowering below the rule result needs a
        GRANTED REVIEW bound to the current depth record AND the level asked for (`record:research_depth_request`): the first call
        requests it and changes nothing. A grant for one level lowers to no other."""
        rid = depth_id(task_id)
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{DEPTH}", rid)
            t = u.projections.get("task", task_id)
            if p is None or t is None:
                raise NotFound(f"no selected research depth for task {task_id}")
            pid = p.data["project_id"]
            q = u.projections.get(f"record:{DEPTH_REQUEST}", depth_request_id(task_id, level))
            ask = self._lower_request(task_id, level, p)
            ok = q is not None and thaw(q.data) == {**ask, "project_id": pid} \
                and granted_on(ReadView(u), pid, "REVIEW", q.entity_id, content_digest(q.data), self.cp.clock.dt())
        if t.state in TERMINAL_TASK:
            raise Conflict(f"task {task_id} has ended")
        d = thaw(p.data["derived"])
        derived = R.DepthDecision(d["level"], d["rule"], tuple(d["detail"]), d["novelty_score"], d["signals_digest"])
        roles = self.cp.roles_in(pid, str(actor.get("id"))) if actor.get("kind") == "human" else ()
        try:
            new = R.apply_override(derived, level, by=actor, roles=roles,
                                   review_granted_for=d["signals_digest"] if ok else None)
        except PolicyDenied:
            if type(level) is int and level < derived.level and set(roles) & {"owner", "architect", "expert"} and not ok:
                if q is None or thaw(q.data) != {**ask, "project_id": pid}:
                    self._put(DEPTH_REQUEST, depth_request_id(task_id, level), ask, pid, q)
                    q = self._record(DEPTH_REQUEST, depth_request_id(task_id, level))
                asked = self._asked("REVIEW", q.entity_id, content_digest(q.data))
                if asked == "DENIED":
                    raise PolicyDenied(f"the REVIEW of lowering the research depth of {task_id} was denied (C09.1)")
                if asked != "REQUESTED":                 # none, or a grant that has expired: ask (again), once
                    self._request(pid, "REVIEW", q.entity_id, content_digest(q.data), authors=[str(actor["id"])])
                return {"status": "REVIEW_REQUESTED", "level": p.data["level"]}
            raise
        self._put(DEPTH, rid, {**{k: v for k, v in thaw(p.data).items() if k != "project_id"}, "level": new.level,
                               "rule": new.rule, "override": {"level": new.level, "rule": new.rule, "by": dict(actor),
                                                              "signals_digest": new.signals_digest}}, pid, p)
        self._depth(pid, t)
        return {"status": "APPLIED", "level": new.level}

    @staticmethod
    def _lower_request(task_id: str, level: Any, depth: Any) -> dict[str, Any]:
        """What the reviewer of a lower depth judges, and all that their grant covers."""
        d = thaw(depth.data)
        return {"task_id": task_id, "requested_level": level, "current_level": d.get("level"), "rule_result": {
            k: d["derived"].get(k) for k in ("level", "rule", "detail")}, "depth_record": {"id": depth.entity_id, "digest": content_digest(depth.data)}}

    def depth_review_asked(self, task_id: str, level: Any) -> bool:
        """The REVIEW of lowering this task to exactly this level, from its current depth, waits or was granted."""
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{DEPTH}", depth_id(task_id))
            q = u.projections.get(f"record:{DEPTH_REQUEST}", depth_request_id(task_id, level))
        return p is not None and q is not None and q.data["depth_record"]["digest"] == content_digest(p.data) \
            and self._asked("REVIEW", q.entity_id, content_digest(q.data)) in ("REQUESTED", "GRANTED")

    # ------------------------------------------------------------------ 2. experiments (G03, SR-16)
    def _experiment(self, project_id: str, task: Any) -> list[str]:
        """The task of the experiments that asmh.sched.experiments says come next."""
        ready, before = self._viewed(None, lambda v: (self.stands.next_of(v, project_id, task.entity_id), sum(
            1 for t in v.projections("task") if t.data.get("project_id") == project_id and t.data.get(R.RESEARCH_OF) == task.entity_id)))
        if not ready:
            return []
        tid, d = new_id("tsk"), thaw(task.data)
        data = {**{k: d[k] for k in LIKE_ITS_RESEARCH if d.get(k) is not None}, "created_by": dict(CONTROL_PLANE), "depends_on": [],
                "attempt": 0, "created_at": self.cp.clock.iso(), R.RESEARCH_OF: task.entity_id,
                "experiment_subtasks": ready,
                "objective": f"Run the experiments {', '.join(ready)} of the committed research plan of: {d.get('objective')}",
                "completion_check": "a spike_report.submit or research_plan.update of this run is accepted"}
        self.cp.engine.create("task", tid, project_id=project_id, actor=CONTROL_PLANE,
                              idempotency_key=f"experiment:{task.entity_id}:{before}", data=data)
        return [f"experiment task {tid} for {task.entity_id}"]

    def _round(self, project_id: str, task: Any) -> list[str]:
        """The task of the next round of this research, when the controller says that there is one (asmh.research.deep.rounds). It hands in
        everything for the research task; every number of a round gets one task."""
        n = self.ctl.next_round(project_id, task.entity_id)
        if n is None:
            return []
        tid, d = new_id("tsk"), thaw(task.data)
        what = f"{n['research_purpose']}{' of ' + ', '.join(n['research_subtasks']) if n['research_subtasks'] else ''}"
        self.cp.engine.create("task", tid, project_id=project_id, actor=CONTROL_PLANE, idempotency_key=f"round:{task.entity_id}:{n['research_round']}", data={
            **{k: d[k] for k in LIKE_ITS_RESEARCH if d.get(k) is not None}, **n, "created_by": dict(CONTROL_PLANE), "depends_on": [], "attempt": 0,
            "created_at": self.cp.clock.iso(), "objective": f"Go on with the research of: {d.get('objective')} (round {n['research_round']}: {what})",
            "completion_check": "a research_plan.update, research_evidence.add or research_report.submit of this run is accepted"})
        return [f"research round {n['research_round']} ({what}) {tid} for {task.entity_id}"]

    def _replays(self, project_id: str) -> list[str]:
        """SR-16: every CLAIMED spike is replayed once by the controller; then the experiment's stores are destroyed."""
        done = []
        for p, stand in self._viewed(None, lambda v: [(p, self.stands.of_report(v, p)) for p in v.projections(f"record:{R.SPIKE}")
                                                      if p.data.get("project_id") == project_id]):
            if stand.state != WANTED and stand.until is None:
                continue
            why = "its sandbox did not start"
            try:
                got = thaw(self.s.replayer(project_id, thaw(p.data["report"]))) if self.s.replayer is not None \
                    else self._replay(project_id, p)
            except Exception as e:  # noqa: BLE001 - whatever went wrong here says nothing about the spike, and stops neither the others nor the project
                why, got = f"{why}: {type(e).__name__}: {e}"[:500], None
            if got is None:
                done += self._replay_waits(project_id, p, why)
                continue
            st = self.ctl.replay_spike(project_id=project_id, spike_id=p.entity_id, idempotency_key=f"replay:{p.entity_id}",
                                       replay={"by": dict(R.CONTROLLER), **{k: got[k] for k in ("rel_tol", "metrics")
                                                                           if k in got}})
            done.append(f"spike {p.entity_id} {st}")
        if self.experiments is not None:
            keep = self._viewed(None, lambda v: {p.data["task_id"] for p in v.projections(f"record:{R.SPIKE}")
                                                 if self.stands.of_report(v, p).state in (WANTED, WAITING)})
            for t in self._research_tasks(project_id):
                if not (t.data.get(R.RESEARCH_OF) and t.state in TERMINAL_TASK and t.data[R.RESEARCH_OF] not in keep
                        and not (self.paper is not None and self._viewed(None, lambda v, t=t: self.paper.wants(v, t)))
                        and self._sandbox_gone(t.data.get("current_run_id"))):
                    continue
                try:
                    if self.experiments.destroy(t.entity_id):
                        done.append(f"experiment stores of {t.entity_id} destroyed")
                except PreconditionFailed as e:           # one store that cannot be removed stops neither the others nor the project
                    done.append(f"experiment stores of {t.entity_id} not destroyed yet: {e}")
        return done

    def _replay_waits(self, project_id: str, spike: Any, why: str) -> list[str]:
        """The replay is tried again at every step; when that began is on record. A start ahead of the plane's clock (it was corrected) begins anew."""
        run_id, exp = self._experiment_of(spike)
        rec, now = self._record(SPIKE_REPLAY, spike.entity_id), self.cp.clock.dt()
        since = rec.data.get("waiting_since") if rec is not None else None
        run = self._viewed(None, lambda v: v.projection("execution_run", run_id))
        if exp is not None and run.state in TERMINAL_RUN and (since is None or datetime.fromisoformat(since) > now):
            self._put(SPIKE_REPLAY, spike.entity_id, {"spike_id": spike.entity_id, "task_id": exp.entity_id, "run_id": run_id, "metrics": None,
                                                      "problem": f"not replayed: {why}", "waiting_since": now.isoformat()}, project_id, rec)
        return [f"spike {spike.entity_id} not replayed yet: {why}"]

    def _sandbox_gone(self, run_id: Any) -> bool:
        with self.cp.store.read() as u:
            p = u.projections.get("record:sandbox", str(run_id))
        return p is None or p.data.get("status") == "DESTROYED"

    def _experiment_of(self, spike: Any) -> tuple[str, Any]:
        """(run, task) of the experiment behind a report."""
        run_id = R.reporting_run(spike.data["report"])
        with self.cp.store.read() as u:
            r = u.projections.get("execution_run", run_id)
            return run_id, u.projections.get("task", str(r.data.get("task_id"))) if r is not None else None

    def _replay(self, project_id: str, spike: Any) -> dict[str, Any] | None:
        """The default replayer: the reported commands on the committed tree of the experiment run, in a sandbox of the
        runtime. None: no runtime is bound, or the experiment has not ended. What was run and why it failed is kept in
        `record:spike_replay`; a replay without metrics is a failed replay (never a pass)."""
        run_id, exp = self._experiment_of(spike)
        if self.experiments is None or exp is None or exp.state not in TERMINAL_TASK:
            return None
        with self.cp.store.read() as u:
            res = run_result_of(ReadView(u), dict(thaw(exp.data), id=exp.entity_id), run_id)
        got = self.experiments.replay(exp.entity_id, (res or {}).get("commit"), thaw(spike.data["report"]))
        self._put(SPIKE_REPLAY, spike.entity_id, {"spike_id": spike.entity_id, "task_id": exp.entity_id, "run_id": run_id,
                                                  **got}, project_id, self._record(SPIKE_REPLAY, spike.entity_id))
        return {"rel_tol": self.ctl.spike_rel_tol_max, "metrics": got["metrics"]}

    def experiments_of(self, project_id: str, task_id: str) -> list[dict[str, Any]]:
        """Every spike of a research task as who judges its claims must see it (FR-RS-08, SR-16): what the run reports, what the
        replay's commands gave, and the committed files those commands could read. REPLAYED_CONSISTENT means only that the
        commands give the same numbers again; `copied_from` names the committed files in which a reported number already
        stands, which the commands may have copied instead of computing it. Commands and files are the agent's: data."""
        def clean(x: Any) -> Any:                # one string that looks like a secret would refuse the whole context of the check
            if isinstance(x, Mapping):
                return {k: clean(v) for k, v in x.items()}
            if isinstance(x, (list, tuple)):
                return [clean(v) for v in x]
            return WITHHELD if isinstance(x, str) and contains_secret(x) else x
        out = []
        for sid in self.ctl.control(project_id, task_id)["spikes"]:
            p, r = self._record(R.SPIKE, sid), self._record(SPIKE_REPLAY, sid)
            if p is None or p.data.get("project_id") != project_id:
                continue
            rep, rp = thaw(p.data["report"]), thaw(r.data) if r is not None else {}
            files = rp.get("inputs")
            waits = self._viewed(None, lambda v, p=p: self.stands.of_report(v, p)) if p.data.get("status") == "CLAIMED" else None
            out.append(clean({"spike_id": sid, "status": p.data.get("status"), **{k: rep.get(k) for k in R.SPIKE_SHOWN
                                                                                                   if rep.get(k) is not None},
                "replay": {"metrics": rp.get("metrics"), "problem": rp.get("problem")} if rp else None,
                **({"not_replayed": waits.why} if waits is not None else {}),
                "copied_from": sorted({f["path"] for f in files if f["holds"]}) if files is not None else None,
                "files_not_read": sum(not f["read"] for f in files) if files is not None else None,
                "committed_files": files if files is not None else "not recorded: judge the commands as if they copied the numbers"}))
        return out

    def _record(self, rt: str, rid: str) -> Any:
        with self.cp.store.read() as u:
            return u.projections.get(f"record:{rt}", rid)

    def _add_scratch_dependency(self, run: Any, admission_id: str, entry: Mapping[str, Any], install: Callable) -> None:
        if self.experiments is None:
            raise PolicyDenied("no runtime with experiment workspaces is composed: experiment dependencies fail closed")
        self.experiments.add_dependency(run.task_id, admission_id, entry, install)

    def _book_experiments(self, project_id: str) -> list[str]:
        done = []
        with self.cp.store.read() as u:
            rows = [p for p in u.projections.list(f"record:{EXPERIMENT_BUDGET}") if p.data.get("project_id") == project_id
                    and p.data.get("state") == "RESERVED"
                    and u.projections.get("execution_run", p.data["run_id"]).state in TERMINAL_RUN]
        for p in rows:
            d = {k: v for k, v in thaw(p.data).items() if k != "project_id"}
            self.cp.engine.put_record(EXPERIMENT_BUDGET, p.entity_id, {**d, "state": "SETTLED"}, project_id=project_id,
                                      actor=CONTROL_PLANE, idempotency_key=f"settle:{p.entity_id}",
                                      expected_version=p.version,
                                      then=lambda ctx, g=d["grant"]: settle_separate(ctx, project_id, g))
            done.append(f"experiment budget booked {d['run_id']}")
        return done

    # ------------------------------------------------------------------ 3. independent claim check (FR-RS-06, SR-13)
    def _claim_check(self, project_id: str, task: Any) -> list[str]:
        """Order the check when the research has ended, no experiment of it is open any more (asmh.sched.experiments), and the ledger has PROPOSED
        claims or the latest report is not audited. A ledger that changes gets a new job (bound by digest)."""
        if self.ctl.at_work(project_id, task.entity_id) or self.ctl.experiment_open(project_id, task.entity_id, None) \
                or self.ctl.control(project_id, task.entity_id)["ledger_id"] is None:
            return []
        b = self.ctl.claim_check_input(project_id, task.entity_id)
        if not b["ledger"].get("claims") or not (any(c["status"] == "PROPOSED" for c in b["ledger"]["claims"])
                                                 or (b["report"] and not b["report"]["audited"])):
            return []
        svc = ClaimCheckJobService(self.cp.engine, self.cp.clock.iso)
        before = {j.entity_id for j in svc.jobs(project_id, task.entity_id)}
        rep = b["report"] or {}
        job = svc.order(project_id=project_id, research_task_id=task.entity_id, ledger_id=b["ledger_id"],
                        ledger_digest=b["ledger_digest"], request_id=b["request"]["artifact_id"],
                        request_digest=b["request"]["digest"], report_id=rep.get("report_id"),
                        report_digest=rep.get("report_version_digest"), budget=self._check_budget(project_id))
        return [] if job in before else [f"claim check ordered {job}"]

    def _check_budget(self, project_id: str) -> Mapping[str, Any]:
        with self.cp.store.read() as u:
            pj = u.projections.get("project", project_id).data
        b = self.s.claim_check_budget or self.cp.review_budget or pj.get("planning_budget") or pj.get("budget")
        return thaw(b) if b else {"tokens": 0, "cost_usd": 0, "wall_seconds": 0}      # nothing granted: never leased

    def claim_check_items(self, task: Mapping[str, Any]) -> list[tuple[str, str]] | None:
        """(ref, text) context of a CLAIM_CHECK job: the claims, each cited passage inside the untrusted-data envelope with
        the snapshot around it, the questions and the report. Nothing of the research agent's session. None: not a claim
        check, or its ledger moved on (then the run has nothing to judge and its submission would be refused)."""
        if self.paper is not None and task.get(PAPER_ORDER):
            return self.paper.review_items(task)
        order = task.get(CLAIM_CHECK_ORDER)
        if task.get("assurance_type") != "CLAIM_CHECK" or not isinstance(order, Mapping):
            return None
        b = self.ctl.claim_check_input(str(task.get("project_id")), str(order["task_id"]))
        if b["ledger_digest"] != order["ledger_digest"]:
            return None
        urls = {s["source_id"]: (s.get("identity") or {}).get("url", "") for s in b["ledger"].get("sources") or ()}
        claims, passages = [], []
        for c in b["ledger"]["claims"]:
            row = {k: c.get(k) for k in ("id", "statement", "subtask_ids", "materiality", "applicability")}
            row["passages"] = []
            for side in ("SUPPORTING", "CONTRADICTING"):
                for p in c.get(side.lower()) or ():
                    n = len(passages) + 1
                    row["passages"].append({"passage": n, "source_id": p["source_id"], "side": side})
                    dg = b["snapshots"].get(p["source_id"])
                    text = R.snapshot_text(self.cp.engine, dg) if dg else None
                    quote = str(p.get("quote") or "")
                    at = (text or "").find(quote)
                    around = (text or "")[max(0, at - PASSAGE_WINDOW):at + len(quote) + PASSAGE_WINDOW] if quote and at >= 0 \
                        else "(the quote is not in the stored snapshot: valid_quote is false)"
                    if contains_secret(around):          # an example key in a page would refuse the whole context of the check
                        around = WITHHELD
                    src = R.FetchedSource(str(dg), urls.get(p["source_id"], ""), "", str(dg), "", "text/plain",
                                          f"QUOTE: {quote}\n\nSNAPSHOT AROUND IT:\n{around}")
                    passages.append(f"Passage {n}:\n{R.as_model_input(src)}")
            claims.append(row)
        rep = b["report"]
        howto = {"proposal": "claim_verdict.submit, exactly one",
                 "ledger": {"artifact_id": b["ledger_id"], "digest": b["ledger_digest"]},
                 "verdicts": "exactly one per passage above, in the same order: claim_id, source_id, side, valid_quote, "
                             "entailment (does the passage itself SUPPORT or CONTRADICT the statement, else NEUTRAL or "
                             "ABSTAIN) and applicability (MATCH, PARTIAL, MISMATCH, UNKNOWN)",
                 "relevance": "per claim and question it names: ANSWERS or DOES_NOT_ANSWER, with unknown_ids it resolves"}
        if rep:
            howto["report_digest"] = rep["report_version_digest"]
            howto["report_statements"] = ("every statement of the report's body (the context item claim-check-report) and its "
                                          "recommendation word for word, with material, verdict, matched_claim, kind, and "
                                          "labelled for a hypothesis or uncertainty the report itself marks as such")
        body = {"how_to_deliver": howto, "questions": b["subtasks"], "claims": claims,
                **({"report": rep["report"]} if rep else {})}
        text = (rep or {}).get("body")
        experiments = self.experiments_of(str(task.get("project_id")), str(order["task_id"]))
        extra = []
        if experiments:
            dg = record_digest({"experiments": experiments})
            known = json.dumps([{k: v for k, v in e.items() if k != "committed_files"} for e in experiments], indent=1, ensure_ascii=False)
            files = json.dumps({e["spike_id"]: e["committed_files"] for e in experiments}, indent=1, ensure_ascii=False)
            content = f"experiments: {known}\n\ncommitted_files: {files}"      # what the run wrote never cuts off a command or `copied_from`
            extra = [("claim-check-experiments", EXPERIMENT_RULE + "\n" + R.as_model_input(
                R.FetchedSource(dg, "", "", dg, "", "text/plain", content), max_chars=len(known) + EXPERIMENT_CHARS))]
        extra += [("claim-check-report", R.as_model_input(R.FetchedSource(
            rep["report"]["body_digest"], "", "", rep["report"]["body_digest"], "", "text/plain", text)))] if text else []
        return [*extra, ("claim-check", json.dumps(body, indent=1, ensure_ascii=False)), ("claim-check-passages", "\n\n".join(passages))]

    def findings(self, task: Mapping[str, Any]) -> list[tuple[str, str]]:
        """(ref, text) context of a task that builds on research (FR-RS-02, FR-RS-06; C09.5 "the writer may only cite SUPPORTED
        claims as facts and must label CONTESTED ones"): one item per research task it depends on; for DESIGN, per research
        task of the project; and for every other task that is shown the project's decisions, one item per ADR that cites claims
        (an ADR carries claim ids and prose, no status: a contested claim reached the builder unlabelled through it). Outside the envelope stand only the controller's words: outcome, claim ids and the status the
        independent check gave them. Statements, quotes and a resolution are the research agent's and the web's: data. Every
        claim is named, contested ones first, whatever its status: a contested or refused claim is never left out silently."""
        pid, kind = str(task.get("project_id")), task.get("kind")
        if kind == "VERIFICATION_JOB":
            return []
        with self.cp.store.read() as u:              # a repeated question is answered by the task that repeats it
            view = ReadView(u)
            named = {R.repeated_by(view, pid, str(d)) for d in task.get("depends_on") or ()}
        out = self.paper.writer_items(task) if self.paper is not None else []
        brief = self.ctl.brief(pid, task)                        # level 2 and 3 from phase 5: what this run is held to and where the research stands
        for t in self._questions(pid):
            if t.entity_id in (task.get("id"), task.get(R.ROUND_OF)) or not (kind == "DESIGN" or t.entity_id in named):
                continue
            led, _ = self.ctl.ledger(self.ctl.control(pid, t.entity_id)["ledger_id"])
            claims = sorted((led or {}).get("claims") or (), key=lambda c: (c["status"] != "CONTESTED", c["status"] != "CONTRADICTED"))
            by: dict[str, list[str]] = {}
            for c in claims:
                by.setdefault(c["status"], []).append(c["id"])
            body = json.dumps({"question": t.data.get("objective"), "claims": _claim_rows(led, claims)}, indent=1, ensure_ascii=False)
            dg = record_digest(led or {})
            text = [f"Research evidence of task {t.entity_id}: outcome {self.ctl.outcome(pid, t.entity_id)}.",
                    *(f"- {STATUS_RULE[s]}: {', '.join(i)}" for s, i in by.items())]
            out.append((f"research-findings/{t.entity_id}", "\n".join(text if claims else [*text, "- It has no claim: it settles nothing."])
                        + ("\n" + R.as_model_input(R.FetchedSource(dg, "", "", dg, "", "text/plain", body)) if claims else "")))
        out += self._refused_adrs(pid) if kind == "DESIGN" or "design" in CONSUMES.get(str(kind), ()) else []
        return brief + out + (self._adr_claims(pid) if kind != "DESIGN" and "design" in CONSUMES.get(str(kind), ()) else [])

    def _refused_adrs(self, project_id: str) -> list[tuple[str, str]]:
        """FR-02-2, FR-02-3: the project's record of a refused ADR still reads like a decision, so whoever is shown it is told."""
        out = []
        with self.cp.store.read() as u:
            view = ReadView(u)
            for p in view.projections("record:architecture_decision"):
                if p.data.get("project_id") != project_id or (no := adr_refusal(view, p)) is None:
                    continue
                out.append((f"adr-refused/{p.entity_id}", (
                    f"Architecture decision {p.entity_id} was REFUSED and is not in force: {'; '.join(no['why'])}. Build nothing on it. The design "
                    "stage decides its question again: with a new `adr.draft` that cites only supported claims and leaves open no limitation the "
                    "owner refused, or in the design compilation itself, without an ADR. The same decision with the same gap is refused again.")))
        return out

    def _adr_claims(self, project_id: str) -> list[tuple[str, str]]:
        with self.cp.store.read() as u:
            rows = adr_evidence(ReadView(u), project_id, self.cp.clock.dt())
        out = []
        for p, status, statements in rows:
            by: dict[str, list[str]] = {}
            for c, st in status.items():
                by.setdefault(st, []).append(c)
            order = sorted(by, key=lambda st: (st != "CONTESTED", st == "SUPPORTED", st))
            body = json.dumps({"claims": statements}, indent=1, ensure_ascii=False)
            dg = record_digest({"claims": statements})
            out.append((f"adr-evidence/{p.entity_id}", "\n".join([
                f"Architecture decision {p.entity_id} rests on research claims, whose status now is:",
                *(f"- {STATUS_RULE[st]}: {', '.join(by[st])}" for st in order)])
                + "\n" + R.as_model_input(R.FetchedSource(dg, "", "", dg, "", "text/plain", body))))
        return out

    def committers(self) -> dict[str, Callable]:
        def claim_verdict(ctx: Any) -> dict[str, Any]:
            b, order = thaw(ctx.body), (ctx.task or {}).get(CLAIM_CHECK_ORDER) or {}
            if not order.get("task_id"):
                raise PolicyDenied("claim_verdict.submit: this job was not ordered for a claim ledger")
            result = {**{k: b[k] for k in ("verdicts", "relevance", "report_statements", "report_digest") if k in b},
                      "ledger_id": b["ledger"]["artifact_id"], "ledger_digest": b["ledger"]["digest"]}
            cid = self.ctl.submit_claim_check(project_id=ctx.run.project_id, task_id=order["task_id"], job_id=ctx.run.task_id,
                                              run_id=ctx.run.run_id, result=result, idempotency_key=ctx.idempotency_key)
            with self.cp.store.read() as u:
                p = u.projections.get(f"record:{R.CLAIM_CHECK}", cid)
            return {"entity": f"record:{R.CLAIM_CHECK}", "id": cid, "version": int(p.version)}
        return {"claim_verdict.submit": claim_verdict,
                **experiment_dependency_committers(self.cp._dependencies.get, profile_of=self.run_profile(),
                                                   place=self._add_scratch_dependency)}

    def decide(self, job: Any, verdict: str, rationale: str, actor: Mapping[str, Any]) -> dict[str, Any]:
        """The QA decision on a CLAIM_CHECK job's result (the signed packet, CR-0067): PASS applies the
        verdicts the controller re-checked, anything else rejects them. The human may not be the checker (it is a run)."""
        pid = job.data["project_id"]
        with self.cp.store.read() as u:
            rows = [p for p in u.projections.list(f"record:{R.CLAIM_CHECK}") if p.data.get("project_id") == pid
                    and (p.data.get("checker") or {}).get("job_id") == job.entity_id]
        if not rows:
            raise PreconditionFailed(f"claim check job {job.entity_id} has no submitted verdicts to decide")
        p = rows[-1]
        if p.data["status"] == "AWAITING_HUMAN":
            self.ctl.decide_claim_check(project_id=pid, check_id=p.entity_id, decision=verdict, principal=dict(actor),
                                        idempotency_key=f"qa:{p.entity_id}:{verdict}", rationale=rationale)
        elif p.data["status"] == "PENDING_APPLY":          # a crash between the decision and its application
            self.ctl.resume_claim_check(project_id=pid, check_id=p.entity_id, principal=dict(actor))
        else:
            raise PreconditionFailed(f"claim check {p.entity_id} is already {p.data['status']}")
        with self.cp.store.read() as u:
            return thaw(u.projections.get(f"record:{R.CLAIM_CHECK}", p.entity_id).data)

    # ------------------------------------------------------------------ 4. approvals of unresolved research (FR-RS-11)
    def _approval(self, project_id: str, task: Any) -> list[str]:
        """Level 1 research that did not end SUFFICIENT: ask the person once per content for what its outcome needs. A
        plan's REVIEW is the design-stage controller's; from phase 5 a plan's RISK_ACCEPTANCE is asked here too."""
        out = self.ctl.outcome(project_id, task.entity_id)
        kind = {"INCONCLUSIVE": "RISK_ACCEPTANCE", "BUDGET_EXHAUSTED": "RISK_ACCEPTANCE", "EXPERT_REVIEW_REQUIRED": "REVIEW",
                "SOURCE_UNAVAILABLE": "ASK"}.get(out)
        rec = self.ctl.resolution_subject(project_id, task.entity_id)
        if kind is None or rec is None or (kind == "REVIEW" and self.ctl.plan(task.entity_id) is not None) \
                or task.state not in TERMINAL_TASK or self.ctl.automated and self.ctl.open_work(project_id, task.entity_id):
            return []
        dg = self._binds(rec)
        asked = self._asked(kind, rec.entity_id, *dg)
        if kind == "ASK" and asked == "GRANTED":
            return self._repeat(project_id, task, rec.entity_id)
        if asked is not None:
            return []
        self._request(project_id, kind, rec.entity_id, *dg,
                      authors=sorted(f"research:{r}" for r in self.ctl.control(project_id, task.entity_id)["run_ids"]))
        return [f"{kind} requested {rec.entity_id} ({out})"]

    def _repeat(self, project_id: str, task: Any, asked_on: str) -> list[str]:
        """The owner says the source can be read now: another task asks the same question, and stands for the old one everywhere."""
        from asmh.sched.project import open_planning_task
        old, new = task.entity_id, []

        def then(ctx) -> None:
            new.append(open_planning_task(ctx, project_id, "RESEARCH", like={**task.data, R.REPEATS: old},
                                          reason=[{"type": "SOURCE_SUPPLIED", "id": old, "record": asked_on}]))
        self.cp.engine.put_record(REPEAT, R.derived_id("art", f"{REPEAT}:{old}"), {"task_id": old, "asked_on": asked_on},
                                  project_id=project_id, actor=CONTROL_PLANE, idempotency_key=f"{REPEAT}:{old}",
                                  expected_version=0, then=then)
        return [f"research {old} asked again by {new[0] if new else '?'}: its source is supplied"]

    def experiments_left_out(self, project_id: str) -> list[dict[str, Any]]:
        """What the trial's result says of the experiments that gave no result, of every research that no other task asks again."""
        rows = [t.entity_id for t in self._questions(project_id)]
        return self._viewed(None, lambda v: [{"research": i, **x} for i in rows for x in self.stands.left_out(v, project_id, i)])

    def review_content(self, project_id: str, approval: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
        """(what else the person must see to decide this approval, what a grant does); empty for one that is not about research.
        The record under review names its claim ledger by digest only: the claims, the quotes on both sides, the status the independent
        check gave them and the experiments are what a REVIEW or RISK_ACCEPTANCE of unresolved research is about (FR-RS-06, -11)."""
        sid = str((approval.get("subject") or {}).get("id"))
        q = self._record(DEPTH_REQUEST, sid)
        if q is not None and q.data.get("project_id") == project_id:
            return {}, (f"APPROVE lowers the research depth of task {q.data['task_id']} from {q.data['current_level']} to "
                        f"{q.data['requested_level']}, and to no other level; DENY keeps it")
        for t in self._questions(project_id):
            rec = self.ctl.resolution_subject(project_id, t.entity_id)
            if rec is None or rec.entity_id != sid:
                continue
            led, _ = self.ctl.ledger(self.ctl.control(project_id, t.entity_id)["ledger_id"])
            missed = self.pages_missed(project_id, t.entity_id)
            if approval.get("kind") == "ASK":
                return {f"research/{t.entity_id}": {"question": t.data.get("objective"), "pages_not_read": missed}}, (
                    "APPROVE says the source can be read now (you supplied it, or it is reachable again): the question is researched again; "
                    "DENY leaves it unanswered, and then the scope has to change")
            left_out = self._viewed(None, lambda v, i=t.entity_id: self.stands.left_out(v, project_id, i))
            ran = self.experiments_of(project_id, t.entity_id)
            if led is None and not (missed or ran or left_out):
                continue
            led = led or {}
            return {f"research/{t.entity_id}": {"question": t.data.get("objective"), "outcome": self.ctl.outcome(project_id, t.entity_id),
                                                "claims": _claim_rows(led, led.get("claims") or ()),
                                                "experiments": ran,
                                                **({"experiments_not_run": left_out} if left_out else {}),
                                                **({"pages_not_read": missed} if missed else {})}}, \
                ("APPROVE lets the work that depends on this research start although it is not settled: disputed claims stay marked as "
                 "disputed; DENY keeps that work blocked" + (
                     ". The experiments listed as not run are then left out for good, also when their budget comes later" if left_out else ""))
        return {}, ""

    def pages_missed(self, project_id: str, task_id: str) -> list[dict[str, str]]:
        """The pages the broker could not fetch for this research, with its reason."""
        with self.cp.store.read() as u:
            rows = [p for p in u.projections.list(f"record:{R.FETCH_RECORD}") if p.data.get("project_id") == project_id
                    and p.data.get("task_id") == task_id]
        got = {p.data.get("url") for p in rows if p.data.get("outcome") == "FETCHED"}
        return list({p.data["url"]: {"page": str(p.data["url"]), "why": str(p.data["outcome"])} for p in sorted(rows, key=lambda p: p.last_seq)
                     if str(p.data.get("outcome")).startswith("UNAVAILABLE") and p.data.get("url") not in got}.values())

    def _binds(self, rec: Any) -> tuple[str, ...]:
        """The digests an approval of this record binds: for a plan also what its research found by now (V-TCC-02)."""
        return tuple(self._viewed(None, lambda v: artifact_binds(v, rec.entity_id))["artifact_digests"])

    def _asked(self, kind: str, subject: str, *digests: str) -> str | None:
        """The state of the last REQUESTED, GRANTED or DENIED approval of `kind` for exactly this content, or None."""
        with self.cp.store.read() as u:
            found = [a for a in u.projections.list("approval") if a.data.get("kind") == kind
                     and (a.data.get("subject") or {}).get("id") == subject
                     and set(digests) <= set((a.data.get("binds") or {}).get("artifact_digests") or ())
                     and a.state in ("REQUESTED", "GRANTED", "DENIED")]
        return max(found, key=lambda a: a.last_seq).state if found else None

    def _request(self, project_id: str, kind: str, subject: str, *digests: str, authors: Iterable[str]) -> None:
        self.cp.approvals.request(project_id=project_id, kind=kind, scope={"action": f"approve.{kind}",
                                                                          "target": f"artifact/{subject}"},
                                  binds={"artifact_digests": list(digests)}, subject=("artifact", subject),
                                  requested_by=CONTROL_PLANE, authors=list(authors),
                                  required_role="reviewer" if kind == "REVIEW" else "owner",
                                  idempotency_key=f"research:{kind}:{subject}:{':'.join(digests)}:{self.cp.clock.iso()}")

    # ================================================================== the broker (FR-RS-04)
    def source_hosts(self, run_id: str) -> dict[str, str]:
        """{host: publisher as the catalogue names it ("" for a host without an entry)} that a run may ask `fetch_source` for; none (the runtime does not offer the tool) for every run but a
        RESEARCH run of the `research` profile. Only what is shown: `fetch` decides again at every call."""
        with self.cp.store.read() as u:
            r = u.projections.get("execution_run", run_id)
            t = u.projections.get("task", str(r.data.get("task_id"))) if r is not None else None
        if t is None or t.data.get("kind") != "RESEARCH" or t.data.get("role") != "research" or t.data.get(R.RESEARCH_OF):
            return {}
        catalog, extra = self.sources(t.data["project_id"])
        return {**{h: "" for h in extra}, **{d: e.org for e in catalog.entries for d in e.domains}}

    def fetch(self, run_id: str, fencing_token: int, url: str, first: int = 0) -> str:
        """One fetch for a live RESEARCH run, answered as untrusted data. Trusted: the committed run, task and lease (the
        caller has authenticated the run's token). Refused: an unknown or ended run, a run of another task kind, an
        experiment run (it executes downloaded code; its profile has no broker route, trust-zones.yaml), an older fencing
        token, an expired lease, a run the admission barrier stopped, a host off the allow-list. `first` > 0: a later
        window of a page this run has already fetched, from the stored snapshot."""
        with self.cp.store.read() as u:
            r = u.projections.get("execution_run", run_id)
            t = u.projections.get("task", str(r.data.get("task_id"))) if r is not None else None
        if t is None or r.state not in LIVE_RUN or t.data.get("current_run_id") != run_id:
            raise PolicyDenied("research fetch: not the live run of a task")
        if t.data.get("kind") != "RESEARCH" or t.data.get("role") != "research":
            raise PolicyDenied("research fetch: only the research role reaches the research broker (FR-RS-04)")
        if t.data.get(R.RESEARCH_OF) or r.data.get("profile") == R.EXPERIMENT_PROFILE:
            raise PolicyDenied("research fetch: an experiment run has no route to the research broker (C09.14 G03)")
        if type(fencing_token) is not int or fencing_token != t.data.get("lease_token") \
                or not lease_of(t.data).live(self.cp.clock.ts()):
            raise PolicyDenied("research fetch: the run's lease has ended (FR-CP-15)")
        if self.cp.run_admission is not None:
            self.cp.run_admission.admit(run_id, "research fetch")
        who = {"project_id": t.data["project_id"], "task_id": self.ctl.root(t.entity_id), "run_id": run_id, "url": url}
        broker = self.broker(t.data["project_id"])
        if first and (page := broker.fetched(**who)) is not None:
            return page.as_model_input(first=first)
        self.ctl.admit_fetch(project_id=who["project_id"], task_id=who["task_id"], url=url)             # S5.3.2: from phase 5 the page is read for a subtask
        return broker.fetch(**who).as_model_input(first=first)

    def _put(self, rt: str, rid: str, body: Mapping[str, Any], project_id: str, prior: Any) -> Any:
        v = 0 if prior is None else prior.version
        return self.cp.engine.put_record(rt, rid, body, project_id=project_id, actor=CONTROL_PLANE,
                                         idempotency_key=f"{rt}:{record_digest(dict(body))}:{v}", expected_version=v)


class _StoreApprovals:
    """The controller's approval port outside a guard: a GRANTED, unexpired approval in the committed store."""

    def __init__(self, cp: Any):
        self.cp = cp

    def granted(self, project_id: str, kinds: Iterable[str], subject_id: str, digest: str) -> str | None:
        with self.cp.store.read() as u:
            return self.cp._research_approvals(ReadView(u)).granted(project_id, kinds, subject_id, digest)

    def denied(self, project_id: str, kinds: Iterable[str], subject_id: str, digest: str) -> str | None:
        """A person's no to exactly this content that no later yes replaced."""
        with self.cp.store.read() as u:
            return denied_on(ReadView(u), project_id, kinds, subject_id, digest)


def _budget_id(run_id: Any) -> str:
    return R.derived_id("art", f"{EXPERIMENT_BUDGET}:{run_id}")


def _no_transport(url: str) -> tuple[int, str, bytes]:
    raise ValidationError("no research source is allow-listed on this deployment")


__all__ = ["DEPTH", "ResearchPlane", "ResearchSettings", "compose_research", "depth_id", "selected_level"]
