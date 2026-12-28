"""Scheduler with the one-writer rule, dependency, authorisation and approval guards (S1.2.3 with S1.2.7 AUTH rules
and the S1.2.8 kind table; LLD C03.1, C03.2; FR-TG-02, FR-TG-03, FR-TG-05, FR-RQ-03, FR-TG-07, FR-CP-12).

The scheduler never changes state itself and never calls an adapter: it asks the transition engine for T01, T02 and
T03, whose guards (registered here for the predicates C03 owns) are re-evaluated inside the lease transaction
(TOCTOU rule, LLD C02.13). `tick()` first dry-runs each command (`engine.check`) so a task that is simply not ready
does not produce a rejection event every second.

Controller-owned inputs the guards read (all projections, never the command):
* task data: kind, role, authorization_basis {kind, ref}, requirement_refs [K5 versionRef {id, version}],
  acceptance_criteria_refs [K5 criterionId req_<ULID>.AC<n>], depends_on [task ids], workspace (ro|rw|none), tree,
  priority, created_by, affected_components, project_id;
* project projection state plus data on_hold, request_accepted;
* requirement projection state APPROVED plus data version (content version), stale, criteria [criterion ids];
* side_effect_intent data task_id (INV-11).

Recovery routing (LLD C03.4/C03.5, FR-SM-04): a FAILED_RETRYABLE task leaves by T16 (`replan_class`) or T15
(`attempts_exhausted`) as soon as the current diagnosis allows, and by T14 (trigger `backoff.elapsed`) only after its
backoff: `min(2^attempt * 30 s, 15 min)` with full jitter, i.e. a delay drawn uniformly from [0, cap]. The first tick
that sees the failure records `retry_backoff` {attempt, delay_s, not_before (epoch s)} on the task as an event, so the
drawn delay survives restarts and replays; `attempt.increment` (T14) and `attempt.reset` (T17) clear it. The guards of
T14-T16 (attempts_remaining, recovery_allows_retry, replan_class, attempts_exhausted) still decide; the scheduler only
chooses when to ask.

A task whose work was accepted before its run was lost is not leased again (`_ends`, asmh.sched.accepted_work).
"""
from __future__ import annotations

import logging
import random
import subprocess
from datetime import datetime, timezone
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Iterable, Mapping

import yaml

from asmh.core.api import (ADMISSION_RECORD, RUNTIME_PHASE, AsmhError, Command, Conflict, GuardContext, PolicyDenied, PreconditionFailed,
                           ReadView, TransitionEngine, admission_id, budget_account, budget_amounts,
                           refusal, thaw)
from asmh.sched.accepted_work import accepted_work
from asmh.sched.task_effects import VERIFICATION_CONTROLLER  # noqa: F401 (re-exported by asmh.sched.api)

_LOG = logging.getLogger(__name__)

SCHEDULER = {"id": "scheduler", "kind": "service"}
RUNTIME_REJECTION = "runtime_rejection"           # record: why no registered runtime may run a READY task (FR-RT-02)
LIVE_INTENT = ("INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH")


def intent_task(view, intent) -> str | None:
    """The task whose work an intent carries out (AT-FR-CP-06, INV-11; checkpoint 24): the intent's `task_id` when
    recorded, the task of a task transition's own intent (origin `task:<id>`, intent.create), or the task of the merge
    request a MERGE intent was authorised for (origin `merge-request:<id>`, record:merge_request `task`, written only
    by the integration controller). Before this, only `task_id` was read, which no production path writes, so a
    dependant was leased while its dependency's MERGE was still unreconciled. A push or a pull request of the task's branch
    has origin `pull-request:<id>` (CR-0120). None: no task (e.g. a release deploy)."""
    d = intent.data
    if d.get("task_id"):
        return d["task_id"]
    machine, _, ref = str(d.get("origin") or "").partition(":")
    if machine == "task" and ref:
        return ref
    if machine == "merge-request" and ref:
        mr = view.projection("record:merge_request", ref)
        return mr.data.get("task") if mr is not None else None
    if machine == "pull-request" and ref:                  # CR-0120: a push or a pull request of the task's branch
        pr = view.projection("record:pull_request", ref)
        return pr.data.get("task") if pr is not None else None
    return None
WRITER_STATES = ("LEASED", "RUNNING")
BACKOFF_BASE_S = 30.0                  # LLD C03.5: min(2^attempt * 30 s, 15 min), full jitter
BACKOFF_CAP_S = 900.0
CANCELLABLE = ("PENDING", "BLOCKED", "READY", "FAILED_RETRYABLE", "FAILED_TERMINAL", "SUSPENDED")   # T18 from-states


@lru_cache(maxsize=1)
def _k2_doc() -> dict:
    text = resources.files("asmh.core").joinpath("contracts", "state-machines.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text)


def task_kinds() -> dict[str, list[str]]:
    return dict(_k2_doc()["task"]["kinds"])


def allowed_task_kinds() -> dict[str, list[str]]:
    return {k: list(v) for k, v in _k2_doc()["project"]["allowed_task_kinds"].items()}


def _ref(ref) -> tuple[str | None, int | None]:
    """K5 versionRef {id, version} (common.schema.json); anything else is unknown."""
    if not isinstance(ref, dict):
        return None, None
    rid, ver = ref.get("id"), ref.get("version")
    return (rid if isinstance(rid, str) else None), (ver if type(ver) is int else None)


def criterion_requirement(criterion) -> str | None:
    """K5 criterionId req_<ULID>.AC<n> names its requirement (C06.2)."""
    rid, sep, n = str(criterion).rpartition(".AC")
    return rid if sep and rid.startswith("req_") and n.isdigit() else None


# ------------------------------------------------------------------------------------------------- predicates

class SchedulerGuards:
    """The C03-owned guard predicates used by T01, T02 and T03."""

    def __init__(self, enabled_phase: int = RUNTIME_PHASE, design_waits: Callable[[Any, str], str | None] | None = None,
                 discovery_waits: Callable[[Any, str], str | None] | None = None,
                 parallel: Callable[[Any, Any, list], tuple[bool, str]] | None = None):
        self.enabled_phase = enabled_phase
        self.parallel = parallel                # phase 5 (C03.7): may this task write beside those that write now? None: one at a time
        self.discovery_waits = discovery_waits  # phase 2 (C08): why an existing repository cannot be reported on yet
        self.design_waits = design_waits        # phase 2 (C10.13): why nothing may be planned on the current design yet
        kinds = task_kinds()
        self.pre_spec = set(kinds["pre_specification"])
        self.spec_bound = set(kinds["specification_bound"])
        self.assurance = set(kinds["assurance"])
        self.allowed = allowed_task_kinds()

    def predicates(self) -> dict[str, Callable[[GuardContext], object]]:
        return {"deps_succeeded": self.deps_succeeded, "task_authorized": self.task_authorized,
                "project_allows_kind": self.project_allows_kind, "project_not_on_hold": self.project_not_on_hold,
                "no_unreconciled_dependent_intent": self.no_unreconciled_dependent_intent,
                "write_lease_free": self.write_lease_free, "not_ready": self.not_ready}

    @staticmethod
    def _data(ctx: GuardContext) -> dict:
        return thaw(ctx.entity.data)

    def _project(self, ctx: GuardContext):
        return ctx.view.projection("project", self._data(ctx).get("project_id", ""))

    def dependencies(self, ctx: GuardContext) -> list[str]:
        return list(self._data(ctx).get("depends_on", []))

    def deps_succeeded(self, ctx: GuardContext):
        bad = []
        for dep in self.dependencies(ctx):
            p = ctx.view.projection("task", dep)
            if p is None or p.state != "SUCCEEDED":
                bad.append(f"{dep}={p.state if p else 'missing'}")
        if not bad and self.design_waits is not None and self._data(ctx).get("kind") == "PLANNING" and (
                why := self.design_waits(ctx.view, self._data(ctx).get("project_id", ""))):
            return False, why
        if not bad and self.discovery_waits is not None and self._data(ctx).get("kind") == "DISCOVERY" and (
                why := self.discovery_waits(ctx.view, self._data(ctx).get("project_id", ""))):
            return False, why
        return (not bad), f"dependencies not SUCCEEDED: {bad}"

    def task_authorized(self, ctx: GuardContext):
        d = self._data(ctx)
        kind, basis = d.get("kind"), d.get("authorization_basis") or {}
        if kind in self.pre_spec:                                           # AUTH-1
            pj = self._project(ctx)
            if basis.get("kind") == "PROJECT_REQUEST":
                if not (pj and pj.data.get("request_accepted") is True):
                    return False, "AUTH-1: project request not accepted"
            elif not (kind == "RESEARCH" and basis.get("kind") == "APPROVED_REQUIREMENTS"):
                return False, f"AUTH-1: basis {basis.get('kind')} not allowed for {kind}"
            elif not self._requirements_ok(ctx, d.get("requirement_refs", []))[0]:
                return self._requirements_ok(ctx, d.get("requirement_refs", []))
            if d.get("role") not in ("planner", "research"):
                return False, f"AUTH-1: role {d.get('role')} not planner or research"
            if d.get("workspace", "ro") not in ("ro", "none"):
                return False, "AUTH-1: product workspace must be read-only"
            return True
        if kind == "OPERATIONS":                                            # AUTH-3
            off = refusal("task", "LEASED", {"kind": kind}, "READY", self.enabled_phase)
            if off:
                return False, off                                           # R31: never READY, never leased
            item = {"INCIDENT": "incident_id", "MAINTENANCE": "maintenance_item"}.get(basis.get("kind"))
            if item is None or not basis.get(item):                       # K5 authorization_basis field names
                return False, "AUTH-3: OPERATIONS needs an INCIDENT or MAINTENANCE item"
            if d.get("maintenance_item") is not None:                       # it would hold a run's token, which the retirement waits to be gone
                return False, "AUTH-3: a step of the project's retirement is worked by the operations component, by no run"
            if not d.get("requirement_refs") and not d.get("affected_components"):
                return False, "AUTH-3: requirement_refs or affected components of the item missing"
            return True
        if kind in self.spec_bound:                                         # AUTH-2
            if basis.get("kind") != "APPROVED_REQUIREMENTS":
                return False, "AUTH-2: basis must be APPROVED_REQUIREMENTS"
            refs = d.get("requirement_refs", [])
            ok, why = self._requirements_ok(ctx, refs)
            if not ok:
                return False, why
            if kind in ("IMPLEMENTATION", "REPAIR"):
                crit = d.get("acceptance_criteria_refs", [])
                if not crit:
                    return False, "AUTH-2: acceptance_criteria_refs empty"
                ref_ids = {_ref(r)[0] for r in refs}
                for c in crit:
                    rid = criterion_requirement(c)
                    if rid is None or rid not in ref_ids:
                        return False, f"AUTH-2: criterion {c} not in a referenced requirement version"
                    req = ctx.view.projection("requirement", rid)
                    if c not in thaw(req.data).get("criteria", []):
                        return False, f"AUTH-2: criterion {c} does not exist in the referenced version of {rid}"
            return True
        if kind in self.assurance:                                          # AUTH-4
            by = d.get("created_by")                                        # K5 principal (common principal)
            if (not isinstance(by, Mapping) or by.get("id") != VERIFICATION_CONTROLLER or by.get("kind") != "service"
                    or basis.get("kind") != "ASSURANCE_ORDER"):
                return False, "AUTH-4: job not ordered by the verification controller"
            if d.get("role") != "verifier":
                return False, f"AUTH-4: role {d.get('role')} is not verifier"
            return True
        return False, f"unknown task kind {kind!r}"

    def _requirements_ok(self, ctx: GuardContext, refs: Iterable[str]):
        refs = list(refs)
        if not refs:
            return False, "no requirement_refs"
        for ref in refs:
            rid, ver = _ref(ref)
            req = ctx.view.projection("requirement", rid)
            if req is None or ver is None:
                return False, f"requirement {ref} unknown"
            rd = thaw(req.data)
            if req.state != "APPROVED" or rd.get("version") != ver:
                return False, f"requirement {ref} is not the APPROVED version ({req.state} v{rd.get('version')})"
            if rd.get("stale"):
                return False, f"requirement {ref} approval is STALE"
        return True, ""

    def project_allows_kind(self, ctx: GuardContext):
        pj = self._project(ctx)
        if pj is None:
            return False, "no project"
        kind = self._data(ctx).get("kind")
        if pj.data.get("change_request") is not None and ctx.view.projection(f"record:{ADMISSION_RECORD}", admission_id(ctx.view, pj)) is None:
            # every run of it would be refused (CR-0029) until the owner signed the statement for this request: the task waits, not fails
            return False, "the owner has not signed the data statement for the accepted change request yet"
        return (kind in self.allowed.get(pj.state, [])), f"project {pj.state} does not allow {kind}"

    def project_not_on_hold(self, ctx: GuardContext):
        pj = self._project(ctx)
        return (pj is not None and not pj.data.get("on_hold")), "project on hold"

    def no_unreconciled_dependent_intent(self, ctx: GuardContext):
        deps = set(self._data(ctx).get("depends_on", []))
        if not deps:
            return True
        for it in ctx.view.projections("side_effect_intent"):
            if it.state not in LIVE_INTENT:
                continue
            owner = intent_task(ctx.view, it)
            if owner in deps:
                return False, f"INV-11: dependency {owner} has unreconciled intent {it.entity_id}"
        for dep in sorted(deps):
            why = unreconciled_merge(ctx.view, dep)
            if why:
                return False, f"INV-11: dependency {dep}'s merge is not reconciled into a verified baseline: {why}"
        return True

    def write_lease_free(self, ctx: GuardContext):
        d = self._data(ctx)
        if d.get("role") != "builder" or d.get("workspace") != "rw":
            return True
        tree = (d.get("project_id"), d.get("tree", "main"))
        writers = []
        for other in ctx.view.projections("task"):
            od = thaw(other.data)
            if other.entity_id != ctx.entity.entity_id and other.state in WRITER_STATES and \
                    od.get("role") == "builder" and od.get("workspace") == "rw" and \
                    (od.get("project_id"), od.get("tree", "main")) == tree:
                writers.append(other)
        if self.parallel is not None:          # asked without a writer too: a change that waits for its merge may overlap (C03.7)
            return self.parallel(ctx.view, ctx.entity, writers)
        return (False, f"write scope held by {writers[0].entity_id}") if writers else True

    def not_ready(self, ctx: GuardContext):
        for check in (self.deps_succeeded, self.task_authorized, self.project_allows_kind,
                      self.project_not_on_hold, self.no_unreconciled_dependent_intent):
            r = check(ctx)
            if r is not True and not (isinstance(r, tuple) and r[0] is True):
                return True
        return False, "task is ready"


# -------------------------------------------------------------------------------------------------- scheduler

def critical_path(tasks: dict[str, dict]) -> dict[str, int]:
    """Length of the longest chain of dependants below each task (tasks: id -> data)."""
    children: dict[str, list[str]] = {t: [] for t in tasks}
    for t, d in tasks.items():
        for dep in d.get("depends_on", []):
            children.setdefault(dep, []).append(t)
    memo: dict[str, int] = {}

    def depth(t, seen=()):
        if t in memo:
            return memo[t]
        if t in seen:
            return 0                                       # cycles are refused at admission (S1.2.4)
        memo[t] = 1 + max((depth(c, seen + (t,)) for c in children.get(t, [])), default=0)
        return memo[t]
    return {t: depth(t) for t in tasks}


def backoff_cap(attempt: int, base: float = BACKOFF_BASE_S, cap: float = BACKOFF_CAP_S) -> float:
    """Upper bound of the retry delay after `attempt` earlier retries (0 for the first failure)."""
    a = max(0, int(attempt))
    return cap if a >= 16 else min(cap, base * (2 ** a))


MERGE_SETTLED_BY_BASELINE = "MERGED"
# requests that ended without changing the target (superseded by a newer candidate, refused, aborted): nothing to wait
# for; they settle nothing either (only a MERGED request with its baseline does). Any other status (AWAITING_VERIFICATION,
# AUTHORISED, MISMATCH, or one this code does not know) holds the dependant: fail closed.
MERGE_CLOSED = frozenset({"SUPERSEDED", "REFUSED", "EVIDENCE_NOT_CURRENT", "INTENT_ABORTED"})


def unreconciled_merge(view, task_id: str) -> str | None:
    """Checkpoint 30 (CP26-05, FR-CP-06 "the reconciler ... before dependent work continues", S1.17.8, CR-0030): why the
    merge of dependency `task_id` is not yet reconciled into a verified baseline, or None. A dependant of a build task
    whose merge goes through D's integration controller starts from the project's LATEST verified baseline (its own
    checkout, C's IncrementWorkspaces), so it must not be leased before that baseline holds the dependency's work.
    Before, only a LIVE MERGE intent held the dependant: while the request waited for its merge-tree verification (no
    intent yet) or once the intent was CONFIRMED but not yet reconciled, the dependant was leased on the PREVIOUS
    baseline, without its dependency (observed on the real Pi DAG trial: both dependants of the first build started on
    baseline 0).

    Trust anchor: the record:merge_request projections of the dependency's project that name it (written by the
    integration controller; ANY such record that is not settled holds the dependant, whoever wrote it: fail closed) and,
    for a MERGED request, the record:verified_baseline of that project naming it, written ONCE by the integration
    controller (its event-log provenance, ReadView.record_provenance). Settled: at least one MERGED request with that
    baseline and every other request closed (MERGE_CLOSED) or MERGED with its baseline; only closed requests: not
    settled (the dependency's work is in no verified baseline). A dependency with no merge request at all is not gated
    here (a plane without merges; the CR-0026 single-dependency start on the dependency's verified tree)."""
    from asmh.security.api import INTEGRATION_CONTROLLER
    task = view.projection("task", task_id)
    if task is None:
        return None
    pid = task.data.get("project_id")
    mrs = [m for m in view.projections("record:merge_request")
           if m.data.get("task") == task_id and m.data.get("project_id") == pid]
    if not mrs:
        return None
    named = {}
    for b in view.projections("record:verified_baseline"):
        if b.data.get("project_id") == pid and b.data.get("merge_request"):
            named.setdefault(b.data["merge_request"], []).append(b)
    merged = False
    for m in sorted(mrs, key=lambda m: m.entity_id):
        status = m.data.get("status")
        if status in MERGE_CLOSED:
            continue
        if status != MERGE_SETTLED_BY_BASELINE:
            return f"merge request {m.entity_id} is {status or 'without a status'}"
        trusted = []
        for b in named.get(m.entity_id, ()):
            try:
                evs = view.record_provenance("record:verified_baseline", b.entity_id)
            except Conflict:
                continue
            if len(evs) == 1 and b.version == 1 and b.last_seq == evs[0].seq \
                    and thaw(evs[0].envelope.get("actor") or {}).get("id") == INTEGRATION_CONTROLLER:
                trusted.append(b.entity_id)
        if not trusted:
            return (f"merge request {m.entity_id} is MERGED but no verified baseline written once by the integration "
                    f"controller names it")
        merged = True
    return None if merged else "no merge request of its current candidate is MERGED"


class Scheduler:
    """``before_lease(task_id)`` / ``on_leased(task_id)`` (optional ports, composed by the control plane; checkpoint 27,
    CP26-05, FR-VR-09): called for a READY task right before its T03 is tried, and right after a T03 committed. The
    plane composes C02.checkpoints there: the verified restore target of a held regression (``tag_start``) and the
    tree the task was leased on (``record_start_tree``). A port's refusal never breaks the tick and leases nothing by
    itself: what it could not record stays absent, and the readers of those records fail closed on an absence.

    Room for a run: a phase 2 design orders one test author per criterion, all READY in the same tick. Each run needs a
    sandbox, and each of its model calls reserves its worst case on the project's budget, so more runs than the budget can
    hold calls for were leased together, refused at their first call and suspended for an exhausted budget that was nearly
    unspent. Beside live runs a task is leased only while fewer than ``max_live`` runs of its kind are live (None: no bound;
    the stages of a project order one another, so what comes in numbers is always of one kind) and what the project has not
    spent covers one call of every live run and of this one (``call_reservation(task)``: the composed per-call reservation
    port). With no run live the task is tried as before: T03's own guards decide. While ``hold()`` names something (the
    plane's model charges that wait for the owner, CR-0074) no task is leased at all. Holding a task is no
    refusal: it stays READY for a later tick."""

    def __init__(self, engine: TransitionEngine, project_id: str, *, clock: Callable[[], float] | None = None,
                 rng: random.Random | None = None, before_lease: Callable[[str], object] | None = None,
                 on_leased: Callable[[str], object] | None = None, max_live: int | None = None,
                 call_reservation: Callable[[Mapping[str, Any]], Mapping[str, Any] | None] | None = None,
                 hold: Callable[[], Any] | None = None, run_stands: Callable[[str], bool | None] | None = None,
                 experiment_over: Callable[[ReadView, Any], str | None] | None = None,
                 first: Callable[[str], object] | None = None):
        self.engine, self.project_id = engine, project_id
        self.first = first                     # phase 5 (S5.3.1): what plans the project's tasks anew before they are looked at, by project id
        self.experiment_over = experiment_over # phase 2 (asmh.sched.experiments): why a research experiment ends now; None: it goes on
        self.run_stands = run_stands           # phase 2 (S2.7.2): may what the task's runs did stand; None: a person decides first
        self.max_live, self.call_reservation, self.hold = max_live, call_reservation, hold
        self._clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        self._rng = rng or random.SystemRandom()
        self.before_lease, self.on_leased = before_lease, on_leased

    @staticmethod
    def _port(port: Callable[[str], object] | None, task_id: str) -> None:
        if port is None:
            return
        try:
            port(task_id)
        except (AsmhError, OSError, subprocess.SubprocessError) as e:
            # absent record: its readers fail closed (an unproven start tree holds a failing task, never an ordinary
            # repair: asmh.verify.failure_route, checkpoint 27 cold review); logged, never silent
            _LOG.warning("scheduler port %s for %s failed: %s: %s", getattr(port, "__name__", port), task_id,
                         type(e).__name__, e)

    def _cmd(self, p, tid: str, key: str) -> Command:
        return Command("task", p.entity_id, tid, p.version, SCHEDULER, key, self.project_id)

    def tick(self) -> dict[str, list[str]]:
        """One scheduler pass (LLD C03.2). Returns the task ids moved per transition."""
        moved: dict[str, list[str]] = {"T01": [], "T02": [], "T03": [], "T14": [], "T15": [], "T16": [], "T18": [],
                                       "T21": []}
        self._port(self.first, self.project_id)
        with self.engine.store.read() as u:
            project = u.projections.get("project", self.project_id)
            tasks = [t for t in u.projections.list("task") if t.data.get("project_id") == self.project_id]
        for t in tasks:                                    # tasks.cancel_all requests (P17); live leases go via the run
            if t.data.get("cancel_requested") and t.state in CANCELLABLE:
                cancel = self._cmd(t, "T18", f"T18:{t.entity_id}:{t.version}")
                if not self.engine.check(cancel):
                    self._fire(cancel, moved)
        if project is None or project.data.get("on_hold"):
            return moved
        tasks = [t for t in tasks if not t.data.get("cancel_requested")]
        for t in tasks:
            if t.state == "FAILED_RETRYABLE":
                self._recover(t, moved)
        with self.engine.store.read() as u:
            tasks = [t for t in u.projections.list("task") if t.data.get("project_id") == self.project_id
                     and not t.data.get("cancel_requested")]
        ended = {t.entity_id for t in tasks if t.state in CANCELLABLE and (
            t.state not in ("FAILED_RETRYABLE", "SUSPENDED") or t.data.get("research_of")) and self._ends(t, moved)}
        for t in tasks:
            if t.state not in ("PENDING", "BLOCKED", "READY") or t.entity_id in ended:
                continue
            ready = self._cmd(t, "T01", f"T01:{t.entity_id}:{t.version}")
            if t.state != "READY" and not self.engine.check(ready):
                self._fire(ready, moved)
            elif t.state in ("PENDING", "READY"):
                block = self._cmd(t, "T02", f"T02:{t.entity_id}:{t.version}")
                if not self.engine.check(block):
                    self._fire(block, moved)
        with self.engine.store.read() as u:
            tasks = [t for t in u.projections.list("task") if t.data.get("project_id") == self.project_id]
        cp = critical_path({t.entity_id: thaw(t.data) for t in tasks})
        ready = sorted((t for t in tasks if t.state == "READY"),
                       key=lambda t: (t.data.get("priority", 100), -cp.get(t.entity_id, 1), t.entity_id))
        for t in ready:
            with self.engine.store.read() as u:
                t = u.projections.get("task", t.entity_id)
            if t.state != "READY" or t.data.get("cancel_requested") or t.entity_id in ended:
                continue
            if self.before_lease is not None:
                self._port(self.before_lease, t.entity_id)
                with self.engine.store.read() as u:
                    t = u.projections.get("task", t.entity_id)
                if t.state != "READY":
                    continue
            lease = self._cmd(t, "T03", f"T03:{t.entity_id}:{t.version}")
            failed = self.engine.check(lease)
            if not failed and self._room_for(t):
                self._fire(lease, moved)
                if t.entity_id in moved["T03"]:
                    self._port(self.on_leased, t.entity_id)
            elif failed:
                self._log_runtime_rejection(t, failed)
                # LLD C03.2, K2 T21 (SW3-03): negotiation rejected every registered runtime for this task, so no later
                # tick can lease it: it ends with the owner's escalation instead of staying READY unasked
                none_left = self._cmd(t, "T21", f"T21:{t.entity_id}:{t.version}")
                if t.data.get("rejected_runtimes") and not self.engine.check(none_left):
                    self._fire(none_left, moved)
        return moved

    def _room_for(self, t) -> bool:
        """Whether a run of this leasable task has room beside the live ones, and nothing holds every run back (class docstring)."""
        if self.hold is not None and self.hold():
            return False
        with self.engine.store.read() as u:
            live = [x for x in u.projections.list("task")
                    if x.data.get("project_id") == self.project_id and x.state in WRITER_STATES]
            project = u.projections.get("project", self.project_id)
            acc = budget_account(ReadView(u), "project", self.project_id)       # None before the first reservation
        if not live:
            return True
        if self.max_live is not None and sum(x.data.get("kind") == t.data.get("kind") for x in live) >= self.max_live:
            return False
        budget = acc["limits"] if acc is not None else thaw(project.data.get("budget") or {})
        if self.call_reservation is None or not budget:
            return True
        calls = [budget_amounts(self.call_reservation(thaw(x.data)) or {}) for x in (*live, t)]
        spent = acc["spent"] if acc is not None else {}
        return all(spent.get(d, 0) + sum(c.get(d, 0) for c in calls) <= limit for d, limit in budget.items())

    def _log_runtime_rejection(self, t, failed: list[str]) -> None:
        """FR-RT-02 (checkpoint 30, AT-FR-RT-02 "reject the runtime and log the reason"): T03's runtime_negotiable is
        the comparison of every registered runtime's probe-backed capability declaration with the task's required
        policies; ``check`` is a dry run that logs nothing, so a READY task held because no runtime covers its policies
        was refused silently. Its refusal reason is recorded as the task's ``record:runtime_rejection`` (one
        hash-chained event per CHANGE of reason: a later tick with the same reason writes nothing). The record is the
        scheduler's own (actor SCHEDULER), read by nothing as authority: the lease decision stays the guard's."""
        why = [f for f in failed if f.split(":", 1)[0].strip() == "runtime_negotiable"]
        if not why:
            return
        with self.engine.store.read() as u:
            prev = u.projections.get(f"record:{RUNTIME_REJECTION}", t.entity_id)
        data = {"task_id": t.entity_id, "task_version": t.version,
                "required_policies": sorted(thaw(t.data.get("required_policies") or [])), "reason": why[0]}
        if prev is not None and {k: thaw(prev.data).get(k) for k in ("required_policies", "reason")} == \
                {k: data[k] for k in ("required_policies", "reason")}:
            return
        try:
            self.engine.put_record(RUNTIME_REJECTION, t.entity_id, data, project_id=self.project_id,
                                   actor=SCHEDULER, idempotency_key=f"runtime-rejection:{prev.version if prev else 0}",
                                   expected_version=prev.version if prev is not None else 0)
        except Conflict:
            pass                                           # another pass recorded it first; the next tick re-checks

    def _ends(self, t, moved: dict[str, list[str]]) -> bool:
        """Whether this task needs no further run (asmh.sched.accepted_work); it is cancelled then, with the reason on it. What T12 would
        have asked about the lost run is asked first: while a person decides it neither ends nor runs, after their no it runs again, but for
        a planner that a later one has replaced meanwhile (V-UBB-02: two planners could plan the same build twice). For a research experiment
        `experiment_over` says all of it."""
        own = self.experiment_over is not None and t.data.get("research_of")
        with self.engine.store.read() as u:
            why = self.experiment_over(ReadView(u), t) if own else accepted_work(ReadView(u), t)
        stands = why is not None and (bool(own) or self.run_stands is None or self.run_stands(t.entity_id))
        if stands is False and why is not None and (later := self._later_planner(t)):
            why, stands = f"what its run did may not stand, and planning task {later}, opened after it, plans the project as it is now", True
        if stands is not True:
            return stands is None
        try:
            t = self.engine.record_data("task", t.entity_id, {"cancel_requested": True, "cancel_reason": why}, expected_version=t.version,
                                        project_id=self.project_id, actor=SCHEDULER, note=f"no further run: {why}")
        except Conflict:
            return True                                    # changed underneath us; the next tick re-evaluates
        cancel = self._cmd(t, "T18", f"T18:{t.entity_id}:{t.version}")
        if not self.engine.check(cancel):
            self._fire(cancel, moved)
        return True

    def _later_planner(self, t) -> str | None:
        """The newest planning task opened after ``t`` that still plans or has planned (ids are in order of time)."""
        if t.data.get("kind") != "PLANNING":
            return None
        with self.engine.store.read() as u:
            return max((x.entity_id for x in u.projections.list("task") if x.data.get("project_id") == self.project_id
                        and x.data.get("kind") == "PLANNING" and x.entity_id > t.entity_id and not x.data.get("cancel_requested")
                        and x.state not in ("FAILED_TERMINAL", "CANCELLED", "INVALIDATED")), default=None)

    def _recover(self, t, moved: dict[str, list[str]]) -> None:
        """C03.5: replan or escalate at once when the diagnosis says so; retry only after the backoff."""
        for tid in ("T16", "T15"):
            if tid == "T15" and self._ends(t, moved):      # no question to the owner about repeating work that stands
                return
            cmd = self._cmd(t, tid, f"{tid}:{t.entity_id}:{t.version}")
            if not self.engine.check(cmd):
                self._fire(cmd, moved)
                return
        attempt = int(t.data.get("attempt", 0) or 0)
        stamp = thaw(t.data.get("retry_backoff")) or {}
        now = self._clock()
        if stamp.get("attempt") != attempt or not isinstance(stamp.get("not_before"), (int, float)):
            delay = self._rng.uniform(0.0, backoff_cap(attempt))
            stamp = {"attempt": attempt, "delay_s": round(delay, 3), "not_before": now + delay}
            try:
                t = self.engine.record_data("task", t.entity_id, {"retry_backoff": stamp}, expected_version=t.version,
                                            project_id=self.project_id, actor=SCHEDULER, note="retry backoff")
            except Conflict:
                return                                     # changed underneath us; the next tick re-evaluates
        if now < stamp["not_before"]:
            return
        retry = self._cmd(t, "T14", f"T14:{t.entity_id}:{t.version}")
        if not self.engine.check(retry):
            self._fire(retry, moved)

    def _fire(self, cmd: Command, moved: dict[str, list[str]]) -> None:
        try:
            self.engine.transition(cmd)
            moved[cmd.transition_id].append(cmd.subject_id)
        except (PreconditionFailed, Conflict, PolicyDenied):
            pass                                           # state moved underneath us; the next tick re-evaluates
