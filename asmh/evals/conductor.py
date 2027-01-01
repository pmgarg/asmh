"""Trial conductor: the loop that drives ONE evaluation project through the composed control plane (S1.15.1 with
S1.15.2; LLD C02 control loop, C03 scheduler, K2 triggers; phase 1 exit runs R1-R4).

Arm F of the vertical-slice protocol is the whole harness, so a trial must run on the production composition
(asmh/sched/composition.py ControlPlane) and nothing else: no stand-in predicate, no hand-fired transition, no direct
store write. The conductor owns no decision. Each round it only gives every existing actor its turn, in a fixed
order, and records what each one did:

1. the outbox dispatcher (runtime start/stop, verification enqueue, gate evaluation, intents);
2. the trigger router (condition-triggered K2 transitions: P02, P03/P04, P05, P07, P10, Q02/Q03, T11/T22);
3. the design-stage controller (independent reviews of agent design records, ADR acceptance, architecture checks);
4. the scheduler (T01/T02/T03 leases, retries, cancellation);
5. the run launcher (R01 for REQUESTED runs: C's RunLauncher, runtime chosen by local negotiation), then any other
   composed worker (e.g. the verification worker);
6. the human port (answers open approvals of the project, through B's ApprovalService grant/deny with the binds
   digest it read, so a change between reading and answering is refused, never approved);
7. the project's maintenance jobs (approval expiry, intent reconcile, restore drill).

Agent work enters only through the runs the launcher starts: the agent's proposals go through C's run sink and A's
proposal pipeline (C02.9), K6 policy decides each commit. While a run is live the conductor waits on the `wait`
port (wall clock on the runner, a fake in tests) instead of stopping.

Progress (checkpoint 12 review E08) is only what is durable and authoritative: committed events, outbox items
handled, runs launched, approvals answered, and a change of an owner's durable state that lives outside the event
log, read through the `progress_sources` port (each source returns a token of committed state, e.g. D's protected
test store: suite digest and the tests still awaiting review). What a worker says it did is recorded, never counted.

CP25-05: "nothing moved" and "nothing to wait for" are decided together under the plane's mutation lock, on the state
the round measured its progress on: a run channel's commit that waited for the lock through the round (a result, a
lease renewal) and lands after that measure is progress, never part of a stall. Besides live runs and retry backoffs
(of tasks and of failed outbox effects, both judged against the time at which the round began: V-P1A-04),
a held lease of a run that is not live (a channel that closed before the handoff) is waited for, at most until it
expires and the next round's reaper reclaims it (R14 + T05/T08/T10, the retry policy of LLD C03.3); a run whose lease
ran out before a round and that the round did not reclaim is LOST (an infrastructure failure, never a stall).

When nothing moved and no run is live the conductor classifies why (E09), in this order:
BUDGET_EXHAUSTED (a task is suspended for budget: at matched budget that is the arm's result; AWAITING_HUMAN where the owner can
raise it, CR-0082), INFRASTRUCTURE_FAILURE
(the launcher raised, a task failed for an infrastructure class, or a run was lost), AWAITING_HUMAN (an open approval of the project
or a declared human dependency such as the slice's QA manifest: the conductor keeps waiting, within `human_wait_s`
(and, for one process, `process_wait_s`) and the wall limit, for a person to answer through the API; past it the record says AWAITING_HUMAN with the pending
items, the trial is resumable by a new conductor on the same project, and the human waiting time is reported), else
STALLED (the report names the project's state and the failed guards of each transition the router could take).
It also stops when the project reaches a terminal or exit state, or when the round or wall budget is spent.

DONE (E10) is an explicit list of phase 1 completion facts, each checked on committed state (`completion()`); the
phase-enablement refusal of P12 (release, phase 4) is the only P12 failure that is allowed.

The report is a fact sheet for the trial record (which actor did what, in which round), not a verdict: trial outcomes
are graded only on admitted hidden tests by the trial runner (runner.py) and exit verdicts come from signed
evidence (exit_report.py)."""
from __future__ import annotations

import logging
import time
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable, Mapping, Protocol

from asmh.context.api import PROTECTED_DECLARATION, declare_protected_inputs_from_records
from asmh.evals.open_requests import needless, put_otherwise
from asmh.sched.api import SANDBOX_WORKER, LockOrderViolation, left_behind, maintenance_questions, wait_question
from asmh.core.api import (TRIAL_RUNNER, AsmhError, Command, Conflict, Outage, PolicyDenied, ReadView, Unavailable, budget_account,
                           evaluation_of, record_digest, thaw)

CONDUCTOR = {"id": "asmh-trial-conductor", "kind": "service"}
LIVE_RUN_STATES = frozenset({"REQUESTED", "STARTING", "RUNNING", "RESUMING", "CANCELLING"})
TASK_DONE = frozenset({"SUCCEEDED", "CANCELLED", "INVALIDATED"})
# E2E-08: the states whose recorded failure is the task's present one; a retry keeps the record of the attempt before it
TASK_FAILED = frozenset({"FAILED_RETRYABLE", "FAILED_TERMINAL"})
BUDGET_REASONS = frozenset({"BUDGET_EXHAUSTED", "budget.exhausted"})
# cp22 Fe2e-03: ENVIRONMENT counts toward the infra limit (LLD C03.5) and D routes it to T10 INFRA_LIMIT
INFRA_FAILURES = frozenset({"SANDBOX_OR_INFRA", "INFRA_LIMIT", "INFRASTRUCTURE", "ENVIRONMENT"})
PHASE_REFUSAL = "is disabled until phase"          # asmh.core.enablement refusal text: release stays off in phase 1
# The phase 1 completion facts (E10), in the order they are reported.
COMPLETION_FACTS = ("project_in_verification", "p12_guards_pass", "verified_baseline", "system_verification_of_baseline",
                    "no_open_mandatory_defects", "all_tasks_done", "no_live_runs", "no_open_approvals")
LIMITS_RECORD = "trial_limits"
UNREADABLE_NEED = "NEED_UNREADABLE"              # what a person must do could not be read this round: a wait, never a crash
AUTHORIZATION_RECORD = "trial_authorization"     # CP16-03: the authority a registered trial started under
AUTHORITY_WITHDRAWN = "AUTHORITY_WITHDRAWN"      # its authority failed a recheck after it started: never a result


def _infrastructure_errors() -> tuple[type[BaseException], ...]:
    """Fe2e-04: exceptions that are infrastructure failures of the plane, not refusals: D's ExecutorUnavailable (no
    isolated executor), the operating-system and subprocess failures of the executors' own tooling, and (SW2-03) the
    store's own operational failures (a full disk, a locked or restarting database)."""
    import sqlite3
    import subprocess
    from asmh.verify.api import ExecutorUnavailable
    return ExecutorUnavailable, OSError, subprocess.SubprocessError, sqlite3.OperationalError


def unforeseen(exc: BaseException) -> bool:
    """FR-08-1: a fault nobody planned for (a parser's ValueError), neither a refusal, an outage nor a defect the lock checker reports."""
    return isinstance(exc, Exception) and not isinstance(exc, (AsmhError, LockOrderViolation, *_infrastructure_errors()))


def _head_event(store: Any, project_id: str) -> dict | None:
    """The project's latest committed event other than the trial-limit bookkeeping: {seq, id, ts}."""
    with store.read() as u:
        evs = [e for e in u.events.since(0, project_id=project_id)
               if not str((e.envelope.get("subject") or {}).get("type", "")).endswith(LIMITS_RECORD)]
    if not evs:
        return None
    e = evs[-1].envelope
    return {"seq": int(e["seq"]), "id": str(e["id"]), "ts": str(e["ts"])}


def _nothing_after(project_id: str, seq: int) -> Callable[[Any], None]:
    """In the SAME transaction as the final outcome: refuse (Conflict, everything rolled back) when any event of the
    project other than the trial-limit bookkeeping was committed after the completion snapshot (CP15-05)."""
    def check(ctx: Any) -> None:
        later = [e for e in ctx.view.event_subjects_since(seq, project_id=project_id)
                 if not e["subject_type"].endswith(LIMITS_RECORD)]
        if later:
            raise Conflict(f"trial {project_id}: {len(later)} event(s) committed after the completion snapshot "
                           f"(first {later[0]['subject_type']}): the outcome is decided again (CP15-05)")
    return check


def event_of(store: Any, project_id: str, event_id: str) -> dict | None:
    """One committed event of the project by id: {seq, id, ts} (the resolver's check of a completion event)."""
    with store.read() as u:
        for ev in u.events.since(0, project_id=project_id):
            if ev.envelope.get("id") == event_id:
                return {"seq": int(ev.envelope["seq"]), "id": str(ev.envelope["id"]), "ts": str(ev.envelope["ts"])}
    return None     # re-review M08: a registered trial's limits and cumulative progress, durable
FINAL_OUTCOMES = frozenset({"DONE", "EXIT_STATE", "ROUND_LIMIT", "WALL_LIMIT", AUTHORITY_WITHDRAWN})
# Checkpoint 22 full review Fe2e-01 (CP18-04): on the production runner every other outcome but a wait for a person
# also ENDS a registered trial (it signs it), so its conductor (keep_ending_outcomes) keeps it in the trial's limits
# record like a final one: a crash before the execution record is signed resumes with that outcome, never re-runs the
# trial. Elsewhere only the final ones are kept (a non-final outcome is a report; a later conductor may continue it).
ENDING_OUTCOMES = frozenset({"STALLED", "BUDGET_EXHAUSTED", "INFRASTRUCTURE_FAILURE", "NO_PROGRESS"})
KEPT_OUTCOMES = FINAL_OUTCOMES | ENDING_OUTCOMES
# Fe2e-04: an infrastructure error (an executor outage) in this many consecutive rounds ends the trial
# INFRASTRUCTURE_FAILURE even when the aborted attempts committed events (a transient error of one or two rounds is
# retried by the next round)
INFRA_ERROR_ROUNDS = 3
# SW2-03: rounds alone say nothing about how long an outage lasted (three rounds pass within a second while the container
# engine restarts). The trial ends only when the outage also lasted INFRA_OUTAGE_S; between the rounds of an outage the
# conductor pauses INFRA_PAUSES_S (the last one repeats), so an outage costs few rounds of the trial's round limit.
INFRA_OUTAGE_S = 600.0
INFRA_PAUSES_S = (5.0, 10.0, 20.0, 40.0, 60.0)
# Router candidates from each project state (asmh/sched/triggers.py PROJECT), used only to explain a stall.
STALL_PROBES = {"DISCOVERY": ("P02",), "REQUIREMENTS": ("P03", "P04"), "RESEARCH": ("P05",), "DESIGN": ("P07",),
                "IMPLEMENTATION": ("P10",)}


def _requirement_review(a: Mapping[str, Any]) -> bool:
    return a.get("kind") == "REVIEW" and (a.get("subject") or {}).get("type") == "requirement_review"


@dataclass(frozen=True)
class HumanDecision:
    """What a human answers to one open approval. `grant` False = deny. `principal` is the K4 principal that acts
    (its role must satisfy the approval's required_role; B refuses otherwise). `acknowledged_assumptions` are the
    UNVALIDATED assumptions the grant acknowledges (B refuses a grant that misses one)."""
    grant: bool
    principal: Mapping[str, str]
    acknowledged_assumptions: tuple[str, ...] = ()
    reason: str = ""
    # checkpoint 23 B2 (C06.7, FR-RQ-13): a human REQUIREMENT_REVIEW is decided only with a verdict and its evidence
    # for EVERY checklist item {item: {"verdict": PASS|FAIL|UNVERIFIABLE, "evidence": text}}; without them the
    # conductor decides nothing. `use` DEVELOPMENT labels a scripted development stand-in (never qualified evidence).
    verdicts: Mapping[str, Mapping[str, str]] | None = None
    use: str = "DEVELOPMENT"     # informational only: the label is set by the authentication path, never from here
    # checkpoint 23 fix wave Fruntime-01: the person's requirement review SIGNED with their own registered reviewer key
    # (tools/reviewer_cli.py requirement-review). C verifies it against the reviewer register; the reviewer is the
    # signer (never `principal`) and only this path is labelled HUMAN
    signed: Mapping[str, Any] | None = None


class HumanPort(Protocol):
    def decide(self, approval: Mapping[str, Any]) -> HumanDecision | None:
        """Answer one open approval (B's approval record, including binds and required_role) or None to leave it
        open (it then expires by the maintenance job: expiry counts as deny)."""
        ...


@dataclass
class TrialRecord:
    project_id: str
    outcome: str = "RUNNING"            # DONE | EXIT_STATE | STALLED | AWAITING_HUMAN | BUDGET_EXHAUSTED |
    #                                     INFRASTRUCTURE_FAILURE | ROUND_LIMIT | WALL_LIMIT
    final_state: str | None = None
    rounds: int = 0
    actions: list[dict] = field(default_factory=list)       # {"round", "actor", "action"}
    blockers: list[dict] = field(default_factory=list)      # at a stall: {"transition", "failed"}
    errors: list[dict] = field(default_factory=list)        # {"round", "actor", "error"} (an actor raised)
    pending_human: list[dict] = field(default_factory=list) # what a person still has to do (E09)
    waited_rounds: int = 0                                   # of `rounds`: nothing moved and the pause after it was waited out
    human_wait_s: float = 0.0                                # time spent waiting for people (cost accounting)
    human_decisions: int = 0                                 # approvals answered through the human port
    completion: dict = field(default_factory=dict)          # phase 1 completion facts at the end: fact -> problem
    progress: list[dict] = field(default_factory=list)      # {"round", "source", "token"}: durable changes seen
    labels: dict = field(default_factory=dict)              # how it ran (isolation, model provenance; E11/C6)
    # checkpoint 24 round 2: the eval-suite audit of the trial project at its end (asmh.evals.suite_audit:
    # ledger/billing reconciliation, trace completeness, control-plane overhead, digital-thread backward queries)
    audit: dict | None = None
    # CR-0024 amendment 1: tests the owner accepted although a question about them was open: {test, criterion, approval, person, questions}
    accepted_questions: list[dict] = field(default_factory=list)
    # phase 2: research experiments that ended without a result, with the reason: {research, task, experiments, why}
    experiments_left_out: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"project_id": self.project_id, "outcome": self.outcome, "final_state": self.final_state,
                "rounds": self.rounds, "waited_rounds": self.waited_rounds, "actions": list(self.actions), "blockers": list(self.blockers),
                "errors": list(self.errors), "pending_human": list(self.pending_human),
                "human_wait_s": self.human_wait_s, "human_decisions": self.human_decisions,
                "completion": dict(self.completion), "progress": list(self.progress), "labels": dict(self.labels),
                "audit": self.audit, "accepted_questions": list(self.accepted_questions),
                "experiments_left_out": list(self.experiments_left_out)}


class Conductor:
    """Drive one project on a composed control plane `cp` (asmh.sched.composition.ControlPlane).

    `launcher`: C's RunLauncher over cp.engine (None = no agent runs: the trial can only advance as far as the
    humans and controllers take it). `human`: the HumanPort answering approvals. `jobs`: the project's periodic
    maintenance (lease reaper, approval and waiver expiry, intent reconciliation); None = cp.maintenance(project_id)
    when the plane composes it, with the plane's data-protection jobs (trial_maintenance). (A trial without them left a
    run with no accepted result RUNNING forever: real-model run 9.) `stop_states`: project states that end the trial without a verified increment (the terminal states).
    The trial is DONE when the increment is verified: the project is in VERIFICATION and P12's
    ``system_evidence_current`` holds (CURRENT system-level evidence, all PASS). P12 itself (RELEASE) stays disabled
    until phase 4, so phase 1 ends there. `wait(seconds)` sleeps while runs are live.

    `max_rounds` bounds the rounds in which something can happen, not the time (P0A-07): a round in which nothing moved, and whose pause
    was waited out, does not count to it. What bounds the waiting is `wall_limit_s`, `human_wait_s` and `outage_limit_s`. (With every
    default, 500 polls of 5 s ended a trial after 42 minutes that gave a person 4 hours.) A pause that returns at once still counts, so
    a driver whose clock stands still ends too."""

    def __init__(self, cp: Any, project_id: str, *, human: HumanPort, launcher: Any = None, jobs: Any = None,
                 stop_states: frozenset[str] = frozenset({"RETIRED", "CANCELLED"}),
                 max_rounds: int = 500, wall_limit_s: float = 4 * 3600.0, poll_s: float = 5.0,
                 wait: Callable[[float], None] = time.sleep, monotonic: Callable[[], float] = time.monotonic,
                 workers: Mapping[str, Callable[[str], list[str]]] | None = None,
                 progress_sources: Mapping[str, Callable[[str], Any]] | None = None,
                 human_dependencies: Mapping[str, Callable[[str], list[dict]]] | None = None,
                 human_wait_s: float | None = None, process_wait_s: float | None = None,
                 provenance: Callable[[str], Mapping[str, str]] | None = None,
                 clock: Callable[[], datetime] | None = None,
                 protected_sources: Mapping[str, Any] | None = None,
                 authorization: Any = None, authority: Callable[[], list[str]] | None = None,
                 protocol_of: Callable[[], Mapping[str, Any]] | None = None, trust_of: Callable[[], Any] | None = None,
                 execution_of: Callable[[], Mapping[str, Any]] | None = None, idle_limit_s: float | None = None,
                 durable_limits: bool = False, qualification: Callable[[str], list[str]] | None = None,
                 keep_ending_outcomes: bool = False, signed_requirement_reviews: bool = False,
                 audit: Callable[[str], Mapping[str, Any]] | None = None,
                 outage_limit_s: float = INFRA_OUTAGE_S):
        if jobs is None and callable(getattr(cp, "maintenance", None)):
            from asmh.evals.deployment import trial_maintenance
            # SEC-07: every trial on a plane with data protection runs its backup, drill and retention jobs, not only a
            # qualified one (a paid development run made no backup at all)
            jobs = cp.maintenance(project_id) if getattr(cp, "data_protection", None) is None \
                else trial_maintenance(cp, project_id)
        self.cp, self.project_id, self.human, self.launcher, self.jobs = cp, project_id, human, launcher, jobs
        self.workers = dict(workers or {})      # other composed actors with a turn per round (e.g. the verification
        #                                         worker): name -> fn(project_id) -> actions taken (recorded only)
        if progress_sources is None and hasattr(cp, "progress_sources"):
            progress_sources = cp.progress_sources(project_id)
        self.progress_sources = dict(progress_sources or {})     # name -> fn(project_id) -> token of committed state
        self.human_dependencies = dict(human_dependencies or {})  # name -> fn(project_id) -> [what a person must do]
        # checkpoint 23 pass 2 P3-RV-08: the qualified trial takes only a SIGNED requirement review (a scripted or
        # development decision is refused when it is made, so the trial waits for the person instead of running to
        # its end and failing only at the qualification gate)
        self.signed_requirement_reviews = bool(signed_requirement_reviews)
        self.human_wait_s = wall_limit_s if human_wait_s is None else human_wait_s
        # how long THIS process waits for people of the trial's human_wait_s, which counts over all its processes. It then ends
        # AWAITING_HUMAN with the rest left for the next one. None: all of it. Not a limit of the trial, so not in its record
        self.process_wait_s = float("inf") if process_wait_s is None else float(process_wait_s)
        self.process_waited_s = 0.0
        self.provenance = provenance        # project -> {"isolation": ..., "model": ...} read from the run records
        self.stop_states, self.max_rounds, self.wall_limit_s, self.poll_s = stop_states, max_rounds, wall_limit_s, poll_s
        self.wait, self.monotonic = wait, monotonic
        # owner 2026-12-16: a run that keeps calling the model while nothing moves must not wait for the wall limit.
        # With live runs and no milestone (project, task or run state, or an ACCEPTED proposal) for idle_limit_s, the
        # trial ends NO_PROGRESS with its blockers. Committed events alone (budget reservations, refused proposals,
        # telemetry) are not milestones: an agent looping on refusals produces them without progress.
        self.idle_limit_s = idle_limit_s
        self.outage_limit_s = float(outage_limit_s)     # SW2-03: how long an outage lasts before it ends the trial
        # checkpoint 19 review CP19-01: a development trial that may wait for a person across processes keeps its
        # limits and counts in committed state too (record:trial_limits), so a restart after AWAITING_HUMAN continues
        # them, never resets them. A registered trial always does (M08).
        self.durable_limits = bool(durable_limits)
        # checkpoint 22 full review Fe2e-01: the production runner (asmh.evals.production.QualifiedTrialRunner), which
        # signs every outcome but a wait for a person as the trial's result, has its conductor keep those outcomes
        # (ENDING_OUTCOMES) in the registered trial's limits record, so a crash before the signature resumes with the
        # same outcome instead of re-running the trial
        self.keep_ending_outcomes = bool(keep_ending_outcomes)
        # checkpoint 19 review CP19-05: the qualification gate of a trial that qualifies (a registered trial, or a
        # development drill of that path): fn(project_id) -> problems. While any remains the trial is not DONE (an
        # extra completion fact); its open human TEST_REVIEW requests make the conductor wait for the person.
        self.qualification = qualification
        # A4/E09: the trial's wall limit is anchored on committed state (the project's first event), measured on the
        # plane's clock, so a crash and restart never extends a trial's deadline
        self.clock = clock if clock is not None else getattr(getattr(cp, "clock", None), "dt", None)
        self._answered: set[str] = set()
        self._said: set[tuple[str, str]] = set()
        self._tokens: dict[str, Any] = {}
        self._round_seq: int | None = None          # CP25-05: last event seq a round measured its progress on
        self._round_started_at: float | None = None  # CP25-05: lease clock when the last round started
        self._round_plane_time: float | None = None   # V-P1A-04: the plane's clock then
        # checkpoint 16 review CP16-06: the project's protected-input declaration is resolved from authenticated
        # records only (C's asmh.context declare_protected_inputs_from_records): `protected_sources` = {protocol,
        # preregistration (owner-signed), owner_trust, qa_attestation (signed), qa_register, held_out (the evaluator's
        # Z6 loader), protected_store, controller}. Never a caller-supplied collection of material. The resolved
        # material (`self.protected`) is what the evaluation runtime binds (PiTrial.bind); the declaration is frozen
        # once the trial's authorization is committed, and the resolver requires every run's scan to name it.
        self.protected_sources = dict(protected_sources) if protected_sources is not None else None
        self.protected: Any = None
        # checkpoint 16 review CP16-03: a registered trial runs only under its verified authorization
        # (asmh.evals.results.authorize_qualified_trial) and `authority`, which re-establishes it against the CURRENT
        # protocol and key register (TrialAuthorization.recheck) and returns why it no longer holds. It is checked
        # before any work, before every round and before DONE.
        # CP17-06 (checkpoint 17 review): the recheck is DERIVED from the verified authorization itself
        # (`authorization.recheck(protocol_of(), trust_of())`: the current protocol and key register), never only a
        # supplied callback, which may add problems but cannot replace it; and `execution_of()` (the composed runtime's
        # observed candidate, environment, arm configuration, runtime qualification and budget cap) must stay eligible
        # under it (results.execution_eligibility_problems) at the same boundaries.
        self.authorization, self.authority = authorization, authority
        # checkpoint 24 round 2 (AT-FR-CP-07, AT-FR-RT-09, AT-NFR-OB-01, AT-NFR-PF-02, AT-FR-DT-02 "across the eval
        # suite"): at the trial's end its project is audited (asmh.evals.suite_audit.project_audit) over the plane's
        # committed state and the telemetry the runtime's collector stored (PiTrial composes it by default); the
        # batch's audits combine with suite_audit. Composed by default when the launcher carries a collector.
        if audit is None and getattr(launcher, "telemetry", None) is not None and hasattr(cp, "trace_graph"):
            from asmh.evals.suite_audit import project_audit
            audit = (lambda pid: project_audit(cp, pid, spans=list(launcher.telemetry.spans)))
        self.audit = audit
        self.protocol_of, self.trust_of, self.execution_of = protocol_of, trust_of, execution_of

    # ------------------------------------------------------------------------------------------------ the loop
    def run(self) -> TrialRecord:
        rec = TrialRecord(self.project_id)
        started = self.monotonic()
        self._report_data_protection(rec)
        self._eligible_to_start()
        self._declare_protected_inputs()
        self._authorize()
        lim = self._durable_limits()
        if lim is not None:                     # M08: a restart continues the trial's counts, never resets them
            rec.rounds, rec.human_wait_s = int(lim["rounds"]), float(lim["human_wait_used_s"])
            rec.waited_rounds = int(lim.get("waited_rounds") or 0)
            if lim.get("round_open") or lim.get("wait_open_at"):
                # CP15-05: work interrupted by a crash. The open round already counts as used; an open human wait is
                # charged up to now on the plane's clock (the whole remaining wait budget when there is no clock).
                rec.human_wait_s += self._interrupted_wait(lim.get("wait_open_at"), rec.human_wait_s)
                self._save(rec, round_open=None, wait_open_at=None,
                           interrupted=int(lim.get("interrupted") or 0) + 1)
            if lim.get("outcome") in KEPT_OUTCOMES:
                rec.outcome, rec.final_state = lim["outcome"], self._project_state()
                return self._end(rec)
        self._tokens = self._read_tokens(rec)
        rec.progress.clear()
        s = SimpleNamespace(started=started, last_mark=None, last_moved=self.monotonic(),
                            outage_since=None, outage_paused=0.0, outage_n=0)       # SW2-03: the outage it is in now
        while True:
            try:
                if s.outage_n:
                    if (self._durable_limits() or {}).get("outcome") in KEPT_OUTCOMES:
                        return self._end(rec)       # the refused write was the one after the outcome: it stands
                    self._save(rec, round_open=None, wait_open_at=None)     # this process still counts: nothing is open
                return self._loop(rec, s)
            except (Outage, *_infrastructure_errors()) as exc:
                # V-H2-03: the store refuses the conductor's OWN reads and writes (a full disk, a locked database), not
                # an actor's: the same outage, waited out the same way. Every such write is a compare-and-set of what
                # is committed, so doing it again after a refusal, or after a commit whose answer was lost, is safe.
                logging.getLogger("asmh.evals.conductor").warning("trial %s: the store refused the conductor: %s: %s",
                                                                  self.project_id, type(exc).__name__, exc)
                rec.errors.append({"round": rec.rounds, "actor": "conductor", "infrastructure": True,
                                   "error": f"{type(exc).__name__}: {exc}"[:2000]})
                rec.outcome, rec.blockers = "RUNNING", []
                s.outage_since = self.monotonic() if s.outage_since is None else s.outage_since
                if self._outage_lasted(s):
                    return self._end_unrecorded(rec, exc)
                self._outage_pause(s)

    def _outage_lasted(self, s: Any) -> bool:
        # the pauses asked for count too: the clock of a driver whose wait returns early never stretches the limit
        return max(self.monotonic() - s.outage_since, s.outage_paused) >= self.outage_limit_s

    def _rounds_used(self, rec: TrialRecord) -> int:
        return rec.rounds - rec.waited_rounds

    def _waits(self, rec: TrialRecord, pause: Callable[[], None], seconds: float) -> None:
        """The pause after a round in which nothing moved: waited out, the round does not count to `max_rounds`."""
        t0 = self.monotonic()
        pause()
        if self.monotonic() - t0 >= seconds / 2 > 0:
            rec.waited_rounds += 1

    def _outage_pause(self, s: Any) -> None:
        pause = INFRA_PAUSES_S[min(s.outage_n, len(INFRA_PAUSES_S) - 1)]
        s.outage_n, s.outage_paused = s.outage_n + 1, s.outage_paused + pause
        self.wait(pause)
        s.last_moved += pause                   # the outage's own pause is no idling of the agents (idle_limit_s)

    def _end_unrecorded(self, rec: TrialRecord, exc: BaseException) -> TrialRecord:
        """V-H2-03: the outage lasted and the store still refuses, so the outcome cannot be committed: the caller gets it,
        with a completion fact that fails, and the committed limits stay as they are (a later conductor continues them)."""
        try:
            return self._end_outage(rec)
        except (Outage, *_infrastructure_errors()):
            why = f"{type(exc).__name__}: {exc}"[:2000]
            rec.outcome, rec.blockers = "INFRASTRUCTURE_FAILURE", [{"infrastructure": "conductor", "error": why}]
            rec.completion = {"store": f"the store refused the conductor's writes: {why}"}
            rec.labels = {"isolation": "UNDECLARED", "model": "UNDECLARED", **rec.labels}
            return rec

    def _loop(self, rec: TrialRecord, s: Any) -> TrialRecord:
        while True:
            self._save(rec)
            state = self._project_state()
            rec.final_state = state
            if state in self.stop_states:
                rec.outcome = "EXIT_STATE"
                return self._end(rec)
            if self.authority_problems():
                rec.outcome, rec.blockers = AUTHORITY_WITHDRAWN, [{"authority": x} for x in self.authority_problems()]
                return self._end(rec)
            snap = self.completion_snapshot()
            if snap is not None:
                # CP15-05 (checkpoint 16 review): ONE snapshot is validated against the limits and persisted with the
                # outcome; anything committed after it refuses the write and the loop looks again
                rec.outcome = "DONE" if self.snapshot_within_limits(rec, snap) else "WALL_LIMIT"
                try:
                    return self._end(rec, snap)
                except Conflict:
                    rec.outcome = None
                    continue
            limit = "ROUND_LIMIT" if self._rounds_used(rec) >= self.max_rounds else \
                "WALL_LIMIT" if self.monotonic() - s.started > self.wall_limit_s or self.past_deadline() else None
            if limit is not None:
                if self._infrastructure_rounds(rec) >= INFRA_ERROR_ROUNDS:
                    return self._end_outage(rec)        # reached inside an outage: never the arm's own result
                rec.outcome = limit
                return self._end(rec)
            rec.rounds += 1
            try:
                self._save(rec, round_open=rec.rounds)  # CP15-05: the round is committed as used before any work
            except BaseException:
                rec.rounds -= 1                         # V-H2-03: not committed, so not used: no work was done
                raise
            round_began = self.monotonic()
            moved = self.round(rec)
            self._save(rec, round_open=None)
            infra_rounds = self._infrastructure_rounds(rec)
            # SW2-03: a dependency that answers Unavailable while nothing else moves is waited for the same way; what it
            # means when it lasts is decided as before (no_progress_reason)
            unavailable = not moved and any(e["round"] == rec.rounds and e.get("unavailable") for e in rec.errors)
            if not infra_rounds and not unavailable:
                s.outage_since, s.outage_paused, s.outage_n = None, 0.0, 0
            else:
                s.outage_since = round_began if s.outage_since is None else s.outage_since
                # the pauses asked for count too: the clock of a driver whose wait returns early never stretches the limit
                if not self._outage_lasted(s) or 0 < infra_rounds < INFRA_ERROR_ROUNDS:
                    self._waits(rec, lambda: self._outage_pause(s), INFRA_PAUSES_S[0])
                    continue
            if infra_rounds:
                return self._end_outage(rec)
            if self.idle_limit_s is not None:
                mark = self.milestones()
                if mark != s.last_mark:
                    s.last_mark, s.last_moved = mark, self.monotonic()
                elif self.monotonic() - s.last_moved > self.idle_limit_s and self.live_runs():
                    # checked before `moved`: committed events alone (an agent looping on refusals) are not progress
                    rec.final_state = self._project_state()
                    rec.outcome = "NO_PROGRESS"
                    rec.blockers = self.blockers() + [{"live_run": r, "idle_s": round(self.monotonic() - s.last_moved)}
                                                      for r in self.live_runs()]
                    return self._end(rec)
            if moved:
                rec.pending_human = []
                continue
            # CP25-05 (CI run 50614928936 attempt 1): the run channels' state-changing requests take the plane lock the
            # conductor holds for its turns, so a request that waited through the round (a result, a lease renewal) is
            # committed the moment the round lets the lock go, after `moved` was measured. "Nothing moved" and "nothing
            # to wait for" are therefore decided together, under the same lock, on the state the round measured: a
            # commit after that measure is progress (look again), never part of a stall.
            late = waiting = False
            pause = self.poll_s
            with self._decision_lock():
                # run 23: a retry backoff is a timed wait; CP25-05: so is a held lease of a run that is not live (it
                # ends at its expiry, when the reaper reclaims it), and a live run whose lease the reaper should have
                # ended already is a LOST run, not a reason to wait
                timed = bool(self._live_runs_to_wait_for() or self.pending_retries() or self.pending_effects())
                leases = [] if timed else self.pending_leases()
                replays = [] if timed or leases else self.pending_replays()
                waiting = timed or bool(leases or replays)
                if leases:
                    # only a held lease to wait for: wait toward its expiry in steps of up to 10 polls (not one poll per
                    # round: a lease TTL is many polls, and the round budget must not run out before the reaper acts)
                    pause = max(self.poll_s, min(self._until_expiry(leases), 10 * self.poll_s))
                elif replays:                       # V-XAC-02: each round tries the replay again; its wait ends at a time on record
                    pause = max(self.poll_s, min(max(replays) - self.clock().timestamp(), 10 * self.poll_s))
                late = not waiting and bool(self._committed_after(self._round_seq))
                if not waiting and not late:
                    rec.final_state = self._project_state()
                    decided_on = _head_event(self.cp.store, self.project_id)    # Fe2e-01: the state the reason is about
                    why = self.no_progress_reason(rec)
                    lost = self.lost_runs()
            if waiting:
                self._waits(rec, lambda: self.wait(pause), pause)
                continue
            if late:
                continue
            if why == "AWAITING_HUMAN":
                rec.pending_human = self.pending_human()
                nobody = self._nobody_answers(rec.pending_human)
                if nobody:                       # P2C-05: nobody can answer any of it, so waiting is no use: end now and say who is needed
                    rec.blockers = [{"needed": why} for why in nobody]
                    logging.getLogger("asmh.evals.conductor").warning("the run stops for a person: %s", "; ".join(nobody))
                elif rec.human_wait_s < self.human_wait_s and self.process_waited_s < self.process_wait_s:
                    t0 = self.monotonic()
                    # CP15-05: the open wait is committed (with its start on the plane's clock) before waiting, so a
                    # crash mid-wait is charged up to the restart, never forgotten
                    self._save(rec, wait_open_at=self._now_iso())
                    self._waits(rec, lambda: self.wait(self.poll_s), self.poll_s)
                    waited = max(self.monotonic() - t0, 0.0)
                    rec.human_wait_s += waited
                    self.process_waited_s += waited
                    self._save(rec, wait_open_at=None)
                    continue
            rec.outcome = why
            if why in ("STALLED", "BUDGET_EXHAUSTED"):     # run 15: a budget stop said nothing of which budget
                rec.blockers = self.blockers() + [{"worker": a["actor"], "report": a["action"]} for a in rec.actions
                                                  if a["round"] == rec.rounds and a["actor"] in self.workers]
                rec.blockers += [{"unexpected_error": e["actor"], "error": e["error"]} for e in rec.errors
                                 if e["round"] == rec.rounds and e.get("unexpected")]
            elif why == "INFRASTRUCTURE_FAILURE" and lost:  # CP25-05: which run was lost and what nothing reclaimed
                rec.blockers = self.blockers() + lost
            try:
                return self._end(rec, decided_on=decided_on)
            except Conflict:            # Fe2e-01: the project moved after the reason was decided: look again
                rec.outcome, rec.blockers = None, []
                continue

    # ------------------------------------------------------------------ authority (checkpoint 16 review CP16-03)
    def authority_problems(self) -> list[str]:
        """Why the trial's authority no longer holds now (empty for an unregistered project, which can never
        qualify). Checked before every round and before DONE, so nothing more is spent once it is withdrawn."""
        if not self._registered_trial():
            return []
        a = self.authorization
        if a is None or self.protocol_of is None or self.trust_of is None or self.execution_of is None:
            return ["no authority recheck derived from the verified authorization (protocol, key register and "
                    "observed execution) composed for a registered trial (CP17-06)"]
        from asmh.evals.results import execution_eligibility_problems
        out = list(a.recheck(self.protocol_of(), self.trust_of()))
        out += execution_eligibility_problems(a, self.execution_of())
        if self.authority is not None:              # an extra composed check may add problems, never remove them
            out += list(self.authority())
        return out

    def _report_data_protection(self, rec: TrialRecord) -> None:
        """cp22d Fpolicy-05 (owner decision 2026-12-18): a development trial runs on a plane whose data protection may
        be incomplete (synthetic or public data only); what is missing is reported on the record and logged, and the
        trial continues. A qualified trial never gets here on such a plane: QualifiedTrialRunner.run refuses it."""
        check = getattr(self.cp, "data_protection_problems", None)
        problems = list(check()) if callable(check) else ["the plane reports no data-protection check (S1.13.1)"]
        if problems:
            rec.labels["data_protection"] = {"problems": problems,
                                             "mode": "development only: synthetic or public test data"}
            logging.getLogger("asmh.evals.conductor").warning("data protection incomplete (development run, synthetic "
                                                              "or public data only): %s", "; ".join(problems))

    def _eligible_to_start(self) -> None:
        """CP17-06, before anything of a registered trial is declared, committed or spent: its authority recheck is
        composed from the verified authorization, holds now (protocol, keys, observed candidate, environment, arm
        configuration, runtime qualification and budget), and its protected-input sources are given (a registered
        trial with incomplete protected sources never consumes resources as if it were qualified)."""
        if not self._registered_trial():
            return
        a = self.authorization
        if a is None or not getattr(a, "verified", False) or None in (self.protocol_of, self.trust_of, self.execution_of):
            raise PolicyDenied(f"registered trial project {self.project_id}: no verified trial authorization and "
                               f"authority recheck (CP16-03, CP17-06): nothing runs")
        lim = self._limits_record()
        if lim is not None and thaw(lim.data).get("outcome") in KEPT_OUTCOMES:
            return                        # a restart of an ended trial only reports its kept outcome: nothing runs
        problems = self.authority_problems()
        if problems:
            raise PolicyDenied(f"trial {a.trial_id} is no longer authorised: nothing runs (CP16-03, CP17-06)",
                               issues=problems)
        if self.protected_sources is None:
            raise PolicyDenied(f"registered trial project {self.project_id}: no protected-input sources to declare "
                               f"from (CP17-06, CP16-06): nothing runs")

    def _registered_trial(self) -> bool:
        return hasattr(self.cp, "engine") and self._registered()

    def _authorize(self) -> None:
        """Before any work of a registered trial: its verified authorization must be for this project's trial and
        still hold (`authority`), and it is committed once as `record:trial_authorization` (keyed by the project,
        with the protected-input declaration it starts with). A restart must present the same authorization.
        Raises PolicyDenied, before any round and so before any model spend, otherwise."""
        if not self._registered_trial():
            return
        a = self.authorization
        if a is None or not getattr(a, "verified", False) or None in (self.protocol_of, self.trust_of, self.execution_of):
            raise PolicyDenied(f"registered trial project {self.project_id}: no verified trial authorization and "
                               f"authority recheck (CP16-03, CP17-06): nothing runs")
        with self.cp.store.read() as u:
            p = u.projections.get("project", self.project_id)
            cur = u.projections.get(f"record:{AUTHORIZATION_RECORD}", self.project_id)
            decl = u.projections.get(f"record:{PROTECTED_DECLARATION}", self.project_id)
        ev = evaluation_of(p.data if p is not None else None) or {}
        if (ev.get("trial_id"), ev.get("arm")) != (a.trial_id, a.arm):
            raise PolicyDenied(f"the authorization is for trial {a.trial_id} arm {a.arm}, not this project's "
                               f"{ev.get('trial_id')} arm {ev.get('arm')} (CP16-03)")
        if ev.get("protocol_digest") != a.protocol_digest:
            raise PolicyDenied("the project's protocol digest is not the one the trial was authorised under (CP16-03)")
        if cur is not None:
            # a restart: the same authorization only; if it no longer holds, the loop ends the trial AUTHORITY_WITHDRAWN
            if thaw(cur.data)["authorization"]["digest"] != a.digest:
                raise PolicyDenied("this trial started under another authorization: a restart presents the same one "
                                   "(CP16-03)")
            return
        problems = self.authority_problems()
        if problems:
            raise PolicyDenied(f"trial {a.trial_id} is no longer authorised: nothing runs (CP16-03)", issues=problems)
        body = {"authorization": {"digest": a.digest, "content": a.content()}, "registration": ev.get("registration"),
                "protected_inputs": thaw(decl.data).get("declaration_digest") if decl is not None else None}
        self.cp.engine.put_record(AUTHORIZATION_RECORD, self.project_id, body, project_id=self.project_id,
                                  actor=dict(TRIAL_RUNNER),
                                  idempotency_key=f"{AUTHORIZATION_RECORD}:{self.project_id}:{a.digest}")

    def _declare_protected_inputs(self) -> None:
        """Declare the project's held-out protected inputs from authenticated records before any work (CP16-06). A
        restart with the same records changes nothing; a different declaration after the trial started is refused."""
        if self.protected_sources is None:
            return
        # CP17-05: a registered trial's declaration is bound to exactly its verified authorization
        sources = dict(self.protected_sources)
        if self.authorization is not None:      # the conductor's own verified authorization, never another one
            sources["authorization"] = self.authorization
        self.protected = declare_protected_inputs_from_records(self.cp.engine, self.project_id, actor=CONDUCTOR,
                                                               **sources)

    def trial_started_at(self) -> datetime | None:
        """When the trial began, from committed state: the time of the project's first event."""
        with self.cp.store.read() as u:
            first = u.events.since(0, project_id=self.project_id, limit=1)
        if not first:
            return None
        return datetime.fromisoformat(str(first[0].envelope["ts"]).replace("Z", "+00:00"))

    def past_deadline(self) -> bool:
        """A4/E09: the committed deadline (first event + wall limit) has passed on the plane's clock. It holds for any
        conductor on the project, before or after a restart."""
        if self.clock is None:
            return False
        t0 = self.trial_started_at()
        return t0 is not None and (self.clock() - t0).total_seconds() > self.wall_limit_s

    # ------------------------------------------------------------------ durable limits (re-review M08)
    def _limits_config(self) -> dict:
        return {"max_rounds": int(self.max_rounds), "wall_limit_s": float(self.wall_limit_s),
                "human_wait_s": float(self.human_wait_s)}

    def _registered(self) -> bool:
        with self.cp.store.read() as u:
            p = u.projections.get("project", self.project_id)
        return bool((evaluation_of(p.data if p is not None else None) or {}).get("registration"))

    def _limits_record(self):
        with self.cp.store.read() as u:
            return u.projections.get(f"record:{LIMITS_RECORD}", self.project_id)

    def _durable_limits(self) -> dict | None:
        """A registered trial (its project's evaluation data names its register start line: the only kind whose
        result can qualify) keeps its limits and cumulative progress in committed state: `record:trial_limits`, keyed
        by the project, written by the first conductor (limits, started_at = the project's first event) and updated
        after every round and every human wait. A later conductor (after a restart) continues those counts; one with
        other limits is refused. `durable_limits` (CP19-01) does the same for a development trial that may wait for a
        person across processes. None for any other project (process-local limits, DESCRIPTIVE at best)."""
        if not hasattr(self.cp, "engine") or not (self.durable_limits or self._registered()):
            return None
        cur = self._limits_record()
        if cur is None:
            t0 = self.trial_started_at()
            self.cp.engine.put_record(LIMITS_RECORD, self.project_id,
                                      {**self._limits_config(), "rounds": 0, "waited_rounds": 0, "human_wait_used_s": 0.0,
                                       "started_at": t0.isoformat() if t0 else None, "outcome": None,
                                       "completed_at": None, "completion_event": None, "round_open": None,
                                       "wait_open_at": None, "interrupted": 0}, project_id=self.project_id, actor=dict(TRIAL_RUNNER),
                                      idempotency_key=f"{LIMITS_RECORD}:{self.project_id}:1")
            cur = self._limits_record()
        d = thaw(cur.data)
        if {k: d.get(k) for k in self._limits_config()} != self._limits_config():
            raise PolicyDenied(f"trial {self.project_id} runs under its registered limits "
                               f"{ {k: d.get(k) for k in self._limits_config()} }: a restart cannot change them (M08)")
        return d

    def _save(self, rec: TrialRecord, *, then: Callable[[Any], None] | None = None, **extra: Any) -> None:
        cur = self._limits_record() if hasattr(self.cp, "engine") else None
        if cur is None:
            return
        d = thaw(cur.data)
        new = {**d, "rounds": int(rec.rounds), "waited_rounds": int(rec.waited_rounds), "human_wait_used_s": round(float(rec.human_wait_s), 6), **extra}
        if new != d:
            self.cp.engine.put_record(LIMITS_RECORD, self.project_id, new, project_id=self.project_id,
                                      actor=dict(TRIAL_RUNNER), expected_version=cur.version,
                                      idempotency_key=f"{LIMITS_RECORD}:{self.project_id}:{cur.version + 1}",
                                      then=then)

    def _now_iso(self) -> str | None:
        return self.clock().isoformat() if self.clock is not None else None

    def _interrupted_wait(self, opened_at: Any, used: float) -> float:
        left = max(float(self.human_wait_s) - used, 0.0)
        if not opened_at:
            return 0.0
        if self.clock is None:
            return left
        t = datetime.fromisoformat(str(opened_at).replace("Z", "+00:00"))
        return min(max((self.clock() - t).total_seconds(), 0.0), left) if left else 0.0

    def completion_snapshot(self) -> dict | None:
        """CP15-05: one consistent completion snapshot: the project's head event (trial-limit bookkeeping excluded)
        read before and after the completion facts, so the facts are exactly those of that event; with the facts and
        their digest. None while any fact fails or the project keeps moving."""
        for _ in range(5):
            before = _head_event(self.cp.store, self.project_id)
            facts = self.completion()
            if before is not None and before == _head_event(self.cp.store, self.project_id):
                if any(facts.values()):
                    return None
                return {"event": before, "facts": facts, "facts_digest": record_digest(facts)}
        return None

    def completion_event(self) -> dict | None:
        snap = self.completion_snapshot()
        return snap["event"] if snap else None

    def snapshot_within_limits(self, rec: TrialRecord, snap: Mapping[str, Any]) -> bool:
        """M08 on the snapshot itself: rounds within max_rounds and the snapshot's event committed within
        wall_limit_s of the trial's first event (a completion exactly at the deadline counts)."""
        t0 = self.trial_started_at()
        t1 = datetime.fromisoformat(str(snap["event"]["ts"]).replace("Z", "+00:00"))
        return self._rounds_used(rec) <= self.max_rounds and t0 is not None and (t1 - t0).total_seconds() <= self.wall_limit_s

    def completed_within_limits(self, rec: TrialRecord) -> bool:
        snap = self.completion_snapshot()
        return snap is not None and self.snapshot_within_limits(rec, snap)

    def _end(self, rec: TrialRecord, snap: Mapping[str, Any] | None = None,
             decided_on: Mapping[str, Any] | None = None) -> TrialRecord:
        lim = self._limits_record() if hasattr(self.cp, "engine") else None
        persisted = thaw(lim.data) if lim is not None else {}
        if persisted.get("outcome") in KEPT_OUTCOMES:
            # a restart after the final outcome: the persisted snapshot, identity and time are the result (CP15-05)
            rec.outcome = persisted["outcome"]
        elif rec.outcome in FINAL_OUTCOMES:
            if rec.outcome == "DONE" and snap is None:            # DONE only from a snapshot
                rec.outcome = "STALLED"
            t1 = str(snap["event"]["ts"]) if snap and rec.outcome in ("DONE", "WALL_LIMIT") else None
            keep = dict(snap) if snap and rec.outcome in ("DONE", "WALL_LIMIT") else None
            self._save(rec, outcome=rec.outcome,
                       completed_at=datetime.fromisoformat(t1.replace("Z", "+00:00")).isoformat() if t1 else None,
                       completion_event=keep["event"] if keep else None, completion_snapshot=keep,
                       then=_nothing_after(self.project_id, keep["event"]["seq"]) if keep else None)
        elif rec.outcome in ENDING_OUTCOMES and lim is not None and self.keep_ending_outcomes \
                and self._registered_trial():
            # Fe2e-01: kept with the trial's limits, bound to the project head the reason was decided on (in the
            # write's transaction: anything committed since refuses it and the loop decides again)
            self._save(rec, outcome=rec.outcome, completed_at=None, completion_event=None, completion_snapshot=None,
                       then=_nothing_after(self.project_id, int(decided_on["seq"])) if decided_on else None)
        else:
            self._save(rec)
        rec.completion = self.completion()
        rec.accepted_questions = self.accepted_questions()
        rec.experiments_left_out = self.experiments_left_out()
        if self.audit is not None and rec.outcome in FINAL_OUTCOMES:
            try:
                rec.audit = thaw(self.audit(self.project_id))
            except Exception as e:  # noqa: BLE001 - an audit that cannot be computed is a failed audit, never a pass
                rec.audit = {"project_id": self.project_id, "ok": False, "error": f"{type(e).__name__}: {e}"[:500]}
        dp = rec.labels.get("data_protection")
        rec.labels = {"isolation": "UNDECLARED", "model": "UNDECLARED",
                      **(dict(self.provenance(self.project_id)) if self.provenance else {}),
                      **({"data_protection": dp} if dp else {})}
        return rec

    def accepted_questions(self) -> list[dict]:
        """The open questions the owner's yes accepted, from the decisions that were granted on it (they stay in the trial's result)."""
        with self.cp.store.read() as u:
            rows = [(r.entity_id, thaw(r.data)) for r in u.projections.list("record:operator_decision")
                    if r.data.get("project_id") == self.project_id and r.data.get("outcome") == "GRANT" and r.data.get("accepted_questions")]
            tests = {i: (u.projections.get("approval", i).data.get("subject") or {}).get("id") for i, _ in rows}
        return [{"test": tests[i], "review": i, **d["accepted_questions"]} for i, d in sorted(rows)]

    def experiments_left_out(self) -> list[dict]:
        """The planned research experiments that gave no result (asmh.sched.experiments), so that nobody takes them for done."""
        research = getattr(self.cp, "phase2_research", None)
        return research.experiments_left_out(self.project_id) if research is not None else []

    def _end_outage(self, rec: TrialRecord) -> TrialRecord:
        """Fe2e-04: the plane's infrastructure kept failing (each attempt it aborts may commit events, which would
        otherwise count as progress until the round limit graded the arm for an outage)."""
        rec.final_state = self._project_state()
        rec.outcome = "INFRASTRUCTURE_FAILURE"
        rec.blockers = self.blockers() + [{"infrastructure": e["actor"], "error": e["error"]} for e in rec.errors
                                          if e["round"] == rec.rounds and e.get("infrastructure")]
        return self._end(rec)

    @staticmethod
    def _infrastructure_rounds(rec: TrialRecord) -> int:
        """Fe2e-04: how many consecutive rounds, up to the current one, recorded an infrastructure error."""
        bad = {e["round"] for e in rec.errors if e.get("infrastructure")}
        n = 0
        while rec.rounds - n in bad:
            n += 1
        return n

    def no_progress_reason(self, rec: TrialRecord) -> str:
        """Why nothing moved (E09): BUDGET_EXHAUSTED | INFRASTRUCTURE_FAILURE | AWAITING_HUMAN | STALLED."""
        with self.cp.store.read() as u:
            tasks = [t for t in u.projections.list("task") if t.data.get("project_id") == self.project_id]
        if any(t.state == "SUSPENDED" and t.data.get("suspension_reason") in BUDGET_REASONS for t in tasks):
            return "AWAITING_HUMAN" if self._budget_needs(self.project_id) else "BUDGET_EXHAUSTED"
        if any(e["round"] == rec.rounds and (e["actor"] == "launcher" or e.get("infrastructure"))
               for e in rec.errors) or any(
                t.state in TASK_FAILED and t.data.get("last_failure_class") in INFRA_FAILURES for t in tasks) \
                or self.lost_runs():
            # CP25-05: a run whose lease ran out and that nothing reclaimed (no reaper, or the reaper refused) is a
            # lost runtime: an infrastructure failure, never a stall of the product's work
            return "INFRASTRUCTURE_FAILURE"
        if self.pending_human():
            return "AWAITING_HUMAN"
        return "STALLED"

    def pending_human(self) -> list[dict]:
        """What only a person can do now: the project's open approvals and each declared human dependency. A SPEC
        approval held back by the requirement review (never put to anyone until the review allows it) is not a
        person's pending work (checkpoint 23 fix wave Fruntime-02)."""
        settled = needless(self.cp, self.project_id)
        out = [{"approval": a["id"], "kind": a.get("kind"), "required_role": a.get("required_role"),
                "expires_at": a.get("expires_at"), **({"question": a["question"]} if a.get("question") else {})} for a in self.open_approvals()
               if a["id"] not in settled and not self._held_for_requirement_review(a)
               and not put_otherwise(self.cp, self.project_id, a)]
        for name, fn in [*self.builtin_human_dependencies().items(), *self.human_dependencies.items()]:
            try:
                out += [{"dependency": name, **dict(d)} for d in (fn(self.project_id) or [])]
            except AsmhError as exc:         # EV2-01: this runs outside every actor's turn; a refusal here ended the whole run
                out.append({"dependency": name, "kind": UNREADABLE_NEED, "action": f"could not be read: {type(exc).__name__}: {exc}"[:500]})
        return out

    def _nobody_answers(self, pending: list[dict]) -> list[str]:
        """Who or what is needed, when the human port says that nobody can answer ANY of the pending items here; else []."""
        ask = getattr(self.human, "unanswerable", None)
        said = [ask(d) for d in pending] if callable(ask) else []
        return sorted(set(said)) if said and all(said) else []

    def builtin_human_dependencies(self) -> dict[str, Callable[[str], list[dict]]]:
        """Checkpoint 23 pass 2 P2-RV-01 / P3-RV-07: what a person must do that is not an open approval, read from the
        composed plane itself (never left to the caller to register): the stakeholder map the owner must confirm or a
        requirement review whose grant the owner revoked (C's review_needs), and every escalation the owner DENIED (a
        durable disposition only the owner re-opens: WaitBounds.denied). Without them a run whose held SPEC approvals
        wait for the map ended STALLED with nothing pending."""
        out: dict[str, Callable[[str], list[dict]]] = {}
        req = getattr(self.cp, "requirements", None)
        if callable(getattr(req, "review_needs", None)):
            out["requirement review"] = req.review_needs
            out["refused constraint"] = req.constraint_needs                # SW3-05
        if callable(getattr(req, "open_questions", None)):
            out["question to the owner"] = lambda pid: [*req.open_questions(pid), *req.denied_questions(pid)]      # RUN-05, V-SEE-03
            from asmh.req.api import pending_owner_changes
            out["refused requirement change"] = lambda pid: pending_owner_changes(req, pid)       # CR-0083
        ds = getattr(self.cp, "design_stage", None)
        if callable(getattr(ds, "human_needs", None)):
            out["verifier capability gap"] = ds.human_needs                 # P2-RV-04: the owner's change
        if callable(getattr(ds, "refused_work", None)):
            out["stage work refused"] = ds.refused_work                     # V-RCA-01
        out["task budget to raise"] = self._budget_needs                    # SW3-12, CR-0082
        if getattr(self.cp, "phase2_research", None) is not None:
            out["research"] = self.cp.phase2_research.human_needs     # C09.15 sources, SR-12 claim checks: a person's, no approval
        out["protected test to accept"] = self._test_needs                  # CR-0093, DEC28-01
        pv = (getattr(self.cp, "products", None) or {}).get(self.project_id)
        if callable(getattr(pv, "human_needs", None)):
            out["defect ticket to close"] = pv.human_needs                  # VER-04
        stops = getattr(self.cp, "lapsed_questions", None)
        if callable(getattr(stops, "refused_stops", None)):
            out["owner-denied stop"] = stops.refused_stops                  # SW3-02: a denied task escalation
        if callable(getattr(self.cp, "intent_needs", None)):
            out["unresolved side effect"] = self.cp.intent_needs            # SW3-11
        if callable(getattr(self.cp, "charge_needs", None)):
            out["model charge without proof"] = self.cp.charge_needs        # CR-0074
        waits = getattr(self.cp, "waits", None)
        if callable(getattr(waits, "denied", None)):
            out["owner-denied escalation"] = lambda pid: [
                {"kind": "OWNER_DENIED_ESCALATION", **d,
                 "action": "the owner re-opens it (tools/reviewer_cli.py owner-operation, WAIT_ESCALATION reopen, targets "
                           f"wait={d['key']}, escalation={d['escalation']}, reason) or changes the subject"}
                for d in waits.denied(pid)]
        if callable(getattr(waits, "other_hold", None)):
            out["project on hold"] = lambda pid: [{**d, "action": "whoever holds the project releases it (K4 release-hold)"}
                                                  for d in waits.other_hold(pid)]                   # V-SDD-05
        return out

    def _budget_needs(self, project_id: str) -> list[dict]:
        """The tasks stopped by their own budget that the owner can raise on this plane; none where no signed operation is taken."""
        if getattr(self.cp, "owner_operations", None) is None:
            return []
        return self.cp.budget_raises.needs(project_id)

    def _test_needs(self, project_id: str) -> list[dict]:
        """The protected tests that wait for a person's signature; none where no signed operation is taken."""
        reviews = getattr(self.cp, "test_reviews", None)
        if reviews is None or getattr(self.cp, "owner_operations", None) is None:
            return []
        return [{"kind": "PROTECTED_TEST", "action": n["sign"], **{k: n[k] for k in ("test", "digest", "criterion", "question")}}
                for n in reviews.needs(project_id)]

    def _seq(self) -> int:
        with self.cp.store.read() as u:
            return u.events.last_seq()

    def round(self, rec: TrialRecord) -> int:
        """One turn for every actor, in the fixed order. Returns the progress made: committed events, effects
        dispatched, runs launched, approvals answered and changed tokens of the durable progress sources (E08). A
        worker's report is never progress by itself, so a stuck trial is classified instead of running into the
        round limit."""
        n0, seq0 = len(rec.actions), self._seq()
        self._round_started_at = self._lease_now()      # CP25-05: a lease that ran out before this, the reaper had
        self._round_plane_time = self.clock().timestamp() if self.clock is not None else None
        pid = self.project_id                           # this round to reclaim (lost_runs)
        self._turn(rec, "dispatcher", lambda: _dispatched(self.cp.dispatcher.drain()))
        self._turn(rec, "triggers", lambda: [f"{m} {e} {t}" for m, e, t in self.cp.triggers.advance(pid)])
        waits = getattr(self.cp, "waits", None)
        if callable(getattr(waits, "release_holds", None)):       # V-SDD-05: the owner answered what the project was held for
            self._turn(rec, "answered holds", lambda: [f"hold of {k} released" for k in waits.release_holds(pid)])
        stops = getattr(self.cp, "lapsed_questions", None)
        if callable(getattr(stops, "reopen_granted", None)):      # V-RD-01: T17 of a granted FAILED_TERMINAL escalation
            self._turn(rec, "granted reopens", lambda: [f"T17 {t}" for t in stops.reopen_granted(pid)])
        self._turn(rec, "design_stage", lambda: self.cp.design_stage.step(pid))
        if callable(getattr(self.cp, "diagnose_run_failures", None)):
            # CP19-01: a failed agent run is diagnosed before the scheduler's tick, so its retry (T14) or escalation
            # (T15) can fire; without it the task stayed FAILED_RETRYABLE for good and the trial stalled
            self._turn(rec, "run failures", lambda: [f"{a.get('action')} {a.get('task')}"
                                                     for a in self.cp.diagnose_run_failures(pid)])
        if callable(getattr(self.cp, "consult_before_replan", None)):
            # owner decision 7 (FR-VR-21): a requirement misunderstanding is consulted on (the owner's ASK) before the
            # scheduler's T16 may replan it; the task holds until the owner answers
            self._turn(rec, "recovery consultations", lambda: [f"{a.get('action')} {a.get('task')}"
                                                               for a in self.cp.consult_before_replan(pid)])
        self._turn(rec, "scheduler", lambda: [f"{t} {tid}" for t, ids in self.cp.scheduler(pid).tick().items()
                                              for tid in ids])
        if self.launcher is not None:
            self._turn(rec, "launcher", lambda: [f"R01 {r}" for r in self.launcher.launch_all(pid)])
        for name, fn in self.workers.items():
            # a worker that runs sandboxes (asmh.sched.composition.sandbox_worker) takes its turn without the
            # plane's mutation lock, so the live runs' channels are not held for the length of a sandbox run
            self._turn(rec, name, lambda fn=fn: fn(pid), serialized=not getattr(fn, SANDBOX_WORKER, False))
        self._turn(rec, "human", self._answer_approvals)
        bookkeeping = 0
        if self.jobs is not None:
            ran: dict[str, str] = {}

            def jobs() -> list[str]:
                ran.update(self.jobs.run_due() or {})
                return [f"{k} {v}" for k, v in ran.items() if v not in ("not_due", "NOT_DUE")]
            self._turn(rec, "jobs", jobs)
            # a job run writes its own claim and finish records (MaintenanceJobs): not progress by themselves, only
            # what the job changed (a reaped lease, an expired approval) is
            bookkeeping = 2 * sum(1 for v in ran.values() if v == "RAN" or str(v).startswith("FAILED"))
        if callable(getattr(self.cp, "checkpoint_live_runs", None)):
            # FR-CP-04: live runs are checkpointed during RUNNING. Bookkeeping, not progress: a stuck run checkpointed
            # every interval must still be classified as stuck. A refusal carries its reason (real-model run 46 logged
            # "CHECKPOINT_REFUSED <run> interval" 200 times without saying the run's lease had expired)
            # counted inside the turn, under the plane's lock: a run's result that waited for the lock and is committed right before or right
            # after this turn is progress, not bookkeeping (CP25-05 once more: CI run 52888144159 ended STALLED so)
            def checkpoints() -> list[str]:
                nonlocal bookkeeping
                before = self._seq()
                try:
                    return [" ".join(str(a.get(k)) for k in ("action", "run", "why", "reason") if a.get(k)) for a in self.cp.checkpoint_live_runs(pid)]
                finally:
                    bookkeeping += self._seq() - before
            self._turn(rec, "checkpoints", checkpoints)
        if callable(getattr(self.cp, "anchor_due", None)):
            # checkpoint 23 F-core-01: the head is signed into the log anchor at every round (writes no event), so a
            # store-only writer can cut at most what the current round committed
            self._turn(rec, "log_anchor", lambda: (lambda n: [f"anchored {n} checkpoints"] if n else [])(
                self.cp.anchor_due(force=True)))
        end = self._seq()
        self._round_seq = end                           # CP25-05: the state this round's progress was measured on
        moved = max(0, end - seq0 - bookkeeping)
        now = rec.actions[n0:]
        tokens = self._read_tokens(rec)
        changed = sorted(k for k in tokens if tokens[k] != self._tokens.get(k))
        rec.progress += [{"round": rec.rounds, "source": k, "token": tokens[k]} for k in changed]
        self._tokens = tokens
        rec.human_decisions += sum(1 for a in now if a["actor"] == "human" and a["action"].startswith(("granted", "denied")))
        # an approval left open is not progress (a port re-asked every round would otherwise never let the trial
        # wait); a decision a port made itself is progress through its committed events
        return moved + len(changed) + sum(1 for a in now if a["actor"] in ("dispatcher", "launcher")
                                          or (a["actor"] == "human" and not a["action"].startswith("left open")))

    def _read_tokens(self, rec: TrialRecord) -> dict[str, Any]:
        out = {}
        for name, fn in self.progress_sources.items():
            try:
                out[name] = fn(self.project_id)
            except Exception as exc:  # noqa: BLE001 - a source that cannot be read reports no progress (never a false one)
                rec.errors.append({"round": rec.rounds, "actor": f"progress:{name}", "error": f"{type(exc).__name__}: {exc}"})
                out[name] = self._tokens.get(name)
        return out

    def _turn(self, rec: TrialRecord, actor: str, fn: Callable[[], list[str]], *, serialized: bool = True) -> None:
        """One actor's turn. CP19-01 (pi-runtime drill): a turn runs under the plane's ONE mutation lock
        (`cp.mutations`, asmh.sched.composition.PlaneLock) that the run channels' request threads take for every
        state-changing request, so what an actor read and what it then does in later transactions are never
        interleaved by a proposal, a result or a lease renewal of a live run (the operator's SPEC submit failed "stale
        entity version" when an elicitation run's requirement draft landed between its decision and its act)."""
        lock = getattr(self.cp, "mutations", None) if serialized else None
        with lock if lock is not None else nullcontext():
            self._turn_body(rec, actor, fn)

    def _turn_body(self, rec: TrialRecord, actor: str, fn: Callable[[], list[str]]) -> None:
        try:
            done = fn() or []
        except AsmhError as exc:         # an actor refused: recorded, the loop goes on (the guard said no)
            failed = thaw((getattr(exc, "extensions", None) or {}).get("failed"))
            rec.errors.append({"round": rec.rounds, "actor": actor, "error": f"{type(exc).__name__}: {exc}",
                               **({"infrastructure": True} if isinstance(exc, Outage) else       # SW2-04
                                  {"unavailable": True} if isinstance(exc, Unavailable) else {}),
                               **({"failed": failed} if failed else {})})
            self._say_error(rec.errors[-1])
            return
        except _infrastructure_errors() as exc:
            # checkpoint 22 full review Fe2e-04: an outage of the plane's own infrastructure inside an actor's turn
            # (D's isolated executor unavailable, the container or VM tooling failing) is recorded as an
            # infrastructure error of the round, never a result: the trial ends INFRASTRUCTURE_FAILURE when nothing
            # else moves (E09), instead of the exception aborting the conductor and its runner with no outcome
            rec.errors.append({"round": rec.rounds, "actor": actor, "error": f"{type(exc).__name__}: {exc}"[:2000],
                               "infrastructure": True})
            self._say_error(rec.errors[-1])
            return
        except LockOrderViolation:      # the debug lock-order checker reports a defect of the plane: never contained
            raise
        except Exception as exc:  # noqa: BLE001 - SW2-03: contained to this turn, recorded and logged, never a success
            # an input or a fault nobody foresaw in ONE actor's turn (a parser's ValueError) never ends the trial for all
            # the others: the turn is recorded as failed and, when nothing else moves, the trial ends with this error
            # among its blockers. A process stop (KeyboardInterrupt, SystemExit) still leaves the loop.
            logging.getLogger("asmh.evals.conductor").exception("trial %s: the turn of %s raised", self.project_id, actor)
            rec.errors.append({"round": rec.rounds, "actor": actor, "error": f"{type(exc).__name__}: {exc}"[:2000],
                               "unexpected": True})
            return
        rec.actions.extend({"round": rec.rounds, "actor": actor, "action": a} for a in done)

    def _say_error(self, e: Mapping[str, Any]) -> None:
        """Who watches the run reads an actor's error when it first happens (review 4 R4B-7: a launcher that raised every round
        was repeated about 75 times and said so only in the final report). Each different error of an actor once."""
        key = (e["actor"], e["error"])
        if key not in self._said:
            self._said.add(key)
            logging.getLogger("asmh.evals.conductor").warning("round %s: %s: %s (said once; the report lists every round)", e["round"],
                                                              e["actor"], e["error"][:500])

    # ------------------------------------------------------------------------------------------------ humans
    def open_approvals(self) -> list[dict]:
        with self.cp.store.read() as u:
            view = ReadView(u)
            return [{**thaw(a.data), "id": a.entity_id, "state": a.state, **({"question": q} if (q := wait_question(view, a.data)) else {})}
                    for a in u.projections.list("approval") if a.state == "REQUESTED" and a.data.get("project_id") == self.project_id]

    def _answer_approvals(self) -> list[str]:
        # CP23-04: a requirement review decision recorded but not (fully) settled (a crash, an error) is settled from
        # C's store before anyone is asked: the same current ask never needs a second human decision
        settle = getattr(getattr(self.cp, "requirements", None), "reconcile_quality_reviews", None)
        out = list(settle(self.project_id)) if settle is not None else []
        research = getattr(self.cp, "phase2_research", None)
        out += research.decisions_step(self.project_id) if research is not None else []
        own = getattr(self.human, "settle", None)            # what the person's signed decisions still have to do
        out += list(own(self.project_id)) if own is not None else []
        # C06.7 (checkpoint 23 B2): the human REQUIREMENT_REVIEW of the set is asked first, and a SPEC approval is not
        # put to anyone while that review does not allow it (B's A01 would refuse the grant): it is asked once the
        # review is granted, never answered on the way there
        for a in sorted(self.open_approvals(), key=lambda a: 0 if _requirement_review(a) else 1):
            if self._held_for_requirement_review(a):
                continue
            key = f"{a['id']}:{a['binds_digest']}" + self._review_gate_key(a)
            if key in self._answered:
                continue                 # asked once per (approval, binds): no re-asking the human every round
            try:
                d = self.human.decide(a)
            except Exception as exc:     # not answered: this one is asked again next round, the others now  # noqa: BLE001
                if not isinstance(exc, AsmhError):
                    if not unforeseen(exc):
                        raise
                    logging.getLogger("asmh.evals.conductor").exception("trial %s: the reviewer of %s raised", self.project_id, a["id"])
                out.append(f"left open {a['id']}: its reviewer could not decide: {type(exc).__name__}: {exc}"[:2000])
                continue
            self._answered.add(key)
            if d is None:
                if getattr(self.human, "reask_open", False):
                    # checkpoint 19 review CP19-01/05: a port that reads the person's signed decision from a file
                    # (source review, qualification test review) is asked again every round, so a decision signed
                    # while the trial runs is taken without a restart
                    self._answered.discard(key)
                out.append(f"left open {a['id']}")
                continue
            if _requirement_review(a):
                out.append(self._decide_requirement_review(a, d))
                if out[-1].startswith("left open") and getattr(self.human, "reask_open", False):
                    self._answered.discard(key)          # CORE-06: refused once is not answered
                continue
            try:
                if d.grant:
                    self.cp.approvals.grant(a["id"], dict(d.principal), a["binds_digest"],
                                            acknowledged_assumptions=d.acknowledged_assumptions)
                else:
                    self.cp.approvals.deny(a["id"], dict(d.principal), notes=d.reason)
            except AsmhError as exc:
                # the guards refused this decision: the approval is still open and the others are still asked. A port that
                # takes a person's answer is asked again (it puts to the person what its operator could not decide); before,
                # the approval counted as answered, so nobody was ever asked and the trial stopped for good
                if getattr(self.human, "reask_open", False):
                    self._answered.discard(key)
                failed = thaw((getattr(exc, "extensions", None) or {}).get("failed"))
                out.append(f"left open {a['id']}: the decision by {d.principal.get('id')} was refused: {exc}"
                           f"{f' {failed}' if failed else ''}"[:2000])
                continue
            out.append(f"{'granted' if d.grant else 'denied'} {a['id']} by {d.principal.get('id')}")
        return out

    def _review_gate_key(self, a: Mapping[str, Any]) -> str:
        """Fruntime-02 (pass 2): a SPEC approval is asked again once the requirement review that gates it changes (a
        revised set gets a new review): before, a SPEC approval left open while the old review gated it was never put
        to anyone again (asked once per approval and binds), so a revision that passed its new review stalled."""
        subj = a.get("subject") or {}
        if a.get("kind") != "SPEC" or subj.get("type") != "requirement":
            return ""
        with self.cp.store.read() as u:
            q = u.projections.get("requirement", str(subj.get("id")))
        ptr = thaw(q.data).get("quality_review") if q is not None else None
        return f":{record_digest(ptr)}" if ptr else ""

    def _held_for_requirement_review(self, a: Mapping[str, Any]) -> bool:
        """A SPEC approval of a requirement whose independent requirement-quality review (C06.7) does not allow it
        yet: B's composed gate (ApprovalGuards.spec_quality_refusal, the same check A01 and Q02 make)."""
        subj = a.get("subject") or {}
        guards = getattr(self.cp, "approval_guards", None)
        if a.get("kind") != "SPEC" or subj.get("type") != "requirement" or guards is None:
            return False
        with self.cp.store.read() as u:
            return guards.spec_quality_refusal(ReadView(u), str(subj.get("id"))) is not None

    def _decide_requirement_review(self, a: Mapping[str, Any], d: HumanDecision) -> str:
        """The human's decision of a REQUIREMENT_REVIEW (C06.7; checkpoint 23 B2 and fix wave Fruntime-01/02):

        * a SIGNED decision (``d.signed``): C verifies it against the reviewer register and records it as HUMAN with
          the SIGNER as reviewer (``record_signed_quality_review``); ``d.principal`` is ignored;
        * otherwise the port's verdicts are recorded through C's in-process ``record_quality_review`` for the
          principal the port names: a DEVELOPMENT stand-in (C refuses HUMAN there).

        Then C settles the REVIEW approval through B by the record's reviewer (``settle_quality_review``): granted only
        when every verdict is PASS and the human grants, denied otherwise; on DEFECTS the SPEC approval of each
        defective requirement is denied too (Q03 -> DRAFT -> the CR-0016 rework loop revises it). No verdicts, or a
        refused decider: nothing is decided, the approval stays open."""
        subj = a.get("subject") or {}
        who = dict(d.principal)
        if self.signed_requirement_reviews and d.signed is None:
            return (f"left open {a['id']}: a qualified trial takes only the person's SIGNED requirement review "
                    f"(tools/reviewer_cli.py requirement-review); the decision by {who.get('id')} is a development "
                    f"stand-in (P3-RV-08)")
        try:
            if d.signed is not None:
                rid, apr = self.cp.requirements.record_signed_quality_review(
                    a["project_id"], d.signed, idempotency_key=f"requirement-review-signed:{subj.get('id')}")
            elif not d.verdicts:
                return (f"left open {a['id']}: a requirement review needs a verdict and evidence for every item "
                        f"(decision by {who.get('id')} refused)")
            else:
                rid, apr = self.cp.requirements.record_quality_review(
                    a["project_id"], reviewer=who, verdicts=d.verdicts, review_id=str(subj.get("id")),
                    notes=d.reason, idempotency_key=f"requirement-review-decide:{subj.get('id')}",
                    grant=bool(d.grant))    # CP23-04: the human's grant intent is kept with the recorded decision
        except AsmhError as exc:
            return f"left open {a['id']}: requirement review decision by {who.get('id')} refused: {exc}"[:2000]
        if apr != a["id"]:
            return f"left open {a['id']}: requirement review {rid} is asked through {apr}"
        return "; ".join(self.cp.requirements.settle_quality_review(rid, a["id"], a["binds_digest"],
                                                                    grant=bool(d.grant)))

    # ------------------------------------------------------------------------------------------------ state
    def pending_retries(self) -> list[str]:
        """FAILED_RETRYABLE tasks of the project whose retry backoff (the scheduler's committed `retry_backoff`,
        C03.5) had not elapsed yet on the plane's clock when the last round began: the scheduler fires T14 once it has, so
        nothing has stalled. V-P1A-04: a backoff that ends after the scheduler's turn of a round, before this question, is
        for the next round's scheduler (judged against the time now, the trial ended STALLED).
        Real-model run 49620859955 was reported STALLED one round after its first build task failed verification
        (T13), inside that backoff. Without a plane clock there is no backoff to wait for."""
        if self.clock is None:
            return []
        now = self._since_round_began()
        with self.cp.store.read() as u:
            return sorted(t.entity_id for t in u.projections.list("task")
                          if t.state == "FAILED_RETRYABLE" and t.data.get("project_id") == self.project_id
                          and isinstance((t.data.get("retry_backoff") or {}).get("not_before"), (int, float))
                          and now < float(t.data["retry_backoff"]["not_before"]))

    def _since_round_began(self) -> float:
        """The plane's time at which the last round began (now, before any round): what was still to come then, no actor of
        that round can have dealt with."""
        return self.clock().timestamp() if self._round_plane_time is None else self._round_plane_time

    def pending_effects(self) -> list[str]:
        """Outbox effects of the project that failed and are tried again after a pause (C02.8): the dispatcher performs them
        once it is over, at most `max_outbox_attempts` times (then the owner is asked), so nothing has stalled. The dispatcher's
        turn says only what it completed: one failed enqueue of a verification ended the trial STALLED."""
        dispatcher = getattr(self.cp, "dispatcher", None)
        if self.clock is None or dispatcher is None:
            return []
        now = self._since_round_began()
        with self.cp.store.read() as u:
            later = [i for i in u.outbox.items("PENDING") if i.attempts and i.next_at > now and dispatcher.owns(i)]
            return sorted(f"{i.event_id}/{i.effect}" for i in later
                          if (e := u.events.get(i.event_id)) is not None and e.envelope.get("project_id") == self.project_id)

    def pending_replays(self) -> list[float]:
        """When the wait for the replay of a research experiment whose sandbox did not start ends (phase 2, asmh.sched.experiments), judged like a
        backoff at the time the last round began. The design stage tries the replay in each round, and asks for the plan's review after the wait."""
        waits = getattr(getattr(self.cp, "phase2_research", None), "waits", None)
        if self.clock is None or not callable(waits):
            return []
        return [t.timestamp() for t in waits(self.project_id, datetime.fromtimestamp(self._since_round_began(), timezone.utc)).values()]

    def milestones(self) -> tuple:
        """What counts as progress for idle_limit_s: the project's state, its tasks' and runs' states, and how many of
        its proposals were ACCEPTED."""
        pid = self.project_id
        with self.cp.store.read() as u:
            p = u.projections.get("project", pid)
            tasks = tuple(sorted((t.entity_id, t.state) for t in u.projections.list("task")
                                 if t.data.get("project_id") == pid))
            runs = tuple(sorted((r.entity_id, r.state) for r in u.projections.list("execution_run")
                                if r.data.get("project_id") == pid))
            acks = sum(1 for a in u.projections.list("record:proposal_ack")
                       if a.data.get("project_id") in (None, pid) and a.data.get("status") == "ACCEPTED")
        return (None if p is None else p.state, tasks, runs, acks)

    def live_runs(self) -> list[str]:
        with self.cp.store.read() as u:
            return sorted(r.entity_id for r in u.projections.list("execution_run")
                          if r.state in LIVE_RUN_STATES and r.data.get("project_id") == self.project_id)

    # ------------------------------------------------------------------ leases (CP25-05)
    def _decision_lock(self):
        """The plane's mutation lock (the run channels' requests take it for every state change), or nothing."""
        lock = getattr(self.cp, "mutations", None)
        return lock if lock is not None else nullcontext()

    def _lease_now(self) -> float | None:
        now = getattr(getattr(self.cp, "leases", None), "now", None)
        return float(now()) if callable(now) else None

    def _committed_after(self, seq: int | None) -> list[str]:
        """Subject types of the project's events committed after `seq` (the state the last round measured its progress
        on), other than the conductor's own trial-limit bookkeeping. Unknown seq (no round measured yet): none."""
        if seq is None:
            return []
        with self.cp.store.read() as u:
            types = [str((e.envelope.get("subject") or {}).get("type", ""))
                     for e in u.events.since(int(seq), project_id=self.project_id)]
        return [t for t in types if not t.endswith(LIMITS_RECORD)]

    def _leased(self) -> list[tuple[Any, Any]]:
        """(task, current run) of the project's LEASED and RUNNING tasks that hold a recorded lease."""
        with self.cp.store.read() as u:
            tasks = [t for t in u.projections.list("task") if t.state in ("LEASED", "RUNNING")
                     and t.data.get("project_id") == self.project_id and t.data.get("lease_id") is not None
                     and isinstance(t.data.get("lease_expires"), (int, float))]
            return [(t, u.projections.get("execution_run", t.data.get("current_run_id") or "")) for t in tasks]

    def pending_leases(self) -> list[str]:
        """Tasks whose run is not live (a channel that closed before the handoff leaves it NEGOTIATING) while their
        lease still holds: when it runs out the reaper (the project's lease_reap job, or startup recovery) ends the
        run (R14 + T05/T08/T10) and the retry policy decides, so the conductor waits, at most until that expiry (as
        seen by the next round's reaper). Without a lease clock there is nothing to wait for."""
        if self._lease_now() is None:
            return []
        start = self._round_started_at
        return sorted(t.entity_id for t, run in self._leased()
                      if (run is None or run.state not in LIVE_RUN_STATES)
                      and (start is None or float(t.data["lease_expires"]) > start))

    def _until_expiry(self, task_ids: list[str]) -> float:
        """Seconds of lease clock until the earliest lease of these tasks runs out (0 when one already has)."""
        now = self._lease_now()
        ends = [float(t.data["lease_expires"]) for t, _ in self._leased() if t.entity_id in set(task_ids)]
        return max(0.0, min(ends) - now) if ends and now is not None else 0.0

    def lost_runs(self) -> list[dict]:
        """Runs of the project whose lease ran out before the last round began and that are still held after it (the
        round's reaper did not reclaim them: none composed, or its expiry was refused): the runtime is lost and nothing
        will end it. A run being cancelled is the cancellation path's (cancel timeout) and a REQUESTED run the launcher's
        (K2 has no expiry before R01; recovery hands it to the launcher): neither is lost here."""
        start = self._round_started_at
        if start is None:
            return []
        out = []
        for t, run in self._leased():
            if float(t.data["lease_expires"]) > start or (run is not None and run.state in ("CANCELLING", "REQUESTED")):
                continue
            out.append({"lost_run": run.entity_id if run is not None else t.data.get("current_run_id"),
                        "task": t.entity_id, "run_state": run.state if run is not None else None,
                        "lease_expires": float(t.data["lease_expires"]),
                        "lease_expiries": int(t.data.get("lease_expiries", 0) or 0),
                        "reason": "the run's lease ran out and no reaper reclaimed it (R14): its runtime is lost"})
        return out

    def _live_runs_to_wait_for(self) -> list[str]:
        """The live runs, less the lost ones (their lease ran out a round ago and nothing reclaimed them)."""
        lost = {x["lost_run"] for x in self.lost_runs()}
        return [r for r in self.live_runs() if r not in lost]

    def _project_state(self) -> str | None:
        with self.cp.store.read() as u:
            p = u.projections.get("project", self.project_id)
        return None if p is None else p.state

    def verified_increment(self) -> bool:
        """Phase 1's end of the loop: every completion fact holds (E10)."""
        return not any(self.completion().values())

    def completion(self) -> dict[str, str]:
        """The phase 1 completion facts of this project (completion_facts), plus, with a qualification gate composed
        (CP19-05), protected_tests_qualified: every current critical protected test has a qualifying HUMAN review."""
        facts = completion_facts(self.cp, self.project_id)
        if self.qualification is not None:
            facts["protected_tests_qualified"] = "; ".join(self.qualification(self.project_id) or ())[:2000]
        return facts

    def blockers(self) -> list[dict]:
        """Why the project does not move: the failed guards of each condition transition from its current state
        (engine dry run, nothing written), plus the open approvals and the tasks that are not done."""
        with self.cp.store.read() as u:
            p = u.projections.get("project", self.project_id)
            tasks = [t for t in u.projections.list("task") if t.data.get("project_id") == self.project_id]
        if p is None:
            return [{"transition": None, "failed": ["no such project"]}]
        out = []
        for tid in STALL_PROBES.get(p.state, ()):
            cmd = Command("project", self.project_id, tid, p.version, CONDUCTOR, f"probe:{tid}:{p.version}",
                          self.project_id)
            waits = [f"{t.data.get('kind')} task {t.entity_id} is {t.state} and could not run after it"
                     for t in left_behind(self.cp.engine.k2, tasks, self.project_id, p.state, tid)]
            out.append({"transition": tid, "failed": [str(f) for f in (self.cp.engine.check(cmd) or [])] + waits})
        for a in self.open_approvals():
            out.append({"approval": a["id"], "kind": a.get("kind"), "required_role": a.get("required_role"),
                        "subject": thaw(a.get("subject"))})
        for t in tasks:
            if t.state in TASK_ENDED:
                continue
            b = {"task": t.entity_id, "kind": t.data.get("kind"), "state": t.state}
            if t.state in ("PENDING", "BLOCKED"):        # why the scheduler does not make it READY (T01 dry run)
                cmd = Command("task", t.entity_id, "T01", t.version, CONDUCTOR, f"probe:T01:{t.version}", self.project_id)
                b["failed"] = [str(f) for f in (self.cp.engine.check(cmd) or [])]
            elif t.state == "SUSPENDED":                  # what suspended it and what it ran out of (run 15)
                d = thaw(t.data)
                b.update(reason=d.get("suspension_reason"), need=d.get("suspension_need"), budget=d.get("budget"))
                run_id = d.get("current_run_id")
                with self.cp.store.read() as u:
                    acc = budget_account(ReadView(u), "run", run_id) if isinstance(run_id, str) else None
                if acc is not None:
                    b["run_account"] = {k: acc.get(k) for k in ("limits", "spent", "reserved")}
            elif t.state == "READY":                      # why the scheduler does not lease it (T03 dry run, run 14)
                cmd = Command("task", t.entity_id, "T03", t.version, CONDUCTOR, f"probe:T03:{t.version}", self.project_id)
                b["failed"] = [str(f) for f in (self.cp.engine.check(cmd) or [])]
            out.append(b)
        return out


def _still_defective(ticket: Mapping[str, Any], base: Mapping[str, Any] | None, sessions: list[Mapping[str, Any]]) -> bool:
    """CORE2-11 (LLD C13.23, FR-VR-38 "a fixed build is a new subject"): whether an OPEN ticket is about the current
    product. Its subject is the merge tree the session saw, so a ticket of a rejected merge candidate stays OPEN for
    good (it closes only on the same subject, by a person). It no longer speaks of the product exactly when the verified
    baseline's own tree PASSED the same whole-product session (which replays every earlier defect it can, and is not a
    PASS when one was not replayed) and the defect was not found in that tree. Anything else counts: no baseline, no PASS
    session of its tree, another stage, a ticket without its subject."""
    rec = ticket.get("record") or {}
    affected, tree = rec.get("affected") or ([rec["subject"]] if rec.get("subject") else []), (base or {}).get("tree")
    if not affected or not tree or tree in affected or rec.get("stage") != "MERGE_CANDIDATE":
        return True
    own = [s for s in sessions if s.get("stage") == "MERGE_CANDIDATE" and (s.get("binding") or {}).get("artifact") == tree]
    return not own or own[-1].get("verdict") != "PASS"


def completion_facts(cp: Any, project_id: str) -> dict[str, str]:
    """The phase 1 completion facts, each read from committed state: fact -> problem ("" = holds).

    * project_in_verification: the project is in VERIFICATION (P10 fired: the increment's tasks succeeded, the
      capability register is verified and the trace report is complete);
    * p12_guards_pass: an engine dry run of P12 (nothing written) fails on no guard (system_evidence_current,
      runtime_manifest_current and the rest); only the phase-enablement refusal of the release is allowed;
    * verified_baseline: a verified baseline of sequence >= 1 whose merge request is MERGED and reconciled (MATCH);
    * system_verification_of_baseline: the latest system verification PASSED on exactly that baseline's commit,
      with no gaps and no criterion without evidence;
    * no_open_mandatory_defects: no OPEN mandatory defect ticket of the product the verified baseline holds
      (`_still_defective`; a ticket of an earlier merge candidate that a later build replaced is history);
    * all_tasks_done: every task SUCCEEDED (or CANCELLED/INVALIDATED), at least one IMPLEMENTATION SUCCEEDED;
    * no_live_runs; no_open_approvals (V-RD-03: a question about the plane's own maintenance jobs is none of the
      product's)."""
    pid = project_id
    with cp.store.read() as u:
        p = u.projections.get("project", pid)
        mine = lambda t: [x for x in u.projections.list(t) if x.data.get("project_id") == pid]  # noqa: E731
        tasks, runs, approvals = mine("task"), mine("execution_run"), mine("approval")
        baselines = [thaw(x.data) for x in mine("record:verified_baseline")]
        mrs = {x.entity_id: thaw(x.data) for x in mine("record:merge_request")}
        systems = sorted((thaw(x.data) for x in mine("record:system_verification")),
                         key=lambda d: str(d.get("verified_at")))
        tickets = [thaw(x.data) for x in mine("record:defect_ticket")]
        upkeep = maintenance_questions(ReadView(u), pid) | needless(cp, pid)
        sessions = [d.get("record") or {} for d in sorted(
            (thaw(x.data) for x in mine("record:product_validation_session")), key=lambda d: d.get("order") or 0)]
    out = dict.fromkeys(COMPLETION_FACTS, "")
    if p is None:
        return {k: "no such project" for k in COMPLETION_FACTS}
    if p.state != "VERIFICATION":
        out["project_in_verification"] = f"project is {p.state}"
    cmd = Command("project", pid, "P12", p.version, CONDUCTOR, f"probe:P12:{p.version}", pid)
    failed = [str(f) for f in (cp.engine.check(cmd) or [])]
    bad = [f for f in failed if PHASE_REFUSAL not in f]
    if p.state == "VERIFICATION" and bad:
        out["p12_guards_pass"] = "; ".join(bad)
    elif p.state != "VERIFICATION":
        out["p12_guards_pass"] = "P12 is not reachable from " + str(p.state)
    base = max(baselines, key=lambda d: d.get("sequence", -1), default=None)
    mr = None if base is None else mrs.get(base.get("merge_request"))
    if base is None or int(base.get("sequence") or 0) < 1:
        out["verified_baseline"] = "no verified baseline of an increment (sequence >= 1)"
    elif mr is None or mr.get("status") != "MERGED" or (mr.get("reconciliation") or {}).get("status") != "MATCH":
        out["verified_baseline"] = f"baseline {base.get('sequence')} is not a MERGED, reconciled merge request"
    sv = systems[-1] if systems else None
    if sv is None:
        out["system_verification_of_baseline"] = "no system verification"
    elif sv.get("outcome") != "PASS" or sv.get("gaps") or sv.get("criteria_without_evidence"):
        out["system_verification_of_baseline"] = f"latest system verification is {sv.get('outcome')} " \
                                                 f"(gaps {sv.get('gaps')}, without evidence {sv.get('criteria_without_evidence')})"
    elif base is None or sv.get("candidate") != base.get("commit"):
        out["system_verification_of_baseline"] = "the system verification is not of the verified baseline commit"
    open_defects = [t.get("ticket_id") for t in tickets if t.get("status") == "OPEN"
                    and (t.get("record") or {}).get("mandatory", True) and _still_defective(t, base, sessions)]
    if open_defects:
        out["no_open_mandatory_defects"] = f"OPEN mandatory defects {sorted(open_defects)}"
    not_done = sorted(f"{t.data.get('kind')}:{t.state}" for t in tasks if t.state not in TASK_DONE)
    if not_done:
        out["all_tasks_done"] = f"tasks not done {not_done}"
    elif not any(t.data.get("kind") == "IMPLEMENTATION" and t.state == "SUCCEEDED" for t in tasks):
        out["all_tasks_done"] = "no IMPLEMENTATION task SUCCEEDED"
    live = sorted(r.entity_id for r in runs if r.state in LIVE_RUN_STATES)
    if live:
        out["no_live_runs"] = f"live runs {live}"
    waiting = sorted(a.entity_id for a in approvals if a.state == "REQUESTED" and a.entity_id not in upkeep)
    if waiting:
        out["no_open_approvals"] = f"open approvals {waiting}"
    return out


TASK_ENDED = frozenset({"SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL"})


def _dispatched(n: Any) -> list[str]:
    n = int(n or 0)
    return [f"outbox items handled {n}"] if n else []


__all__ = ["COMPLETION_FACTS", "CONDUCTOR", "Conductor", "completion_facts", "HumanDecision", "HumanPort", "TrialRecord"]
