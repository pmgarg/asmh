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
port (wall clock on the runner, a fake in tests) instead of stopping. It stops when the project reaches a terminal
or exit state, when nothing moved and no run is live (STALLED: the report names the project's state and the failed
guards of each transition the router could take from it), or when the round or wall budget is spent.

The report is a fact sheet for the trial record (which actor did what, in which round), not a verdict: trial outcomes
are graded only on admitted hidden tests by the trial runner (runner.py) and exit verdicts come from signed
evidence (exit_report.py)."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import AsmhError, Command, thaw

CONDUCTOR = {"id": "asmh-trial-conductor", "kind": "service"}
LIVE_RUN_STATES = frozenset({"REQUESTED", "STARTING", "RUNNING", "RESUMING", "CANCELLING"})
# Router candidates from each project state (asmh/sched/triggers.py PROJECT), used only to explain a stall.
STALL_PROBES = {"DISCOVERY": ("P02",), "REQUIREMENTS": ("P03", "P04"), "RESEARCH": ("P05",), "DESIGN": ("P07",),
                "IMPLEMENTATION": ("P10",)}


@dataclass(frozen=True)
class HumanDecision:
    """What a human answers to one open approval. `grant` False = deny. `principal` is the K4 principal that acts
    (its role must satisfy the approval's required_role; B refuses otherwise). `acknowledged_assumptions` are the
    UNVALIDATED assumptions the grant acknowledges (B refuses a grant that misses one)."""
    grant: bool
    principal: Mapping[str, str]
    acknowledged_assumptions: tuple[str, ...] = ()
    reason: str = ""


class HumanPort(Protocol):
    def decide(self, approval: Mapping[str, Any]) -> HumanDecision | None:
        """Answer one open approval (B's approval record, including binds and required_role) or None to leave it
        open (it then expires by the maintenance job: expiry counts as deny)."""
        ...


@dataclass
class TrialRecord:
    project_id: str
    outcome: str = "RUNNING"            # DONE | EXIT_STATE | STALLED | ROUND_LIMIT | WALL_LIMIT | ERROR
    final_state: str | None = None
    rounds: int = 0
    actions: list[dict] = field(default_factory=list)       # {"round", "actor", "action"}
    blockers: list[dict] = field(default_factory=list)      # at a stall: {"transition", "failed"}
    errors: list[dict] = field(default_factory=list)        # {"round", "actor", "error"} (an actor raised)

    def as_dict(self) -> dict:
        return {"project_id": self.project_id, "outcome": self.outcome, "final_state": self.final_state,
                "rounds": self.rounds, "actions": list(self.actions), "blockers": list(self.blockers),
                "errors": list(self.errors)}


class Conductor:
    """Drive one project on a composed control plane `cp` (asmh.sched.composition.ControlPlane).

    `launcher`: C's RunLauncher over cp.engine (None = no agent runs: the trial can only advance as far as the
    humans and controllers take it). `human`: the HumanPort answering approvals. `jobs`: cp.maintenance(project_id)
    or None. `stop_states`: project states that end the trial without a verified increment (the terminal states).
    The trial is DONE when the increment is verified: the project is in VERIFICATION and P12's
    ``system_evidence_current`` holds (CURRENT system-level evidence, all PASS). P12 itself (RELEASE) stays disabled
    until phase 4, so phase 1 ends there. `wait(seconds)` sleeps while runs are live."""

    def __init__(self, cp: Any, project_id: str, *, human: HumanPort, launcher: Any = None, jobs: Any = None,
                 stop_states: frozenset[str] = frozenset({"RETIRED", "CANCELLED"}),
                 max_rounds: int = 500, wall_limit_s: float = 4 * 3600.0, poll_s: float = 5.0,
                 wait: Callable[[float], None] = time.sleep, monotonic: Callable[[], float] = time.monotonic,
                 workers: Mapping[str, Callable[[str], list[str]]] | None = None):
        self.cp, self.project_id, self.human, self.launcher, self.jobs = cp, project_id, human, launcher, jobs
        self.workers = dict(workers or {})      # other composed actors with a turn per round (e.g. the verification
        #                                         worker): name -> fn(project_id) -> actions taken
        self.stop_states, self.max_rounds, self.wall_limit_s, self.poll_s = stop_states, max_rounds, wall_limit_s, poll_s
        self.wait, self.monotonic = wait, monotonic
        self._answered: set[str] = set()

    # ------------------------------------------------------------------------------------------------ the loop
    def run(self) -> TrialRecord:
        rec = TrialRecord(self.project_id)
        started = self.monotonic()
        while True:
            state = self._project_state()
            rec.final_state = state
            if state in self.stop_states:
                rec.outcome = "EXIT_STATE"
                return rec
            if self.verified_increment():
                rec.outcome = "DONE"
                return rec
            if rec.rounds >= self.max_rounds:
                rec.outcome = "ROUND_LIMIT"
                return rec
            if self.monotonic() - started > self.wall_limit_s:
                rec.outcome = "WALL_LIMIT"
                return rec
            rec.rounds += 1
            moved = self.round(rec)
            if moved:
                continue
            if self.live_runs():
                self.wait(self.poll_s)
                continue
            rec.final_state = self._project_state()
            rec.outcome = "STALLED"
            rec.blockers = self.blockers() + [{"worker": a["actor"], "report": a["action"]} for a in rec.actions
                                              if a["round"] == rec.rounds and a["actor"] in self.workers]
            return rec

    def _seq(self) -> int:
        with self.cp.store.read() as u:
            return u.events.last_seq()

    def round(self, rec: TrialRecord) -> int:
        """One turn for every actor, in the fixed order. Returns the progress made: committed events plus effects
        dispatched, runs launched and approvals answered. A worker that only reports the same wait again (a refused
        T12, a request it cannot serve yet) is not progress, so a stuck trial STALLS with its blockers instead of
        running into the round limit."""
        n0, seq0 = len(rec.actions), self._seq()
        pid = self.project_id
        self._turn(rec, "dispatcher", lambda: _dispatched(self.cp.dispatcher.drain()))
        self._turn(rec, "triggers", lambda: [f"{m} {e} {t}" for m, e, t in self.cp.triggers.advance(pid)])
        self._turn(rec, "design_stage", lambda: self.cp.design_stage.step(pid))
        self._turn(rec, "scheduler", lambda: [f"{t} {tid}" for t, ids in self.cp.scheduler(pid).tick().items()
                                              for tid in ids])
        if self.launcher is not None:
            self._turn(rec, "launcher", lambda: [f"R01 {r}" for r in self.launcher.launch_all(pid)])
        for name, fn in self.workers.items():
            self._turn(rec, name, lambda fn=fn: fn(pid))
        self._turn(rec, "human", self._answer_approvals)
        if self.jobs is not None:
            self._turn(rec, "jobs", lambda: [f"{k} {v}" for k, v in (self.jobs.run_due() or {}).items()
                                            if v not in ("not_due", "NOT_DUE")])
        moved = self._seq() - seq0
        now = rec.actions[n0:]
        # a worker's report that differs from its report of the previous round is progress too: an owner's store
        # outside the event log (D's protected test store binding a review) changed, so the guards may now pass
        before = {(a["actor"], a["action"]) for a in rec.actions if a["round"] == rec.rounds - 1}
        fresh = sum(1 for a in now if a["actor"] in self.workers and (a["actor"], a["action"]) not in before)
        return moved + fresh + sum(1 for a in now if a["actor"] in ("dispatcher", "launcher", "human"))

    def _turn(self, rec: TrialRecord, actor: str, fn: Callable[[], list[str]]) -> None:
        try:
            done = fn() or []
        except AsmhError as exc:         # an actor refused: recorded, the loop goes on (the guard said no)
            failed = thaw((getattr(exc, "extensions", None) or {}).get("failed"))
            rec.errors.append({"round": rec.rounds, "actor": actor, "error": f"{type(exc).__name__}: {exc}",
                               **({"failed": failed} if failed else {})})
            return
        rec.actions.extend({"round": rec.rounds, "actor": actor, "action": a} for a in done)

    # ------------------------------------------------------------------------------------------------ humans
    def open_approvals(self) -> list[dict]:
        with self.cp.store.read() as u:
            return [{**thaw(a.data), "id": a.entity_id, "state": a.state} for a in u.projections.list("approval")
                    if a.state == "REQUESTED" and a.data.get("project_id") == self.project_id]

    def _answer_approvals(self) -> list[str]:
        out = []
        for a in self.open_approvals():
            key = f"{a['id']}:{a['binds_digest']}"
            if key in self._answered:
                continue                 # asked once per (approval, binds): no re-asking the human every round
            self._answered.add(key)
            d = self.human.decide(a)
            if d is None:
                out.append(f"left open {a['id']}")
                continue
            if d.grant:
                self.cp.approvals.grant(a["id"], dict(d.principal), a["binds_digest"],
                                        acknowledged_assumptions=d.acknowledged_assumptions)
                out.append(f"granted {a['id']} by {d.principal.get('id')}")
            else:
                self.cp.approvals.deny(a["id"], dict(d.principal))
                out.append(f"denied {a['id']} by {d.principal.get('id')}")
        return out

    # ------------------------------------------------------------------------------------------------ state
    def live_runs(self) -> list[str]:
        with self.cp.store.read() as u:
            return sorted(r.entity_id for r in u.projections.list("execution_run")
                          if r.state in LIVE_RUN_STATES and r.data.get("project_id") == self.project_id)

    def _project_state(self) -> str | None:
        with self.cp.store.read() as u:
            p = u.projections.get("project", self.project_id)
        return None if p is None else p.state

    def verified_increment(self) -> bool:
        """Phase 1's end of the loop: VERIFICATION with CURRENT, all-PASS system-level evidence (P12 dry run: no
        ``system_evidence_current`` failure). The dry run writes nothing."""
        with self.cp.store.read() as u:
            p = u.projections.get("project", self.project_id)
        if p is None or p.state != "VERIFICATION":
            return False
        cmd = Command("project", self.project_id, "P12", p.version, CONDUCTOR, f"probe:P12:{p.version}", self.project_id)
        failed = [str(f) for f in (self.cp.engine.check(cmd) or [])]
        return not any(f.startswith("system_evidence_current") for f in failed) and not any(
            f.startswith(("no project", "P12 is not enabled")) for f in failed)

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
            out.append({"transition": tid, "failed": [str(f) for f in (self.cp.engine.check(cmd) or [])]})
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
            out.append(b)
        return out


TASK_ENDED = frozenset({"SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL"})


def _dispatched(n: Any) -> list[str]:
    n = int(n or 0)
    return [f"outbox items handled {n}"] if n else []


__all__ = ["CONDUCTOR", "Conductor", "HumanDecision", "HumanPort", "TrialRecord"]
