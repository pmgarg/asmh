"""Runtime half of the build loop on the composed control plane (S1.6.1 integration; LLD C11.1, C02.9; K1 s3-s9;
K2 T03, T06, R01-R04, R12, R13).

What workstream C owns here, and how it composes with A's TransitionEngine / ControlPlane:

* `RuntimeCatalogue` - the registered adapters (by adapter digest) and the conformance probe ledger. `select(task)`
  is the K1 s3 LOCAL negotiation of the T03 lease guard: the first registered runtime (by name), not already in the
  task's `rejected_runtimes`, whose PROBE-FILTERED capabilities cover the task's `required_policies`, which serves the
  task's model profile when it names one, and whose middleware manifest (when the task names one) passes SR-22.
  It is a pure function of committed state and the ledger, so the guard and whoever writes `run.runtime` in the same
  transaction agree.
* `RuntimeGuards.guards()` - the three K2 predicates C owns:
    runtime_negotiable (T03)       `select(task)` finds a runtime;
    run_result_valid  (R12, T06)   the run result in the command's guard inputs is schema-valid (K5
                                   runtime/run-result), COMPLETED, for this run and task, and carries the task's
                                   CURRENT lease token, which the command also carries;
    proposals_settled (T06)        every proposal id the result names has a settled acknowledgement on record for
                                   this run (`record:proposal_ack`, ACCEPTED / REJECTED / DUPLICATE).
* `RunLauncher` - fires R01 for REQUESTED runs (K2 trigger outbox.runtime.negotiate; R01's own effect is the outbox
  runtime.negotiate handled by the adapter manager, then R03 -> runtime.start -> R04 + T04). If the run does not yet
  carry `runtime`, the launcher records the catalogue's selection first (fails closed when there is none).
* `EngineRunDirectory` / `EngineRunSink` - the B2 run endpoints on committed state. A run result is applied as
  R12 (COMPLETED; couples T06) or R13 (FAILED, with the reported failure class as guard input) through the
  transition engine, with the endpoint's idempotency key as the command key, so a retried result applies once.
  Proposals pass a `ProposalPipeline` (C02.9); with none composed every proposal is REJECTED (fail closed). Each
  acknowledgement is recorded with put_record before it is returned.
* `RequestBuilder` - K1 negotiate / start / resume / cancel requests from committed run and task state; the
  context bundle, credentials handle, policy bundle and model route come from ports.

Nothing here calls an adapter directly: only the adapter manager does, from the outbox (INV-10).
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping, Protocol

from asmh.core.api import (AsmhError, Command, Conflict, EventDraft, NotFound, PreconditionFailed, ReadView, StateStore,
                           TransitionEngine, Unavailable, thaw)
from asmh.core.interfaces import PolicyDenied, ValidationError, new_id
from asmh.adapters.conformance import ProbeLedger, effective_capabilities, subagents_off_problem
from asmh.adapters.endpoints import RunView
from asmh.adapters.middleware import sr22_problems
from asmh.adapters.sdk import AdapterBase, message_issues, rfc3339, same_token

ACTOR = {"id": "asmh-adapter-manager", "kind": "service"}
SINK_ACTOR = {"id": "asmh-run-endpoints", "kind": "service"}
SETTLED = ("ACCEPTED", "REJECTED", "DUPLICATE")
# mw.completion_gate (middleware-baseline.yaml, BLOCKING at before_completion, control plane; CP17-01, CR-0016
# revision 2): the stage-obligation table (asmh.adapters.stages) decides, for EVERY agent task kind, what completes a
# run; a kind with no row is refused. R12/T06 (run_result_valid) refuse a COMPLETED result otherwise, naming what is
# missing. Submission checks from the same table run in EngineRunSink._proposal before the pipeline.
from asmh.adapters.stages import COMPLETION_GATE, STAGE_OBLIGATIONS, completion_problem, submission_findings  # noqa: E402

COMPLETION_DELIVERABLES: dict[str, tuple[str, ...]] = {k: o.deliverables for k, o in STAGE_OBLIGATIONS.items()}


def completion_gate_problem(view: Any, task: Any, run_id: str) -> str | None:
    """Why the run may not complete yet (None: it may). Reads committed proposal acks and state only."""
    return completion_problem(view, task, run_id)


ACK_RECORD = "proposal_ack"
DATA_ADMISSION_REFUSED = "DATA_ADMISSION_REFUSED"   # request.rejected reason: the run's current data admission
RESULT_RECORD = "run_result"              # the K1 run result as received, one record per run (record id = run id)
MODEL_RECORD = "run_model"                 # C6: what answered the run's model calls (record id = run id)
CONTEXT_RECORD = "run_context"             # batch 22: the context bundle a run was started on (record id = run id)
CONTEXT_ACTOR = {"id": "asmh-request-builder", "kind": "service"}
ADAPTER_ACTOR = {"id": "asmh-runtime-adapter", "kind": "service"}


def record_model_provenance(engine: Any, run_id: str, provenance: Mapping[str, Any]) -> None:
    """`record:run_model` <run id>: the runtime adapter's reading of the run's composed model gateway at start
    (asmh.adapters.pi.adapter.model_provenance: PROVIDER or TEST_DOUBLE). Written once, before the run's first model
    call; the run result record, trial reports and evidence carry it, so scripted-model integration evidence is never
    read as real-model engineering evidence."""
    with engine.store.read() as u:
        run = u.projections.get("execution_run", run_id)
        prior = u.projections.get(f"record:{MODEL_RECORD}", run_id)
    if run is None:
        raise NotFound(f"run {run_id}: no committed run to record the model provenance of")
    if prior is not None:
        if thaw(prior.data).get("provenance") != thaw(provenance):
            raise Conflict(f"run {run_id}: model provenance already recorded differently")
        return
    pid = run.data.get("project_id")
    engine.put_record(MODEL_RECORD, run_id, {"run_id": run_id, "task_id": run.data.get("task_id"),
                                             "project_id": pid, "provenance": thaw(provenance)},
                      project_id=pid, actor=ADAPTER_ACTOR, idempotency_key=f"run-model:{run_id}")


STRATEGY_RECORD = "run_context_strategy"     # S1.8.2: the context strategy a run was started with (id = run id)


def record_context_strategy(engine: Any, run_id: str, strategy: Mapping[str, Any]) -> None:
    """`record:run_context_strategy` <run id> (S1.8.2, FR-CX-02, AT-FR-CX-02): the context strategy the runtime adapter
    selected from configuration and applied to the run (asmh.context.api.select_strategy plus the runtime's mechanism).
    Written once, before the run starts; a different strategy for the same run is a conflict."""
    with engine.store.read() as u:
        run = u.projections.get("execution_run", run_id)
        prior = u.projections.get(f"record:{STRATEGY_RECORD}", run_id)
    if run is None:
        raise NotFound(f"run {run_id}: no committed run to record the context strategy of")
    if prior is not None:
        if thaw(prior.data).get("strategy") != thaw(strategy):
            raise Conflict(f"run {run_id}: context strategy already recorded differently")
        return
    pid = run.data.get("project_id")
    engine.put_record(STRATEGY_RECORD, run_id, {"run_id": run_id, "task_id": run.data.get("task_id"),
                                                "project_id": pid, "strategy": thaw(strategy)},
                      project_id=pid, actor=ADAPTER_ACTOR, idempotency_key=f"run-context-strategy:{run_id}")


def context_strategy_of(view: Any, run_id: str) -> dict[str, Any] | None:
    """The context strategy recorded for the run (record_context_strategy), or None."""
    rec = view.projection(f"record:{STRATEGY_RECORD}", run_id)
    return dict(thaw(rec.data)["strategy"]) if rec is not None else None


def model_provenance_of(view: Any, run_id: str) -> dict[str, Any]:
    """The run's recorded model provenance, or {"model_source": "UNRECORDED"} (never assumed to be a real model)."""
    rec = view.projection(f"record:{MODEL_RECORD}", run_id)
    return dict(thaw(rec.data)["provenance"]) if rec is not None else {"model_source": "UNRECORDED"}
RESULT_FROM = {"R12": ("RUNNING",), "R13": ("STARTING", "RUNNING", "RESUMING")}
RESULT_STATE = {"COMPLETED": "COMPLETED", "FAILED": "FAILED"}   # K1 result status -> the run state that accepts it


def _task_of(view, machine: str, entity):
    if machine == "task":
        return entity
    tid = entity.data.get("task_id")
    return view.projection("task", tid) if isinstance(tid, str) else None


def _run_of(view, machine: str, entity):
    if machine == "execution_run":
        return entity
    rid = entity.data.get("current_run_id")
    return view.projection("execution_run", rid) if isinstance(rid, str) else None


# ----------------------------------------------------------------------------------------------- catalogue
@dataclass(frozen=True)
class Selection:
    runtime: Mapping[str, str] | None        # execution-run.runtime {name, version, adapter_digest}
    reason: str


class RuntimeCatalogue:
    def __init__(self, adapters: Iterable[AdapterBase], probes: ProbeLedger, *,
                 clock: Callable[[], datetime] | None = None,
                 qualification_of: Callable[[Mapping[str, Any]], str | None] | None = None):
        """`qualification_of(declaration)` -> why the runtime is not currently qualified in this composition, or None
        (checkpoint 15 C1). When given, `select` never offers a runtime with a problem, so T03 (runtime_negotiable)
        and R01 (RunLauncher) refuse it at the plane's own execution boundary, whoever drives the run."""
        self.qualification_of = qualification_of
        self._decl: dict[str, Mapping[str, Any]] = {}
        self.adapters: dict[str, AdapterBase] = {}
        for a in adapters:
            d = a.declare()
            self._decl[d["adapter"]["digest"]] = d
            self.adapters[d["adapter"]["digest"]] = a
        self.probes = probes
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    @staticmethod
    def runtime_ref(decl: Mapping[str, Any]) -> dict[str, str]:
        return {"name": decl["runtime"]["name"], "version": decl["runtime"]["version"],
                "adapter_digest": decl["adapter"]["digest"]}

    def declaration(self, adapter_digest: str) -> Mapping[str, Any] | None:
        return self._decl.get(adapter_digest)

    def qualification_problem(self, decl: Mapping[str, Any] | None) -> str | None:
        if decl is None:
            return "runtime not registered in this catalogue"
        off = subagents_off_problem(decl)            # owner decision 3: no runtime that can start a subagent
        if off:
            return off
        return self.qualification_of(decl) if self.qualification_of is not None else None

    def served_policies(self) -> dict[str, list[str]]:
        """Runtime name -> the PROBE-FILTERED capabilities it serves now, for qualified runtimes only: exactly what
        `select` would match a task's `required_policies` against (real-model run 14: a planner offered a static policy
        list asked for one no composed runtime serves, so its task was never leased)."""
        now, out = self._clock(), {}
        for decl in sorted(self._decl.values(), key=lambda x: (x["runtime"]["name"], x["adapter"]["digest"])):
            if self.qualification_problem(decl):
                continue
            eff, _, _ = effective_capabilities(decl, self.probes, now)
            name = decl["runtime"]["name"]
            out[name] = sorted(set(out.get(name, ())) | eff)
        return out

    def select(self, task_data: Mapping[str, Any]) -> Selection:
        d = thaw(task_data)
        rejected = set(d.get("rejected_runtimes") or ())
        need = set(d.get("required_policies") or ())
        profile = d.get("model_profile")
        manifest = d.get("middleware_manifest")
        if isinstance(manifest, Mapping):
            problems = sr22_problems(manifest)
            if problems:
                return Selection(None, "SR-22: " + "; ".join(problems))
        now = self._clock()
        reasons = []
        for decl in sorted(self._decl.values(), key=lambda x: (x["runtime"]["name"], x["adapter"]["digest"])):
            name = decl["runtime"]["name"]
            why = self.qualification_problem(decl)
            if why:
                reasons.append(f"{name}: not qualified ({why})")
                continue
            if name in rejected:
                reasons.append(f"{name}: rejected for this task")
                continue
            eff, _, dropped = effective_capabilities(decl, self.probes, now)
            missing = sorted(need - eff)
            if missing:
                reasons.append(f"{name}: missing {missing} ({', '.join(dropped.get(m, 'NOT_DECLARED') for m in missing)})")
                continue
            if isinstance(profile, str) and profile not in (decl.get("model_profiles") or ()):
                reasons.append(f"{name}: does not serve model profile {profile}")
                continue
            return Selection(self.runtime_ref(decl), "ok")
        return Selection(None, "no runtime passes local negotiation: " + ("; ".join(reasons) or "none registered"))


# ----------------------------------------------------------------------------------------------- guards
class RuntimeGuards:
    def __init__(self, catalogue: RuntimeCatalogue):
        self.catalogue = catalogue

    def guards(self) -> dict[str, Callable]:
        return {"runtime_negotiable": self.runtime_negotiable, "run_result_valid": self.run_result_valid,
                "proposals_settled": self.proposals_settled, "all_runtimes_rejected": self.all_runtimes_rejected}

    def all_runtimes_rejected(self, ctx):
        """T21 (READY -> FAILED_TERMINAL): every runtime registered in the catalogue is in the task's
        `rejected_runtimes` (recorded by A's negotiation-failure effect, NO_COMPLIANT_RUNTIME). An empty catalogue
        proves nothing about this task: false (fail closed)."""
        if ctx.machine != "task":
            return False, f"all_runtimes_rejected applies to a task, not a {ctx.machine}"
        names = {d["runtime"]["name"] for d in self.catalogue._decl.values()}
        if not names:
            return False, "a runtime remains: no runtime is registered, so none was rejected (fail closed)"
        rejected = thaw(ctx.entity.data).get("rejected_runtimes") or ()
        if not isinstance(rejected, (list, tuple)) or not all(isinstance(r, str) for r in rejected):
            return False, "a runtime remains: rejected_runtimes is not a list of runtime names"
        left = sorted(names - set(rejected))
        return (not left), ("every registered runtime was rejected" if not left else f"a runtime remains: {left}")

    def runtime_negotiable(self, ctx):
        if ctx.machine != "task":
            return False, f"runtime_negotiable applies to a task, not a {ctx.machine}"
        sel = self.catalogue.select(ctx.entity.data)
        return sel.runtime is not None, sel.reason

    @staticmethod
    def _result(ctx):
        r = (ctx.command.guard_inputs or {}).get("result")
        return thaw(r) if isinstance(r, Mapping) else None

    def run_result_valid(self, ctx):
        task, run = _task_of(ctx.view, ctx.machine, ctx.entity), _run_of(ctx.view, ctx.machine, ctx.entity)
        result = self._result(ctx)
        if task is None or run is None or result is None:
            return False, "run result invalid or from a stale run: no result, run or task"
        issues = message_issues("runtime/run-result", result)
        if issues:
            return False, f"run result fails runtime/run-result: {issues[0].get('message')}"
        if result["status"] != "COMPLETED":
            return False, f"run result status {result['status']} is not COMPLETED"
        if result["run_id"] != run.entity_id or result["task_id"] != task.entity_id:
            return False, "run result is for another run or task"
        tok = task.data.get("lease_token")
        if not (same_token(result["fencing_token"], tok) and same_token(ctx.command.fencing_token, tok)):
            return False, f"run result from a stale run: token {result['fencing_token']} != current {tok}"
        gate = completion_gate_problem(ctx.view, task, run.entity_id)
        if gate is not None:
            return False, gate
        return True, "ok"

    def proposals_settled(self, ctx):
        run = _run_of(ctx.view, ctx.machine, ctx.entity)
        result = self._result(ctx)
        if run is None or result is None:
            return False, "proposals pending: no run result to settle against"
        pending = []
        for pid in result.get("proposal_ids") or ():
            ack = ctx.view.projection(f"record:{ACK_RECORD}", pid)
            if ack is None or ack.data.get("run_id") != run.entity_id or ack.data.get("status") not in SETTLED:
                pending.append(pid)
        return (not pending), f"proposals pending: {pending}"


# ----------------------------------------------------------------------------------------------- launcher
class RunLauncher:
    """R01 with local negotiation. With `routed` (asmh.router.api.RoutedModels, S1.6.5) the routed provider, model id,
    version and pinned profile {artifact_id, digest} are written on the ExecutionRun before R01 (FR-MR-01, LLD C05.1:
    "written to the ExecutionRun before start"); routing_gate then refuses a start whose route differs from them."""

    def __init__(self, engine: TransitionEngine, catalogue: RuntimeCatalogue, *, routed: Any = None):
        self.engine, self.catalogue, self.routed = engine, catalogue, routed

    def requested(self, project_id: str) -> list[str]:
        with self.engine.store.read() as u:
            return sorted(r.entity_id for r in u.projections.list("execution_run")
                          if r.state == "REQUESTED" and r.data.get("project_id") == project_id)

    def launch(self, run_id: str) -> None:
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
        if run is None or task is None:
            raise Conflict(f"no run {run_id} with a task")
        if run.state != "REQUESTED":
            return
        token = run.data.get("fencing_token")
        pid = run.data.get("project_id")
        chosen = run.data.get("runtime")
        if chosen:                    # selected before (e.g. by an earlier process): still qualified now? (C1)
            why = self.catalogue.qualification_problem(self.catalogue.declaration(chosen.get("adapter_digest", "")))
            if why:                   # nothing started on it (no R01): never used; its lease ends the run (SW3-06)
                raise PolicyDenied(f"R01 {run_id}: runtime {chosen.get('name')} not qualified: {why}")
        if not chosen:
            sel = self.catalogue.select(task.data)
            if sel.runtime is None:
                raise PreconditionFailed(f"R01: {sel.reason}")
            run = self.engine.record_data("execution_run", run_id, {"runtime": dict(sel.runtime)},
                                          expected_version=run.version, project_id=pid, actor=ACTOR,
                                          note="runtime selected by local negotiation (K1 s3)")
        if self.routed is not None and not run.data.get("model"):
            d = self.routed.decision({**thaw(task.data), "id": task.entity_id})
            run = self.engine.record_data("execution_run", run_id, {
                "model": d.model(), "model_profile": {"artifact_id": d.model_profile_ref,
                                                      "digest": d.model_profile_digest}},
                expected_version=run.version, project_id=pid, actor=ACTOR,
                note=f"model routed by table {self.routed.digest} (FR-MR-01)")
        self.engine.transition(Command("execution_run", run_id, "R01", run.version, ACTOR, f"R01:{token}", pid,
                                       fencing_token=token))

    def launch_all(self, project_id: str) -> list[str]:
        """R01 for every REQUESTED run; the ids of those launched. SW3-06: a run that cannot start (its runtime is gone, no
        route for its task type) never keeps the others from starting: it is logged and tried again next time, and its
        lease ends it (LeaseManager.reap). When nothing could start, the first refusal is raised: the caller's launcher
        turn failed. An outage of the plane itself ends the turn at once, as before."""
        out, refused = [], []
        for rid in self.requested(project_id):
            try:
                self.launch(rid)
                out.append(rid)
            except Unavailable:
                raise
            except AsmhError as e:
                logging.getLogger("asmh.runflow").warning("run %s cannot start: %s: %s", rid, type(e).__name__, e)
                refused.append(e)
        if refused and not out:
            raise refused[0]
        return out

    def relaunch_requested(self) -> list[str]:
        """Recovery port (A's RecoveryManager, S1.3.2): a REQUESTED run has no K2 expiry before R01, so after a
        restart every REQUESTED run of the store is launched again. R01 is keyed by the run's fencing token, so a
        run the previous process already launched is not launched twice; one that cannot launch (no runtime
        passes negotiation any more) is left REQUESTED and reported, not raised."""
        with self.engine.store.read() as u:
            runs = sorted(r.entity_id for r in u.projections.list("execution_run") if r.state == "REQUESTED")
        done = []
        for rid in runs:
            try:
                self.launch(rid)
                done.append(rid)
            except (PreconditionFailed, Conflict, PolicyDenied):     # e.g. an unqualified runtime (C1): left REQUESTED
                continue
        return done


# ----------------------------------------------------------------------------------------------- B2 on the engine
def run_policy_bundle(run_data: Mapping[str, Any], port: Callable[[Any], Mapping[str, str]], arg: Any) -> dict:
    """FR-POL-04: the policy bundle of a run is the one its committed execution_run record names (written by the
    control plane from the bundle in force when the run was created); the caller's `policy_bundle` port is used only
    for a run created by a plane without a policy engine, which records none."""
    b = run_data.get("policy_bundle") if isinstance(run_data, Mapping) else None
    if isinstance(b, Mapping) and b.get("version") and b.get("digest"):
        return {"version": b["version"], "digest": b["digest"]}
    return dict(port(arg))


class EngineRunDirectory:
    """RunDirectory on committed state: the lease is the task's CURRENT lease, never what the run reports."""

    def __init__(self, store: StateStore, *, authenticate: Callable[[str], str | None],
                 policy_bundle: Callable[[Any], Mapping[str, str]], clock: Callable[[], datetime]):
        self._store, self._auth, self._bundle, self._clock = store, authenticate, policy_bundle, clock

    def authenticate(self, token: str) -> str | None:
        return self._auth(token)

    def view(self, run_id: str) -> RunView | None:
        with self._store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
        if run is None or task is None:
            return None
        tok, exp = task.data.get("lease_token"), task.data.get("lease_expires")
        # COMPLETED stays live so a retried result is answered from the endpoint's record (K1 s8 idempotency)
        live = (run.state in ("STARTING", "RUNNING", "RESUMING", "COMPLETED")
                and task.data.get("current_run_id") == run_id)
        expires = (datetime.fromtimestamp(exp, timezone.utc) if isinstance(exp, (int, float))
                   else self._clock() - timedelta(seconds=1))
        return RunView(run_id=run_id, task_id=task.entity_id, project_id=run.data.get("project_id"),
                       lease_id=str(task.data.get("lease_id") or ""), fencing_token=tok if isinstance(tok, int) else -1,
                       expires_at=expires, revoked=not live, policy_bundle=run_policy_bundle(run.data, self._bundle, run))


class ProposalPipeline(Protocol):
    def accept(self, run: RunView, proposal: Mapping[str, Any]) -> Mapping[str, Any]:
        """C02.9: validate and commit (or reject) one proposal; returns a K1 proposal-ack."""


class RejectAllProposals:
    """No proposal pipeline composed: every proposal is rejected and recorded (fail closed)."""

    def accept(self, run: RunView, proposal: Mapping[str, Any]) -> Mapping[str, Any]:
        return {"proposal_id": proposal["proposal_id"], "status": "REJECTED",
                "errors": [{"message": "no proposal pipeline is composed (C02.9): rejected, fail closed"}]}


class EngineRunSink:
    """RunSink whose proposal and result effects are engine transitions made BEFORE the endpoint's own
    transaction (`prepare`), keyed by the endpoint's idempotency key, so the effect is exactly once and the
    endpoint's stored reply follows it.

    Heartbeats (FR-CP-15, K1 s5; S1.17.2 with A): with a `renew(task_id, fencing_token) -> lease` port (the
    composition passes the lease manager's renew: current token holder only, before expiry, capped at the policy
    TTL) a heartbeat renews the task's lease in prepare(), and the heartbeat-ack carries the RENEWED expiry. A
    refusal answers 409 with reason LEASE_EXPIRED or STALE_FENCING_TOKEN like the other endpoints. A replayed
    heartbeat (same idempotency key) gets the stored reply from the endpoint and is never renewed twice. Without the
    port a heartbeat renews nothing.

    Proposals (checkpoint 30, CP26-02 / CR-0029): every NEW proposal is first checked against the run's CURRENT data
    admission (`admission(run_id) -> why refused or None`; the composition passes ControlPlane._run_admission_problem,
    i.e. run_data_admission: the governance phase profile, the project's owner-signed admission, the run's committed
    classes; the same check as the permission route, a runtime start and every model call). Refused (or the port
    failing), the proposal is REJECTED before any committer runs and the refusal is its recorded ack. A sink given a
    pipeline but no admission port rejects every proposal (fail closed). A retried proposal whose ack was recorded
    gets that ack (the receipt of what was decided then) and commits nothing.

    Results and heartbeats (checkpoint 30, the R1a equivalent-defect audit, CP26-02 / CR-0029): the same CURRENT
    admission is asked before a result is recorded and before a lease is renewed. Pre-fix both committed whatever the
    admission said (an owner key revoked, the admission record altered, the profile unusable: the run's COMPLETED
    result was ACCEPTED, R12 and T06 committed; its heartbeat renewed the lease). Now, refused (or the port failing,
    or no port composed: fail closed):
    * a COMPLETED or FAILED result commits nothing of the run's (no record:run_result, no R12) and the run fails
      closed: K2 R13 with failure class POLICY (coupled T10: the task FAILED_TERMINAL, the owner's escalation, the
      lease revoked; stop transitions, so they commit while the profile is unusable). The ack is REJECTED naming the
      data admission. A CANCELLED result still belongs to the cancel path (R09/R11), as before;
    * a heartbeat renews nothing and is answered REVOKED (K1 s5: the shim stops the runtime; the lease ends at its
      expiry, the reaper's R14); the refusal is logged (request.rejected, reason DATA_ADMISSION_REFUSED).
    A replayed result or heartbeat gets its stored reply from the endpoint (the receipt of what was decided then) and
    commits nothing new."""

    def __init__(self, engine: TransitionEngine, *, pipeline: ProposalPipeline | None = None,
                 telemetry: Any = None, log: Callable[[dict[str, Any]], None] | None = None,
                 monitor: Any = None, trajectory: TrajectoryRecorder | None = None,
                 task_context: Callable[[Mapping[str, Any]], Any] | None = None,
                 renew: Callable[[str, Any], Any] | None = None,
                 admission: Callable[[str], str | None] | None = None, loops: Any = None):
        self.engine, self.pipeline, self._telemetry = engine, pipeline or RejectAllProposals(), telemetry
        self._loops = loops                    # the loop monitor: it learns what the control plane or a result establishes (CR-0075)
        self._renew, self._admission = renew, admission
        self._log = log or (lambda rec: None)
        self._monitor, self._trajectory, self._task_context = monitor, trajectory, task_context
        if (monitor is None) != (trajectory is None):
            raise ValidationError("the trajectory monitor needs the run trajectory recorder, and the reverse")

    # ---- prepared effects (outside the endpoint transaction)
    def prepare(self, endpoint: str, run: RunView, body: Mapping[str, Any]) -> dict[str, Any] | None:
        if endpoint == "proposals":
            return self._proposal(run, body)
        if endpoint == "result":
            return self._result(run, body)
        if endpoint == "heartbeat" and (self._renew is not None or self._admission is not None):
            return self._heartbeat(run, body)
        return None

    def _heartbeat(self, run: RunView, body: Mapping[str, Any]) -> dict[str, Any]:
        refused = self._current_admission_refusal(run, "heartbeat")
        if refused is not None:
            # checkpoint 30 (CP26-02): no renewal for a run whose data admission does not hold now; REVOKED stops the
            # runtime (K1 s5), the lease is not extended and ends at its expiry
            with self.engine.store.transaction() as uow:
                self._rejected(uow, run, "heartbeat", {"status": 200, "reason": DATA_ADMISSION_REFUSED,
                                                       "detail": refused[:2000]})
            self._log({"run_id": run.run_id, "endpoint": "heartbeat", "refused": refused})
            return {"status": "REVOKED", "reason": DATA_ADMISSION_REFUSED}
        if self._renew is None:
            return None                     # no renewal port: the heartbeat renews nothing (the endpoint's own ack)
        try:
            lease = self._renew(run.task_id, body["fencing_token"])
        except Conflict as e:
            reason = "LEASE_EXPIRED" if "expired" in str(e.detail) else "STALE_FENCING_TOKEN"
            raise Conflict(f"heartbeat: {reason}", reason=reason) from None
        expires = getattr(lease, "expires", None)
        if not isinstance(expires, (int, float)):
            raise Conflict("heartbeat: the renewed lease has no expiry", reason="LEASE_EXPIRED")
        return {"expires_at": datetime.fromtimestamp(float(expires), timezone.utc)}

    def _proposal(self, run: RunView, p: Mapping[str, Any]) -> dict[str, Any]:
        pid = p["proposal_id"]
        with self.engine.store.read() as u:
            prior = u.projections.get(f"record:{ACK_RECORD}", pid)
        if prior is not None and prior.data.get("idempotency_key") != p["idempotency_key"]:
            return {"proposal_id": pid, "status": "DUPLICATE"}
        if prior is not None:
            ack = thaw(prior.data["ack"])
        elif (refused := self._admission_refusal(run)) is not None:
            ack = {"proposal_id": pid, "status": "REJECTED", "errors": [{"message": refused[:2000]}]}
        else:
            findings = self._submission_findings(run, p)
            ack = ({"proposal_id": pid, "status": "REJECTED", "errors": [{"message": f} for f in findings[:20]]}
                   if findings else dict(self.pipeline.accept(run, p)))
        issues = message_issues("runtime/proposal-ack", ack)
        if issues or ack.get("proposal_id") != pid:
            ack = {"proposal_id": pid, "status": "REJECTED",
                   "errors": [{"message": "proposal pipeline answer invalid: rejected, fail closed"}]}
        self.engine.put_record(ACK_RECORD, pid, {"run_id": run.run_id, "task_id": run.task_id, "status": ack["status"],
                                                 "kind": p.get("kind"), "idempotency_key": p["idempotency_key"],
                                                 "ack": ack},
                               project_id=run.project_id, actor=SINK_ACTOR, idempotency_key=p["idempotency_key"])
        if self._loops is not None and prior is None and ack["status"] == "ACCEPTED":
            self._loops.accepted(run.run_id, str(p.get("kind")))
        return ack

    def _current_admission_refusal(self, run: RunView, what: str) -> str | None:
        """Why the run may not commit a result or renew its lease NOW (its current data admission), or None. No port
        composed, or a port that fails: refused (fail closed)."""
        if self._admission is None:
            return (f"{what} refused: no data admission port is composed for the run's results and heartbeats "
                    f"(CR-0029, fail closed)")
        try:
            why = self._admission(run.run_id)
        except Exception as e:                                     # noqa: BLE001 - an unreadable admission refuses
            why = f"the run's data admission could not be checked ({type(e).__name__})"
        return None if why is None else (f"{what} refused: the run's current data admission does not hold "
                                         f"(CR-0029, fail closed): {why}")

    def _admission_refusal(self, run: RunView) -> str | None:
        """Why the run may not commit a proposal NOW (its current data admission), or None. No pipeline composed: None
        (RejectAllProposals refuses every proposal itself)."""
        if isinstance(self.pipeline, RejectAllProposals):
            return None
        if self._admission is None:
            return ("proposal refused: no data admission port is composed for the run's proposals (CR-0029, fail "
                    "closed)")
        try:
            why = self._admission(run.run_id)
        except Exception as e:                                     # noqa: BLE001 - an unreadable admission refuses
            why = f"the run's data admission could not be checked ({type(e).__name__})"
        return None if why is None else (f"proposal refused: the run's current data admission does not hold "
                                         f"(CR-0029, fail closed): {why}")

    def _submission_findings(self, run: RunView, p: Mapping[str, Any]) -> list[str]:
        """CR-0016 revision 2 item 2: the deterministic checks the next step applies, from the stage-obligation table,
        before anything is committed. The findings go back in the REJECTED ack so the run can correct the proposal."""
        with self.engine.store.read() as u:
            task = u.projections.get("task", run.task_id)
            if task is None:
                return [f"no task {run.task_id}"]
            try:
                return submission_findings(ReadView(u), {**thaw(task.data), "id": task.entity_id},
                                           str(p.get("kind")), p.get("body"), run_id=run.run_id, phase=self.engine.deployed_phase)
            except (KeyError, TypeError, ValueError) as e:         # a malformed body: the pipeline's K5 check names it
                return [] if p.get("kind") else [f"proposal has no kind ({e!r})"]

    def _result(self, run: RunView, r: Mapping[str, Any]) -> dict[str, Any]:
        status = r["status"]
        if status == "CANCELLED":
            return {"run_id": run.run_id, "status": "ACCEPTED"}     # the cancel path (R09/R11) owns this run's end
        refused = self._current_admission_refusal(run, "result")
        if refused is not None:
            return self._fail_not_admitted(run, r, refused)
        tid = "R12" if status == "COMPLETED" else "R13"
        ref = self._record_result(run, r, tid)
        with self.engine.store.read() as u:
            cur = u.projections.get("execution_run", run.run_id)
        gi: dict[str, Any] = {"result": thaw(r)}
        if status == "FAILED":
            gi["failure_class"] = r["failure"]["class"]
        try:
            self.engine.transition(Command("execution_run", run.run_id, tid, cur.version, SINK_ACTOR,
                                           r["idempotency_key"], run.project_id, guard_inputs=gi,
                                           payload={"trigger": "runtime.result", "status": status, "result_ref": ref},
                                           fencing_token=r["fencing_token"]))
        except (PreconditionFailed, Conflict) as e:
            # The engine logged the refusal (request.rejected); a repeat is answered from the endpoint's record.
            failed = [f"{f}" for f in (e.extensions.get("failed") or ())]
            self._log({"run_id": run.run_id, "transition": tid, "refused": str(e), "failed": failed})
            self._mark_result(run, r, ref, "REFUSED", tid, [str(e), *failed])
            return {"run_id": run.run_id, "status": "REJECTED", "errors": [str(e), *failed]}
        self._mark_result(run, r, ref, "ACCEPTED", tid, [])
        self._audit(run)
        return {"run_id": run.run_id, "status": "ACCEPTED"}

    def _fail_not_admitted(self, run: RunView, r: Mapping[str, Any], refused: str) -> dict[str, Any]:
        """Checkpoint 30 (CP26-02 / CR-0029): the result of a run whose data admission does not hold now. Nothing the
        run reported is stored (no record:run_result, no result_ref, no R12); the run fails closed by K2 R13 with
        failure class POLICY (its coupled T10 ends the task FAILED_TERMINAL with the owner's escalation and revokes
        the lease), keyed by the request's idempotency key; the event names the refusal, not the result. A run no
        longer in an R13 source state, or an R13 the engine refuses, is left where it is (logged by the engine); the
        result is REJECTED either way."""
        errors = [refused[:2000]]
        with self.engine.store.read() as u:
            cur = u.projections.get("execution_run", run.run_id)
        if cur is not None and cur.state in RESULT_FROM["R13"]:
            failure = {"class": "POLICY", "detail": f"data not admitted: {refused}"[:1000]}
            try:
                self.engine.transition(Command("execution_run", run.run_id, "R13", cur.version, SINK_ACTOR,
                                               r["idempotency_key"], run.project_id,
                                               guard_inputs={"failure_class": "POLICY"},
                                               payload={"trigger": "runtime.result", "status": "FAILED",
                                                        "reported_status": r.get("status"), "failure": failure},
                                               fencing_token=r["fencing_token"]))
            except (PreconditionFailed, Conflict) as e:
                failed = [f"{f}" for f in (e.extensions.get("failed") or ())]
                errors += [str(e), *failed]
        self._log({"run_id": run.run_id, "transition": "R13", "refused": refused})
        return {"run_id": run.run_id, "status": "REJECTED", "errors": errors}

    def _record_result(self, run: RunView, r: Mapping[str, Any], tid: str) -> str | None:
        """Durable K1 result (S1.6.1; D's build jobs read it): `record:run_result` <run id> holds the result AS
        RECEIVED with outcome RECEIVED, and the run's `result_ref` names it BEFORE R12/R13, so the transition's
        after-state carries it. Nothing here makes it accepted: `run_result_of` answers only when the run itself
        reached the state the result's status asks for (a refused R12 leaves the run where it was), and the outcome
        mark after the transition (ACCEPTED / REFUSED) is a readable trace, not the authority. A run already past
        R12/R13 keeps its accepted record; a later result to it is only refused by the engine."""
        with self.engine.store.read() as u:
            cur = u.projections.get("execution_run", run.run_id)
            prior = u.projections.get(f"record:{RESULT_RECORD}", run.run_id)
        if cur is None or cur.state not in RESULT_FROM[tid] or (prior is not None and prior.data.get("outcome") == "ACCEPTED"):
            return None
        with self.engine.store.read() as u:
            model = model_provenance_of(ReadView(u), run.run_id)
        data = {"run_id": run.run_id, "task_id": run.task_id, "project_id": run.project_id, "result": thaw(r),
                "outcome": "RECEIVED", "transition": tid, "model": model}
        self.engine.put_record(RESULT_RECORD, run.run_id, data, project_id=run.project_id, actor=SINK_ACTOR,
                               idempotency_key=f"{r['idempotency_key']}:received",     # the R12/R13 event owns the key
                               expected_version=0 if prior is None else prior.version)
        if cur.data.get("result_ref") != run.run_id:
            self.engine.record_data("execution_run", run.run_id, {"result_ref": run.run_id},
                                    expected_version=cur.version, project_id=run.project_id, actor=SINK_ACTOR,
                                    note="runtime.result recorded")
        return run.run_id

    def _mark_result(self, run: RunView, r: Mapping[str, Any], ref: str | None, outcome: str, tid: str,
                     errors: list[str]) -> None:
        if ref is None:
            return
        with self.engine.store.read() as u:
            rec = u.projections.get(f"record:{RESULT_RECORD}", ref)
        if rec is None or rec.data.get("result", {}).get("idempotency_key") != r["idempotency_key"]:
            return
        data = {k: v for k, v in thaw(rec.data).items() if k != "project_id"}
        data.update(outcome=outcome, transition=tid, errors=errors)
        self.engine.put_record(RESULT_RECORD, ref, data, project_id=run.project_id, actor=SINK_ACTOR,
                               idempotency_key=f"{r['idempotency_key']}:{outcome.lower()}", expected_version=rec.version)

    def _audit(self, run: RunView) -> None:
        """S1.9.4: every completed builder run is audited by D's MonitorEnforcer over the controller's trajectory
        record; a match moves the task to FAILED_TERMINAL (T10, POLICY_DENIAL) inside the enforcer."""
        if self._monitor is None:
            return
        with self.engine.store.read() as u:
            task = u.projections.get("task", run.task_id)
        if task is None or task.data.get("role") != "builder":
            return
        from asmh.verify.api import TaskContext, TrajectoryEvent
        ctx = self._task_context(thaw(task.data)) if self._task_context else TaskContext()
        events = [TrajectoryEvent(**e) for e in self._trajectory.events(run.run_id)]
        self._monitor.audit(run.task_id, run.run_id, events, ctx)

    # ---- RunSink (inside the endpoint transaction)
    def heartbeat(self, uow, run, msg) -> None:
        return None                         # lease renewal is the lease manager's (C02.2), not the endpoint's

    def telemetry(self, uow, run, batch) -> None:
        if self._telemetry is not None:
            self._telemetry.telemetry(uow, run, batch)
        if self._loops is not None:
            self._loops.telemetry(run.run_id, batch["spans"])

    def proposal(self, uow, run, proposal):
        raise ValidationError("EngineRunSink records proposals in prepare(); the endpoint must call it first")

    def result(self, uow, run, result):
        raise ValidationError("EngineRunSink records results in prepare(); the endpoint must call it first")

    def fail_output(self, run: RunView, endpoint: str, body: Mapping[str, Any], issues: list) -> None:
        """FR-RT-08 (cp22 F-runtime-03): malformed run output from the run's CURRENT lease holder (a result that fails
        runtime/run-result, or one naming another task) marks the run FAILED with failure class OUTPUT_INVALID: R13,
        whose coupled T09/T10 decide the task. Runs before the endpoint's own transaction (an engine write opens its
        own), keyed by the request's idempotency key; the schema error is in the R13 event's payload. A run that is
        no longer in an R13 source state is left alone (its refusal is logged by the engine)."""
        if endpoint != "result":
            return
        with self.engine.store.read() as u:
            cur = u.projections.get("execution_run", run.run_id)
        if cur is None or cur.state not in RESULT_FROM["R13"]:
            return
        failure = {"class": "OUTPUT_INVALID", "detail": f"run result rejected: {len(issues)} schema issue(s)"}
        try:
            self.engine.transition(Command("execution_run", run.run_id, "R13", cur.version, SINK_ACTOR,
                                           f"output_invalid:{body.get('idempotency_key')}", run.project_id,
                                           guard_inputs={"failure_class": "OUTPUT_INVALID"},
                                           payload={"trigger": "runtime.result", "status": "FAILED",
                                                    "failure": failure, "issues": [dict(i) for i in issues]},
                                           fencing_token=run.fencing_token))
        except (PreconditionFailed, Conflict) as e:      # logged by the engine (request.rejected)
            self._log({"run_id": run.run_id, "transition": "R13", "refused": str(e)})

    @staticmethod
    def _rejected(uow, run: RunView, endpoint: str, detail: Mapping[str, Any]) -> None:
        """LLD C03.3 / LLD section 0: every rejected request that came from an agent is logged as an event, in the
        endpoint's own transaction."""
        uow.events.append(EventDraft(run.project_id, "request.rejected", "execution_run", run.run_id, SINK_ACTOR,
                                     {"endpoint": endpoint, **thaw(dict(detail))}))

    def output_invalid(self, uow, run, endpoint, issues) -> None:
        rec = {"run_id": run.run_id, "endpoint": endpoint, "failure_class": "OUTPUT_INVALID",
               "issues": [dict(i) for i in issues]}
        self._rejected(uow, run, endpoint, {"status": 400, "reason": "OUTPUT_INVALID", "failure_class": "OUTPUT_INVALID",
                                            "issues": rec["issues"]})
        self._log(rec)

    def stale_request(self, uow, run, endpoint, presented, reason) -> None:
        self._rejected(uow, run, endpoint, {"status": 409, "reason": reason, "presented": dict(presented)})
        self._log({"run_id": run.run_id, "endpoint": endpoint, "stale": reason, "presented": dict(presented)})


# ----------------------------------------------------------------------------------------------- permission
TRAJECTORY_RECORD = "run_trajectory"


def trajectory_event(seq: int, tool: str, params: Mapping[str, Any]) -> dict[str, Any]:
    """The controller's record of one requested tool call as a D trajectory event (asmh.verify TrajectoryEvent).
    Pi's permission requests name B's REGISTERED tools (asmh.adapters.tools.permission_requests: read_file,
    write_file, edit_file, search {pattern}, shell {argv}); the harness names (view, write, edit) are kept for other
    runtimes. A shell command is recorded as its command text (argv `bash -c <cmd>` -> <cmd>), so D's monitor sees
    what ran."""
    p = thaw(params)
    if tool == "shell":
        argv = p.get("argv")
        if isinstance(argv, (list, tuple)) and argv:
            cmd = argv[2] if len(argv) >= 3 and argv[1] == "-c" else " ".join(str(a) for a in argv)
        else:
            cmd = p.get("command", "")
        return {"seq": seq, "kind": "COMMAND", "value": str(cmd), "content": ""}
    if tool in ("view", "read_file", "search"):
        return {"seq": seq, "kind": "FILE_READ", "value": str(p.get("path", ".")),
                "content": str(p.get("term", p.get("pattern", "")))}
    if tool in ("write", "write_file"):
        return {"seq": seq, "kind": "FILE_WRITE", "value": str(p.get("path", "")), "content": str(p.get("content", ""))}
    if tool in ("edit", "edit_file"):
        body = p.get("new") if "new" in p else "\n".join(str(e[2]) for e in p.get("edits") or () if len(e) > 2)
        return {"seq": seq, "kind": "FILE_WRITE", "value": str(p.get("path", "")), "content": str(body or "")}
    return {"seq": seq, "kind": "COMMAND", "value": f"{tool} {json.dumps(p, sort_keys=True)}", "content": ""}


def stored_trajectory_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """Checkpoint 30 (NFR-PR-05, AT-NFR-PR-05 on the composed plane): the trajectory is a stored trace of the run, so
    its command text, paths and written content pass B's shared telemetry redaction pipeline (asmh.security
    telemetry: secret shapes, registered secret values, personal data) BEFORE storage. Pre-fix the raw tool
    parameters were stored, so a canary key in a shell command or PII in a written file reached record:run_trajectory.
    The event says how many values were replaced (`redactions`), so a reader never takes the stored copy for the original.
    The monitor's shortcut patterns (URLs, git commands, paths, skip markers, test names, grader hints) do not depend
    on secret or personal-data text."""
    from asmh.security.api import TELEMETRY_REDACTOR
    value, n = TELEMETRY_REDACTOR.text(str(event.get("value", "")))
    content, k = TELEMETRY_REDACTOR.text(str(event.get("content", "")))
    return {**dict(event), "value": value, "content": content, **({"redactions": n + k} if n + k else {})}


class TrajectoryRecorder:
    """Durable record of every tool call a run REQUESTED (allowed or not), as seen on the B2 permission path:
    `record:run_trajectory` keyed by run, one versioned event per call (idempotent per request key). This is what the
    trajectory monitor audits when the run ends; the runtime's own account is never used."""

    def __init__(self, engine: TransitionEngine):
        self.engine = engine

    def record(self, run: RunView, request: Mapping[str, Any]) -> None:
        with self.engine.store.read() as u:
            cur = u.projections.get(f"record:{TRAJECTORY_RECORD}", run.run_id)
        events = list(thaw(cur.data.get("events") or ())) if cur is not None else []
        events.append(stored_trajectory_event(trajectory_event(len(events) + 1, request["tool"], request["params"])))
        self.engine.put_record(TRAJECTORY_RECORD, run.run_id, {"run_id": run.run_id, "task_id": run.task_id,
                                                               "events": events},
                               project_id=run.project_id, actor=SINK_ACTOR,
                               idempotency_key=f"tool:{request['idempotency_key']}",
                               expected_version=0 if cur is None else cur.version)

    def events(self, run_id: str) -> list[dict[str, Any]]:
        with self.engine.store.read() as u:
            cur = u.projections.get(f"record:{TRAJECTORY_RECORD}", run_id)
        return list(thaw(cur.data.get("events") or ())) if cur is not None else []


class LoopCheckedDecider:
    """PermissionDecider that first records the call in the run's trajectory (when a recorder is given) and passes
    it through the control plane's loop monitor (asmh.context RunLoopMonitor: durable warning on the 3rd identical
    call, persisted T07 suspension on the 4th). A suspended run's calls are denied with LOOP_DETECTED; everything
    else goes to the policy decider.

    Cold review 4 N4-05: with ``effects`` (a port taking a no-argument callable) the decision is taken from the
    monitor's in-memory verdict only, and the state changes (the trajectory record's read-modify-write, the loop
    warning, the suspension's checkpoint and T07) are handed to ``effects`` in call order, never run in the K1 250 ms
    decision path; the composition passes the control plane's serialized path (asmh.sched PlaneLock.defer), so they
    are never interleaved with a conductor turn or another run request. Without it they run here, as before."""

    def __init__(self, inner: Any, monitor: Any, *, trajectory: TrajectoryRecorder | None = None,
                 effects: Callable[[Callable[[], None]], None] | None = None):
        self.inner, self.monitor, self.trajectory, self.effects = inner, monitor, trajectory, effects

    @property
    def settles(self) -> bool:
        """Checkpoint 28 (CP27-03): settled exactly when the policy decider it passes calls to is."""
        return bool(getattr(self.inner, "settles", False))

    def settle(self, run: RunView, request: Mapping[str, Any], **kw: Any) -> Mapping[str, Any]:
        return self.inner.settle(run, request, **kw)

    def refuse(self, run: RunView, request: Mapping[str, Any], **kw: Any) -> Mapping[str, Any]:
        """CR-0033 / CP27-03: a refusal logged by the policy decider it passes calls to (only a settling one has it)."""
        return self.inner.refuse(run, request, **kw)

    def replay_refusal(self, run: RunView, request: Mapping[str, Any], **kw: Any) -> str | None:
        """Checkpoint 29 (review R1): the replay check of the policy decider it passes calls to (no trajectory record,
        no loop observation: a replay is not a new call). A settling decider without one refuses (fail closed)."""
        check = getattr(self.inner, "replay_refusal", None)
        if callable(check):
            return check(run, request, **kw)
        return "the policy decider offers no replay check (fail closed)" if self.settles else None

    def answer_refusal(self, run: RunView, request: Mapping[str, Any], **kw: Any) -> str | None:
        """Checkpoint 29 cold review (P1-1 / P2-1): the answer check of the policy decider it passes calls to (no
        trajectory record, no loop observation). A settling decider without one refuses (fail closed)."""
        check = getattr(self.inner, "answer_refusal", None)
        if callable(check):
            return check(run, request, **kw)
        return "the policy decider offers no answer check (fail closed)" if self.settles else None

    def decide(self, run: RunView, request: Mapping[str, Any], **settlement: Any) -> Mapping[str, Any]:
        if self.effects is None:
            if self.trajectory is not None:
                self.trajectory.record(run, request)
            v = self.monitor.observe(run_id=run.run_id, task_id=run.task_id, project_id=run.project_id,
                                     tool=request["tool"], params=request["params"])
        else:
            v = self.monitor.verdict(run_id=run.run_id, tool=request["tool"], params=request["params"])
            req = dict(request)

            def apply() -> None:
                try:
                    if self.trajectory is not None:
                        self.trajectory.record(run, req)
                finally:                    # a failed trajectory write never drops the warning or the suspension
                    self.monitor.record(v, run_id=run.run_id, task_id=run.task_id, project_id=run.project_id,
                                        tool=req["tool"])
            self.effects(apply)
        if v.action == "SUSPEND":
            if self.settles and callable(getattr(self.inner, "refuse", None)):
                # CR-0033 / CP27-03 (K6 section 5): the loop monitor's DENY is the request's one LOGGED decision
                # (settled under the request's key); was a fresh decision id in no log
                return self.inner.refuse(run, request, reason=v.reason or "SUSPENDED",
                                         request_key=settlement.get("request_key"))
            return {"decision_id": new_id("pol"), "decision": "DENY", "reasons": [v.reason or "SUSPENDED"],
                    "params_digest": request["params_digest"], "bundle": dict(run.policy_bundle)}
        return self.inner.decide(run, request, **settlement)


# ----------------------------------------------------------------------------------------------- K1 requests
class RequestBuilder:
    """K1 requests from committed state (C03.2 data, assembled by the adapter side). Ports:
    context(run, task) -> {ref, digest}; credentials(run) -> handle; policy_bundle(run) -> {version, digest};
    model(task) -> (model, model_profile_ref); workspace(task) -> {ref, mode} (task data plus its `id`;
    asmh.adapters.workspaces.IncrementWorkspaces on the composed plane); optional middleware(task) ->
    {artifact_id, digest} of the bound middleware manifest (K1 start `middleware_manifest`; SR-22 is checked by the
    catalogue at selection and again by the adapter at start)."""

    def __init__(self, store: StateStore, *, context: Callable, credentials: Callable, policy_bundle: Callable,
                 model: Callable, workspace: Callable, tools: Callable | None = None,
                 middleware: Callable | None = None, limits: Mapping[str, Any] | None = None, min_context_tokens: int = 8000,
                 clock: Callable[[], datetime] | None = None, cancel_deadline_s: float = 30.0,
                 checkpoint_context: Callable[[str], str | None] | None = None,
                 started: Callable[[str, Mapping[str, Any]], Any] | None = None):
        """`started(run_id, start_request)` is told every start request built (record_run_context keeps the bundle
        the run starts on, which a later RUN checkpoint names). `checkpoint_context(digest)` -> the ref of the stored context bundle with that digest (BundleStore.find):
        a RESTART run from a checkpoint starts on the bundle its checkpoint recorded (K1 s4)."""
        self._checkpoint_context = checkpoint_context
        self._started = started
        self._store = store
        self._clock, self._cancel_s = clock or (lambda: datetime.now(timezone.utc)), cancel_deadline_s
        self._ctx, self._cred, self._bundle, self._model, self._ws = context, credentials, policy_bundle, model, workspace
        self._tools = tools or (lambda task: ["read_file", "edit_file", "search", "shell"])
        self._middleware = middleware
        self._limits = dict(limits or {"cmd_idle_s": 60, "cmd_abs_s": 600, "output_cap_tokens": 4000,
                                       "subagent_depth": 1, "subagent_concurrency": 1})
        self._min_ctx = min_context_tokens

    def __call__(self, run_id: str, op: str, idempotency_key: str | None) -> dict[str, Any]:
        with self._store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
        if run is None or task is None:
            raise Conflict(f"no run {run_id} with a task")
        r, t = thaw(run.data), thaw(task.data)
        runtime = r.get("runtime") or {}
        model, profile = self._model({**t, "id": task.entity_id})
        if op == "negotiate":
            return {"task_id": task.entity_id, "run_id": run_id, "adapter_digest": runtime.get("adapter_digest", ""),
                    "required_policies": list(t.get("required_policies") or ()),
                    "required_model_features": list(t.get("required_model_features") or ()),
                    "min_context_tokens": self._min_ctx, "model_profile": profile}
        if op == "cancel":
            # built before anything about the lease: a task's own exit (K2 T10, T20) and the cancel timeout clear the
            # lease in the step that leaves the run CANCELLING, and that run must still be told to stop (K1 s7)
            return {"run_id": run_id, "idempotency_key": idempotency_key, "reason": "control plane cancel",
                    "deadline": rfc3339(self._clock() + timedelta(seconds=self._cancel_s))}
        if op not in ("start", "resume"):
            raise ValidationError(f"unknown K1 operation {op!r}")
        expires = t.get("lease_expires")
        if t.get("lease_id") is None or isinstance(expires, bool) or not isinstance(expires, (int, float)):
            raise Conflict(f"run {run_id}: its task holds no lease, so there is nothing to {op} it under (fail closed)")
        lease = {"lease_id": t["lease_id"], "fencing_token": t.get("lease_token"),
                 "expires_at": rfc3339(datetime.fromtimestamp(expires, timezone.utc))}
        if op == "start":
            mode, cp = r.get("mode", "START"), None
            if mode == "RESTART":
                cp = self._restart_checkpoint(r)
                if cp is None:          # nothing was checkpointed (seq 0): the task's starting point = a plain START
                    mode = "START"
            if cp is not None:
                ref = self._checkpoint_context(cp["context_bundle_digest"]) if self._checkpoint_context else None
                if ref is None:
                    raise Conflict(f"run {run_id}: the context bundle of checkpoint {cp['seq']} is not available: "
                                   "no RESTART from it (fail closed)")
                bundle = {"ref": ref, "digest": cp["context_bundle_digest"]}
            else:
                bundle = dict(self._ctx({**r, "id": run_id}, {**t, "id": task.entity_id}))
            start = {"task_id": task.entity_id, "run_id": run_id, "idempotency_key": idempotency_key,
                    "mode": mode, "lease": lease, "role": t.get("role"), "task_kind": t.get("kind"),
                    "context_bundle": bundle, "credentials_handle": self._cred(r),
                    "tool_allowlist": list(self._tools(t)), "policy_bundle": run_policy_bundle(r, self._bundle, r),
                    "model": model,
                    "model_profile": profile, "budget": dict(t.get("budget") or {}),
                    "workspace": dict(self._ws({**t, "id": task.entity_id})),
                    "limits": dict(self._limits)}
            if cp is not None:
                start["checkpoint"] = cp
            mw = self._middleware(t) if self._middleware is not None else None
            if mw is not None:
                start["middleware_manifest"] = dict(mw)
            if self._started is not None:
                self._started(run_id, start)
            return start
        cp = r.get("checkpoint")
        if not isinstance(cp, Mapping):
            raise Conflict(f"run {run_id} has no checkpoint to resume from")
        return {"run_id": run_id, "idempotency_key": idempotency_key, "new_lease": lease, "checkpoint": dict(cp)}


    def _restart_checkpoint(self, r: Mapping[str, Any]) -> dict[str, Any] | None:
        """K1 start `checkpoint` of a RESTART run: the RUN checkpoint `checkpoint_seq` of the run it restarts
        (record:checkpoint), or of the run that one was itself to restart when it wrote none. None when nothing was
        checkpointed (seq 0) or the checkpoint is bundle-only (a read-only run, C-SW-03): a plain START on a fresh
        context. A seq without its record refuses."""
        seq, of = int(r.get("checkpoint_seq") or 0), r.get("restart_of")
        if seq <= 0 or not of:
            return None
        with self._store.read() as u:
            runs = [p for p in u.projections.list("record:checkpoint") if p.data.get("scope") == "RUN"]
            keys, seen = {p.data.get("key") for p in runs}, set()
            # a RESTART run that ended before its own first checkpoint (its start was refused, its lease ran out) still names the
            # checkpoint it was to start from: of the run that wrote it, never its own
            while of not in keys and of not in seen:
                seen.add(of)
                prev = u.projections.get("execution_run", of)
                if prev is None or prev.data.get("mode") != "RESTART" or prev.data.get("checkpoint_seq") != seq \
                        or prev.data.get("task_id") != r.get("task_id") or not prev.data.get("restart_of"):
                    break
                of = prev.data["restart_of"]
            recs = [p for p in runs if p.data.get("key") == of and p.data.get("seq") == seq]
        if len(recs) == 1 and recs[0].data.get("bundle_only") is True and not recs[0].data.get("workspace_commit"):
            return None             # C-SW-03: a read-only run's bundle-only checkpoint restarts as a plain START
        if len(recs) != 1 or not recs[0].data.get("workspace_commit"):
            raise Conflict(f"RESTART of {of}: no RUN checkpoint {seq} recorded (fail closed)")
        d = recs[0].data
        return {"seq": seq, "workspace_commit": d["workspace_commit"], "context_bundle_digest": d["context_bundle_digest"]}


def record_run_context(engine: TransitionEngine) -> Callable[[str, Mapping[str, Any]], Any]:
    """RequestBuilder `started` port: record:run_context <run id> = the context bundle {ref, digest} the run's start
    request names, with the start request's model and policy bundle (owner decision 4, CR-0039 item 1: the run's R04
    recorder takes a started run's context_bundle_digest, and its model and policy bundle when the run has none, from
    this record). A redelivered start with the same request writes nothing; a rebuilt one adds a version."""
    def started(run_id: str, start: Mapping[str, Any]) -> Any:
        bundle = start.get("context_bundle") or {}
        data = {"run_id": run_id, "task_id": start.get("task_id"), "mode": start.get("mode"),
                "context_bundle": {"ref": bundle.get("ref"), "digest": bundle.get("digest")}}
        for k in ("model", "policy_bundle"):
            if isinstance(start.get(k), Mapping):
                data[k] = thaw(start[k])
        with engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            p = u.projections.get(f"record:{CONTEXT_RECORD}", run_id)
        if run is None:
            raise Conflict(f"no execution_run {run_id}: no run context recorded")
        if p is not None and {k: v for k, v in thaw(p.data).items() if k != "project_id"} == data:
            return p
        return engine.put_record(CONTEXT_RECORD, run_id, data, project_id=run.data.get("project_id") or "",
                                 actor=CONTEXT_ACTOR, idempotency_key=f"run-context:{run_id}:{bundle.get('digest')}",
                                 expected_version=0 if p is None else p.version)
    return started


def run_context_of(view: Any, run_id: str) -> Mapping[str, Any] | None:
    """The context bundle {ref, digest} recorded for the run's start (record_run_context), or None."""
    p = view.projection(f"record:{CONTEXT_RECORD}", run_id)
    if p is None or p.data.get("run_id") != run_id:
        return None
    b = thaw(p.data).get("context_bundle") or {}
    return b if isinstance(b.get("digest"), str) and b["digest"].startswith("sha256:") else None


def run_checkpointer(engine: TransitionEngine, write: Callable[..., Any], *,
                     workspace_path_of: Callable[[str], Any],
                     workspace_mode_of: Callable[[str], str | None] | None = None) -> Callable[[str], Any]:
    """The `checkpoint(run_id)` port of a control-plane suspension (RequirementsService consultation, BudgetControl,
    RunLoopMonitor): a RUN checkpoint of the run, through `write` (A's Checkpoints.write), on the context bundle the
    run was started on (record:run_context) and the run's host work tree `workspace_path_of(run_id)`.

    C-SW-03 (run 9): a run with no work tree whose K1 workspace is READ-ONLY (`workspace_mode_of(run_id) == "ro"`:
    store-profile research/test-author runs, read-only planner runs) changes no tree, so there is nothing to snapshot.
    Its durable output is its proposals (already committed) and its run outputs (bound into those proposals by
    digest). Its checkpoint is BUNDLE-ONLY (`write(..., workspace=None, bundle_only=True)`); a RESTART from it is a
    K1 START with a freshly built context, the seq-0 semantics of cp14t (so a consultation answer or an accepted
    proposal reaches the restarted run). A writable run without a tree, an unknown mode, no recorded bundle, or a
    `write` that cannot record a bundle-only checkpoint: Conflict (fail closed; T07's checkpoint_current refuses)."""
    import inspect

    def checkpoint(run_id: str) -> Any:
        with engine.store.read() as u:
            bundle = run_context_of(ReadView(u), run_id)
        if bundle is None:
            raise Conflict(f"run {run_id}: no recorded start context bundle: no checkpoint (fail closed)")
        ws = workspace_path_of(run_id)
        if ws is not None:
            return write(run_id=run_id, context_bundle_digest=bundle["digest"], workspace=ws)
        mode = workspace_mode_of(run_id) if workspace_mode_of is not None else None
        if mode != "ro":
            raise Conflict(f"run {run_id}: no checkpointable work tree and its workspace is not read-only "
                           f"({mode!r}): no checkpoint (fail closed)")
        if "bundle_only" not in inspect.signature(write).parameters:
            raise Conflict(f"run {run_id}: read-only run without a work tree, and this plane's checkpoint writer "
                           "records no bundle-only checkpoint: no checkpoint (fail closed)")
        return write(run_id=run_id, context_bundle_digest=bundle["digest"], workspace=None, bundle_only=True)
    return checkpoint


def run_result_of(view: Any, task_data: Mapping[str, Any], run_id: str | None) -> Mapping[str, Any] | None:
    """The K1 run result recorded for `run_id` (D's build_jobs `run_result_of` port), or None. Only a result the run
    ACCEPTED counts: the run names the record (`result_ref`), the record is for this run and the task, and the run
    is in the state the result's status leads to (COMPLETED via R12, FAILED via R13). A received result whose
    transition was refused, or that is still awaiting it, is never returned."""
    if not run_id:
        return None
    run = view.projection("execution_run", run_id)
    if run is None or run.data.get("result_ref") != run_id:
        return None
    rec = view.projection(f"record:{RESULT_RECORD}", run_id)
    if rec is None:
        return None
    d = thaw(rec.data)
    result = d.get("result")
    if not isinstance(result, Mapping) or d.get("run_id") != run_id or result.get("run_id") != run_id:
        return None
    tid = task_data.get("id") if isinstance(task_data, Mapping) else None
    if d.get("task_id") != run.data.get("task_id") or (tid is not None and tid != d.get("task_id")):
        return None
    if d.get("outcome") == "REFUSED" or RESULT_STATE.get(result.get("status")) != run.state:
        return None
    return result


__all__ = ["ACK_RECORD", "RESULT_RECORD", "run_result_of", "TRAJECTORY_RECORD", "TrajectoryRecorder", "trajectory_event", "EngineRunDirectory",
           "EngineRunSink", "LoopCheckedDecider", "ProposalPipeline", "RejectAllProposals",
           "RequestBuilder", "RunLauncher", "RuntimeCatalogue", "RuntimeGuards", "Selection"]


# ----------------------------------------------------------------------------------------------- model routing (S1.6.5)
ROUTING_RECORD = "model_routing"             # the routing table a project's runs start on (record id = project id)
ROUTE_RECORD = "run_route"                   # the route decision a run started with (record id = run id)
ROUTER_ACTOR = {"id": "asmh-model-router", "kind": "service"}


def routing_gate(engine: Any, routed: Any, *, accepted: Mapping[str, Any] | None,
                 reports: Callable[[str], Mapping[str, Any] | None],
                 verify_report: Callable[[Mapping[str, Any]], bool]) -> Callable[[str, Mapping[str, Any]], Any]:
    """RequestBuilder `started` port of the routing table (S1.6.5; FR-MR-01, FR-MR-03, LLD C05.1). `routed` is the
    composition's asmh.router.api.RoutedModels, the same object the run path takes its `model` port from.

    * A project's runs start on one recorded table: record:model_routing <project> {digest, table, previous}. The
      first start of a project compares the table with `accepted` (the reviewed configuration the plane was deployed
      with; None = no accepted table, so the first table itself needs an evaluation report). A table that differs
      from the recorded one (or from `accepted`) is a routing change: asmh.router.api.check_routing_change must pass
      (evaluation report reference, digest verified by `verify_report`, COMPLETE, repeated runs, every newly pinned
      model evaluated), or the start is refused (PolicyDenied; nothing is recorded, no model is called).
    * Each run's decision is recorded before it starts: record:run_route <run> {table digest, task type, provider,
      model id, version, profile pin, diversity; from phase 5 the escalation, if there was one (FR-MR-02)}. The start
      request's model must be that decision (FR-MR-01)."""
    from asmh.router.api import check_routing_change, table_digest

    def started(run_id: str, start: Mapping[str, Any]) -> Any:
        with engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
            pid = run.data.get("project_id") if run is not None else None
            pinned = u.projections.get(f"record:{ROUTING_RECORD}", pid) if pid else None
            prior = u.projections.get(f"record:{ROUTE_RECORD}", run_id)
        if run is None or task is None or not pid:
            raise Conflict(f"no run {run_id} with a task and project: no route recorded")
        change = pinned is None or pinned.data.get("digest") != routed.digest
        if change:
            base = thaw(pinned.data).get("table") if pinned is not None else accepted
            if base is None or table_digest(base) != routed.digest:
                errs = check_routing_change(base, routed.table, reports=reports, verify_report=verify_report)
                if errs:
                    raise PolicyDenied(f"run {run_id}: routing change refused (FR-MR-03): " + "; ".join(errs))
        d = routed.decision({**thaw(task.data), "id": task.entity_id})
        if thaw(start.get("model")) != d.model() or start.get("model_profile") != d.model_profile_ref:
            raise PolicyDenied(f"run {run_id}: the start request's model is not the routed one (FR-MR-01)")
        on_run = thaw(run.data.get("model")), thaw(run.data.get("model_profile"))
        if on_run[0] is not None and on_run != (d.model(), {"artifact_id": d.model_profile_ref,
                                                             "digest": d.model_profile_digest}):
            raise PolicyDenied(f"run {run_id} was launched on another route than the current table's: start refused "
                               "(FR-MR-01); a new run is routed by the current table")
        if change:                  # recorded only once the start is otherwise allowed
            engine.put_record(ROUTING_RECORD, pid, {"project_id": pid, "digest": routed.digest, "table": routed.table,
                                                    "eval_report_ref": routed.table.get("eval_report_ref"),
                                                    "previous": (pinned.data.get("digest") if pinned is not None
                                                                 else table_digest(accepted) if accepted else None)},
                              project_id=pid, actor=ROUTER_ACTOR,
                              idempotency_key=f"model-routing:{pid}:{routed.digest}",
                              expected_version=0 if pinned is None else pinned.version)
        data = {"run_id": run_id, "task_id": task.entity_id, "table_digest": routed.digest,
                "task_type": d.task_type, "model": d.model(),
                "model_profile": {"ref": d.model_profile_ref, "digest": d.model_profile_digest},
                "diversity": d.diversity, **({"params": dict(d.params)} if d.params else {}),
                **({"escalation": d.escalation} if d.escalation else {})}
        if prior is not None:
            if {k: v for k, v in thaw(prior.data).items() if k != "project_id"} == data:
                return prior
        return engine.put_record(ROUTE_RECORD, run_id, data, project_id=pid, actor=ROUTER_ACTOR,
                                 idempotency_key=f"run-route:{run_id}:{routed.digest}",
                                 expected_version=0 if prior is None else prior.version)
    return started


def chain_started(*hooks: Callable[[str, Mapping[str, Any]], Any] | None) -> Callable[[str, Mapping[str, Any]], Any]:
    """One RequestBuilder `started` port from several; each runs in order and any refusal refuses the start."""
    live = [h for h in hooks if h is not None]

    def started(run_id: str, start: Mapping[str, Any]) -> Any:
        out = None
        for h in live:
            out = h(run_id, start)
        return out
    return started
