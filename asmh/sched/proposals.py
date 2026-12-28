"""Proposal validation pipeline (S1.1.2 FR-CP-01, S1.6.6 FR-RT-14; LLD C02.9; A-PRN-1; K6 section 7).

A proposal is the only way an agent asks for a state change. C's run endpoint (EngineRunSink) hands every proposal
that arrives on a run's proposals endpoint to `ProposalPipeline.accept(run, proposal)` and records the returned K1
proposal-ack. Every check below runs before anything is committed, and any failure is a REJECTED ack with its
reasons (fail closed); nothing is retried here:

1. the envelope and the body of its kind are valid against K5 events/proposal (unknown fields refused);
2. the proposal belongs to this run: run id, task id, lease id and fencing token equal the run's current values,
   the run is live, and the task's CURRENT lease token is the proposal's fencing token (FR-CP-15);
3. the (role, task kind) pair of the proposing task is listed for the kind in proposal-kinds.yaml, and for
   VERIFICATION_JOB its assurance type too; a kind restricted to profiles needs one of them active;
4. a committer for the kind is composed; a kind whose owner has not delivered one is refused (never a no-op
   ACCEPTED);
5. the policy decision point decides `proposal.commit` (K6): only ALLOW commits; DENY, ASK or an unusable decision
   refuse;
6. the owner's committer validates the body semantically and commits through the transition engine; its refusal
   (validation, guard, conflict, policy) becomes the REJECTED ack.

Committers are owner code: this module only routes. A committer takes the ProposalContext (duck-typed: `proposal`,
`run`, `task`, `body`, `idempotency_key`) and returns a `Committed` or a mapping {entity, id, version}, so owners
need not import this module. `ProposalContext.task` is the proposing task's projection data
with its id, so a committer never re-derives who proposed. The composition root binds each kind to its owner's
service (C requirements, A planner admission and design-stage records, D protected tests and merge requests, B
memory and trace links)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Iterator, Mapping

from asmh.core.api import RUNTIME_PHASE, AsmhError, PolicyDenied, ReadView, ValidationError, check_proposal, proposal_form, proposal_kinds, record_digest, thaw
from asmh.schemas import k5
from asmh.sched.admission import PLANNING_MEMBERS
from asmh.sched.leases import lease_of

ENVELOPE = "events/proposal.schema.json"
LIVE_RUN = ("STARTING", "RUNNING", "RESUMING")


@dataclass(frozen=True)
class Committed:
    """What the committer committed: the K1 ack's `committed` reference."""
    entity: str
    id: str
    version: int


@dataclass(frozen=True)
class ProposalContext:
    proposal: Mapping[str, Any]
    run: Any                         # C's RunView: run_id, task_id, project_id, lease_id, fencing_token, revoked
    task: Mapping[str, Any]          # the proposing task's projection data plus "id" and "state"

    @property
    def body(self) -> Mapping[str, Any]:
        return self.proposal["body"]

    @property
    def idempotency_key(self) -> str:
        return self.proposal["idempotency_key"]


# FR-13-7: the sentences of a requirement and of a design's obligations are searched with word rules in the control plane's own process; their
# time grows with the square of the length, so the length has a bound where such a text comes in. An ordinary sentence has 50 to 300 characters
MAX_TEXT, MAX_TEXTS = 2_000, 20_000                          # characters: one text, and all texts of one requirement
_PROSE = frozenset({"requirement.draft", "requirement.derive", "constraint.add"})


def _texts(x: Any, at: str = "body") -> Iterator[tuple[str, str]]:
    if isinstance(x, str):
        yield at, x
    elif isinstance(x, (Mapping, list, tuple)):
        for k, v in x.items() if isinstance(x, Mapping) else enumerate(x):
            yield from _texts(v, f"{at}/{k}")


def too_long(kind: str, body: Any) -> str | None:
    """Why a proposal's texts are not read at all: asked before the first check that reads them (the stage's own checks, the pipeline)."""
    if kind == "design_compilation.submit":
        of = body.get("compilation") if isinstance(body, Mapping) else None
        texts = list(_texts(of.get("test_obligations"), "test_obligations")) if isinstance(of, Mapping) else []
    elif kind in _PROSE:
        texts = list(_texts(body))
        if (n := sum(len(t) for _at, t in texts)) > MAX_TEXTS:
            return f"the texts of this proposal have {n} characters together, more than {MAX_TEXTS}: propose several requirements"
    else:
        return None
    return next((f"{at} has {len(t)} characters, more than {MAX_TEXT}: say it shorter, or in several criteria or obligations"
                 for at, t in texts if len(t) > MAX_TEXT), None)


Committer = Callable[[ProposalContext], Committed]
Decide = Callable[[Mapping[str, Any]], Mapping[str, Any]]


def committed_profiles(project_data: Mapping[str, Any] | None) -> tuple[str, ...]:
    """Checkpoint 22 full review Fe2e-05: a project's active profiles are its committed K5 ``profile_ids`` (K4
    ProjectCreate requires them; absent or empty = no profile). A value that is not a list of profile ids is an unknown
    profile: refused (PolicyDenied, fail closed), never read as "no profile"."""
    ids = (project_data or {}).get("profile_ids")
    if ids is None:
        return ()
    if isinstance(ids, (str, bytes, Mapping)) or not isinstance(ids, (list, tuple)) or \
            not all(isinstance(x, str) and x.strip() for x in ids):
        raise PolicyDenied(f"the project's profile_ids {ids!r} are not a list of profile ids: its profile is unknown "
                           f"(fail closed)")
    return tuple(ids)


class ProposalPipeline:
    """C02.9 over committed state. `committers` maps a proposal kind to its owner's committer; `decide` is B's policy
    decision point (PolicyEngine.decide); `profiles_of(project_id)` gives the active profiles (K6 input and the
    profile restriction of a kind; none given: the project's committed profile_ids, Fe2e-05); `budget_of(view,
    run_id)` the run's remaining USD, when known."""

    phase = RUNTIME_PHASE

    def __init__(self, store: Any, *, committers: Mapping[str, Committer], decide: Decide,
                 clock: Callable[[], datetime], profiles_of: Callable[[str], Any] | None = None,
                 budget_of: Callable[[ReadView, str], float | None] | None = None, phase: int = RUNTIME_PHASE):
        self.kinds, self.phase = proposal_kinds(phase), phase
        unknown = set(committers) - set(self.kinds)
        if unknown:
            raise ValueError(f"committers for kinds the contract does not list: {sorted(unknown)}")
        self.store, self.committers, self.decide = store, dict(committers), decide
        self.clock, self.profiles_of, self.budget_of = clock, profiles_of, budget_of
        self._envelope = k5().validator(ENVELOPE)

    # ------------------------------------------------------------------------------------------------ accept
    def accept(self, run: Any, proposal: Mapping[str, Any]) -> dict[str, Any]:
        pid = proposal.get("proposal_id") if isinstance(proposal, Mapping) else None
        try:
            ctx, errors = self._admit(run, proposal)
        except AsmhError as e:                       # a store refusal while reading is a refusal, never a pass
            ctx, errors = None, [str(e)]
        if errors:
            return _rejected(pid, errors)
        try:
            committed = self.committers[ctx.proposal["kind"]](ctx)
        except AsmhError as e:
            failed = [str(f) for f in ((getattr(e, "extensions", None) or {}).get("failed") or ())]
            return _rejected(pid, [f"{type(e).__name__}: {e}", *failed])
        if isinstance(committed, Mapping) and {"entity", "id", "version"} <= set(committed):
            committed = Committed(str(committed["entity"]), str(committed["id"]), int(committed["version"]))
        if not isinstance(committed, Committed):
            return _rejected(pid, ["committer returned no committed reference (fail closed)"])
        return {"proposal_id": pid, "status": "ACCEPTED",
                "committed": {"entity": committed.entity, "id": committed.id, "version": int(committed.version)}}

    def _admit(self, run: Any, p: Mapping[str, Any]) -> tuple[ProposalContext | None, list[str]]:
        if not isinstance(p, Mapping):
            return None, ["proposal is not an object"]
        env = thaw(p)
        if env.get("kind") == "task_graph.update" and isinstance(env.get("body"), dict):
            # CR-0013: the planning members are validated against the overlay by the committer (body_problems); the
            # frozen envelope checks everything else of the body.
            env["body"] = {k: v for k, v in env["body"].items() if k not in PLANNING_MEMBERS}
        # CR-0020: the startup-setting fields (design `configuration`, obligation `launch_settings`, protected-test
        # `launch`) are validated against D's overlay by the committers (design committer: validate_design_compilation;
        # protected store: validate_protected_test); the frozen envelope checks everything else of the body.
        body = env.get("body")
        if env.get("kind") == "design_compilation.submit" and isinstance(body, dict) \
                and isinstance(body.get("compilation"), dict):
            comp = {k: v for k, v in body["compilation"].items() if k != "configuration"}
            if isinstance(comp.get("test_obligations"), list):
                comp["test_obligations"] = [{k: v for k, v in o.items() if k != "launch_settings"}
                                            if isinstance(o, dict) else o for o in comp["test_obligations"]]
            env["body"] = dict(body, compilation=comp)
        elif env.get("kind") == "protected_test.submit" and isinstance(body, dict) and isinstance(body.get("test"), dict):
            # CR-0022: the protected test's `disk` expectation is D's overlay too (validate_protected_test)
            env["body"] = dict(body, test={k: v for k, v in body["test"].items() if k not in ("launch", "disk")})
        form = (proposal_form(env["kind"], self.phase) if isinstance(env.get("kind"), str) else None) or self._envelope      # CR-0150
        errs = sorted({f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
                       for e in form.iter_errors(env)})
        if errs:
            return None, ["schema: " + e for e in errs[:10]]
        try:
            check_proposal(thaw(p))                    # SR-00 (FR-CP-13): no field the control plane derives
        except ValidationError as e:
            return None, [str(x) for x in (e.extensions or {}).get("errors") or [e.detail]][:10]
        if long := too_long(p["kind"], p.get("body")):
            return None, [long]
        # 2. the run and its lease
        if getattr(run, "revoked", True):
            return None, ["run is not live: its authority is revoked"]
        for field, have in (("run_id", run.run_id), ("task_id", run.task_id), ("lease_id", run.lease_id),
                            ("fencing_token", run.fencing_token)):
            if p[field] != have:
                return None, [f"{field} does not match the run's current value (FR-CP-15)"]
        with self.store.read() as u:
            view = ReadView(u)
            t = u.projections.get("task", run.task_id)
            r = u.projections.get("execution_run", run.run_id)
            pj = u.projections.get("project", run.project_id) if run.project_id else None
            remaining = self.budget_of(view, run.run_id) if self.budget_of else None
        if t is None or r is None or pj is None:
            return None, ["task, run or project not found"]
        td = thaw(t.data)
        if r.state not in LIVE_RUN or td.get("current_run_id") != run.run_id:
            return None, [f"run {run.run_id} is {r.state}, not the task's live run"]
        if td.get("lease_token") != p["fencing_token"] or td.get("project_id") != run.project_id:
            return None, ["fencing token is not the task's current lease token (FR-CP-15)"]
        if not lease_of(td).live(self.clock().timestamp()):
            # checkpoint 22 Fcore-05: the token alone is not authority; an expired lease ended it (FR-CP-15)
            return None, ["lease expired: worker authority has ended (FR-CP-15)"]
        # 3. who may propose this kind
        kind = p["kind"]
        entry = self.kinds[kind]
        role, task_kind = td.get("role"), td.get("kind")
        if role not in entry["roles"] or task_kind not in entry["task_kinds"]:
            return None, [f"{kind} is not permitted for role {role!r} on a {task_kind} task (proposal-kinds.yaml)"]
        if task_kind == "VERIFICATION_JOB" and td.get("assurance_type") not in entry.get("assurance_types", ()):
            return None, [f"{kind} is not permitted for assurance type {td.get('assurance_type')!r}"]
        try:
            profiles = list(self.profiles_of(run.project_id) or ()) if self.profiles_of is not None else \
                list(committed_profiles(thaw(pj.data)))
        except PolicyDenied as e:
            return None, [e.detail]
        # research_experiment (phase 2) is an execution profile: the run's own, written at its creation by the control plane
        if entry.get("profiles") and not set(entry["profiles"]) & {*profiles, r.data.get("profile")}:
            return None, [f"{kind} needs one of the profiles {entry['profiles']}"]
        # 4. an owner committer
        if kind not in self.committers:
            return None, [f"{kind}: no committer is composed in this phase (fail closed)"]
        # 5. K6 proposal.commit
        pd = thaw(pj.data)
        inp: dict[str, Any] = {
            "action": {"type": "proposal.commit", "target": f"{p['target']['entity']}",
                       "params": {"kind": kind}, "params_digest": record_digest({"kind": kind})},
            "subject": {"kind": "agent_role", "principal": f"{role}:{run.run_id}", "role": role, "run_id": run.run_id,
                        "task_id": run.task_id, "task_kind": task_kind, "fencing_token": p["fencing_token"]},
            "project": {"id": run.project_id, "profile": profiles, "risk_class": pd.get("risk_class"),
                        "lifecycle_state": pj.state},
            "data_classes": [],
            "context": {"time": self.clock().strftime("%Y-%m-%dT%H:%M:%SZ")},
            "history": {"prior_denials_same_params": 0}}
        if remaining is not None:
            inp["budget"] = {"remaining_usd": float(remaining)}
        try:
            decision = self.decide(inp)
        except Exception as e:  # noqa: BLE001 - an unreachable decision point never authorises (FR-POL-02)
            return None, [f"policy decision point failed: {type(e).__name__} (fail closed)"]
        if not isinstance(decision, Mapping) or decision.get("decision") != "ALLOW":
            got = decision.get("decision") if isinstance(decision, Mapping) else None
            reasons = list(decision.get("reasons") or ()) if isinstance(decision, Mapping) else []
            return None, [f"policy {got or 'no decision'}: {', '.join(map(str, reasons)) or 'no reason'}"]
        return ProposalContext(p, run, {**td, "id": run.task_id, "state": t.state}), []


# ---------------------------------------------------------------------------------------------- A's committers
def agent_of(ctx: ProposalContext) -> dict[str, str]:
    """The proposing run as a K5 principal (agent_role): records it commits name the run, never a human."""
    return {"id": f"{ctx.task.get('role')}:{ctx.run.run_id}", "kind": "agent_role"}


def _committed(entity: str, proj: Any) -> Committed:
    return Committed(entity, proj.entity_id, int(proj.version))


def planner_committers(engine: Any, leases: Any, capabilities: Any = None, *,
                       runtime_for_of: Callable[[], Any] | None = None,
                       call_reservation_of: Callable[[], Any] | None = None,
                       design_first: Callable[[Any, str, Mapping[str, Any]], list[str]] | None = None,
                       repair_refusal: Callable[[Any, str, Mapping[str, Any]], str | None] | None = None
                       ) -> dict[str, Committer]:
    """task_graph.update through A's PlannerAdmission (S1.2.4): the admission re-checks the lease and fencing token in
    its own transaction and commits all new tasks or none. The ack names the first new task (or, for a removal-only
    update, the planner task).

    CR-0013: the body may also carry the planner's capability list (`capabilities`) and the SR-24 candidates of a
    planning cycle (`planning_cycle`), validated against the CR-0013 overlay. They are committed first, in this order,
    through `capabilities` (A's ProjectCapabilities: statuses are never taken from the planner, SR-17; the selection is
    derived, never taken from the planner, SR-24), then the task graph is admitted against the derived selection.
    Without a composed `capabilities` a body carrying them is refused (fail closed).

    `runtime_for_of()`: the plane's current runtime selection (C's catalogue.select(task).runtime, or None while no
    runtime is composed), read at each submission; admission check 9 refuses a task no composed runtime could lease.
    `call_reservation_of()`: the plane's per-call reservation port (task -> amounts one model call reserves), read
    the same way; check 9 refuses a task budget that cannot hold MIN_RUN_CALLS such calls.
    `design_first`: admission check 10 (phase 2 S2.2.4), None = not composed. `repair_refusal`: R31 INC-b (phase 6), as in PlannerAdmission."""
    from asmh.sched.admission import PLANNING_MEMBERS, PlannerAdmission, Rejected, body_problems
    admission = PlannerAdmission(engine, leases, design_first=design_first, repair_refusal=repair_refusal)

    def task_graph_update(ctx: ProposalContext) -> Committed:
        body = thaw(ctx.body)
        planning = {k: body.pop(k) for k in PLANNING_MEMBERS if k in body}
        if planning:
            errs = body_problems({**body, **planning})
            if errs:
                raise Rejected(errs)
            if "capabilities" in planning and ctx.task.get("kind") == "OPERATIONS":
                raise Rejected(["R31: the OPERATIONS task of an incident plans repairs; it does not define the project's capabilities"])
            if capabilities is None:
                raise Rejected(["the capability register is not composed: capabilities and planning_cycle are "
                                "refused (fail closed)"])
            admission.leases.lease_live(ctx.run.task_id, ctx.proposal["fencing_token"])
            pid, actor = ctx.run.project_id, agent_of(ctx)
            if "capabilities" in planning:
                capabilities.define(pid, planning["capabilities"], actor=actor,
                                    idempotency_key=f"{ctx.idempotency_key}:capabilities")
            if "planning_cycle" in planning:
                capabilities.plan_cycle(pid, planning["planning_cycle"]["candidates"], actor=actor,
                                        idempotency_key=f"{ctx.idempotency_key}:planning_cycle")
        admission.runtime_for = runtime_for_of() if runtime_for_of is not None else None
        admission.call_reservation = call_reservation_of() if call_reservation_of is not None else None
        new = admission.submit(ctx.run.task_id, ctx.proposal["fencing_token"], body,
                               idempotency_key=ctx.idempotency_key)
        tid = new[0] if new else ctx.run.task_id
        with engine.store.read() as u:
            return _committed("task", u.projections.get("task", tid))
    return {"task_graph.update": task_graph_update}


def design_committers(engine: Any, clock: Callable[[], datetime], *, research_composed: bool = False,
                      compiler: Any = None, research: Callable[..., list[str]] | None = None) -> dict[str, Committer]:
    """DESIGN and RESEARCH artifacts of A's design stage (S1.16.1): every record is stored with the proposing run as
    its author and decides nothing by itself. A research plan resolves only with a GRANTED REVIEW bound to its
    digest, an ADR is accepted only by accept_adr (SR-04), and a design record makes the design compiler capability
    available only with a GRANTED REVIEW bound to the current record (MANUAL_DESIGN_RECORD before phase 2)."""
    from asmh.sched import design_stage as DS

    def iso() -> str:
        return clock().strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def research_plan(ctx: ProposalContext) -> Committed:
        plan = thaw(ctx.body["plan"])
        rec = DS.put_artifact(engine, DS.RESEARCH_PLAN, plan, project_id=ctx.run.project_id, actor=agent_of(ctx),
                              idempotency_key=ctx.idempotency_key)
        return _committed(f"record:{DS.RESEARCH_PLAN}", rec)

    def interface_contract(ctx: ProposalContext) -> Committed:
        with engine.store.read() as u:                      # findings the author alone can fix, told in-run
            from asmh.core.api import ReadView, ValidationError
            errs = DS.interface_contract_problems(ReadView(u), ctx.run.project_id, thaw(ctx.body["contract"]))
        if errs:
            raise ValidationError("; ".join(errs))
        rec = DS.put_artifact(engine, DS.INTERFACE_CONTRACT, thaw(ctx.body["contract"]), project_id=ctx.run.project_id,
                              actor=agent_of(ctx), idempotency_key=ctx.idempotency_key)
        return _committed(f"record:{DS.INTERFACE_CONTRACT}", rec)

    def adr_draft(ctx: ProposalContext) -> Committed:
        # checkpoint 22 Fcore-04 (equivalent defect, FR-SM-09): the ADR id is a function of the proposing run and the
        # proposal's idempotency key, so a retry after a crash between this commit and the run's ack answers the
        # committed ADR (before: a fresh id per attempt, a second ADR for one proposal)
        aid = _stable_id("art", "adr.draft", ctx.run.run_id, ctx.idempotency_key)
        with engine.store.read() as u:
            done = u.projections.get(f"record:{DS.ADR}", aid)
        if done is not None:
            keep = ("id", "version", "project_id", "data_class", "created_at", "created_by", "status")
            if {k: v for k, v in thaw(done.data).items() if k not in keep} != \
                    {k: v for k, v in thaw(ctx.body).items() if k not in keep}:
                from asmh.core.api import Conflict
                raise Conflict("idempotency key already used for a different ADR")
            return _committed(f"record:{DS.ADR}", done)
        adr = {**thaw(ctx.body), "id": aid, "version": 1, "project_id": ctx.run.project_id,
               "data_class": "SPEC", "created_at": iso(), "created_by": agent_of(ctx), "status": "PROPOSED"}
        with engine.store.read() as u:                      # findings the author alone can fix, told in-run
            from asmh.core.api import ReadView, ValidationError
            errs = DS.adr_submission_problems(ReadView(u), ctx.run.project_id, adr, now=clock(), **({} if research is None else {"research": research}))
        if errs:
            raise ValidationError("; ".join(errs))
        rec = DS.submit_adr(engine, adr, project_id=ctx.run.project_id, actor=agent_of(ctx),
                            idempotency_key=ctx.idempotency_key)
        return _committed(f"record:{DS.ADR}", rec)

    def design_compilation(ctx: ProposalContext) -> Committed:
        from asmh.core.api import ValidationError, new_id
        content = thaw(ctx.body["compilation"])
        if content.get("project_id") != ctx.run.project_id:
            raise ValidationError("the design compilation names another project")
        with engine.store.read() as u:
            from asmh.core.api import IDEMPOTENCY_SCOPE, ReadView
            cur = DS.current_design_record(ReadView(u), ctx.run.project_id)
            done = cur is not None and u.idempotency.get(
                IDEMPOTENCY_SCOPE, f"record:design_compilation:{cur.entity_id}:{ctx.idempotency_key}") is not None
        if done:
            # Fcore-04 (equivalent defect): this proposal is the current record already (committed before a crash
            # lost the ack): the same answer, never a stale-version refusal; another body under the key is refused
            if thaw(cur.data).get("content") != content:
                raise ValidationError("idempotency key already used for a different design compilation")
            return _committed("record:design_compilation", cur)
        with engine.store.read() as u:
            errs = DS.requirement_version_problems(ReadView(u), ctx.run.project_id, content)
            errs += DS.setting_reference_problems(ReadView(u), ctx.run.project_id, content)
            from asmh.req.api import approved_request_coverage_findings
            uncovered = approved_request_coverage_findings(ReadView(u), ctx.run.project_id)
        if uncovered:          # run 41: the designer cannot fix the spec; it says why the design must wait (CR-0021)
            errs.append("the APPROVED specification does not cover the accepted request yet, so no design can be "
                        "accepted (requirements must be approved or the owner must resolve the part first): "
                        + "; ".join(uncovered[:8]))
        from asmh.verify.api import validate_design_compilation      # K5 + D's CR-0020 overlay (the envelope skips it)
        shape = validate_design_compilation(content)
        errs += shape or DS.configuration_problems(content, phase=engine.deployed_phase)
        refusal = _stable_id("art", "design.refusal", ctx.run.run_id, ctx.idempotency_key)
        unsaid: list[dict[str, str]] = []
        if not shape:                                # E2E-05: a contract its route cannot take as it is written
            with engine.store.read() as u:
                view = ReadView(u)
                texts = DS.approved_criterion_texts(view, ctx.run.project_id)
                slips, unsaid = DS.contract_slips(content, criteria_texts=texts), DS.unsaid_words(content, criteria_texts=texts)
                codes = {getattr(why, "code", None) for why in DS.open_slips(content, criteria_texts=texts)}
                # V-RCA-01: asked often enough what the effect is: the design is recorded as it is and the owner is asked (capability_gaps)
                if errs or not codes <= DS.UNSAID or not DS.unsaid_too_often(view, ctx.run.project_id, refusal, unsaid):
                    only_words = not errs and codes and codes <= DS.UNSAID
                    errs += [DS.say_it_again(view, ctx.run.project_id, refusal), *slips] if only_words else slips
        if errs:                                     # told in run: only the author can fix what the design binds
            DS.record_design_refusal(engine, ctx.run.project_id, refusal, content, errs, unsaid=unsaid,
                                     run_id=ctx.run.run_id, actor=agent_of(ctx))
            raise ValidationError("; ".join(errs))
        with engine.store.read() as u:
            withdrawn = DS.said_then_withdrawn(ReadView(u), ctx.run.project_id, content)      # V-RCA-02: the reviewer sees it
        rid = cur.entity_id if cur is not None else new_id("art")      # one current record per project, versioned
        rec = engine.put_record("design_compilation", rid, {"project_id": ctx.run.project_id, "content": content,
                                                             "submitted_by": agent_of(ctx),
                                                             **({"said_then_withdrawn": withdrawn} if withdrawn else {})},
                                project_id=ctx.run.project_id, actor=agent_of(ctx), idempotency_key=ctx.idempotency_key,
                                expected_version=cur.version if cur is not None else 0)
        return _committed("record:design_compilation", rec)

    def compiled_design(ctx: ProposalContext) -> Committed:
        """Phase 2 (C10): the submission is the planner's proposal; the compiler's output is the design record."""
        return _committed("record:design_compilation", compiler.commit(
            ctx.run.project_id, ctx.body["compilation"], by=agent_of(ctx), run_id=ctx.run.run_id,
            task_id=ctx.run.task_id, idempotency_key=ctx.idempotency_key))

    out = {"research_plan.update": research_plan, "interface_contract.update": interface_contract,
           "adr.draft": adr_draft, "design_compilation.submit": design_compilation if compiler is None else compiled_design}
    if research_composed:            # C09's controller commits research_plan.update with SR-09 (asmh.research.api)
        del out["research_plan.update"]
    return out


def _stable_id(prefix: str, *parts: str) -> str:
    """A K5 id that is a function of `parts` (same proposal, same id)."""
    import hashlib
    from asmh.core.api import new_id
    h = hashlib.sha256("\0".join(parts).encode()).digest()
    return new_id(prefix, ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def _rejected(pid: Any, errors: list[str]) -> dict[str, Any]:
    return {"proposal_id": pid, "status": "REJECTED", "errors": [{"message": str(m)[:2000]} for m in errors]}


__all__ = ["Committed", "Committer", "ProposalContext", "ProposalPipeline", "agent_of", "committed_profiles", "design_committers",
           "planner_committers"]
