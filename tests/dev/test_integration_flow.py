"""Daily A-B-C-D integration checkpoint: minimal end-to-end flow on the composed workstreams (owner review
2026-12-12 item 6). Runs only on the integration composition (phase1/ws-exit-integration), where every package exists.

One composition root wires the REAL components on one TransitionEngine:
  A  asmh.sched  scheduler guards, leases (fencing), project lifecycle, planner admission
  B  asmh.policy approval guards + in-transaction approval/escalation effects + ApprovalService (expiry)
  C  asmh.req    requirement guards + RequirementsService (discovery, drafts, SPEC submission)
  D  asmh.verify obligation derivation (independent verification) + diagnosis book and recovery routing
Everything else is a NAMED stand-in (STANDINS below, plus the runtime transitions R01/R03 and the control-plane
trigger step "approval granted -> Q02/P02"); the checkpoint report counts them, and they shrink as owners deliver.
Scenarios: request to leased build task; expired approvals; lease fencing; failure recovery and independent
verification; budget exhaustion (suspend + escalation); crash recovery on the SQLite store."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from pathlib import Path

import pytest

from asmh.core.api import (Command, Conflict, InMemoryStateStore, PreconditionFailed, SqliteStateStore,
                           TransitionEngine, new_id, record_digest, thaw)
from asmh.core.statemachines import k2
from asmh.core.transitions import rebuild
from asmh.policy.api import ApprovalGuards, ApprovalService, Directory, dispatch_by_machine, make_effects
from asmh.arch.api import CapabilityRegister, design_binds, design_record_digest
from asmh.req.api import REQUIREMENT_GUARDS, RequirementsService, requirement_binds
from asmh.sched.api import LeaseManager, PlannerAdmission, ProjectLifecycle, Scheduler, SchedulerGuards, fire_project
from asmh.sched.leases import lease_of
from asmh.verify.obligations import CONTROLLER as CONTROLLER_OBSERVED, verification_outcome
from asmh.verify.recovery import RECOVERY_GUARDS, DiagnosisBook, FailureFacts, route

ROOT = Path(__file__).resolve().parents[2]
K2 = k2()
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]
SVC = {"id": "asmh-control-plane", "kind": "service"}
VERIFIER = {"id": "asmh-verification-controller", "kind": "service"}
RUNTIME = {"id": "asmh-runtime-stand-in", "kind": "service"}
OWNER, PO = {"id": "olivia", "kind": "human"}, {"id": "pat", "kind": "human"}
REVIEWER, DESIGNER = {"id": "rita", "kind": "human"}, {"id": "dana", "kind": "human"}
DIRECTORY = Directory({"olivia": {"kind": "human", "roles": ["owner"]},
                       "pat": {"kind": "human", "roles": ["product_owner"]},
                       "rita": {"kind": "human", "roles": ["reviewer"]},
                       "builder-1": {"kind": "agent_role", "roles": ["owner"]}})
BUDGET = {"tokens": 1000, "cost_usd": 0.1, "wall_seconds": 600}
MAX_ATTEMPTS = 3

# Predicates with no owning implementation on any workstream branch yet get a stand-in that returns True and records
# that it was used; the checkpoint report lists them (they shrink as owners deliver). The flow below may rely only
# on the stand-ins in FLOW_STANDINS: test_flow_relies_only_on_the_declared_standins keeps that list honest.
FLOW_STANDINS = frozenset({
    "adrs_accepted", "arch_checks_registered", "architecture_selected", "attempts_remaining", "budget_reserved",
    "checkpoint_current", "defect_cap_not_reached", "design_coverage_complete",
    "evidence_current_signed", "interface_reviews_resolved", "no_research_required", "no_unresolved_gap",
    "proposals_settled", "protected_suite_ready", "repairable_class", "run_result_valid", "runtime_negotiable", "terminal_condition"})
USED_STANDINS: set[str] = set()


def standin(name):
    def guard(ctx):
        USED_STANDINS.add(name)
        return True
    return guard


class Clock:
    def __init__(self):
        self.at = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)

    def dt(self):
        return self.at

    def ts(self):
        return self.at.timestamp()

    def iso(self):
        return self.at.strftime("%Y-%m-%dT%H:%M:%SZ")

    def advance(self, **kw):
        self.at += timedelta(**kw)


class BApprovalsPort:
    """Composition adapter: C's ApprovalPort onto B's ApprovalService. C binds a content digest; B binds a canonical
    mapping, so the mapping is {"artifact_digests": [<C digest>]} and the subject's binds provider returns the same
    shape from current state."""

    def __init__(self, platform):
        self.p = platform

    def request(self, kind, subject, *, binds_digest, requested_by, must_acknowledge=()):
        return self.p.approvals.request(project_id=self.p.prj, kind=kind, scope={"action": f"approve.{kind}",
                                        "target": f"{subject['type']}/{subject['id']}"},
                                        binds={"artifact_digests": [binds_digest]}, subject=(subject["type"], subject["id"]),
                                        requested_by={"id": requested_by, "kind": "agent_role"},
                                        required_acknowledgements=list(must_acknowledge))


class Jobs:                            # D's review-job port is not on a branch yet (S1.9.1): records the orders
    def __init__(self):
        self.ordered = []

    def order_review(self, subject, *, rubric_family):
        self.ordered.append((thaw(subject), rubric_family))
        return new_id("tsk")


def create_run(ctx):                   # run.create_or_resume: no owner yet (runtime manager); creates the run record
    r = new_id("run")
    ctx.put_entity("execution_run", r, "REQUESTED", {"task_id": ctx.entity_id, "project_id": ctx.command.project_id}, 0)
    ctx.patch(current_run_id=r)


class Platform:
    def __init__(self, store, clock=None):
        self.store, self.clock = store, clock or Clock()
        self.owners: dict[str, list[str]] = {}
        providers = {
            "project": lambda view, pid: ({"artifact_digests": [d["discovery_report_digest"]]}
                                          if (d := view.projection("project", pid).data).get("discovery_report_digest")
                                          else None),
            "requirement": requirement_binds,                                  # C owns this binds provider
            "artifact": design_binds,                                          # C: design-compilation records
            "task": lambda view, tid: {"artifact_digests": [record_digest({"task": tid})]}}
        self.leases = LeaseManager(None, clock=self.clock.ts, ttl=300)
        self.life = ProjectLifecycle()
        b = ApprovalGuards(DIRECTORY, providers, clock=self.clock.dt)
        self.book = DiagnosisBook(project_id="", clock=self.clock.iso)
        guards: dict = {}
        for owner, part in (("A", self.leases.guards()), ("A", SchedulerGuards().predicates()),
                            ("A", self.life.predicates()), ("B", b.guards()),
                            ("B", {n: dispatch_by_machine(n, ps) for n, ps in b.machine_scoped().items()}),
                            ("C", REQUIREMENT_GUARDS), ("C", CapabilityRegister().guards()),
                            ("D", self.d_guards())):
            for name, fn in part.items():
                self.owners.setdefault(name, []).append(owner)
                guards[name] = fn
        self.standins = sorted(PREDICATES - set(guards))
        for name in self.standins:
            guards[name] = standin(name)
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(self.leases.effects())
        effects.update(self.life.effects())
        effects.update(make_effects(providers, clock=self.clock.dt))
        effects["run.create_or_resume"] = effects["run.create_restart"] = create_run
        self.eng = TransitionEngine(store, guards=guards, effects=effects)
        self.leases.engine = self.life.engine = self.eng
        self.approvals = ApprovalService(self.eng, clock=self.clock.dt)
        self.jobs = Jobs()
        self.req = RequirementsService(self.eng, approvals=BApprovalsPort(self), jobs=self.jobs, clock=self.clock.iso)
        self.prj = None

    # ---------------------------------------------------------------- D, wired to controller-owned task data
    def _facts(self, task):
        f = thaw(task.data).get("last_failure")
        return None if f is None else FailureFacts(task.entity_id, f["attempt"], f["candidate"],
                                                   tuple(f["observed"]))

    def d_guards(self):
        def verified(key):
            def guard(ctx):
                obs = thaw(ctx.entity.data).get("obligation_set")
                if obs is None or obs.get("by") != VERIFIER["id"]:
                    return False, "no obligation set recorded by the verification controller"
                out = verification_outcome(obs["expected"], obs["observed"], ctx.entity.data.get("kind"),
                                           {"source_commit": obs["candidate"]})
                return out.guards[key], "; ".join(out.reasons)
            return guard

        def recovery(name):
            def guard(ctx):
                facts = self._facts(ctx.entity)
                diag = self.book.current_for(facts) if facts else None
                attempts = int(ctx.entity.data.get("attempts", 0))
                if name == "recovery_allows_retry":
                    return RECOVERY_GUARDS[name](diag)
                if name == "replan_class":
                    return RECOVERY_GUARDS[name](diag, ctx.entity.data.get("failure_class"))
                return RECOVERY_GUARDS[name](diag, attempts, MAX_ATTEMPTS)
            return guard
        return {"obligations_complete": verified("obligations_complete"),
                "mandatory_obligations_pass": verified("mandatory_obligations_pass"),
                **{n: recovery(n) for n in RECOVERY_GUARDS}}

    # ---------------------------------------------------------------- helpers
    def proj(self, machine, eid):
        with self.store.read() as u:
            return u.projections.get(machine, eid)

    def state(self, machine, eid):
        return self.proj(machine, eid).state

    def fire(self, machine, eid, tid, actor=SVC, token=None, **kw):
        p = self.proj(machine, eid)
        return self.eng.transition(Command(machine, eid, tid, p.version, actor, new_id("evt"), self.prj,
                                           fencing_token=token, **kw))

    def controller_record(self, task_id, **data):
        p = self.proj("task", task_id)
        self.eng.record_data("task", task_id, data, expected_version=p.version, project_id=self.prj, actor=VERIFIER,
                             note="verification controller record")

    def tasks(self, kind=None):
        with self.store.read() as u:
            return [t for t in u.projections.list("task") if kind is None or t.data.get("kind") == kind]

    def task_of(self, kind):
        (t,) = self.tasks(kind)
        return t

    def listing(self, machine):
        with self.store.read() as u:
            return list(u.projections.list(machine))

    def tick(self):
        return Scheduler(self.eng, self.prj).tick()

    def grant(self, rid, who=OWNER):
        rec = self.approvals.record(rid)
        return self.approvals.grant(rid, who, rec["binds_digest"])


def crit(then="the expense status is APPROVED and an audit entry is recorded"):
    return {"given": "a manager with a pending expense of 120 EUR", "when": "the manager approves it", "then": then}


REVIEW = {"rounds": 0, "unambiguity": "PASS", "completeness": "PASS", "consistency": "PASS", "testability": "PASS",
          "findings": []}


def discovery_report(project_id):
    r = json.loads((ROOT / "asmh/schemas/examples/artifacts/discovery-report/valid-full.json").read_text())
    r.update(project_id=project_id,
             users=[{"persona": "manager", "goals": ["approve fast"], "pains": ["email"]}],
             journeys=[{"id": "J1", "persona": "manager", "steps": ["open", "approve"], "success_signal": "approved"}],
             success_metrics=[{"id": "M1", "metric": "approval time", "target": "< 1 day", "measurement": "audit"}],
             requirement_seeds=[{"title": "Approval", "journey_ids": ["J1"], "metric_ids": ["M1"]}])
    return {"report": r}


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


# ------------------------------------------------------------------------------------------------ flows


def to_requirements(p):
    """INTAKE -> DISCOVERY -> REQUIREMENTS through real P01 / C discovery / B DISCOVERY approval / P02."""
    p.prj = new_id("prj")
    p.book.project_id = p.prj
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data={"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW"})
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    disc = p.task_of("DISCOVERY")
    assert disc.state == "LEASED"
    apr = p.req.submit_discovery({**thaw(disc.data), "id": disc.entity_id}, discovery_report(p.prj), brownfield=False)
    with pytest.raises(PreconditionFailed):
        fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02-early")           # no grant yet: B refuses
    p.grant(apr)
    fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02")                     # trigger step: approval granted
    assert p.state("project", p.prj) == "REQUIREMENTS"
    p.tick()
    return p.task_of("ELICITATION")


def approved_requirement(p, elic):
    task = {**thaw(elic.data), "id": elic.entity_id}
    rid = p.req.draft(task, {"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                             "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                             "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "2.1"}],
                             "assumption_ids": []}, idempotency_key="d1")
    assert p.req.submit_spec(rid, review=REVIEW, elicitation_report=None, idempotency_key="s1") == "PROPOSED"
    apr = p.proj("requirement", rid).data["pending_spec_approval"]              # created by B's in-txn effect
    return rid, apr


def manual_design(p, content, *, rid=None, version=0, review=True):
    """Before phase 2 the design compiler is not deployed: a human writes the design-compilation record (A's
    put_record) and a reviewer GRANTS a REVIEW approval bound to its digest (B), which C's capability_available reads."""
    rid = rid or new_id("art")
    rec = p.eng.put_record("design_compilation", rid, {"project_id": p.prj, "content": content}, project_id=p.prj,
                           actor=DESIGNER, idempotency_key=new_id("evt"), expected_version=version)
    if review:
        apr = p.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW",
                                  "target": f"artifact/{rid}"}, binds={"artifact_digests": [design_record_digest(rec.data)]},
                                  subject=("artifact", rid), requested_by=SVC, required_role="reviewer")
        p.grant(apr, REVIEWER)
    return rid


def to_implementation(p):
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)                 # B's Q01 effect asks for the owner (required_role); product_owner is refused
    p.fire("requirement", rid, "Q02")                                           # trigger step: approval granted
    fire_project(p.eng, p.prj, "P04", actor=SVC, key="p04")
    assert p.state("project", p.prj) == "DESIGN"
    p.tick()
    design = p.task_of("DESIGN")
    assert design.state == "LEASED" and thaw(design.data["requirement_refs"]) == [{"id": rid, "version": 1}]
    with pytest.raises(PreconditionFailed, match="P07"):                       # C: no reviewed manual design yet
        fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07-early")
    manual_design(p, {"interfaces": ["POST /expenses/{id}:approve"], "requirements": [rid]})
    fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07")    # C capability register (MANUAL_DESIGN_RECORD) + stand-ins
    p.tick()
    planner = p.task_of("PLANNING")
    assert planner.state == "LEASED"
    adm = PlannerAdmission(p.eng, p.leases)
    item = {"client_ref": "impl-1", "objective": "o1", "completion_check": "approve endpoint tests pass",
            "kind": "IMPLEMENTATION", "role": "builder", "requirement_refs": [{"id": rid, "version": 1}],
            "acceptance_criteria_refs": [f"{rid}.AC1"], "depends_on": [], "required_policies": ["egress_control"],
            "risk_class": "LOW", "budget": BUDGET}
    (impl,) = adm.submit(planner.entity_id, planner.data["lease_token"],
                         {"objectives": ["o1"], "add_tasks": [item], "remove_task_ids": []}, idempotency_key="g1")
    return rid, impl


def run_task(p, tid):
    """LEASED -> RUNNING: the runtime transitions R01/R03 are stand-ins (adapter manager not composed yet)."""
    t = p.proj("task", tid)
    run, tok = t.data["current_run_id"], lease_of(t.data).token
    p.fire("execution_run", run, "R01", RUNTIME)
    p.fire("execution_run", run, "R03", RUNTIME)
    p.fire("task", tid, "T04", RUNTIME, token=tok)
    return tok


# ------------------------------------------------------------------------------------------------ tests


def test_every_predicate_has_one_owner_or_is_a_named_standin(store):
    p = Platform(store)
    shared = {n: o for n, o in p.owners.items() if len(o) > 1}
    assert shared == {}, f"predicates implemented by more than one workstream: {shared}"
    assert set(p.owners) | set(p.standins) == PREDICATES


def test_request_to_leased_build_task(store):
    p = Platform(store)
    rid, impl = to_implementation(p)
    assert p.state("task", impl) == "PENDING"
    p.tick()
    assert p.state("task", impl) == "LEASED"                                    # AUTH-2 on the real approval chain


def test_expired_spec_approval_blocks_approval_and_the_build(store):
    p = Platform(store)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.clock.advance(days=8)
    assert apr in p.approvals.expire_due()                                      # B, run from the scheduler slot
    assert p.approvals.record(apr)["state"] == "EXPIRED"
    with pytest.raises(Conflict):
        p.grant(apr, OWNER)                                                     # expiry counts as deny
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", rid, "Q02")
    with pytest.raises(PreconditionFailed):
        fire_project(p.eng, p.prj, "P04", actor=SVC, key="p04")                 # no approved requirement


def test_grant_after_expiry_is_refused_before_the_expiry_job_runs(store):
    p = Platform(store)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.clock.advance(days=8)                                                     # expired, not yet marked EXPIRED
    with pytest.raises(Conflict, match="expired"):
        p.grant(apr, OWNER)
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", rid, "Q02")


def test_approval_bound_to_old_content_does_not_approve_the_new_content(store):
    p = Platform(store)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    r = p.proj("requirement", rid)                                              # content changes after the grant
    p.eng.record_data("requirement", rid, {"statement": "A manager can approve ANY expense."},
                      expected_version=r.version, project_id=p.prj, actor=SVC, note="edited after grant")
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", rid, "Q02")                                       # B: binds digest is not current


def test_lease_fencing_refuses_the_old_holder_after_expiry_and_release(store):
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.clock.advance(seconds=301)
    with pytest.raises(Conflict, match="expired"):
        p.leases.lease_live(impl, tok)                                          # authority ends at expiry
    assert p.leases.reap() == [impl] and p.state("task", impl) == "READY"
    p.tick()
    t = p.proj("task", impl)
    new_tok, run = lease_of(t.data).token, t.data["current_run_id"]
    assert new_tok == tok + 1 and t.state == "LEASED"
    p.fire("execution_run", run, "R01", RUNTIME)
    p.fire("execution_run", run, "R03", RUNTIME)
    with pytest.raises(PreconditionFailed, match="T04"):
        p.fire("task", impl, "T04", RUNTIME, token=tok)                         # zombie worker refused
    p.fire("task", impl, "T04", RUNTIME, token=new_tok)                         # the current holder proceeds
    assert p.state("task", impl) == "RUNNING"
    with pytest.raises(Conflict, match="stale"):
        PlannerAdmission(p.eng, p.leases).submit(impl, tok, {"objectives": [], "add_tasks": [],
                                                              "remove_task_ids": []}, idempotency_key="z")


def verify(p, tid, outcome, channel=CONTROLLER_OBSERVED, candidate="c1"):
    rid = thaw(p.proj("task", tid).data["requirement_refs"])[0]["id"]
    expected = [{"id": "OB-1", "kind": "CRITERION", "ref": f"{rid}.AC1", "mandatory": True,
                 "requires_controller_observation": True}]
    observed = [{"obligation_id": "OB-1", "evidence_id": new_id("evd"), "outcome": outcome, "current": True,
                 "channel": channel, "candidate": candidate}]
    p.controller_record(tid, obligation_set={"by": VERIFIER["id"], "expected": expected, "observed": observed,
                                             "candidate": candidate})


def test_failure_recovery_and_independent_verification(store):
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)                             # run completed -> VERIFYING
    verify(p, impl, "FAIL")
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T12", VERIFIER)                                   # D: mandatory obligation failed
    p.fire("task", impl, "T13", VERIFIER)                                       # -> FAILED_RETRYABLE
    p.controller_record(impl, last_failure={"attempt": 1, "candidate": "c1", "observed": ["TEST_FAILED"]})
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T14", SVC)                                        # undiagnosed: no retry
    facts = FailureFacts(impl, 1, "c1", ("TEST_FAILED",))
    d = p.book.record(facts)
    assert route(d, attempts=1, max_attempts=MAX_ATTEMPTS).transition == "T14"
    p.fire("task", impl, "T14", SVC)                                            # diagnosed REPAIR -> READY
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "PASS", channel="CANDIDATE_REPORTED", candidate="c2")
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T12", VERIFIER)                                   # self-report never satisfies tier 2
    verify(p, impl, "PASS", candidate="c2")
    p.fire("task", impl, "T12", VERIFIER)
    assert p.state("task", impl) == "SUCCEEDED"


def test_policy_failure_escalates_instead_of_retrying(store):
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL")
    p.fire("task", impl, "T13", VERIFIER)
    p.controller_record(impl, last_failure={"attempt": 1, "candidate": "c1", "observed": ["POLICY_DENIED"]})
    p.book.record(FailureFacts(impl, 1, "c1", ("POLICY_DENIED",)))
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T14", SVC)
    p.fire("task", impl, "T15", SVC)                                            # ESCALATE -> FAILED_TERMINAL
    assert p.state("task", impl) == "FAILED_TERMINAL"
    assert any(a.data.get("kind") == "ESCALATION" for a in p.listing("approval"))


def test_budget_exhaustion_suspends_the_run_and_escalates(store):
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T07", SVC, payload={"reason": "BUDGET_EXHAUSTED"})
    t = p.proj("task", impl)
    assert t.state == "SUSPENDED" and lease_of(t.data).lease_id is None         # authority released
    with pytest.raises(Conflict):
        p.leases.lease_live(impl, tok)
    esc = [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"]
    assert len(esc) == 1 and esc[0].state == "REQUESTED"                        # B's escalation.create
    p.tick()
    assert p.state("task", impl) == "SUSPENDED"                                 # the scheduler never leases it
    p.clock.advance(days=8)
    assert esc[0].entity_id in p.approvals.expire_due()                         # unanswered escalation expires
    assert p.state("task", impl) == "SUSPENDED"


def test_crash_recovery_resumes_from_disk(tmp_path):
    path = tmp_path / "s.db"
    s = SqliteStateStore(path)
    p = Platform(s)
    rid, impl = to_implementation(p)
    before = {m: {e.entity_id: (e.state, e.version) for e in p.listing(m)}
              for m in ("project", "requirement", "task", "approval")}
    s.close()
    s2 = SqliteStateStore(path)                                                 # process restart
    q = Platform(s2, p.clock)
    q.prj = p.prj
    after = {m: {e.entity_id: (e.state, e.version) for e in q.listing(m)}
             for m in ("project", "requirement", "task", "approval")}
    assert after == before
    with s2.read() as u:
        stored = u.projections.digest()
    assert rebuild(s2) == stored                                                # projections == replay of the log
    q.tick()
    assert q.state("task", impl) == "LEASED"                                    # work continues after the restart
    s2.close()


def test_flow_relies_only_on_the_declared_standins(store):
    """Runs last in this module: every stand-in the scenarios above used must be declared (and none stale)."""
    assert USED_STANDINS <= FLOW_STANDINS, f"undeclared stand-ins used: {sorted(USED_STANDINS - FLOW_STANDINS)}"


def test_design_changed_after_review_does_not_compile_without_a_new_review(store):
    """C's MANUAL_DESIGN_RECORD fallback reads B's approvals through the digest of A's put_record: editing the
    reviewed record makes the review stale, so P07 refuses until the new version is reviewed."""
    p = Platform(store)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    fire_project(p.eng, p.prj, "P04", actor=SVC, key="p04")
    d = manual_design(p, {"interfaces": ["POST /expenses"]})
    manual_design(p, {"interfaces": ["POST /expenses", "DELETE /expenses"]}, rid=d, version=1, review=False)
    with pytest.raises(PreconditionFailed, match="P07"):
        fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07-stale")
    manual_design(p, {"interfaces": ["POST /expenses", "DELETE /expenses"]}, rid=d, version=2)
    fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07")
    assert p.state("project", p.prj) == "IMPLEMENTATION"
