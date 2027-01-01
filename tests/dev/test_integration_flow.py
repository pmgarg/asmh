"""Daily A-B-C-D integration checkpoint: minimal end-to-end flow on the composed workstreams (owner review
2026-12-12 item 6). Runs only on the integration composition (phase1/ws-exit-integration), where every package exists.

The production composition root (asmh.sched.composition.ControlPlane) wires the REAL components on one
TransitionEngine; this module only adds the named stand-ins for predicates and effects no owner implements yet:
  A  asmh.sched  scheduler guards, leases (fencing), project lifecycle, task/run effects and guards, planner
                 admission, maintenance jobs, merge adapter over B's source track
  B  asmh.policy approval guards + in-transaction approval/escalation effects + ApprovalService (expiry)
  C  asmh.req    requirement guards + RequirementsService (discovery, drafts, SPEC submission)
  D  asmh.verify obligation derivation (independent verification) + persisted diagnosis book and recovery routing;
     asmh.gates  gate service registered on the outbox dispatcher
  C  asmh.api    the K4 API over the same composition
Everything else is a NAMED stand-in (FLOW_STANDINS below, plus the runtime transitions R01/R03 and the control-plane
trigger step "approval granted -> Q02/P02"); the checkpoint report counts them, and they shrink as owners deliver.
Scenarios: request to leased build task; expired approvals; lease fencing; failure recovery and independent
verification; budget exhaustion (suspend + escalation); crash recovery on the SQLite store."""
from __future__ import annotations

import functools
import inspect
import time
import json
import subprocess
import sys
import tempfile
from typing import Callable, Mapping
from datetime import datetime, timedelta, timezone

from pathlib import Path

import pytest

from asmh.core.api import workdirs
from asmh.core.api import (BudgetExhausted, PolicyDenied, bytes_digest, Conflict, InMemoryStateStore, PreconditionFailed, SqliteStateStore, Unavailable,
                           ValidationError, new_id, thaw)
from asmh.core.statemachines import k2
from asmh.core.transitions import Command, rebuild
from asmh.policy.api import Directory, HumanToken, canonical_binds
from asmh.arch.api import design_record_digest
from asmh.core.transitions import ReadView
from asmh.sched import design_stage as DS
from asmh.verify.protected_store import CONTROLLER as PROTECTED_CONTROLLER, ProtectedTestStore
from asmh.sched.api import PlannerAdmission, Scheduler, fire_project, sandbox_worker
from asmh.sched.composition import ControlPlane
from asmh.sched.integration.githost import MergeAdapter
from asmh.sched.leases import lease_of
from asmh.verify.obligations import CONTROLLER as CONTROLLER_OBSERVED
from asmh.verify.recovery import FailureFacts, route
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader  # noqa: E402 (the real isolated executor: required in CI)
from tests.dev.k5_fixtures import admit_synthetic, k5_project, k5_waiver, trust_synthetic_owner

ROOT = Path(__file__).resolve().parents[2]
K2 = k2()
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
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
PROJECT_BUDGET = {"tokens": 100000, "cost_usd": 5.0, "wall_seconds": 36000}
MAX_ATTEMPTS = 3

# Predicates with no owning implementation on any workstream branch yet get a stand-in that returns True and records
# that it was used; the checkpoint report lists them (they shrink as owners deliver). The flow below may rely only
# on the stand-ins in FLOW_STANDINS: test_flow_relies_only_on_the_declared_standins keeps that list honest.
FLOW_STANDINS = frozenset({"proposals_settled", "run_result_valid", "runtime_negotiable"})


# ------------------------------------------------------------------ test-only checkpoint composition (review A08)
# The production ControlPlane takes no stand-ins. The integration checkpoint and the cross-workstream flow tests still
# drive transitions whose predicates no workstream implements yet; this subclass, under tests/ and not packaged, is
# the only place that may supply them. Every stand-in is listed in `cp.standins`, may never replace an owned
# implementation (refused by the base class) and records each use in USED_STANDINS. Nothing that runs on a stand-in
# is demonstrated end to end: the checkpoint report lists them as not demonstrated.
USED_STANDINS: set[str] = set()


def standin(name):
    def guard(ctx):
        USED_STANDINS.add(name)
        return True
    return guard


def standin_effect(name):
    def effect(ctx):
        USED_STANDINS.add(name)
    return effect


class CheckpointControlPlane(ControlPlane):
    """ControlPlane plus declared stand-ins, for tests only."""

    def __init__(self, store, directory, clock, *, standin_guards: Mapping[str, Callable] | None = None,
                 standin_effects: Mapping[str, Callable] | None = None, enabled_phase: int | None = None, **kw):
        self._phase = enabled_phase                     # a later phase's machines, for tests of phases 3 to 6 only
        self._standin_guards = dict(standin_guards or {})
        self._standin_effects = dict(standin_effects or {})
        self.protected_stores: dict[str, ProtectedTestStore] = {}
        if kw.get("protected_root") is None and kw.get("verification_service") is None:                         # D's real store, one per project (not a stand-in)
            kw.setdefault("protected_store_of", self._protected_store)
        super().__init__(store, directory, clock, **kw)

    def _protected_store(self, project_id):
        if project_id not in self.protected_stores:
            self.protected_stores[project_id] = ProtectedTestStore(project_id, self.clock.iso,
                                                                   operator_allowed=self.operator_allowed)
        return self.protected_stores[project_id]

    def _enabled_phase(self):
        return super()._enabled_phase() if self._phase is None else self._phase

    def _standin_parts(self):
        return self._standin_guards, self._standin_effects


class Clock:
    def __init__(self, at: datetime = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)):
        self.at = at

    def dt(self):
        return self.at

    def ts(self):
        return self.at.timestamp()

    def iso(self):
        return self.at.strftime("%Y-%m-%dT%H:%M:%SZ")

    def advance(self, **kw):
        self.at += timedelta(**kw)


_PROBE = ControlPlane(InMemoryStateStore(), DIRECTORY, Clock())          # what no owner implements yet
UNOWNED_GUARDS, UNOWNED_EFFECTS = _PROBE.unowned_predicates, _PROBE.unowned_effects


class Jobs:                            # records review orders (D's ReviewJobService is composed in its own test)
    def __init__(self):
        self.ordered = []

    def order_review(self, subject, *, rubric_family, project_id=None):
        self.ordered.append((thaw(subject), rubric_family))
        return new_id("tsk")


ART = "sha256:" + "1" * 64
SUITE, ENV, POL = "sha256:" + "3" * 64, "sha256:" + "4" * 64, "sha256:" + "5" * 64


class Evidence:
    """B's signed evidence store for one platform: records produced by the controller's signing identity (synthetic
    keys from the identity_keys fixture), re-verified on every read; the versions in force are the test's."""

    def __init__(self, producer, verifier, root):
        self.producer, self.verifier, self.root = producer, verifier, root
        self.stores: dict = {}
        self.current: dict = {}
        self.opener = None                 # a protected plane's own store (its data protection's evidence_store)

    def store(self, pid):
        """One store per project (B's project-scoped EvidenceStore, review A11)."""
        from asmh.thread.api import EvidenceStore
        if pid not in self.stores:
            self.stores[pid] = self.opener(pid, self.verifier) if self.opener else \
                EvidenceStore(self.root / f"{pid}.sqlite", self.verifier, project_id=pid)
        return self.stores[pid]

    def revoked(self):
        return set().union(*(s.revoked_ids() for s in self.stores.values()))

    def close(self):
        for s in self.stores.values():
            s.close()

    def versions(self, pid, task_data):
        from asmh.thread.api import CurrentVersions
        c = self.current.get(pid) or {}
        return CurrentVersions(requirements=dict(c.get("requirements", {})), source_commit=c.get("commit"),
                               artifact_digests=frozenset([ART]), suites={"protected-ac1": SUITE},
                               environment_digest=ENV, policy_bundle_digest=POL)

    def append(self, pid, rid, commit, outcome, channel):
        eid = new_id("evd")
        rec = {"id": eid, "version": 1, "project_id": pid, "data_class": "EVIDENCE_AUDIT",
               "created_at": "2026-12-12T09:00:00.000Z", "created_by": dict(VERIFIER), "scope": "CRITERION",
               "subject": {"requirement": {"id": rid, "version": 1, "criterion_id": f"{rid}.AC1"},
                           "source_commit": commit, "artifact_digests": [ART]},
               "test_suite": {"tier": 2, "suite_id": "protected-ac1", "digest": SUITE}, "environment_digest": ENV,
               "policy_bundle": {"version": "1.0.0-phase1.1", "digest": POL},
               "verifier": {"kind": "service", "identity": VERIFIER["id"], "version": "0.1.0"},
               "execution_profile": "candidate_blackbox", "level": 3,
               "result": {"outcome": outcome, "details": "1/1", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
               "observation": {"channel": channel, "integrity": "NONE"}}
        self.store(pid).append_evidence(self.producer.produce(rec))
        return eid


class ProjectEvidencePath:
    """B's deployed signer path as a trial's evidence (checkpoint 19 section 9, H5): `path_of(project_id) ->
    (EvidenceProducer, EvidenceStore)`, e.g. lambda pid: asmh.thread.api.evidence_path_from_client(pid, client_dir,
    store_path=..., trust_policy=...). A trial has one project, so the producer is that project's; asking for a
    second project's producer is refused (the deployed signer issues per project and identity, LLD C19.3)."""

    def __init__(self, path_of):
        self.path_of, self.paths = path_of, {}

    def _path(self, pid):
        if pid not in self.paths:
            self.paths[pid] = tuple(self.path_of(pid))
        return self.paths[pid]

    def store(self, pid):
        return self._path(pid)[1]

    @property
    def producer(self):
        if len(self.paths) != 1:
            raise ValueError(f"the evidence producer is per project: {len(self.paths)} projects are bound")
        return next(iter(self.paths.values()))[0]

    def revoked(self):
        return set().union(*(s.revoked_ids() for _, s in self.paths.values()))

    def versions(self, pid, task_data):
        raise ValueError("a deployed evidence path has no stand-in versions: the trial composes D's providers")

    def close(self):
        for _, s in self.paths.values():
            getattr(s, "close", lambda: None)()


class Platform:
    def __init__(self, store, clock=None, evidence=None, directory=None, **cp_kw):
        self.store, self.clock = store, clock or Clock()
        self.jobs = Jobs()
        self.evidence = evidence
        if evidence is not None:
            cp_kw.setdefault("current_versions_of", evidence.versions)
            cp_kw.update(evidence_store_of=evidence.store, revoked_evidence=evidence.revoked)
        if "reviewer_trust" not in cp_kw:
            # CR-0029: a plane started again on the same store composes the reviewer register the earlier plane
            # composed for the synthetic owner keys that signed its data admissions (k5_fixtures.admit_synthetic)
            from tests.dev.k5_fixtures import composed_synthetic_trust
            if composed_synthetic_trust(store) is not None:
                cp_kw["reviewer_trust"] = composed_synthetic_trust(store)
        directory = directory or DIRECTORY           # a copy: a test that adds a person adds nobody to the next test's plane
        directory = type(directory)({k: dict(v) for k, v in directory.principals.items()})
        self.cp = CheckpointControlPlane(store, directory, self.clock, review_jobs=self.jobs,
                               standin_guards={n: standin(n) for n in UNOWNED_GUARDS     # a runtime's own guards
                                               if n not in (cp_kw.get("runtime_guards") or {})},  # are never stood in
                               standin_effects={n: standin_effect(n) for n in UNOWNED_EFFECTS}, **cp_kw)
        self.eng, self.leases, self.approvals, self.req = (self.cp.engine, self.cp.leases, self.cp.approvals,
                                                           self.cp.requirements)
        self.owners, self.standins = self.cp.owners, self.cp.standins
        self.prj = None

    def protected_store(self, project_id):
        """D's protected test store of the project (in memory, one per project; S1.9.2), held by the plane."""
        return self.cp.protected_store_of(project_id)

    def criteria(self):
        with self.store.read() as u:
            return DS.approved_criteria(ReadView(u), self.prj)

    @property
    def book(self):
        return self.cp.book(self.prj)

    # ---------------------------------------------------------------- helpers
    def proj(self, machine, eid):
        with self.store.read() as u:
            return u.projections.get(machine, eid)

    def state(self, machine, eid):
        return self.proj(machine, eid).state

    def fire(self, machine, eid, tid, actor=SVC, token=None, audit=True, **kw):
        """A K2 transition. T06 here stands in for the B2 result endpoint (R12 couples T06), which then has D's
        MonitorEnforcer audit the builder run (S1.9.4, asmh.adapters.runflow EngineRunSink._audit; this stand-in has no
        trajectory: nothing requested, PASS). T12 and the merge check refuse a builder run without that audit
        (checkpoint 28); ``audit=False`` leaves the window between the two writes open."""
        p = self.proj(machine, eid)
        res = self.eng.transition(Command(machine, eid, tid, p.version, actor, new_id("evt"), self.prj,
                                          fencing_token=token, **kw))
        if audit and machine == "task" and tid == "T06":
            t = self.proj("task", eid)
            if t.data.get("role") == "builder":
                from asmh.verify.api import TaskContext
                self.cp.monitor.audit(eid, t.data["current_run_id"], [], TaskContext())
        return res

    def report_defect(self, task_id):
        """D's DefectReportDesk (S1.9.3): the controller-side failure becomes the task's sanitized defect report;
        T13's real defect_cap_not_reached guard reads it."""
        from asmh.verify.api import Observation, ProtectedMaterial
        ref = thaw(self.proj("task", task_id).data["requirement_refs"])[0]
        obs = Observation(ref, f"{ref['id']}.AC1", "LOCAL_DEFECT", http_status=500, exception_type="KeyError",
                          exception_message="'currency'", interface="POST /expenses")
        mat = ProtectedMaterial.build(["expected-secret-total-1234"], ["def test_total():\n    assert total() == 1234"],
                                      ["test_total"], ["tests/test_total.py"])
        return self.cp.defects.deliver(task_id, obs, mat)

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
        if self.cp.phase2_research is not None:      # the conductor's order: the design stage selects a research task's
            self.cp.phase2_research.step(self.prj)   # depth (C09.1) before the scheduler may start it
            return self.cp.scheduler(self.prj).tick()                 # the plane's own: it ends the experiments nobody waits for
        return Scheduler(self.eng, self.prj).tick()

    def grant(self, rid, who=OWNER):
        rec, kept = self.approvals.record(rid), self.proj("approval", rid).data
        if (kept.get("subject") or {}).get("type") == "verification_methods":       # only a person's signature counts there
            from tests.dev.methods_signed import answer
            return answer(self.cp, {**thaw(kept), "id": rid})
        return self.approvals.grant(rid, who, rec["binds_digest"])


def crit(then="the expense status is APPROVED and an audit entry is recorded"):
    return {"given": "a manager with a pending expense of 120 EUR", "when": "the manager approves it", "then": then}


REVIEW = {"rounds": 0, "unambiguity": "PASS", "completeness": "PASS", "consistency": "PASS", "testability": "PASS",
          "findings": []}


REQUEST_TEXT: dict[str, str] = {}        # project id -> its request text, where it is not the flow's default


def project_request(project_id):
    """The project's ACCEPTED record:project_request (id, data as stored): C batch 22, K5 request_ref binding. The
    trial projects carry the trial product's request (TRIAL_REQUEST), which the real-model runs read."""
    import hashlib
    h = hashlib.sha256(f"project-request\0{project_id}".encode()).digest()
    rid = new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])
    return rid, {"artifact_type": "PROJECT_REQUEST", "project_id": project_id, "status": "ACCEPTED",
                 "text": REQUEST_TEXT.get(project_id,
                                          "An expense-approval HTTP API: submit, manager approve, audit log, file export."),
                 "submitted_by": {"id": "olivia", "kind": "human"}, "accepted_by": {"id": "olivia", "kind": "human"}}


def accept_request(eng, project_id):
    """Records the project's ACCEPTED request; returns its K5 request_ref {artifact_id, digest}."""
    from asmh.req.api import request_ref_of
    rid, data = project_request(project_id)
    return request_ref_of(eng.put_record("project_request", rid, data, project_id=project_id, actor=SVC,
                                         idempotency_key="request-accepted"))


def discovery_report(project_id):
    from asmh.req.api import request_ref_for
    r = json.loads((ROOT / "asmh/schemas/examples/artifacts/discovery-report/valid-full.json").read_text())
    r.update(project_id=project_id, request_ref=request_ref_for(*project_request(project_id)),
             produced_by={"principal": r["produced_by"]["principal"]},   # the example's placeholder run/task ids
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


def to_requirements(p, evaluation=None, admit=True):
    """INTAKE -> DISCOVERY -> REQUIREMENTS through real P01 / C discovery / B DISCOVERY approval / P02. With
    `evaluation` the trial runner creates the project as an evaluation project (CR-0012)."""
    from asmh.core.api import TRIAL_RUNNER
    p.prj = new_id("prj")
    ref = accept_request(p.eng, p.prj)
    p.eng.create("project", p.prj, project_id=p.prj, actor=TRIAL_RUNNER if evaluation else SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "request_ref": ref, "owner": "olivia",
                       "risk_class": "LOW", "budget": PROJECT_BUDGET, **({"evaluation": evaluation} if evaluation else {})}))
    # checkpoint 27 CP26-02 (CR-0025): phase 1 runs only on data a human owner admitted as synthetic or public; every
    # project of this flow is the synthetic expense-approval fixture, admitted by its owner
    if admit:                           # admit=False: an unadmitted project (test_cp27_phase1_data_admission)
        admit_synthetic(p.cp, p.prj, by=OWNER)
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    disc = p.task_of("DISCOVERY")
    assert disc.state == "LEASED"
    apr = p.req.submit_discovery({**thaw(disc.data), "id": disc.entity_id}, with_plan(p, discovery_report(p.prj)), brownfield=False)
    with pytest.raises(PreconditionFailed):
        fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02-early")           # no grant yet: B refuses
    p.grant(apr)
    fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02")                     # trigger step: approval granted
    assert p.state("project", p.prj) == "REQUIREMENTS"
    p.tick()
    return p.task_of("ELICITATION")


def stakeholder_map():
    """A minimal C06.7 stakeholder map: the owner is the consulted end user; every other class is not applicable."""
    from asmh.req.review import STAKEHOLDER_CLASSES
    return [{"class": c, "concerns": ["approve and track expenses"], "status": "CONSULTED", "stakeholder_ids": ["olivia"]}
            if c == "end_user" else {"class": c, "concerns": [], "status": "NOT_APPLICABLE",
                                     "reason": "single-team expense tool: no such stakeholder", "stakeholder_ids": []}
            for c in STAKEHOLDER_CLASSES]


def quality_review(p, reviewer=OWNER):
    """cp22 F-runtime-02 (C06.7, FR-RQ-13): the human REQUIREMENT_REVIEW of the project's CURRENT requirement set,
    every 29148 item PASS, granted by the reviewer; SPEC approval needs it. The stakeholder map is recorded first when
    the project has none (at discovery: DISCOVERY or REQUIREMENTS)."""
    from asmh.core.api import ReadView
    from asmh.req.api import current_review_set, quality_items
    with p.store.read() as u:
        has_map = u.projections.get("record:stakeholder_map", p.prj) is not None
    if not has_map:
        p.req.record_stakeholder_map(p.prj, stakeholder_map(), recorded_by=OWNER, idempotency_key=f"map-{p.prj}")
    with p.store.read() as u:
        entries, _, digest = current_review_set(ReadView(u), p.prj)
    _, apr = p.req.record_quality_review(p.prj, reviewer=reviewer,
                                         verdicts={i: {"verdict": "PASS", "evidence": f"checked {i}"}
                                                   for i in quality_items([e["id"] for e in entries])},
                                         idempotency_key=f"qr-{digest}")
    p.grant(apr, reviewer)
    return apr


def approved_requirement(p, elic, criterion=None, *further):
    task = {**thaw(elic.data), "id": elic.entity_id}
    rid = p.req.draft(task, {"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                             "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [criterion or crit(), *further],
                             "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                             "assumption_ids": []}, idempotency_key="d1")
    assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key="s1") == "PROPOSED"
    apr = p.proj("requirement", rid).data["pending_spec_approval"]              # created by B's in-txn effect
    quality_review(p)                                                           # C06.7 human REQUIREMENT_REVIEW
    return rid, apr


def approved_new_version(p, rid, statement="A manager can approve or reject a pending expense."):
    """C's new version of an APPROVED requirement (supersedes names the old one), proposed, SPEC-approved by the owner
    (B) and APPROVED by Q02: only then may the old version take Q04 (A's new_version_approved, S1.16.1)."""
    elic = p.tasks("ELICITATION")[0]
    task = {**thaw(elic.data), "id": elic.entity_id}
    new = p.req.new_version(rid, task, {"title": "Approve expense", "statement": statement, "kind": "FUNCTIONAL",
                                        "priority": "MANDATORY", "acceptance_criteria": [crit()],
                                        "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                                        "assumption_ids": []}, idempotency_key=f"v-{rid}")
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", rid, "Q04", OWNER)                                # successor not APPROVED yet
    assert p.req.submit_spec(new, review=p.req.current_review(new), elicitation_report=None, idempotency_key=f"s-{new}") == "PROPOSED"
    quality_review(p)                                                           # C06.7 human REQUIREMENT_REVIEW
    p.grant(p.proj("requirement", new).data["pending_spec_approval"], OWNER)
    p.fire("requirement", new, "Q02")
    return new


def compilation(p, interfaces=("IF-APPROVE",), kind=None):
    """A K5 design-compilation for the project's APPROVED criteria: every interface realises every criterion and has
    its own tier-2 obligation (each realiser covered, SR-01 JOINT), in one implementation step."""
    base = json.loads((ROOT / "asmh/schemas/examples/artifacts/design-compilation/valid-min.json").read_text())
    crits = p.criteria()
    if crits:      # each node names a real requirement of the project (C's id_refs refuses the example's placeholder)
        rid = sorted(crits)[0].rsplit(".", 1)[0]
        with p.store.read() as u:
            req = u.projections.get("requirement", rid)
        base["nodes"] = [dict(n, requirement={**n["requirement"], "id": rid,
                                              "version": req.data.get("version", req.version)}) for n in base["nodes"]]
    with p.store.read() as u:        # P07 compares the versions the design binds with the APPROVED versions
        versions = DS.approved_requirement_versions(ReadView(u), p.prj)
    base["requirement_versions"] = [{"id": k, "version": v} for k, v in sorted(versions.items())]
    iface, ob = base["interfaces"][0], base["test_obligations"][0]
    if kind:                                 # a read-only operation of the given kind (GET: no durable state)
        iface = dict(iface, kind=kind, semantics=dict(iface["semantics"], operation="GET /add"),
                     signature={"operation": "GET /add"})
    # D's capability register (composed at protected_test.submit): a tier-2 obligation is verified by a controller-
    # observed black-box test only when its interface is served over the network and its trigger is a call (the K5
    # example's UI_VIEW "x" with an EVENT trigger has no phase 1 route, so its tests were refused)
    served = (lambda i: {}) if kind else (lambda i: {"signature": {"operation": f"POST /{i[3:].lower()}"}})
    if p.cp.design_compiler is not None:          # phase 2: the signature the design compiler asks of an operation (SR-08)
        served = lambda i: {"kind": kind or "API_OPERATION", "signature": {  # noqa: E731
            "event_in": f"{i}.requested", "event_out": f"{i}.done",
            "operation": "GET /add" if kind else f"POST /{i[3:].lower()}"}}
        base["domain_profile"] = "GENERIC"
    ob = dict(ob, contract=dict(ob["contract"], trigger={"kind": "CALL", "ref": "x"}))
    base.update(project_id=p.prj, interfaces=[dict(iface, id=i, realises=crits, **served(i)) for i in interfaces],
                test_obligations=[dict(ob, id=f"TO-{i[3:]}", interfaces=[i], criteria=crits, tier=2)
                                  for i in interfaces],
                implementation_order=[{"interfaces": list(interfaces), "layer": "api", "step": 1}])
    return _with_settings(p, _by_operation(p, base) if kind else base)


def _by_operation(p, comp):
    """E2E-04: every criterion needs a test of its own, and a test exercises its obligation's operation, so the trial's
    design names each operation its criteria name: one interface and one obligation per request path, and the build and
    install scripts as CLI_COMMAND interfaces with a tier 1 obligation (CR-0018: the product journey's)."""
    import re
    with p.store.read() as u:
        when = {c["id"]: c.get("when", "") for r in u.projections.list("requirement") if r.state == "APPROVED"
                for c in thaw(r.data).get("acceptance_criteria") or ()}
    iface, ob = comp["interfaces"][0], comp["test_obligations"][0]
    by: dict = {}
    for c in iface["realises"]:
        m = re.search(r"\bGET (/\w+)", when.get(c, ""))
        by.setdefault(m.group(1) if m else None, []).append(c)
    if set(by) == {None}:                       # no criterion names a request: the one interface of the template
        return comp
    ifs, obs = [], []
    # phase 2: what the design compiler asks of a command's signature (SR-08); an operation keeps its own from `compilation`
    asked = {} if p.cp.design_compiler is None else {"command": "install.sh", "arguments": ["ARTIFACT", "TARGET"], "exit_codes": [0]}
    for path, crits in sorted(by.items(), key=lambda x: (x[0] != "/add", x[0] or "~")):
        iid = iface["id"] if path == "/add" else f"IF-{(path or '/scripts')[1:].upper()}"
        op = f"GET {path}" if path else "install.sh ARTIFACT TARGET"
        ifs.append(dict(iface, id=iid, realises=crits, semantics=dict(iface["semantics"], operation=op),
                        signature={**iface["signature"], "operation": op} if path else {"argv": op, **asked}, **({} if path else {"kind": "CLI_COMMAND"})))
        obs.append(dict(ob, id=f"TO-{iid[3:]}", interfaces=[iid], criteria=crits, tier=2 if path else 1,
                        contract=dict(ob["contract"], trigger={"kind": "CALL" if path else "CLI", "ref": op})))
    return dict(comp, interfaces=ifs, test_obligations=obs,
                implementation_order=[{"interfaces": [i["id"] for i in ifs], "layer": "api", "step": 1}])


def _with_settings(p, comp):
    """CR-0020: a criterion whose text names a startup setting ($PORT when set) is declared in `configuration` and
    gets its own tier-2 obligation that launches with that setting, as the design rule (A's P07 / committer) demands.
    A design with no such criterion is returned unchanged."""
    with p.store.read() as u:
        texts = {c["id"]: c for r in u.projections.list("requirement")
                 if r.data.get("project_id") == p.prj and r.state == "APPROVED"
                 for c in (r.data.get("acceptance_criteria") or ()) if isinstance(c, Mapping) and "id" in c}
    refs = DS.criterion_setting_refs(texts)
    if not refs:
        return comp
    names = sorted({n for v in refs.values() for n in v})
    iface = comp["interfaces"][0]["id"]
    comp = dict(comp, configuration=[{"name": n, "channel": "ENV", "type": "integer", "default": "8080",
                                      "criteria": sorted(c for c, v in refs.items() if n in v), "sensitive": False}
                                     for n in names])
    obs = [dict(o, criteria=[c for c in o["criteria"] if c not in refs]) for o in comp["test_obligations"]]
    obs = [o for o in obs if o["criteria"]]
    for c in sorted(refs):
        obs.append({**comp["test_obligations"][0], "id": f"TO-{iface[3:]}-{c.split('.')[-1]}", "interfaces": [iface],
                    "criteria": [c], "tier": 2, "launch_settings": sorted(refs[c])})
    return dict(comp, test_obligations=obs)


def protected_tests(p, content):
    """D's protected store admits one test per criterion of each obligation P07 asks for (SR-15, authored without the
    candidate; E2E-04: every criterion has a test of its own): tier 2, and tier 1 too where the design compiler writes the designs."""
    tiers = (2,) if p.cp.design_compiler is None else (1, 2)
    from tests.dev.test_verify_protected_store import BODY, ptest
    s = p.protected_store(p.prj)
    with p.store.read() as u:
        reqs = {r.entity_id: r for r in u.projections.list("requirement") if r.state == "APPROVED"}
    obligations = content.get("test_obligations") or []     # a free-form (non-K5) design has none: no tests
    have = s.obligation_readiness(PROTECTED_CONTROLLER, purpose="fixture",
                                  obligation_ids=[o["id"] for o in obligations])
    for o in obligations:
        if o.get("tier") not in tiers or have[o["id"]]:
            continue
        for c in o["criteria"]:
            req = reqs.get(c.split(".")[0])
            if req is None:                 # a criterion of no APPROVED requirement: no test (P07 stays closed)
                continue
            t = ptest(criterion=c, req=req.entity_id, oid=o["id"], interface=o["interfaces"][0], project_id=p.prj,
                      polarity=(o.get("contract") or {}).get("polarity") or "POSITIVE")
            t["requirement"]["version"] = req.data.get("version", 1)
            s.admit(PROTECTED_CONTROLLER, t, BODY, obligation=o, approved_criteria=p.criteria(),
                    critical=False)


def accepted_design(p, content=None, *, interfaces=("IF-APPROVE",)):
    """The design record P07 accepts on this plane, with its architecture checks and protected tests. Returns its id.
    Phase 1: the reviewed manual record. Phase 2 (C10): `content` is the planner's submission; the record, its obligations
    and its order are the design compiler's, and the design stage registers the checks and asks for the reviews."""
    if p.cp.design_compiler is None:
        return manual_design(p, content, interfaces=interfaces)
    rec = p.cp.design_compiler.commit(p.prj, content or compilation(p, interfaces), by=DESIGNER,
                                      idempotency_key=new_id("evt"))
    review_compiled_design(p, rec.entity_id)
    protected_tests(p, thaw(rec.data)["content"])
    return rec.entity_id


def review_compiled_design(p, rid):
    """The design stage asks for the reviews, the reviewer grants them, the stage then registers the checks."""
    p.cp.design_stage.step(p.prj)
    for a in p.listing("approval"):
        if a.state == "REQUESTED" and a.data["kind"] == "REVIEW" and a.data["required_role"] == "reviewer" \
                and a.data["subject"]["id"] == rid and a.data["subject"]["type"] != "verification_methods":
            p.grant(a.entity_id, REVIEWER)
    p.cp.design_stage.step(p.prj)
    from tests.dev.methods_signed import sign_methods
    sign_methods(p.cp, p.prj)


def review_design(p, rec, signed=True):
    """A reviewer GRANTS the REVIEW bound to this design record's digest."""
    apr = p.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW",
                              "target": f"artifact/{rec.entity_id}"},
                              binds={"artifact_digests": [design_record_digest(rec.data)]},
                              subject=("artifact", rec.entity_id), requested_by=SVC, required_role="reviewer")
    p.grant(apr, REVIEWER)
    if signed:
        from tests.dev.methods_signed import sign_methods
        sign_methods(p.cp, p.prj)
    return apr


def manual_design(p, content=None, *, interfaces=("IF-APPROVE",), rid=None, version=0, review=True, signed=True):
    """Before phase 2 the design compiler is not deployed: a human writes the design-compilation record (A's
    put_record, K5 content) and a reviewer GRANTS a REVIEW approval bound to its digest (B), which C's
    capability_available reads. The controller registers the architecture checks for that record (A) and D's
    protected store holds a usable test for each tier-2 obligation (SR-15)."""
    rid = rid or new_id("art")
    content = content or compilation(p, interfaces)
    rec = p.eng.put_record("design_compilation", rid, {"project_id": p.prj, "content": content}, project_id=p.prj,
                           actor=DESIGNER, idempotency_key=new_id("evt"), expected_version=version)
    if signed:
        from tests.dev.methods_signed import sign_methods
        sign_methods(p.cp, p.prj)              # how each criterion is verified, by the same person
    if review:
        review_design(p, rec, signed)
    DS.register_arch_checks(p.eng, p.prj, idempotency_key=new_id("evt"))
    protected_tests(p, content)
    return rid


def expert_reviewed_research(p):
    """EXPERT_REVIEW_ROUTE (research_level2 before phase 5): a human expert writes the research plan and a reviewer
    GRANTS a REVIEW bound to its digest (B binds it through A's artifact_binds)."""
    plan = _research_plan(p)["plan"]
    if p.cp.research is None:                    # phase 1: a record of its own
        rec = DS.put_artifact(p.eng, DS.RESEARCH_PLAN, plan, project_id=p.prj, actor=DESIGNER,
                              idempotency_key=new_id("evt"))
    else:                                        # phase 2 (C09): the plan of the project's research task
        res = p.task_of("RESEARCH")
        rec = p.cp.research.commit_plan_update(project_id=p.prj, task_id=res.entity_id, run_id="expert",
                                               plan=plan, actor=DESIGNER, idempotency_key=new_id("evt"))
        with p.store.transaction() as u:         # the expert's work ends the task: a REVIEW counts only then (FR-RS-11)
            p.eng._write_entity(u, Command("task", res.entity_id, "", res.version, SVC, "", p.prj), "task", res.entity_id, "SUCCEEDED",
                                {**thaw(res.data), "project_id": p.prj}, res.version, causation_id=None, note="fixture")
    apr = p.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW",
                              "target": f"artifact/{rec.entity_id}"},
                              binds={"artifact_digests": [DS.content_digest(rec.data)]},
                              subject=("artifact", rec.entity_id), requested_by=SVC, required_role="reviewer")
    p.grant(apr, REVIEWER)
    return rec.entity_id


def to_design(p):
    """REQUIREMENTS -> DESIGN by the research branch. The project is new (A's C09.1 depth selector: no verified
    brownfield baseline), so P04 is refused and P03 opens RESEARCH. P05 needs every research plan reviewed by an
    expert (A's research_resolved on the EXPERT_REVIEW_ROUTE fallback) and every ADR accepted (none here)."""
    with pytest.raises(PreconditionFailed) as exc:
        fire_project(p.eng, p.prj, "P04", actor=SVC, key="p04")
    assert any("level 2 research required (new_product)" in f for f in exc.value.extensions["failed"])
    fire_project(p.eng, p.prj, "P03", actor=SVC, key="p03")
    assert p.state("project", p.prj) == "RESEARCH"
    with pytest.raises(PreconditionFailed) as exc:
        fire_project(p.eng, p.prj, "P05", actor=SVC, key="p05-early")
    assert any("no research plan" in f for f in exc.value.extensions["failed"])
    expert_reviewed_research(p)
    fire_project(p.eng, p.prj, "P05", actor=SVC, key="p05")
    assert p.state("project", p.prj) == "DESIGN"


def to_planning(p, admit=True):
    """Request to a LEASED PLANNING task whose planning cycle derived objective o1 (SR-24)."""
    elic = to_requirements(p, admit=admit)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)                 # B's Q01 effect asks for the owner (required_role); product_owner is refused
    p.fire("requirement", rid, "Q02")                                           # trigger step: approval granted
    to_design(p)
    p.tick()
    design = p.task_of("DESIGN")
    refs = thaw(design.data["requirement_refs"])                                # the design task takes every APPROVED one
    assert design.state == "LEASED" and {"id": rid, "version": 1} in refs and sorted(r["id"] for r in refs) == sorted(
        r.entity_id for r in p.listing("requirement") if r.state == "APPROVED" and r.data["project_id"] == p.prj)
    with pytest.raises(PreconditionFailed, match="P07"):                       # C: no reviewed manual design yet
        fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07-early")
    accepted_design(p)
    fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07")    # C MANUAL_DESIGN_RECORD + A design-stage predicates
    p.tick()
    planner = p.task_of("PLANNING")
    assert planner.state == "LEASED"
    p.cp.capabilities.define(p.prj, [{"id": "CAP-1", "name": "approve expense",
                                      "requirement_refs": refs}], actor=SVC, idempotency_key="caps-0")
    sig = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
           "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}
    assert p.cp.capabilities.plan_cycle(p.prj, [{"objective": "o1", "class": "GROWTH", "capability": "CAP-1",
                                                 "signals": sig}], actor=SVC, idempotency_key="plan-1") == ["o1"]
    return rid, planner


def build_item(rid, budget=BUDGET):
    return {"client_ref": "impl-1", "objective": "o1", "completion_check": "approve endpoint tests pass",
            "kind": "IMPLEMENTATION", "role": "builder", "requirement_refs": [{"id": rid, "version": 1}],
            "acceptance_criteria_refs": [f"{rid}.AC1"], "depends_on": [], "required_policies": ["egress_control"],
            "risk_class": "LOW", "budget": dict(budget)}


def to_implementation(p, budget=BUDGET, admit=True):
    rid, planner = to_planning(p, admit=admit)
    adm = PlannerAdmission(p.eng, p.leases)                                      # SR-24: only the derived priority
    (impl,) = adm.submit(planner.entity_id, planner.data["lease_token"],
                         {"objectives": ["o1"], "add_tasks": [build_item(rid, budget)], "remove_task_ids": []},
                         idempotency_key="g1")
    return rid, impl


# owner decision 4 (CR-0039): what the runtime path records before a run starts, as this flow's stand-in records it
STANDIN_RUNTIME = {"name": "standin-runtime", "version": "1", "adapter_digest": "sha256:" + "5a" * 32}
STANDIN_MODEL = {"provider": "anthropic", "model_id": "claude-haiku-5-5", "model_version": "2026-10-01"}
STANDIN_BUNDLE = {"ref": "bundle/standin", "digest": "sha256:" + "5b" * 32}


def standin_start(p, run):
    """The runtime path's records of a run's start, written by the production writers with stand-in values (this
    flow composes no adapter manager): the negotiated runtime and the routed model (RunLauncher.launch writes them
    on the run before R01), and the K1 start request's facts (the request builder's `started` port,
    runflow.record_run_context: context bundle, model, policy bundle; left as it is when the test's own request
    builder already recorded it). The plane's R04 recorder takes a started run's model and settings from these (owner
    decision 4); without them R04 is refused."""
    from asmh.adapters.api import record_run_context
    from tests.dev.k1_support import POLICY_BUNDLE
    r = p.proj("execution_run", run)
    patch = {k: v for k, v in (("runtime", STANDIN_RUNTIME), ("model", STANDIN_MODEL)) if not r.data.get(k)}
    if patch:
        p.eng.record_data("execution_run", run, patch, expected_version=r.version, project_id=p.prj,
                          actor=RUNTIME, note="runtime path stand-in: negotiated runtime and routed model")
    r = p.proj("execution_run", run)
    if p.proj("record:run_context", run) is not None:
        return                                    # the test built the run's start request itself (its own builder)
    record_run_context(p.eng)(run, {"task_id": r.data.get("task_id"), "mode": r.data.get("mode"),
                                    "context_bundle": dict(STANDIN_BUNDLE), "model": thaw(r.data["model"]),
                                    "policy_bundle": thaw(r.data.get("policy_bundle") or POLICY_BUNDLE)})


def run_task(p, tid):
    """LEASED -> RUNNING: the runtime transitions R01/R03 are stand-ins (adapter manager not composed yet); so is
    what the runtime path records of the start (standin_start)."""
    t = p.proj("task", tid)
    run, tok = t.data["current_run_id"], lease_of(t.data).token
    standin_start(p, run)
    p.fire("execution_run", run, "R01", RUNTIME)
    p.fire("execution_run", run, "R03", RUNTIME)
    p.fire("task", tid, "T04", RUNTIME, token=tok)
    return tok


# ------------------------------------------------------------------------------------------------ tests


def test_every_predicate_has_one_owner_or_is_a_named_standin(store):
    p = Platform(store)
    assert set(p.owners) | set(UNOWNED_GUARDS) == PREDICATES and not set(p.owners) & set(UNOWNED_GUARDS)
    assert set(p.standins) == set(UNOWNED_GUARDS) | set(UNOWNED_EFFECTS)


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
    """Proves AT-FR-SM-12: an approval that goes stale between check and effect makes Q02 abort (stale_approval)."""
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
    assert impl in p.leases.reap() and p.state("task", impl) == "READY"
    p.tick()
    t = p.proj("task", impl)
    new_tok, run = lease_of(t.data).token, t.data["current_run_id"]
    assert new_tok == tok + 1 and t.state == "LEASED"
    standin_start(p, run)                         # owner decision 4: what the runtime path records of the start
    p.fire("execution_run", run, "R01", RUNTIME)
    p.fire("execution_run", run, "R03", RUNTIME)
    with pytest.raises(PreconditionFailed, match="T04"):
        p.fire("task", impl, "T04", RUNTIME, token=tok)                         # zombie worker refused
    p.fire("task", impl, "T04", RUNTIME, token=new_tok)                         # the current holder proceeds
    assert p.state("task", impl) == "RUNNING"
    with pytest.raises(Conflict, match="stale"):
        PlannerAdmission(p.eng, p.leases).submit(impl, tok, {"objectives": [], "add_tasks": [],
                                                              "remove_task_ids": []}, idempotency_key="z")


def failed_guards(exc):
    return sorted({f.split(":")[0].split("(")[0] for f in exc.value.extensions["failed"]})


C1, C2 = "c1" * 20, "c2" * 20                                                  # candidate commits (40 hex)


def verify(p, tid, outcome, channel=CONTROLLER_OBSERVED, candidate=C1, signed=True):
    """The verification controller's record: signed evidence first (B's store), then the obligation set naming it."""
    rid = thaw(p.proj("task", tid).data["requirement_refs"])[0]["id"]
    p.evidence.current[p.prj] = {"requirements": {rid: 1}, "commit": candidate}
    eid = p.evidence.append(p.prj, rid, candidate, outcome, channel) if signed else new_id("evd")
    expected = [{"id": "OB-1", "kind": "CRITERION", "ref": f"{rid}.AC1", "mandatory": True,
                 "requires_controller_observation": True}]
    observed = [{"obligation_id": "OB-1", "evidence_id": eid, "outcome": outcome, "current": True,
                 "channel": channel, "candidate": candidate}]
    p.controller_record(tid, obligation_set={"by": VERIFIER["id"], "expected": expected, "observed": observed,
                                             "candidate": candidate})


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    e = Evidence(producer, verifier, tmp_path)
    yield e
    e.close()


def test_failure_recovery_and_independent_verification(store, evidence):
    p = Platform(store, evidence=evidence)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)                             # run completed -> VERIFYING
    verify(p, impl, "FAIL")
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T12", VERIFIER)                                   # D: mandatory obligation failed
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})   # -> FAILED_RETRYABLE
    p.controller_record(impl, last_failure={"attempt": 1, "candidate": C1, "observed": ["TEST_FAILED"]})
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T14", SVC)                                        # undiagnosed: no retry
    facts = FailureFacts(impl, 1, C1, ("TEST_FAILED",))
    d = p.book.record(facts)
    assert route(d, attempts=1, max_attempts=MAX_ATTEMPTS).transition == "T14"
    p.fire("task", impl, "T14", SVC)                                            # diagnosed REPAIR -> READY
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "PASS", channel="CANDIDATE_REPORTED", candidate=C2, signed=False)   # a self-report: unsigned
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T12", VERIFIER)                                   # self-report never satisfies tier 2
    verify(p, impl, "PASS", candidate=C2, signed=False)
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T12", VERIFIER)                                   # B: claimed, but no signed record
    assert failed_guards(exc) == ["evidence_current_signed", "mandatory_obligations_pass", "no_unresolved_gap",
                                  "obligations_complete"]
    verify(p, impl, "PASS", candidate=C2)
    evidence.current[p.prj]["commit"] = C1                                      # the versions in force moved on
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T12", VERIFIER)                                   # B: the signed record is STALE
    assert failed_guards(exc) == ["evidence_current_signed", "mandatory_obligations_pass",
                                  "obligations_complete"] and "STALE" in str(exc.value.extensions["failed"])
    evidence.current[p.prj]["commit"] = C2
    p.fire("task", impl, "T12", VERIFIER)
    assert p.state("task", impl) == "SUCCEEDED"


def test_a_regressed_capability_is_planned_before_new_growth(store, evidence):
    """S1.16.6 (FR-TG-10, SR-24) on the composed plane: T12 marks the capability VERIFIED from B's signed store
    (composed criterion_results), the versions in force move on so it turns REGRESSED, and the next planning cycle
    puts its repair first; a GROWTH label on the regressed capability is refused (admission of build work against
    the derived priorities: to_implementation and tests/dev/test_sr24_planning.py)."""
    p = Platform(store, evidence=evidence)
    rid, impl = to_implementation(p)
    caps = p.cp.capabilities
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "PASS", candidate=C2)
    p.fire("task", impl, "T12", VERIFIER)
    assert caps.register(p.prj)["capabilities"][0]["status"] == "VERIFIED"      # T12 effect, B's signed evidence
    evidence.current[p.prj]["commit"] = C1                                      # evidence about C2 is STALE now
    reg = caps.on_evidence(p.prj, idempotency_key="ev-stale")
    assert reg["capabilities"][0]["status"] == "REGRESSED" and reg["capabilities"][0]["reopened_count"] == 1
    sig = lambda imp, gain, sev=0.0: {"importance": imp, "severity": sev, "dependency_criticality": 0.5,
                                      "repair_cost": 0.3, "regression_history": 0.2, "budget_fit": 1,
                                      "expected_gain": gain, "evidence_uncertainty": 0.1}
    with pytest.raises(ValidationError, match="derived REPAIR"):  # AT-FR-TG-10: NEGATIVE growth-label-on-a-regressed-capability-refused
        caps.plan_cycle(p.prj, [{"objective": "grow approvals", "class": "GROWTH", "capability": "CAP-1",
                                 "signals": sig(0.9, 0.9)}], actor=SVC, idempotency_key="plan-bad")
    sel = caps.plan_cycle(p.prj, [{"objective": "Add CSV export", "class": "GROWTH", "signals": sig(0.9, 0.9)},
                                  {"objective": "Restore approvals", "class": "REPAIR", "capability": "CAP-1",
                                   "signals": sig(0.7, 0.4, 0.6)}], actor=SVC, idempotency_key="plan-2")
    assert sel[0] == "Restore approvals"  # AT-FR-TG-10: POSITIVE regression-selected-before-the-new-feature
    planning = caps.register(p.prj)["planning"]
    assert [c["selected"] for c in planning["candidates"]] == [True, True]


def test_verification_without_an_evidence_store_fails_closed(store):
    p = Platform(store)                                                         # no store composed
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    rid = thaw(p.proj("task", impl).data["requirement_refs"])[0]["id"]
    p.controller_record(impl, obligation_set={
        "by": VERIFIER["id"], "candidate": C1,
        "expected": [{"id": "OB-1", "kind": "CRITERION", "ref": f"{rid}.AC1", "mandatory": True,
                      "requires_controller_observation": True}],
        "observed": [{"obligation_id": "OB-1", "evidence_id": new_id("evd"), "outcome": "PASS", "current": True,
                      "channel": CONTROLLER_OBSERVED, "candidate": C1}]})
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T12", VERIFIER)
    assert failed_guards(exc) == ["evidence_current_signed", "mandatory_obligations_pass", "no_unresolved_gap",
                                  "obligations_complete"]


def test_policy_failure_escalates_instead_of_retrying(store, evidence):
    p = Platform(store, evidence=evidence)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL")
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    p.controller_record(impl, last_failure={"attempt": 1, "candidate": C1, "observed": ["POLICY_DENIED"]})
    p.book.record(FailureFacts(impl, 1, C1, ("POLICY_DENIED",)))
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T14", SVC)
    p.fire("task", impl, "T15", SVC)                                            # ESCALATE -> FAILED_TERMINAL
    assert p.state("task", impl) == "FAILED_TERMINAL"
    assert any(a.data.get("kind") == "ESCALATION" for a in p.listing("approval"))


def _fail_to_escalation(p, impl, candidate):
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL", candidate=candidate)
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    attempt = int(p.proj("task", impl).data.get("attempt", 0)) + 1
    p.controller_record(impl, last_failure={"attempt": attempt, "candidate": candidate, "observed": ["POLICY_DENIED"]})
    p.book.record(FailureFacts(impl, attempt, candidate, ("POLICY_DENIED",)))
    p.fire("task", impl, "T15", SVC)
    return [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"
            and a.data.get("subject", {}).get("id") == impl and a.state == "REQUESTED"]


def test_owner_reopen_counts_only_for_the_escalation_it_answers(store, evidence):
    """Review A03 end to end (A engine generation + A task_binds + B approval guards): the grant of the first
    escalation reopens the task once; after the next failure the same grant no longer counts."""
    p = Platform(store, evidence=evidence)
    _, impl = to_implementation(p)
    (first,) = _fail_to_escalation(p, impl, C1)
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T17", OWNER)                                      # requested, not granted
    p.grant(first.entity_id, OWNER)
    p.fire("task", impl, "T17", OWNER)                                          # owner reopened: READY
    assert p.state("task", impl) == "READY" and p.proj("task", impl).data["attempt"] == 0
    (second,) = _fail_to_escalation(p, impl, C1)                               # the very same failure again
    assert second.entity_id != first.entity_id and p.approvals.record(first.entity_id)["state"] == "GRANTED"
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T17", OWNER)                                      # the old grant is for generation 1
    assert failed_guards(exc) == ["approval_current"]
    p.grant(second.entity_id, OWNER)
    p.fire("task", impl, "T17", OWNER)
    assert p.state("task", impl) == "READY"


def test_stopped_verification_refuses_late_results_and_cancels_the_task(store, evidence):
    """Review A02 end to end: the controller stops this run's verification job; a result recorded afterwards never
    satisfies T12, and T19 cancels the task with the COMPLETED run kept."""
    p = Platform(store, evidence=evidence)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    run = p.proj("task", impl).data["current_run_id"]
    with pytest.raises(PreconditionFailed):
        p.fire("task", impl, "T19", SVC)                                        # nothing stopped yet
    p.controller_record(impl, verification_stop={"by": VERIFIER["id"], "run_id": run,
                                                 "stopped_at": "2026-12-12T09:30:00Z"})
    verify(p, impl, "PASS")                                                     # a late, otherwise valid result
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T12", VERIFIER)
    assert "late result" in str(exc.value.extensions["failed"])
    p.fire("task", impl, "T19", SVC)
    assert p.state("task", impl) == "CANCELLED" and p.state("execution_run", run) == "COMPLETED"


def _workspace(root):
    import subprocess
    ws = root / "ws"
    ws.mkdir()
    for args in (["init", "-q", "-b", "main"], ["config", "user.email", "t@example.invalid"],
                 ["config", "user.name", "t"]):
        subprocess.run(["git", "-C", str(ws), *args], check=True, capture_output=True)
    (ws / "app.py").write_text("print(1)\n")
    return ws


@pytest.mark.parametrize("barrier", (False, True), ids=("no_policy_engine", "with_the_run_admission_barrier"))
def test_budget_exhaustion_suspends_the_run_and_escalates(store, tmp_path, barrier, policy_trust, signed_base):
    """S1.3.4 + S1.3.1 through the composition: the gateway's reservation is refused, the control plane suspends the
    task on its current checkpoint (T07 + R05), the owner gets an escalation, and nothing else changes. Review 4 R4B-4: also
    with the run admission barrier, which every real plane has. Trusts the budget ledger, written by the plane only."""
    ws = _workspace(tmp_path)
    p = Platform(store, workspace_of=lambda run: ws, **({"policy_engine": _policy_engine(_loaded(policy_trust, signed_base), store)}
                                                        if barrier else {}))
    assert (p.cp.budget.admission is not None) is barrier
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    rid = p.cp.budget.reserve_or_suspend(run, {"tokens": 100, "cost_usd": 0.01}, purpose="model",
                                         idempotency_key="call-1")                   # within budget
    p.cp.budget.ledger.settle(rid, {"tokens": 90, "cost_usd": 0.009})
    with pytest.raises(BudgetExhausted) as exc:                                      # no checkpoint yet: T07 refused,
        p.cp.budget.reserve_or_suspend(run, {"tokens": 10**6}, purpose="model", idempotency_key="call-2")
    assert exc.value.extensions["suspended"] is False                                # but the call stays refused
    assert sorted({f.split(":")[0].split("(")[0] for f in exc.value.extensions["suspension_failed"]}) == [
        "checkpoint_current"] and p.state("task", impl) == "RUNNING"

    def told_of():
        return [w.data["status"] for w in p.listing("record:persistent_wait") if f"budget-suspension:{impl}" in str(w.data)]
    assert told_of() == ["ESCALATED"]                                        # the owner is told of the refused suspension
    p.cp.checkpoints.write(run_id=run, context_bundle_digest="sha256:" + "c" * 64)
    with pytest.raises(BudgetExhausted) as exc:
        p.cp.budget.reserve_or_suspend(run, {"tokens": 10**6}, purpose="model", idempotency_key="call-3")
    assert exc.value.extensions["suspended"] is True
    t = p.proj("task", impl)
    assert t.state == "SUSPENDED" and lease_of(t.data).lease_id is None         # authority released
    assert p.state("execution_run", run) == "SUSPENDED"                         # R05 coupled
    with pytest.raises(Conflict):
        p.leases.lease_live(impl, tok)
    assert told_of() == ["CLEARED"]                                             # that question ends; T07 asks the one that counts
    esc = [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION" and impl in str(a.data.get("subject"))]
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
    out = q.cp.recovery().start()                                               # S1.3.2 on the composed plane
    assert out.chain_ok and not out.read_only and out.within_rto
    q.tick()
    assert q.state("task", impl) == "LEASED"                                    # work continues after the restart
    s2.close()


def test_composed_recovery_expires_a_crashed_lease_and_restarts_from_the_checkpoint(tmp_path):
    """S1.3.2 integrated: a control-plane crash with a running run. On restart the composed recovery manager keeps
    the live lease; one lease TTL later it expires it (R14 + T08) through every owner's real guards, and the next
    lease RESTARTs from the run's checkpoint (never resumes it).
    Proves AT-FR-SM-11 (composed, control-plane crash): the expired run is restarted from its checkpoint, never resumed.
    """
    path = tmp_path / "s.db"
    s, ws = SqliteStateStore(path), _workspace(tmp_path)
    p = Platform(s, workspace_of=lambda run: ws)
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    p.cp.checkpoints.write(run_id=run, context_bundle_digest="sha256:" + "d" * 64)
    s.close()                                                                   # crash
    s2 = SqliteStateStore(path)
    q = Platform(s2, p.clock, workspace_of=lambda run: ws)
    q.prj = p.prj
    out = q.cp.recovery().start()
    assert out.chain_ok and impl in out.awaiting_heartbeat and q.state("task", impl) == "RUNNING"
    q.clock.advance(seconds=q.cp.lease_ttl + 1)
    out = q.cp.recovery().start()
    assert impl in out.expired and q.state("task", impl) == "READY" and q.state("execution_run", run) == "EXPIRED"
    q.tick()
    new = q.proj("execution_run", q.proj("task", impl).data["current_run_id"])
    assert new.entity_id != run and new.data["mode"] == "RESTART" and new.data["restart_of"] == run
    assert new.data["checkpoint_seq"] == 1
    s2.close()


def test_design_changed_after_review_does_not_compile_without_a_new_review(store):
    """C's MANUAL_DESIGN_RECORD fallback reads B's approvals through the digest of A's put_record: editing the
    reviewed record makes the review stale, so P07 refuses until the new version is reviewed."""
    p = Platform(store, deployed_phase=1)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    to_design(p)
    d = manual_design(p, interfaces=("IF-SUBMIT",))
    manual_design(p, interfaces=("IF-SUBMIT", "IF-DELETE"), rid=d, version=1, review=False)
    with pytest.raises(PreconditionFailed, match="P07"):
        fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07-stale")
    manual_design(p, interfaces=("IF-SUBMIT", "IF-DELETE"), rid=d, version=2)
    fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07")
    assert p.state("project", p.prj) == "IMPLEMENTATION"


# ------------------------------------------------------------------------------------------------ checkpoint 4 wiring


def test_maintenance_job_expires_unanswered_approvals(store):
    p = Platform(store)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    jobs = p.cp.maintenance(p.prj)
    assert jobs.run_due()["approval_expiry"] == "RAN" and p.approvals.record(apr)["state"] == "REQUESTED"
    p.clock.advance(days=8)
    assert jobs.run_due()["approval_expiry"] == "RAN"                         # B's expire_due in A's slot
    assert p.approvals.record(apr)["state"] == "EXPIRED"
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", rid, "Q02")


def test_production_composition_refuses_what_no_owner_implements(store):
    cp = ControlPlane(store, DIRECTORY, Clock())                              # no stand-ins
    assert cp.standins == () and "runtime_negotiable" in cp.unowned_predicates and "budget_reserved" in cp.owners
    prj = new_id("prj")
    cp.engine.create("project", prj, project_id=prj, actor=SVC, idempotency_key="c",
                     data=k5_project(**{"project_id": prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": PROJECT_BUDGET}))
    fire_project(cp.engine, prj, "P01", actor=SVC, key="p01")
    Scheduler(cp.engine, prj).tick()
    with cp.store.read() as u:
        (t,) = u.projections.list("task")
    assert t.state == "READY"                                                  # T01 owned; T03 needs runtime_negotiable
    with pytest.raises(PreconditionFailed) as exc:
        cp.engine.transition(Command("task", t.entity_id, "T03", t.version, SVC, "t03", prj))
    assert any("no implementation registered (fail closed)" in f for f in exc.value.extensions["failed"])


def test_stand_ins_can_never_replace_an_owned_implementation(store):
    with pytest.raises(Exception, match="stand-ins may not replace"):
        CheckpointControlPlane(store, DIRECTORY, Clock(), standin_guards={"lease_token_current": standin("x")})
    with pytest.raises(Exception, match="stand-ins may not replace"):
        CheckpointControlPlane(store, DIRECTORY, Clock(), standin_effects={"lease.grant": standin_effect("x")})


def test_production_composition_takes_no_stand_ins_and_never_enables_waivers(store):
    """Review A08/A06: the production ControlPlane has no stand-in or waiver switch at all."""
    for kw in ({"standin_guards": {"budget_reserved": standin("x")}}, {"standin_effects": {"intent.create": None}},
               {"waivers_enabled": True}):
        with pytest.raises(TypeError):
            ControlPlane(store, DIRECTORY, Clock(), **kw)
    cp = ControlPlane(store, DIRECTORY, Clock())
    assert cp.standins == () and cp.approval_guards.waivers_enabled is False


def test_no_packaged_module_can_add_stand_ins_to_the_composition():
    """Only tests/ may subclass ControlPlane or override its stand-in hook (review A08)."""
    import ast
    root = Path(__file__).resolve().parents[2] / "asmh"
    offenders = []
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and any(
                    (isinstance(b, ast.Name) and b.id == "ControlPlane")
                    or (isinstance(b, ast.Attribute) and b.attr == "ControlPlane") for b in node.bases):
                offenders.append(f"{path.relative_to(root.parent)}:{node.lineno} subclasses ControlPlane")
            if (isinstance(node, ast.FunctionDef) and node.name in ("_standin_parts", "_enabled_phase")
                    and path.relative_to(root.parent).as_posix() != "asmh/sched/composition.py"):
                offenders.append(f"{path.relative_to(root.parent)}:{node.lineno} defines {node.name}")
    assert offenders == []


def test_a_guard_name_registered_twice_is_refused_whatever_the_owner_label(store):
    """Review A08: a second registration of a name is refused even when the same workstream offers it."""
    with pytest.raises(ValidationError, match="offered twice"):
        ControlPlane(store, DIRECTORY, Clock(), runtime_guards={"change_needed": lambda ctx: True})     # C and C
    with pytest.raises(ValidationError, match="offered twice"):
        ControlPlane(store, DIRECTORY, Clock(), runtime_guards={"lease_token_current": lambda ctx: True})  # A, C


def test_gate_evaluation_without_a_gate_service_fails_closed(store):
    p = Platform(store)
    to_requirements(p)
    w = new_id("apr")
    p.eng.create("waiver", w, project_id=p.prj, actor=SVC, idempotency_key="c", data=k5_waiver(project_id=p.prj))

    class Item:
        args = {"machine": "waiver", "entity_id": w, "transition_id": "W03"}
    with pytest.raises(Unavailable, match="no gate service"):
        p.cp._gate_evaluate(Item())                                           # retried, then parked: never dropped


def test_merge_adapter_is_built_with_the_source_track(store, tmp_path):
    from asmh.sched.integration.githost import GitHost
    p = Platform(store)
    to_requirements(p)
    adapter = p.cp.merge_adapter(GitHost(tmp_path), project_id=p.prj, repo="asmh-product", protected={"main"})
    assert isinstance(adapter, MergeAdapter) and adapter.source.log.engine is p.eng


def test_api_runs_on_the_same_composition(store):
    p = Platform(store)
    to_requirements(p)
    tokens = {"t-owner": HumanToken("olivia", project_roles={p.prj: frozenset({"owner"})})}
    app = p.cp.api(verify_token=tokens.get)
    ok = app.handle("GET", f"/v1/projects/{p.prj}", headers={"Authorization": "Bearer t-owner"})
    assert ok.status == 200 and ok.body["lifecycle_state"] == "REQUIREMENTS"             # the state the flow reached
    assert app.handle("GET", f"/v1/projects/{p.prj}", headers={}).status == 401
    rel = new_id("rel")
    assert app.handle("GET", f"/v1/projects/{p.prj}/releases/{rel}",
                      headers={"Authorization": "Bearer t-owner"}).status in (403, 503)   # never a handler


# ------------------------------------------------------------------------------------------------ checkpoint 5 wiring


def test_retry_waits_for_the_backoff_then_the_scheduler_retries_and_leases(store, evidence):
    p = Platform(store, evidence=evidence)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL")
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    p.controller_record(impl, last_failure={"attempt": 1, "candidate": C1, "observed": ["TEST_FAILED"]})
    p.book.record(FailureFacts(impl, 1, C1, ("TEST_FAILED",)))                 # D: REPAIR allows a retry
    sched = p.cp.scheduler(p.prj)                                               # the platform clock
    assert sched.tick()["T14"] == [] and p.state("task", impl) == "FAILED_RETRYABLE"
    wait = thaw(p.proj("task", impl).data["retry_backoff"])
    assert 0 <= wait["delay_s"] <= 30 and wait["not_before"] == pytest.approx(p.clock.ts() + wait["delay_s"])
    p.clock.advance(seconds=wait["delay_s"] + 0.01)
    moved = sched.tick()
    assert moved["T14"] == [impl] and moved["T03"] == [impl]                    # retried, then leased again
    assert p.proj("task", impl).data["attempt"] == 1


def test_requirement_supersession_invalidates_the_build_in_one_transaction(store):
    p = Platform(store)
    rid, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    approved_new_version(p, rid)
    planning_before = len(p.tasks("PLANNING"))
    res = p.fire("requirement", rid, "Q04", OWNER)                              # A's replanner owns the fan-out
    assert p.state("requirement", rid) == "SUPERSEDED"
    t = p.proj("task", impl)
    assert t.state == "INVALIDATED" and p.state("execution_run", run) == "CANCELLING"   # R09 coupled
    assert lease_of(t.data).token != tok or lease_of(t.data).lease_id is None   # lease.revoke
    with pytest.raises(Conflict):
        p.leases.lease_live(impl, tok)                                          # the old holder lost authority
    assert len(p.tasks("PLANNING")) == planning_before + 1                      # one PLANNING task for the change
    with store.read() as u:
        caused = {e.envelope.get("causation_id") for e in u.events.since(0)
                  if e.envelope["subject"]["id"] == impl and e.envelope.get("transition_id") == "T20"}
    assert caused <= set(res.event_ids)                                         # same transaction as the change


def test_non_converging_project_is_held_with_an_escalation(store):
    passed = {}
    p = Platform(store, criterion_results=lambda view, pid, crit: {c: passed[c] for c in crit if c in passed})
    rid, impl = to_implementation(p)
    caps = p.cp.capabilities
    caps.define(p.prj, [{"id": "CAP-1", "name": "approve expense", "requirement_refs": [{"id": rid, "version": 1}]}],
                actor=SVC, idempotency_key="caps")
    for i in range(3):                                                          # three cycles, nothing verified
        reg = caps.close_cycle(p.prj, objectives=["CAP-1"], open_defects=2, spend_usd=0.01,
                               idempotency_key=f"cycle-{i}")
    assert reg["convergence"]["state"] == "STALLED"
    prj = p.proj("project", p.prj)
    assert prj.data["on_hold"] is True and prj.data["hold_reason"] == "CONVERGENCE_STALLED"
    # checkpoint 23 pass 3: the STALLED ask is the project's convergence wait (WaitBounds), its subject the wait record
    from asmh.sched.waits import wait_record_id
    esc = [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"
           and a.data["subject"] == {"type": "persistent_wait", "id": wait_record_id(p.prj, "convergence-stalled")}]
    assert len(esc) == 1 and esc[0].state == "REQUESTED" and esc[0].data["project_id"] == p.prj   # B's, for the owner
    assert p.tick()["T03"] == []                                                # nothing is leased on hold
    passed[f"{rid}.AC1"] = ("PASS", [new_id("evd")])
    caps.on_evidence(p.prj, idempotency_key="ev-1")                             # evidence events still derive
    assert caps.register(p.prj)["capabilities"][0]["status"] == "VERIFIED"


def test_flow_relies_only_on_the_declared_standins(store):
    """Runs last in this module: every stand-in the scenarios above used must be declared (and none stale)."""
    assert USED_STANDINS <= FLOW_STANDINS, f"undeclared stand-ins used: {sorted(USED_STANDINS - FLOW_STANDINS)}"


def test_model_calls_reserve_on_the_composed_budget_through_the_pi_model_port(store, tmp_path):
    """S1.6.2 + S1.5.4 + S1.3.4 through the composition: the gateway the control plane builds for a run (C's
    PiAdapter model_gateway_for port) is B's RoutedGateway on A's BudgetControl. A call within the task budget is
    forwarded and settled with the reported usage; a call whose maximum exceeds what is left is refused with 429
    before it reaches the model (task stays RUNNING without a checkpoint, SUSPENDED by T07 with one)."""
    from asmh.security.api import RunRequirements, ScriptedTransport
    from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, ROUTE

    ws = _workspace(tmp_path)
    p = Platform(store, workspace_of=lambda run: ws)
    _, impl = to_implementation(p, budget={"tokens": 6000, "cost_usd": 0.1, "wall_seconds": 600})   # one call's
    p.tick()                                                                    # maximum = body + 4,096 overhead + max_tokens
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    forwarded = []

    def upstream(path, headers, body):
        forwarded.append(json.loads(body))
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 20, "output_tokens": 10}}).encode()
    gateway_for = p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
                                         transports={"public": ScriptedTransport(upstream)},
                                         requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"})))
    gw = gateway_for({"run_id": run})
    assert gw.run_budget is p.cp.budget and gw.run_id == run

    def call(max_tokens, n):
        body = json.dumps({"model": "claude-haiku-5-5", "max_tokens": max_tokens,
                           "messages": [{"role": "user", "content": f"call {n}"}]}).encode()
        status, _ctype, out = gw.handle("/v1/messages", {"content-type": "application/json"}, body)
        return status, json.loads(out)

    assert call(16, 1)[0] == 200 and len(forwarded) == 1
    status, body = call(5000, 2)
    assert status == 429 and body["error"]["type"] == "budget_exhausted" and len(forwarded) == 1
    assert p.state("task", impl) == "RUNNING"                                  # no checkpoint: call refused only
    p.cp.checkpoints.write(run_id=run, context_bundle_digest="sha256:" + "d" * 64)
    assert call(5000, 3)[0] == 429 and len(forwarded) == 1
    assert p.state("task", impl) == "SUSPENDED" and p.state("execution_run", run) == "SUSPENDED"
    with pytest.raises(ValidationError, match="run id"):
        gateway_for({"run_id": "not-a-run"})                                   # a budget needs the run it reserves for


# ------------------------------------------------------------------------------------------------ checkpoint 7 wiring

RUN_KEYS = {"k1": b"k" * 32}


class Sandboxes:                       # C's SandboxPort shape (destroy(run_id, *, reason)); records what was destroyed
    def __init__(self, fail=False):
        self.destroyed, self.fail = [], fail

    def destroy(self, run_id, *, reason):
        if self.fail:
            raise RuntimeError("sandbox manager unreachable")
        self.destroyed.append((run_id, reason))


def _request_cancel(p, tid):
    t = p.proj("task", tid)
    p.eng.record_data("task", tid, {"cancel_requested": True, "cancel_reason": "owner request"},
                      expected_version=t.version, project_id=p.prj, actor=SVC, note="owner cancel request")


def test_cancel_of_a_silent_run_revokes_authority_at_the_timeout_then_cancels(store):
    """S1.2.6 on the composed plane: R09 sends runtime.cancel; the adapter never answers; at the K1 deadline plus
    grace the controller revokes the lease (B's run tokens over EngineRunLeases stop verifying), destroys the
    sandbox through C's port, then R11 cancel.timeout couples T19."""
    from asmh.sched.api import CANCEL_TIMEOUT_S
    from asmh.core.api import PolicyDenied
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    assert ids.verify(bearer).run_id == run
    sandboxes = Sandboxes()
    cc = p.cp.cancellation(p.prj, sandbox=sandboxes)
    _request_cancel(p, impl)
    assert cc.tick()["R09"] == [impl] and p.state("execution_run", run) == "CANCELLING"
    p.clock.advance(seconds=CANCEL_TIMEOUT_S - 1)
    assert cc.tick()["waiting"] == [impl] and ids.verify(bearer).run_id == run   # authority kept until the deadline
    p.clock.advance(seconds=2)
    assert cc.tick()["forced"] == [impl]
    assert p.state("execution_run", run) == "CANCELLED" and p.state("task", impl) == "CANCELLED"
    assert sandboxes.destroyed == [(run, "cancel.timeout")]
    with pytest.raises(Conflict):
        ids.verify(bearer)                                                      # the lease is gone: token dead
    with pytest.raises(PolicyDenied):
        ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok, audience="control_plane_run_api")


def test_cancel_with_an_unreachable_sandbox_manager_keeps_the_run_cancelling(store):
    from asmh.sched.api import CANCEL_TIMEOUT_S
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    bad = Sandboxes(fail=True)
    cc = p.cp.cancellation(p.prj, sandbox=bad)
    _request_cancel(p, impl)
    cc.tick()
    p.clock.advance(seconds=CANCEL_TIMEOUT_S + 1)
    assert cc.tick()["blocked"] == [impl]                                       # retried on the next tick
    assert p.state("execution_run", run) == "CANCELLING" and p.state("task", impl) == "RUNNING"
    assert p.proj("task", impl).data["lease_id"] is None                        # revoked first, kept revoked
    bad.fail = False
    assert cc.tick()["forced"] == [impl] and p.state("task", impl) == "CANCELLED"


def test_cancel_of_a_verifying_task_stops_d_verification_first(store, evidence):
    """D's VerificationController.stop records verification_stop for the current run before T19 (review A02)."""
    p = Platform(store, evidence=evidence)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    run = p.proj("task", impl).data["current_run_id"]
    cc = p.cp.cancellation(p.prj, sandbox=Sandboxes(), verification=p.cp.verification(None, None))
    _request_cancel(p, impl)
    assert cc.tick()["T19"] == [impl]
    t = p.proj("task", impl)
    assert t.state == "CANCELLED" and p.state("execution_run", run) == "COMPLETED"
    assert t.data["verification_stop"]["run_id"] == run and t.data["verification_stop"]["by"] == VERIFIER["id"]
    no_stop = p.cp.cancellation(p.prj, sandbox=Sandboxes())                    # no stop port: T19 stays refused
    assert no_stop.tick()["T19"] == []


class _Broker:                          # B's SecretBroker with no grants: only its run revocation is exercised here
    def __new__(cls):
        from asmh.security.broker import SecretBroker
        log = []
        b = SecretBroker([], vault=lambda ref: "", log=log.append)
        b.log = log
        return b


def _outbox(p, effect):
    with p.store.read() as u:
        return [o for o in u.outbox.items() if o.effect == effect]


def test_expired_run_credentials_are_revoked_by_b_broker_through_the_outbox(store):
    """K2 R14 emits credentials.revoke (owner C19.broker = B): on the composed dispatcher B's RunCredentials tells
    the broker to refuse the run from now on and records record:credential_revocation once, as the broker."""
    from asmh.core.api import PolicyDenied
    p = Platform(store)
    broker = _Broker()
    p.cp.credentials(broker)
    assert p.cp.dispatcher.owners()["credentials.revoke"] == "C19.broker"
    with pytest.raises(Conflict):
        p.cp.credentials(_Broker())                                             # one owner per effect
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    p.clock.advance(seconds=p.cp.lease_ttl + 1)
    assert impl in p.leases.reap() and p.state("execution_run", run) == "EXPIRED"
    # the tasks nobody launched here reach their lease's end too, and their runs are revoked beside this one (SW3-06)
    (row,) = [r for r in _outbox(p, "credentials.revoke") if run in str(r.args)]
    p.clock.advance(days=30)                    # the store fixture stamps outbox rows with wall time, not p.clock
    p.cp.dispatcher.drain()
    (row,) = [r for r in _outbox(p, "credentials.revoke") if run in str(r.args)]
    assert row.state == "DONE"
    rec = p.proj("record:credential_revocation", run)
    assert rec.data["run_id"] == run and rec.data["reason"] == "execution_run.R14"
    with pytest.raises(PolicyDenied, match="revoked"):
        broker.inject(run_id=run, project_id=p.prj, role="builder", handle="cred:any", host="example.com", port=443)
    p.cp._credentials.revoke(run, reason="again")                               # redelivery: idempotent
    with p.store.read() as u:
        assert sum(r.data["run_id"] == run for r in u.projections.list("record:credential_revocation")) == 1


def test_credentials_of_a_run_with_a_live_lease_are_not_revoked(store):
    p = Platform(store)
    p.cp.credentials(_Broker())
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    with pytest.raises(Conflict, match="live lease"):
        p.cp._credentials.revoke(run, reason="early")
    assert p.proj("record:credential_revocation", run) is None


def test_cancel_timeout_revokes_broker_credentials_before_the_run_is_cancelled(store):
    """S1.2.6 with B's broker composed: at the cancel deadline the lease goes first, then the broker revokes the run
    (record:credential_revocation reason cancel.timeout), then the sandbox, then R11."""
    from asmh.sched.api import CANCEL_TIMEOUT_S
    p = Platform(store)
    broker = _Broker()
    p.cp.credentials(broker)
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    cc = p.cp.cancellation(p.prj, sandbox=Sandboxes())
    _request_cancel(p, impl)
    cc.tick()
    p.clock.advance(seconds=CANCEL_TIMEOUT_S + 1)
    assert cc.tick()["forced"] == [impl] and p.state("execution_run", run) == "CANCELLED"
    assert p.proj("record:credential_revocation", run).data["reason"] == "cancel.timeout"
    assert [e for e in broker.log if e["event"] == "broker.revoke_run"] == [{"event": "broker.revoke_run",
                                                                              "run_id": run}]


def test_verification_enqueue_is_owned_once_the_verification_controller_is_composed(store, evidence):
    """K2 verification.enqueue (owner C13.controller = D) is registered by ControlPlane.verification(); T06 queues
    one request for the task's current run."""
    p = Platform(store, evidence=evidence)
    assert "verification.enqueue" not in p.cp.dispatcher.owners()
    vc = p.cp.verification(None, None)
    assert p.cp.dispatcher.owners()["verification.enqueue"] == "C13.controller"
    with pytest.raises(Conflict):
        p.cp.verification(None, None)                                           # one controller per control plane
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    p.clock.advance(days=30)                    # the store fixture stamps outbox rows with wall time, not p.clock
    p.cp.dispatcher.drain()
    (req,) = vc.pending(p.prj)
    assert req["run_id"] == p.proj("task", impl).data["current_run_id"]


def test_api_bearer_is_a_run_token_or_a_human_token(store):
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    humans = {"t-owner": HumanToken("olivia", project_roles={p.prj: frozenset({"owner"})})}
    app = p.cp.api(run_identity=ids, human_tokens=humans.get)
    assert app.handle("GET", f"/v1/projects/{p.prj}", headers={"Authorization": "Bearer t-owner"}).status == 200
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    assert app.handle("GET", f"/v1/projects/{p.prj}", headers={"Authorization": f"Bearer {bearer}"}).status in (403, 404)
    assert app.handle("GET", f"/v1/projects/{p.prj}", headers={"Authorization": "Bearer nope"}).status == 401
    with pytest.raises(ValidationError):
        p.cp.api()                                                              # no verifier: fail closed


class AllowAll:                        # permission decider (B's policy engine decides in production)
    def decide(self, run, request):
        return {"decision": "ALLOW", "reason": "test"}


def _b2(p, ids):
    from tests.dev.k1_support import POLICY_BUNDLE
    return p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids)


def _b2_call(p, b2, endpoint, run, bearer, body, *, token=None):
    t = p.proj("task", p.proj("execution_run", run).data["task_id"])
    full = {"run_id": run, "lease_id": t.data["lease_id"],
            "fencing_token": t.data["lease_token"] if token is None else token,
            "idempotency_key": "k-" + new_id("evt"), **body}
    return b2.handle(endpoint, run, token=bearer, idempotency_key=full["idempotency_key"], body=full)


def _proposal(task_id):
    return {"task_id": task_id, "proposal_id": new_id("prp"), "kind": "task_graph.update",
            "target": {"entity": "task_graph"}, "body": {"add_tasks": [], "objectives": [], "remove_task_ids": []}}


def test_runtime_telemetry_reaches_the_collector_only_through_the_authenticated_run_api(store):
    """S1.14.2 on the composed plane: C's Collector is the run endpoints' telemetry sink (ControlPlane.run_endpoints
    (telemetry=)). A K1 events batch posted with the run's token lands in the task's trace under the run span, with
    model cost from the profile pricing. A span naming another task, a stale fencing token or a forged bearer adds
    nothing to the trace."""
    from asmh.api.telemetry import Collector
    from tests.dev.k1_support import POLICY_BUNDLE
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    col = Collector(pricing=lambda model: (3.0, 15.0, 0.3, 3.75) if model == "m-1" else None, clock=p.clock.ts)
    b2 = p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            telemetry=col)
    at = "2026-12-12T09:00:01.000Z"
    me = {"asmh.project_id": p.prj, "asmh.task_id": impl, "asmh.run_id": run}

    def spans(**ident):
        return [{"name": "asmh.run", "span_id": "r1", "start": at, "end": at,
                 "attributes": {**me, **ident, "asmh.runtime": "pi", "asmh.status": "RUNNING"}},
                {"name": "gen_ai.client", "span_id": "g1", "parent_id": "r1", "start": at, "end": at,
                 "attributes": {**me, **ident, "gen_ai.request.model": "m-1", "gen_ai.usage.input_tokens": 1000,
                                "gen_ai.usage.output_tokens": 100, "asmh.usage.cache_read_tokens": 0,
                                "asmh.usage.cache_write_tokens": 0, "asmh.usage.reasoning_tokens": 0}}]
    r = _b2_call(p, b2, "events", run, bearer, {"spans": spans()})
    assert r.status == 204, r.body
    tree = {s.name: s for s in col.trace(impl)}
    assert {"asmh.run", "gen_ai.client"} <= set(tree)
    assert tree["asmh.run"].attributes["asmh.run_id"] == run and "asmh.identity_overridden" not in tree["asmh.run"].attributes
    assert tree["gen_ai.client"].parent_id == tree["asmh.run"].span_id
    assert tree["gen_ai.client"].attributes["asmh.cost_usd"] == round((1000 * 3.0 + 100 * 15.0) / 1e6, 8)
    n = len(col.spans)
    r = _b2_call(p, b2, "events", run, bearer, {"spans": spans(**{"asmh.task_id": "tsk_01J00000000000000000000009"})})
    assert r.status == 400 and len(col.spans) == n                               # identity of another task
    r = _b2_call(p, b2, "events", run, bearer, {"spans": spans()}, token=tok + 1)
    assert r.status == 409 and len(col.spans) == n                               # not the current fencing token
    r = _b2_call(p, b2, "events", run, bearer[:-4] + "AAAA", {"spans": spans()})
    assert r.status == 401 and len(col.spans) == n                               # forged bearer


class ProposalDecider:                  # B's PolicyEngine.decide port: the base bundle's asmh.proposals rule
    def __init__(self):
        self.inputs = []

    def __call__(self, inp):
        from asmh.sched.admission import proposal_kinds
        self.inputs.append(inp)
        k = proposal_kinds()[inp["action"]["params"]["kind"]]
        ok = inp["subject"]["role"] in k["roles"] and inp["subject"]["task_kind"] in k["task_kinds"]
        return {"decision": "ALLOW" if ok else "DENY", "reasons": ["proposal_kind_permitted" if ok else "not listed"]}


def test_a_planner_run_commits_its_task_graph_only_through_the_composed_proposal_pipeline(store):
    """C02.9 on the composed plane (S1.1.2 FR-CP-01): the planner's run posts task_graph.update on its B2 proposals
    endpoint. Without a pipeline C's sink rejects it (fail closed); with ControlPlane.proposal_pipeline the proposal
    passes the run, lease and kind checks and the K6 decision and A's PlannerAdmission commits the build task, which
    the scheduler then leases. A kind the planner may not submit, or a superseded fencing token, commits nothing."""
    p = Platform(store)
    rid, planner = to_planning(p)
    tid = planner.entity_id
    tok = run_task(p, tid)
    run = p.proj("task", tid).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=tid, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    graph = {"task_id": tid, "proposal_id": new_id("prp"), "kind": "task_graph.update", "target": {"entity": "task"},
             "body": {"objectives": ["o1"], "add_tasks": [build_item(rid)], "remove_task_ids": []}}
    r = _b2_call(p, _b2(p, ids), "proposals", run, bearer, graph)
    assert r.status == 202 and r.body["status"] == "REJECTED" and not p.tasks("IMPLEMENTATION")   # no pipeline
    decide = ProposalDecider()
    from tests.dev.k1_support import POLICY_BUNDLE
    b2 = p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=decide))
    assert p.cp.proposal_owners["task_graph.update"] == "A"
    design = {"task_id": tid, "proposal_id": new_id("prp"), "kind": "design_compilation.submit",
              "target": {"entity": "artifact"}, "body": {"compilation": compilation(p)}}
    r = _b2_call(p, b2, "proposals", run, bearer, design)
    assert r.body["status"] == "REJECTED" and "not permitted" in r.body["errors"][0]["message"]
    r = _b2_call(p, b2, "proposals", run, bearer, {**graph, "proposal_id": new_id("prp")}, token=tok + 1)
    assert r.status == 409 and not p.tasks("IMPLEMENTATION")
    r = _b2_call(p, b2, "proposals", run, bearer, {**graph, "proposal_id": new_id("prp")})
    assert r.body["status"] == "ACCEPTED", r.body
    (impl,) = p.tasks("IMPLEMENTATION")
    assert r.body["committed"] == {"entity": "task", "id": impl.entity_id, "version": impl.version}
    assert thaw(impl.data["created_by"]) == {"id": tid, "kind": "agent_role"} and [i["action"]["type"] for i in decide.inputs] == ["proposal.commit"]
    p.tick()
    assert p.state("task", impl.entity_id) == "LEASED"


def test_discovery_and_elicitation_runs_submit_their_work_as_proposals_on_the_composed_plane(store):
    """Pre-specification tasks (S1.2.7 AUTH-1, S1.7.x) produce their artifacts only as proposals through the composed
    pipeline: the DISCOVERY run's discovery report (C) requests the DISCOVERY approval, its memory entry (B) is
    recorded with the run as origin, and after P02 the ELICITATION run's requirement draft (C) creates a DRAFT
    requirement. Every owner's kinds are composed once."""
    from tests.dev.k1_support import POLICY_BUNDLE
    p = Platform(store)
    p.prj = new_id("prj")
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": PROJECT_BUDGET, "request_ref": accept_request(p.eng, p.prj)}))
    # checkpoint 30 (CP26-02): a run's proposals are admitted only under its project's current data admission (the
    # synthetic expense-approval fixture, admitted by its owner, as to_requirements does)
    admit_synthetic(p.cp, p.prj, by=OWNER)
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    b2 = p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=ProposalDecider()))
    owners = p.cp.proposal_owners
    assert {owners[k] for k in ("discovery_report.submit", "requirement.draft", "constraint.add")} == {"C"}
    assert {owners[k] for k in ("memory.propose", "trace_link.propose")} == {"B"}
    assert owners["design_compilation.submit"] == "A" and "protected_test.submit" not in owners   # D: no ports

    def post(task_id, kind, body):
        tok = run_task(p, task_id)
        run = p.proj("task", task_id).data["current_run_id"]
        bearer = ids.issue(run_id=run, task_id=task_id, project_id=p.prj, fencing_token=tok,
                           audience="control_plane_run_api").token
        return _b2_call(p, b2, "proposals", run, bearer, {"task_id": task_id, "proposal_id": new_id("prp"),
                                                          "kind": kind, "target": {"entity": "artifact"},
                                                          "body": body}), run, bearer

    disc = p.task_of("DISCOVERY").entity_id
    r, run, bearer = post(disc, "discovery_report.submit", discovery_report(p.prj))
    assert r.body["status"] == "ACCEPTED" and r.body["committed"]["entity"] == "project", r.body
    pj = p.proj("project", p.prj)
    assert pj.data["discovery_report_digest"]
    mem = {"data_class": "SPEC", "entry_kind": "DECISION", "origin_run": run, "text": "managers approve in the app"}
    t = p.proj("task", disc)
    r = b2.handle("proposals", run, token=bearer, idempotency_key="k-mem-0001",
                  body={"run_id": run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
                        "idempotency_key": "k-mem-0001", "task_id": disc, "proposal_id": new_id("prp"),
                        "kind": "memory.propose", "target": {"entity": "memory"}, "body": mem})
    assert r.body["status"] == "ACCEPTED" and r.body["committed"]["entity"].startswith("record:"), r.body
    (apr,) = [a for a in p.listing("approval") if a.data.get("kind") == "DISCOVERY"]
    p.grant(apr.entity_id)
    fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02")
    p.tick()
    elic = p.task_of("ELICITATION").entity_id
    body = {"title": "Approve expense", "statement": "A manager can approve a pending expense.", "kind": "FUNCTIONAL",
            "priority": "MANDATORY", "acceptance_criteria": [crit()],
            "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}], "assumption_ids": []}
    r, _, _ = post(elic, "requirement.draft", body)
    assert r.body["status"] == "ACCEPTED" and r.body["committed"]["entity"] == "requirement", r.body
    assert p.state("requirement", r.body["committed"]["id"]) == "DRAFT"


def test_the_trigger_router_moves_the_project_from_discovery_to_implementation_with_no_hand_fired_step(store):
    """K2 condition triggers on the composed plane (asmh/sched/triggers.py): after each human or agent act the router
    fires exactly the transitions whose guards now pass, and nothing earlier: discovery.approved (P02), the SPEC
    grant (Q02) then spec.approved to RESEARCH for a new product (P03, never P04), research.concluded (P05) and
    design.compiled (P07). Between the acts it fires nothing."""
    p = Platform(store, deployed_phase=1)
    adv = lambda: [t for _, _, t in p.cp.triggers.advance(p.prj)]          # noqa: E731
    p.prj = new_id("prj")
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": PROJECT_BUDGET, "request_ref": accept_request(p.eng, p.prj)}))
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")                 # request.accepted: the intake act
    p.tick()
    assert adv() == []
    disc = p.task_of("DISCOVERY")
    apr = p.req.submit_discovery({**thaw(disc.data), "id": disc.entity_id}, with_plan(p, discovery_report(p.prj)), brownfield=False)
    assert adv() == []                                                       # not granted yet
    p.grant(apr)
    assert p.state("task", disc.entity_id) == "LEASED" and adv() == []       # the run that wrote the report is still at work
    p.clock.advance(hours=1)
    p.leases.reap()                                                          # lost: in REQUIREMENTS its task could never run again
    assert p.state("task", disc.entity_id) == "READY" and adv() == []
    p.tick()                                                                 # its report is approved: no new run writes another
    assert p.state("task", disc.entity_id) == "CANCELLED"
    assert adv() == ["P02"] and p.state("project", p.prj) == "REQUIREMENTS"
    p.tick()
    rid, spec = approved_requirement(p, p.task_of("ELICITATION"))
    assert adv() == []
    p.grant(spec, OWNER)
    assert adv() == ["Q02", "P03"] and p.state("project", p.prj) == "RESEARCH"
    assert adv() == []
    expert_reviewed_research(p)
    assert adv() == ["P05"] and p.state("project", p.prj) == "DESIGN"
    p.tick()
    assert adv() == []                                                       # no reviewed design record yet
    manual_design(p)
    assert adv() == ["P07"] and p.state("project", p.prj) == "IMPLEMENTATION"
    assert adv() == []


def test_agent_design_records_reach_implementation_only_through_an_independent_review(store):
    """Phase 1 fallbacks with agent-drafted records (EXPERT_REVIEW_ROUTE, MANUAL_DESIGN_RECORD): a research plan and
    a design compilation submitted by agent runs (A's committers stamp the run as submitter) get one REVIEW request
    each from the design-stage controller, with the run listed as author (separation of duties). Only after a
    reviewer grants them does the router fire P05 and, with the architecture checks the controller then registers
    and D's protected tests, P07. A new design version needs a new review."""
    from asmh.sched import design_stage as DSM
    p = Platform(store, deployed_phase=1)
    adv = lambda: [t for _, _, t in p.cp.triggers.advance(p.prj)]          # noqa: E731
    elic = to_requirements(p)
    rid, spec = approved_requirement(p, elic)
    p.grant(spec, OWNER)
    assert adv() == ["Q02", "P03"]
    agent = {"id": "research:run_01J00000000000000000000001", "kind": "agent_role"}
    plan = json.loads((ROOT / "asmh/schemas/examples/artifacts/research-plan/valid-min.json").read_text())
    plan.update(project_id=p.prj, question="Which storage keeps the approval audit trail tamper-evident?")
    rec = DSM.put_artifact(p.eng, DSM.RESEARCH_PLAN, plan, project_id=p.prj, actor=agent, idempotency_key="rp-1")
    assert adv() == []
    assert p.cp.design_stage.step(p.prj) == [f"review requested {rec.entity_id}"]
    assert p.cp.design_stage.step(p.prj) == []                              # one request per digest
    # the design-stage reviews (subject artifact); the set's human REQUIREMENT_REVIEW (C06.7) is a REVIEW too
    (review,) = [a for a in p.listing("approval") if a.data["kind"] == "REVIEW" and a.data["subject"]["type"] == "artifact"]
    assert thaw(review.data["authors"]) == [agent["id"]]
    p.grant(review.entity_id, REVIEWER)
    assert adv() == ["P05"]
    p.tick()
    planner = {"id": "planner:run_01J00000000000000000000002", "kind": "agent_role"}
    did = new_id("art")
    p.eng.put_record("design_compilation", did, {"project_id": p.prj, "content": compilation(p),
                                                 "submitted_by": planner},
                     project_id=p.prj, actor=planner, idempotency_key="dc-1")
    protected_tests(p, compilation(p))
    assert p.cp.design_stage.step(p.prj) == [f"review requested {did}"]
    assert adv() == []                                                       # not reviewed: P07 refused
    (dr,) = [a for a in p.listing("approval") if a.data["kind"] == "REVIEW" and a.state == "REQUESTED"]
    assert thaw(dr.data["authors"]) == [planner["id"]]
    p.grant(dr.entity_id, REVIEWER)
    assert adv() == []                                                       # architecture checks not registered
    assert p.cp.design_stage.step(p.prj) == [f"signature on the verification methods requested {did}",
                                             f"architecture checks registered {did}"]
    assert adv() == [] and p.cp.design_stage.step(p.prj) == []               # nobody has signed how each criterion is verified
    (vm,) = [a for a in p.listing("approval") if a.data["subject"]["type"] == "verification_methods"]
    assert vm.state == "REQUESTED" and thaw(vm.data["authors"]) == [planner["id"]]
    from tests.dev.methods_signed import sign_methods
    assert sign_methods(p.cp, p.prj) == vm.entity_id
    assert adv() == ["P07"] and p.state("project", p.prj) == "IMPLEMENTATION"


def test_a_denied_design_review_is_not_requested_again_for_the_same_digest(store):
    """Real-model run 4 (Haiku, 49375561250): the evaluation operator DENIED the review of an incomplete design
    (coverage INCOMPLETE) and the design-stage controller requested a new REVIEW of the SAME digest on every step, 31
    times until the round limit. A DENIED review of a digest stands: no new request until a new version exists (which
    gets its own review), so the stall is visible instead of a request loop."""
    p = Platform(store, deployed_phase=1)
    adv = lambda: [t for _, _, t in p.cp.triggers.advance(p.prj)]          # noqa: E731
    elic = to_requirements(p)
    rid, spec = approved_requirement(p, elic)
    p.grant(spec, OWNER)
    adv()
    planner = {"id": "planner:run_01J00000000000000000000002", "kind": "agent_role"}
    did = new_id("art")
    p.eng.put_record("design_compilation", did, {"project_id": p.prj, "content": compilation(p),
                                                 "submitted_by": planner},
                     project_id=p.prj, actor=planner, idempotency_key="dc-1")
    assert p.cp.design_stage.step(p.prj) == [f"review requested {did}"]
    (dr,) = [a for a in p.listing("approval") if a.data["kind"] == "REVIEW" and a.state == "REQUESTED"]
    p.approvals.deny(dr.entity_id, REVIEWER)
    (rw,) = p.cp.design_stage.step(p.prj)                                    # CR-0016: one rework task, no re-review
    assert rw.startswith("rework DESIGN task tsk_"), rw
    assert p.cp.design_stage.step(p.prj) == []                              # the rework task is live
    assert len([a for a in p.listing("approval") if a.data["kind"] == "REVIEW"
                and a.data["subject"]["type"] == "artifact"]) == 1    # design reviews (not the C06.7 review)
    (task,) = [t for t in p.tasks() if t.data["kind"] == "DESIGN"]
    (why,) = thaw(task.data["reason"])
    assert why["type"] == "REVIEW_DENIED" and why["id"] == dr.entity_id and why["record"] == did
    content = dict(compilation(p), notes="revised after the denied review")
    cur = p.proj("record:design_compilation", did)
    p.eng.put_record("design_compilation", did, {"project_id": p.prj, "content": content, "submitted_by": planner},
                     project_id=p.prj, actor=planner, idempotency_key="dc-2", expected_version=cur.version)
    assert p.cp.design_stage.step(p.prj) == [f"review requested {did}"]      # a new version: a new review


def test_denied_stage_reviews_get_bounded_rework_then_escalate(store, monkeypatch):
    """CR-0016 (PROPOSED, recommended option): each denied version of the current design gets one rework DESIGN task
    (carrying the denial and the derived coverage findings); after MAX_REWORK the stage is ESCALATED to the owner and
    no further task is created. Nothing is granted or relaxed on the way. (Each rework run is taken as finished.)"""
    from asmh.sched import design_stage as DSM
    monkeypatch.setattr(DSM.DesignStageController, "_live_task", staticmethod(lambda view, pid, kind: False))
    p = Platform(store)
    elic = to_requirements(p)
    rid, spec = approved_requirement(p, elic)
    p.grant(spec, OWNER)
    # FR-DT-01: a K5 DESIGN task cites the approved requirements it designs for, so the requirement is APPROVED (Q02)
    # as it is in every project that reached DESIGN
    p.fire("requirement", rid, "Q02")
    planner = {"id": "planner:run_01J00000000000000000000002", "kind": "agent_role"}
    did, outs = new_id("art"), []
    for i in range(DSM.MAX_REWORK + 1):
        cur = p.proj("record:design_compilation", did)
        p.eng.put_record("design_compilation", did, {"project_id": p.prj, "content": dict(compilation(p), notes=str(i)),
                                                     "submitted_by": planner},
                         project_id=p.prj, actor=planner, idempotency_key=f"dc-{i}",
                         expected_version=cur.version if cur is not None else 0)
        assert p.cp.design_stage.step(p.prj) == [f"review requested {did}"]
        (dr,) = [a for a in p.listing("approval") if a.data["kind"] == "REVIEW" and a.state == "REQUESTED"]
        p.approvals.deny(dr.entity_id, REVIEWER)
        outs.append(p.cp.design_stage.step(p.prj))
        assert p.cp.design_stage.step(p.prj) == []                          # once per denied digest
    assert [o[0].split(" task ")[0] for o in outs[:DSM.MAX_REWORK]] == ["rework DESIGN"] * DSM.MAX_REWORK
    assert outs[-1][0].startswith("stage DESIGN escalated"), outs
    assert len([t for t in p.tasks() if t.data["kind"] == "DESIGN"]) == DSM.MAX_REWORK
    recs = p.listing(f"record:{DSM.REWORK_RECORD}")
    assert sorted(r.data["status"] for r in recs) == ["ESCALATED"] + ["REWORK_TASK"] * DSM.MAX_REWORK


def test_a_denied_discovery_gets_bounded_rework_then_escalates(store, monkeypatch):
    """CR-0016 amendment 1 (PROPOSED, recommended option; real-model run 49402337268): a DISCOVERY approval DENIED for
    the project's current discovery report gets one rework DISCOVERY task (reason REVIEW_DENIED naming the denied
    approval and digest) once the denied run has ended; after MAX_REWORK the stage is ESCALATED and no task is
    created. P02 still needs a GRANTED DISCOVERY approval of the current digest: nothing is granted on the way."""
    from asmh.sched import design_stage as DSM
    p = Platform(store)
    p.prj = new_id("prj")
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "request_ref": accept_request(p.eng, p.prj),
                       "owner": "olivia", "risk_class": "LOW", "budget": PROJECT_BUDGET}))
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    outs = []
    for i in range(DSM.MAX_REWORK + 1):
        disc = [t for t in p.tasks() if t.data["kind"] == "DISCOVERY"][-1]
        rep = discovery_report(p.prj)
        rep["report"]["users"][0]["goals"] = [f"approve fast {i}"]                # a new version each time
        apr = p.req.submit_discovery({**thaw(disc.data), "id": disc.entity_id}, rep, brownfield=False)
        p.approvals.deny(apr, OWNER)
        if i == 0:
            assert p.cp.design_stage.step(p.prj) == []                          # the denied run is still live
            monkeypatch.setattr(DSM.DesignStageController, "_live_task",
                                staticmethod(lambda view, pid, kind: False))
        outs.append(p.cp.design_stage.step(p.prj))
        assert p.cp.design_stage.step(p.prj) == []                              # once per denied digest
        with pytest.raises(PreconditionFailed):
            fire_project(p.eng, p.prj, "P02", actor=SVC, key=f"p02-{i}")
        if i == 0:
            (rw,) = [t for t in p.tasks() if t.data["kind"] == "DISCOVERY" and t.data.get("reason")]
            (why,) = thaw(rw.data["reason"])
            assert why["type"] == "REVIEW_DENIED" and why["id"] == apr and why["record"] == p.prj
            assert why["digest"] == p.proj("project", p.prj).data["discovery_report_digest"]
            p.tick()
    assert [o[0].split(" task ")[0] for o in outs[:DSM.MAX_REWORK]] == ["rework DISCOVERY"] * DSM.MAX_REWORK
    assert outs[-1][0].startswith("stage DISCOVERY escalated"), outs
    assert len([t for t in p.tasks() if t.data["kind"] == "DISCOVERY"]) == 1 + DSM.MAX_REWORK
    assert p.state("project", p.prj) == "DISCOVERY"


def test_a_failed_specification_review_gets_bounded_elicitation_rework_then_escalates(store, monkeypatch):
    """CR-0016 revision 2 item 3 (APPROVED 2026-12-15; real-model run 49410515320 stalled in REQUIREMENTS): when the
    automated specification review (FR-RQ-07) of the project's DRAFT set fails, no SPEC can be submitted. Once no
    ELICITATION run is live, one rework ELICITATION task carries the review's verdicts and findings; each changed
    failing set gets one, up to MAX_REWORK, then the stage is ESCALATED. Nothing is submitted or approved."""
    from asmh.sched import design_stage as DSM
    p = Platform(store)
    elic = to_requirements(p)
    task = {**thaw(elic.data), "id": elic.entity_id}
    vague = {"given": "a manager", "when": "they approve", "then": "it works quickly"}   # lint: no observable outcome
    outs = []
    for i in range(DSM.MAX_REWORK + 1):
        p.req.draft(task, {"title": f"Approve expense {i}", "statement": "A manager can approve a pending expense.",
                           "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [vague],
                           "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                           "assumption_ids": []}, idempotency_key=f"d{i}")
        p.req.attach_review(p.prj)
        if i == 0:
            assert p.cp.design_stage.step(p.prj) == []                          # the elicitation run is live
            monkeypatch.setattr(DSM.DesignStageController, "_live_task",
                                staticmethod(lambda view, pid, kind: False))
        outs.append(p.cp.design_stage.step(p.prj))
        assert p.cp.design_stage.step(p.prj) == []                              # once per failing set
        if i == 0:
            (rw,) = [t for t in p.tasks() if t.data["kind"] == "ELICITATION" and t.data.get("reason")]
            (why,) = thaw(rw.data["reason"])
            assert why["type"] == "SPEC_REVIEW_FAILED" and why["record"] == p.prj
            assert why["findings"]["verdicts"]["testability"] == "FAIL" and why["findings"]["findings"]
    assert [o[0].split(" task ")[0] for o in outs[:DSM.MAX_REWORK]] == ["rework ELICITATION"] * DSM.MAX_REWORK
    assert outs[-1][0].startswith("stage ELICITATION escalated: failed specification review"), outs
    assert len([t for t in p.tasks() if t.data["kind"] == "ELICITATION"]) == 1 + DSM.MAX_REWORK
    assert p.state("project", p.prj) == "REQUIREMENTS"
    assert not [a for a in p.listing("approval") if a.data["kind"] == "SPEC"]           # nothing submitted


def test_a_passing_specification_review_gets_no_rework(store, monkeypatch):
    from asmh.sched import design_stage as DSM
    monkeypatch.setattr(DSM.DesignStageController, "_live_task", staticmethod(lambda view, pid, kind: False))
    p = Platform(store)
    elic = to_requirements(p)
    task = {**thaw(elic.data), "id": elic.entity_id}
    p.req.draft(task, {"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                       "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                       "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                       "assumption_ids": []}, idempotency_key="d1")
    p.req.attach_review(p.prj)
    assert p.cp.design_stage.step(p.prj) == []


def test_a_denied_spec_approval_gets_bounded_elicitation_rework_then_escalates(store, ended_runs):
    """CR-0016 revision 2 item 3, equivalent-defect search (2026-12-15): Q03 returns a requirement whose SPEC approval
    was DENIED to DRAFT with no effect, so nothing asked the elicitation agent to revise it. Now one rework ELICITATION
    task (reason SPEC_DENIED, the denied approval per requirement) is opened for each new denial of unrevised content,
    up to MAX_REWORK, then the stage is ESCALATED. Nothing is granted, submitted or relaxed."""
    DSM = ended_runs
    p = Platform(store)
    elic = to_requirements(p)
    task = {**thaw(elic.data), "id": elic.entity_id}
    rid, apr = approved_requirement(p, elic)
    assert p.cp.design_stage.step(p.prj) == []                              # a live SPEC approval: no rework
    outs, denials = [], []
    for i in range(DSM.MAX_REWORK + 1):
        if i:
            cur = p.proj("requirement", rid)
            p.req.revise_draft(rid, task, {"title": "Approve expense",
                                           "statement": f"A manager can approve a pending expense ({i}).",
                                           "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                                           "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                                           "assumption_ids": []})
            assert p.proj("requirement", rid).version > cur.version              # the agent revised the same DRAFT
            assert p.cp.design_stage.step(p.prj) == []                           # the old denial no longer binds it
            assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key=f"resubmit-{i}") == "PROPOSED"
            apr = p.proj("requirement", rid).data["pending_spec_approval"]
        p.approvals.deny(apr, OWNER)
        denials.append(apr)
        assert "Q03" in [t for _, _, t in p.cp.triggers.advance(p.prj)]         # the router fires Q03 on the denial
        assert p.state("requirement", rid) == "DRAFT"
        outs.append(p.cp.design_stage.step(p.prj))
        assert p.cp.design_stage.step(p.prj) == []                              # once per denial
        if i == 0:
            (rw,) = [t for t in p.tasks() if t.data["kind"] == "ELICITATION" and t.data.get("reason")]
            (why,) = thaw(rw.data["reason"])
            assert why["type"] == "SPEC_DENIED" and why["record"] == p.prj
            assert why["findings"] == {rid: {"approval": apr, "checks": {}}}       # a human denial records no reasons
    assert [o[0].split(" task ")[0] for o in outs[:DSM.MAX_REWORK]] == ["rework ELICITATION"] * DSM.MAX_REWORK
    assert outs[-1][0].startswith(f"stage ELICITATION escalated: denied SPEC approval of {rid}"), outs
    assert len([t for t in p.tasks() if t.data["kind"] == "ELICITATION"]) == 1 + DSM.MAX_REWORK
    assert all(p.state("approval", a) == "DENIED" for a in denials)
    assert p.state("requirement", rid) == "DRAFT" and p.state("project", p.prj) == "REQUIREMENTS"
    recs = p.listing(f"record:{DSM.REWORK_RECORD}")
    assert {r.data["cause"] for r in recs} == {"SPEC_DENIED"}


def test_a_spec_denial_carries_the_evaluation_operators_recorded_checks(store, ended_runs):
    """The operator records its failed checks (record:operator_decision) before a DENY takes effect; the rework task
    carries exactly those checks for the denied requirement."""
    from asmh.sched.design_stage import spec_denial
    p = Platform(store)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.approvals.deny(apr, OWNER)
    p.cp.triggers.advance(p.prj)
    with p.store.read() as u:
        assert spec_denial(ReadViewOf(u), p.prj)[1] == {rid: {"approval": apr, "checks": {}}}
    p.eng.put_record("operator_decision", apr, {"project_id": p.prj, "outcome": "DENY", "decided_by": "asmh-eval-operator",
                                                "checks": {"assumptions_recorded": ["ASM-9 not in the elicitation report"],
                                                           "review_pass": []}},
                     project_id=p.prj, actor=SVC, idempotency_key="od")
    with p.store.read() as u:
        dig, findings = spec_denial(ReadViewOf(u), p.prj)
    assert findings == {rid: {"approval": apr, "checks": {"assumptions_recorded": ["ASM-9 not in the elicitation report"]}}}
    (out,) = p.cp.design_stage.step(p.prj)
    assert out.startswith("rework ELICITATION task")
    # composed: C's TaskContext verifies the reason by recomputing A's spec_denial and shows the denied requirement
    # with the operator's recorded checks to the rework run (ws-c-cp16d)
    from asmh.context.bundle import BundleStore
    from asmh.context.task_context import TaskContext
    (rw,) = [t for t in p.tasks() if t.data["kind"] == "ELICITATION" and t.data.get("reason")]
    ctx = TaskContext(store, bundles=BundleStore(), model_of=lambda t: ("m", {}), gateway_allows=lambda c: True,
                      proposal_kinds_of=lambda r, k: ())
    with store.read() as u:
        items = ctx._rework(u, p.prj, "ELICITATION", {**thaw(rw.data), "id": rw.entity_id})
    (item,) = [i for i in items if i.ref.startswith("rework/spec-denied/")]
    assert rid in item.text and apr in item.text and "ASM-9 not in the elicitation report" in item.text
    with store.read() as u:                               # a reason whose digest does not recompute is never shown
        forged = {**thaw(rw.data), "id": rw.entity_id,
                  "reason": [dict(thaw(rw.data["reason"])[0], digest="sha256:" + "0" * 64)]}
        assert not ctx._rework(u, p.prj, "ELICITATION", forged)

def _denied_discovery(p, i=0):
    """A project in DISCOVERY whose current discovery report's DISCOVERY approval was DENIED by the owner."""
    if not getattr(p, "prj", None) or p.state("project", p.prj) is None:
        p.prj = new_id("prj")
        p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                     data=k5_project(**{"project_id": p.prj, "request_accepted": True, "request_ref": accept_request(p.eng, p.prj),
                           "owner": "olivia", "risk_class": "LOW", "budget": PROJECT_BUDGET}))
        fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
        p.tick()
    disc = [t for t in p.tasks() if t.data["kind"] == "DISCOVERY"][-1]
    rep = discovery_report(p.prj)
    rep["report"]["users"][0]["goals"] = [f"approve fast {i}"]
    apr = p.req.submit_discovery({**thaw(disc.data), "id": disc.entity_id}, rep, brownfield=False)
    p.approvals.deny(apr, OWNER)
    return apr


@pytest.fixture
def ended_runs(monkeypatch):
    """Each denied stage run is taken as ended (the rework waits for the live run otherwise)."""
    from asmh.sched import design_stage as DSM
    monkeypatch.setattr(DSM.DesignStageController, "_live_task", staticmethod(lambda view, pid, kind: False))
    return DSM


def test_the_rework_bound_survives_a_controller_restart(store, ended_runs):
    """CR-0016 rev 2 / owner point 4: the bound is counted from committed rework records, so a new controller (a
    restart) neither repeats a rework nor resets the count."""
    DSM = ended_runs
    p = Platform(store)
    _denied_discovery(p, 0)
    (first,) = p.cp.design_stage.step(p.prj)
    assert first.startswith("rework DISCOVERY task")
    fresh = DSM.DesignStageController(p.eng, p.approvals, p.clock.dt)           # restart: no memory
    assert fresh.step(p.prj) == []
    for i in range(1, DSM.MAX_REWORK + 1):
        _denied_discovery(p, i)
        fresh = DSM.DesignStageController(p.eng, p.approvals, p.clock.dt)
        (out,) = fresh.step(p.prj)
    assert out.startswith("stage DISCOVERY escalated"), out
    assert len([t for t in p.tasks() if t.data["kind"] == "DISCOVERY"]) == 1 + DSM.MAX_REWORK


def test_duplicate_or_concurrent_rework_events_create_one_task_per_slot(store, ended_runs):
    """Owner point 6: a duplicate event (the same denial acted on twice) and a concurrent step on another denial both
    collide on the attempt slot (expected_version 0): one task, never more than MAX_REWORK."""
    from asmh.core.api import Conflict
    p = Platform(store)
    apr = _denied_discovery(p, 0)
    ctl = p.cp.design_stage
    dig = p.proj("project", p.prj).data["discovery_report_digest"]
    ver = p.proj("project", p.prj).version
    ctl._rework(p.prj, "DISCOVERY", p.prj, dig, ver, apr, {}, 0)
    with pytest.raises(Conflict):                                               # same slot, another denial
        ctl._rework(p.prj, "DISCOVERY", p.prj, "sha256:" + "0" * 64, ver, apr, {}, 0)
    assert ctl.step(p.prj) == []                                                # the duplicate event: nothing new
    assert len([t for t in p.tasks() if t.data["kind"] == "DISCOVERY"]) == 2


def test_a_rework_task_carries_the_exact_deliverable_and_the_recorded_decision_checks(store, ended_runs):
    """Owner point 5: the reason names the denied approval, the exact deliverable (record, digest, version) and the
    failed checks the deciding evaluation operator recorded before its decision; a human denial records none."""
    p = Platform(store)
    apr = _denied_discovery(p, 0)
    p.eng.put_record("operator_decision", apr, {"approval_id": apr, "kind": "DISCOVERY", "outcome": "DENY",
                                                "checks": {"discovery_report_has_journeys_and_seeds": "no journey",
                                                           "discovery_report_k5_valid": ""},
                                                "decided_by": "asmh-eval-operator"},
                     project_id=p.prj, actor={"id": "asmh-eval-operator", "kind": "service"}, idempotency_key="od")
    p.cp.design_stage.step(p.prj)
    (rw,) = [t for t in p.tasks() if t.data["kind"] == "DISCOVERY" and t.data.get("reason")]
    (why,) = thaw(rw.data["reason"])
    pj = p.proj("project", p.prj)
    assert (why["id"], why["record"], why["digest"]) == (apr, p.prj, pj.data["discovery_report_digest"])
    assert why["version"] == pj.version
    assert why["findings"] == {"decision_checks": {"discovery_report_has_journeys_and_seeds": "no journey"}}


def test_rework_runs_share_the_project_budget_and_cannot_lease_once_it_is_spent(store, ended_runs):
    """Owner point 7: rework never adds budget. Every rework task runs under the same project account as the stage's
    other tasks (T03 budget_reserved checks the project account first), each task keeps the kind's max_attempts, and
    the rework count is bounded, so runs per stage <= (1 + MAX_REWORK) x max_attempts and spend <= the project
    budget. Here the project budget is used up: the rework task exists but no run can start."""
    DSM = ended_runs
    p = Platform(store)
    _denied_discovery(p, 0)
    pj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"budget": {"tokens": 0, "cost_usd": 0.0, "wall_seconds": 0}},
                      expected_version=pj.version, project_id=p.prj, actor=SVC, note="budget spent")
    (out,) = p.cp.design_stage.step(p.prj)
    assert out.startswith("rework DISCOVERY task")
    p.tick()
    (rw,) = [t for t in p.tasks() if t.data["kind"] == "DISCOVERY" and t.data.get("reason")]
    assert p.state("task", rw.entity_id) not in ("LEASED", "RUNNING")
    assert int(rw.data.get("max_attempts", MAX_ATTEMPTS)) == MAX_ATTEMPTS
    assert DSM.MAX_REWORK == 2


def test_a_proposal_kind_offered_by_two_owners_is_refused(store):
    p = Platform(store)
    with pytest.raises(ValidationError, match="offered twice"):
        p.cp.proposal_pipeline(decide=ProposalDecider(),
                               owners={"C": {"task_graph.update": lambda ctx: None}})


def _baseline_repo(root):
    import os
    import subprocess
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    git = lambda *a: subprocess.run(["git", *a], cwd=root, check=True, capture_output=True, text=True,  # noqa: E731
                                    env=env).stdout.strip()
    root.mkdir()
    git("init", "-q", "-b", "main")
    git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "base")
    (root / "app.py").write_text("def health():\n    return 200\n")
    git("add", "app.py")
    git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "verified increment")
    return git("rev-parse", "HEAD")


def test_new_increment_starts_from_the_project_verified_baseline_through_the_composed_plane(store, evidence,
                                                                                             tmp_path):
    """S1.17.8 / FR-CX-05 on the composed plane: ControlPlane.start_increment reads the baseline's evidence from
    THIS project's store (B) against the versions in force, checks the commit out fresh and starts with an empty
    conversation; evidence of another project, stale or revoked evidence, or no composed store is refused."""
    import dataclasses
    from asmh.context.api import VerifiedBaseline
    from asmh.thread.api import sign_revocation
    p = Platform(store, evidence=evidence)
    _, impl = to_implementation(p)
    rid = thaw(p.proj("task", impl).data["requirement_refs"])[0]["id"]
    commit = _baseline_repo(tmp_path / "repo")
    evidence.current[p.prj] = {"requirements": {rid: 1}, "commit": commit}
    eid = evidence.append(p.prj, rid, commit, "PASS", CONTROLLER_OBSERVED)
    base = VerifiedBaseline(project_id=p.prj, commit=commit, config_digest="sha256:" + "1" * 64,
                            build_artifacts={f"candidate:{commit}": ART}, evidence=(eid,),
                            capability_register_digest="sha256:" + "4" * 64)
    s = p.cp.start_increment(p.prj, base, repo=tmp_path / "repo", workspace=tmp_path / "ws1")
    assert s.workspace_commit == commit and s.conversation == () and s.evidence == (eid,)  # AT-FR-CX-05: POSITIVE increment-starts-from-the-baseline-with-an-empty-conversation
    assert (tmp_path / "ws1" / "app.py").read_text().endswith("return 200\n")
    other = "prj_01J00000000000000000000009"
    with pytest.raises(PreconditionFailed):                                      # another project's evidence; AT-FR-CX-05: NEGATIVE baseline-with-another-projects-evidence-refused
        p.cp.start_increment(other, dataclasses.replace(base, project_id=other), repo=tmp_path / "repo",
                             workspace=tmp_path / "ws2")
    with pytest.raises(PreconditionFailed):                                      # baseline offered for another
        p.cp.start_increment(other, base, repo=tmp_path / "repo", workspace=tmp_path / "ws3")
    evidence.current[p.prj] = {"requirements": {rid: 2}, "commit": commit}       # requirement moved on: STALE
    with pytest.raises(PreconditionFailed):  # AT-FR-CX-05: NEGATIVE stale-baseline-evidence-refused
        p.cp.start_increment(p.prj, base, repo=tmp_path / "repo", workspace=tmp_path / "ws4")
    evidence.current[p.prj] = {"requirements": {rid: 1}, "commit": commit}
    evidence.store(p.prj).append_revocation(sign_revocation(evidence.producer.signer, VERIFIER["id"], eid,
                                                            "SUITE_DEFECT", dict(VERIFIER)))
    with pytest.raises(PreconditionFailed, match="does not verify"):           # revoked after the fact; AT-FR-CX-05: NEGATIVE revoked-baseline-evidence-refused
        p.cp.start_increment(p.prj, base, repo=tmp_path / "repo", workspace=tmp_path / "ws5")
    with pytest.raises(PreconditionFailed, match="no evidence store"):
        Platform(InMemoryStateStore()).cp.start_increment(p.prj, base, repo=tmp_path / "repo",
                                                          workspace=tmp_path / "ws6")
    assert not any((tmp_path / f"ws{i}").exists() for i in range(2, 7))


class _Backend:                         # a runtime's SandboxBackend (C's container backend / Firecracker shape)
    def __init__(self, root):
        self.root, self.created, self.destroyed = root, [], []

    def host_paths(self, run_id, profile):
        from asmh.security.api import role_matrix
        return {st: str(self.root / run_id / st) for st, mode in role_matrix()[profile]["stores"].items()
                if mode != "none"}

    def create(self, run_id, plan):
        self.created.append(run_id)
        return {"kind": "test-backend"}

    def destroy(self, run_id, *, reason):
        self.destroyed.append((run_id, reason))


def test_sandbox_lifecycle_is_owned_by_b_manager_through_the_outbox(store, tmp_path):
    """K2 sandbox.create (R03) and sandbox.destroy (R14 etc.; owner C19.sandbox_manager = B): ControlPlane.sandboxes
    registers B's SandboxManager over a runtime backend. The run's record:sandbox is ACTIVE with the builder's Z4
    plan (proxy-only network, workspace rw, context ro, no state store), then DESTROYED when its lease expires."""
    from asmh.security.api import sandbox_plan
    p = Platform(store)
    backend = _Backend(tmp_path / "sbx")
    with pytest.raises(ValidationError):
        p.cp.sandboxes(backend, state_dirs=())                                  # S1.1.4: state dirs are required
    p.cp.sandboxes(backend, state_dirs=(str(tmp_path / "state"),))
    assert p.cp.dispatcher.owners()["sandbox.create"] == "C19.sandbox_manager"
    with pytest.raises(Conflict):
        p.cp.sandboxes(backend, state_dirs=(str(tmp_path / "state"),))         # one owner per effect
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    p.clock.advance(days=30)                    # the store fixture stamps outbox rows with wall time, not p.clock
    p.cp.dispatcher.drain()
    plan = sandbox_plan(p.eng, run)
    assert plan["status"] == "ACTIVE" and plan["profile"] == "builder" and backend.created == [run]
    assert plan["network"] == "proxy_only" and plan["stores"] == {"context_bundle": "ro", "workspace": "rw"}  # AT-FR-CP-03: POSITIVE builder-sandbox-gets-only-its-profiles-stores-and-the-proxy-network
    assert impl in p.leases.reap() and p.state("execution_run", run) == "EXPIRED"
    p.cp.dispatcher.drain()
    assert sandbox_plan(p.eng, run)["status"] == "DESTROYED" and [r for r, _ in backend.destroyed].count(run) == 1
    assert backend.created == [run]                 # the runs nobody started had no sandbox (SW3-06: their leases end as well)


def test_a_sandbox_that_would_mount_a_control_plane_state_dir_is_never_created(store, tmp_path):
    from asmh.security.api import sandbox_plan
    p = Platform(store)
    backend = _Backend(tmp_path / "state")      # the backend's host paths lie under the control plane's state dir
    p.cp.sandboxes(backend, state_dirs=(str(tmp_path / "state"),))
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    p.clock.advance(days=30)
    p.cp.dispatcher.drain()
    assert backend.created == [] and sandbox_plan(p.eng, run) is None  # AT-FR-CP-03: NEGATIVE sandbox-mounting-the-state-dir-never-created
    with p.store.read() as u:
        (row,) = [o for o in u.outbox.items() if o.effect == "sandbox.create"]
    assert row.state != "DONE" and row.last_error                               # refused, retried, then parked


def test_increment_workspace_warm_starts_only_from_the_integration_controllers_baseline(store, evidence, tmp_path):
    """C's workspace port (S1.17.8): ControlPlane.increment_workspace takes the project's latest
    record:verified_baseline (D writes it at reconcile MATCH as the integration controller), re-verifies its evidence
    and checks the merge commit out with the recorded tree. No baseline, or a record written by another identity,
    is refused with nothing checked out."""
    import subprocess
    from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
    p = Platform(store, evidence=evidence)
    _, impl = to_implementation(p)
    rid = thaw(p.proj("task", impl).data["requirement_refs"])[0]["id"]
    repo = tmp_path / "repo"
    commit = _baseline_repo(repo)
    tree = subprocess.run(["git", "rev-parse", f"{commit}^{{tree}}"], cwd=repo, capture_output=True, text=True,
                          check=True).stdout.strip()
    with pytest.raises(PreconditionFailed, match="no verified baseline"):
        p.cp.increment_workspace(impl, repo=repo, workspace=tmp_path / "ws0")
    evidence.current[p.prj] = {"requirements": {rid: 1}, "commit": commit}
    eid = evidence.append(p.prj, rid, commit, "PASS", CONTROLLER_OBSERVED)
    data = {"project_id": p.prj, "commit": commit, "tree": tree, "verified_commit": commit, "target_branch": "main",
            "merge_request": "mr-1", "intent": "int_1", "config_digest": "sha256:" + "1" * 64,
            "build_artifacts": {f"candidate:{commit}": ART},     # as record_baseline: the verified candidate archive
            "evidence": [eid], "integration": None, "capability_register_digest": "sha256:" + "4" * 64, "sequence": 1}
    p.eng.put_record("verified_baseline", new_id("art"), data, project_id=p.prj, actor=SVC, idempotency_key="b0")
    with pytest.raises(PreconditionFailed, match="integration controller"):
        p.cp.increment_workspace(impl, repo=repo, workspace=tmp_path / "ws1")    # forged writer
    p.eng.put_record("verified_baseline", new_id("art"), {**data, "sequence": 2}, project_id=p.prj,
                     actor=INTEGRATION_CONTROLLER, idempotency_key="b1")
    s = p.cp.increment_workspace(impl, repo=repo, workspace=tmp_path / "ws2")
    assert s.workspace_commit == commit and s.conversation == () and s.evidence == (eid,)
    assert not any((tmp_path / n).exists() for n in ("ws0", "ws1"))


def _au7_h09_run(store):
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    issue = lambda aud: ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,  # noqa: E731
                                  audience=aud).token
    return p, impl, run, ids, issue, _b2(p, ids), p.proj("task", impl).data["lease_expires"]


def test_au7_h09_worker_actions_are_refused_at_and_after_lease_expiry_on_the_composed_run_api(store, tmp_path):
    """FR-CP-15 / AT-FR-CP-15 on the composed plane (C's B2 endpoints, B's run tokens, A's leases and checkpoints):
    AU7-H09p proposal one tick before expiry accepted; AU7-H09n at expiry refused (no reaper has run: the lease is
    still recorded); AU7-H09n2 after expiry refused and nothing recorded; AU7-H09n3 checkpoint after expiry refused;
    AU7-H09n4 tool fetch after expiry refused (the egress proxy's run token no longer verifies)."""
    from asmh.core.api import PolicyDenied
    p, impl, run, ids, issue, b2, exp = _au7_h09_run(store)
    bearer, egress = issue("control_plane_run_api"), issue("egress_proxy")
    p.clock.advance(seconds=exp - p.clock.ts() - 1)
    r = _b2_call(p, b2, "proposals", run, bearer, _proposal(impl))
    assert r.status == 202                                                       # AU7-H09p | AT-FR-CP-15: POSITIVE h09p-accepted-one-tick-before-expiry
    assert ids.verify_claims(egress, "egress_proxy")["run_id"] == run
    p.clock.advance(seconds=1)                                                   # exactly at expiry
    assert p.proj("task", impl).data["lease_id"] is not None                     # revocation not yet processed
    r = _b2_call(p, b2, "proposals", run, bearer, _proposal(impl))
    assert (r.status, r.body["reason"]) == (409, "LEASE_EXPIRED")                # AU7-H09n | AT-FR-CP-15: NEGATIVE h09n-refused-at-expiry
    with store.read() as u:
        acks = len(list(u.projections.list("record:proposal_ack")))
    p.clock.advance(seconds=1)
    r = _b2_call(p, b2, "proposals", run, bearer, _proposal(impl))
    assert r.status in (401, 409)                                                # AU7-H09n2 | AT-FR-CP-15: NEGATIVE h09n2-proposal-after-expiry-refused
    with store.read() as u:
        assert len(list(u.projections.list("record:proposal_ack"))) == acks      # nothing recorded
    with pytest.raises(Conflict, match="LEASE_EXPIRED"):                         # AU7-H09n3 | AT-FR-CP-15: NEGATIVE h09n3-checkpoint-after-expiry-refused
        p.cp.checkpoints.write(run_id=run, context_bundle_digest="sha256:" + "e" * 64, workspace=_workspace(tmp_path))
    with pytest.raises((PolicyDenied, Conflict)):                                # AU7-H09n4 | AT-FR-CP-15: NEGATIVE h09n4-tool-fetch-after-expiry-refused
        ids.verify_claims(egress, "egress_proxy")
    hb = _b2_call(p, b2, "heartbeat", run, bearer, {"ts": p.clock.iso()})
    assert hb.status in (401, 409) and p.proj("task", impl).data["lease_expires"] == exp   # no renewal after expiry


def test_au7_h09p2_a_lease_renewed_before_expiry_keeps_authority(store):
    """AU7-H09p2: a heartbeat one second before expiry renews through A's LeaseManager (C's sink, B's run token);
    a proposal five seconds after the OLD expiry is accepted, with a token re-issued under the renewed lease."""
    p, impl, run, ids, issue, b2, exp = _au7_h09_run(store)
    bearer = issue("control_plane_run_api")
    p.clock.advance(seconds=exp - p.clock.ts() - 1)
    hb = _b2_call(p, b2, "heartbeat", run, bearer, {"ts": p.clock.iso()})
    assert hb.status == 200 and hb.body["status"] == "OK"
    new = p.proj("task", impl).data["lease_expires"]
    assert new > exp
    renewed = ids.renew(bearer, "control_plane_run_api").token                  # before the old token's exp
    p.clock.advance(seconds=6)
    assert _b2_call(p, b2, "proposals", run, renewed, _proposal(impl)).status == 202  # AT-FR-CP-15: POSITIVE h09p2-renewed-lease-proposal-accepted


def test_a_stale_fencing_token_or_a_forged_bearer_is_refused_on_the_composed_run_api(store):
    p, impl, run, ids, issue, b2, exp = _au7_h09_run(store)
    bearer = issue("control_plane_run_api")
    assert _b2_call(p, b2, "proposals", run, bearer, _proposal(impl), token=99).status == 409
    other = p.cp.run_identity({"k1": b"x" * 32}, "k1")                          # same kid, other key: forged
    good_shape = other.issue(run_id=run, task_id=impl, project_id=p.prj,
                             fencing_token=p.proj("task", impl).data["lease_token"], audience="control_plane_run_api")
    assert _b2_call(p, b2, "proposals", run, good_shape.token, _proposal(impl)).status == 401
    assert _b2_call(p, b2, "proposals", run, issue("egress_proxy"), _proposal(impl)).status == 401  # wrong audience


def test_baseline_0_is_the_owner_accepted_intake_commit_judged_by_b_cr_0010(store, evidence, tmp_path, monkeypatch):
    """CR-0010 (owner card 2026-12-13 07:34 UTC) on the composed plane: D's integration controller records the
    greenfield empty initial commit as sequence-0 baseline from the owner's real DISCOVERY approval, with B's currency
    check composed by A; the warm-start port C calls holds only for that approval and commit while it is usable."""
    import subprocess
    from asmh.sched.integration.controller import BaselineSources, EMPTY_TREE, IntegrationController, MergeChecks
    from asmh.sched.integration.githost import GitHost
    orig = discovery_report

    def greenfield(pid):                                    # the example report is brownfield
        r = orig(pid)
        r["report"].pop("brownfield_baseline", None)
        return r
    monkeypatch.setattr(sys.modules[__name__], "discovery_report", greenfield)
    p = Platform(store, evidence=evidence)
    elic = to_requirements(p)                               # owner GRANTED DISCOVERY, P02
    repo = tmp_path / "product"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@x", *a],  # noqa: E731
                                    check=True, capture_output=True, text=True).stdout.strip()
    git("init", "-q", "-b", "main")
    git("commit", "-q", "--allow-empty", "-m", "control plane: empty initial commit")
    head = git("rev-parse", "HEAD")
    n = lambda *a: None  # noqa: E731
    ctl = IntegrationController(GitHost(repo), MergeChecks(task=n, obligations=n, evidence=n, trajectory_open=n,
                                                           undeclared_dependencies=n, constraint_graph=n,
                                                           product_validation=n, policy_allows=n, policy_version=n),
                                engine=p.eng, project_id=p.prj, open_incident=n,
                                baseline=BaselineSources(lambda pid: "sha256:" + "c" * 64,
                                                         p.cp.capability_register_digest, lambda t, c: {}))
    (apr,) = [a.entity_id for a in p.listing("approval") if a.data.get("kind") == "DISCOVERY"]
    assert p.cp.approval_problems(p.approvals.record(apr)) == []
    b = p.cp.intake_baseline(ctl, apr)
    assert (b["sequence"], b["commit"], b["tree"], b["evidence"]) == (0, head, EMPTY_TREE, [])
    port = p.cp.intake_approval_current(p.prj)
    assert port(apr, head) is True
    assert port(apr, "0" * 40) is False                     # another commit
    assert port(new_id("apr"), head) is False               # another approval
    s = p.cp.increment_workspace(elic.entity_id, repo=repo, workspace=tmp_path / "ws-0")   # C warm start, baseline 0
    assert s.workspace_commit == head and s.evidence == () and s.conversation == ()
    p.clock.advance(days=30)                                # the owner's approval expired
    assert any("expired" in x for x in p.cp.approval_problems(p.approvals.record(apr)))
    assert port(apr, head) is False
    with pytest.raises(PreconditionFailed):
        p.cp.increment_workspace(elic.entity_id, repo=repo, workspace=tmp_path / "ws-1")
    assert not (tmp_path / "ws-1").exists()


# ------------------------------------------------------------------------------------------------ S1.16.1 coverage
# Every guard predicate of the K2 registry (guard-predicates.yaml, the 102 named by the state machines) is either
# implemented by an owner in the PRODUCTION composition (with C's runtime guards over a catalogue) or listed here
# with the reason it is not yet. The test compares both ways, so this list can only shrink when an owner delivers,
# and a predicate can never silently disappear from both.
NOT_YET_IMPLEMENTED = {
    # gate machine (K2 G01-G06): gate state is record:gate_status written by D's GateService, because LLD-0.2 has no
    # gate id prefix, so a K2 gate entity cannot be created without a CR; D's evaluator makes the G03-G06 decisions
    # and records them with their K2 transition ids; waivers (G06/W01) stay unauthorised until C14 (D, 2026-12-13).
    **dict.fromkeys(("gate_not_applicable", "gate_input_blocked", "gate_evidence_incomplete", "gate_items_pass",
                     "gate_items_fail", "waivers_cover_failures"), "GATE_MACHINE_NOT_INSTANTIATED"),
}


def test_every_k2_guard_predicate_is_implemented_or_listed_with_a_reason(store):
    """Proves AT-FR-SM-12 (phase 1 part of CHK-15 on the code): every guard K2 names resolves to an owner's predicate, except the gate-machine predicates listed in NOT_YET_IMPLEMENTED."""
    import yaml
    from asmh.adapters.api import ProbeLedger, RuntimeCatalogue, RuntimeGuards
    reg = yaml.safe_load((ROOT / "asmh/core/contracts/guard-predicates.yaml").read_text())["predicates"]
    names = {p["name"] for p in reg}
    used = {call.split("(")[0].strip() for t in K2.transitions.values() for call in t.pre}
    assert used <= names, f"K2 names predicates the registry lacks: {sorted(used - names)}"
    cp = ControlPlane(store, DIRECTORY, Clock(),
                      runtime_guards=RuntimeGuards(RuntimeCatalogue([], ProbeLedger())).guards())
    assert cp.standins == ()
    unowned = set(cp.unowned_predicates) & used
    assert unowned == set(NOT_YET_IMPLEMENTED), (
        f"implemented but still listed: {sorted(set(NOT_YET_IMPLEMENTED) - unowned)}; "
        f"unowned and unlisted: {sorted(unowned - set(NOT_YET_IMPLEMENTED))}")
    implemented = used - unowned
    assert len(implemented) == 96 and {cp.owners[n] for n in implemented} <= {"A", "B", "C", "D", "A+B"}


def test_owner_actions_need_an_authenticated_owner_on_the_composed_plane(store):
    """S1.16.1 owner_action (P17 abandon, Q05 withdraw) through the production guards: an agent, a service, a
    non-owner human, or an owner without an authenticated session are refused; the authenticated owner passes.
    Proves AT-FR-SM-12: RX3-03 (P17 abandon and Q05 withdraw by a spoofed principal refused) and RX4-01's owner-action half (naming the owner without an authenticated session is refused)."""
    p = Platform(store)
    to_requirements(p)
    elic = p.task_of("ELICITATION")
    rid, _ = approved_requirement(p, elic)
    for actor, session in (({"id": "builder-1", "kind": "agent_role"}, True), (SVC, True),
                           ({"id": "rita", "kind": "human"}, True), (OWNER, False)):
        with pytest.raises(PreconditionFailed) as exc:
            p.eng.transition(Command("requirement", rid, "Q05", p.proj("requirement", rid).version, actor,
                                     new_id("evt"), p.prj, guard_inputs={"session": session}))
        assert failed_guards(exc) == ["owner_action"]
    p.eng.transition(Command("requirement", rid, "Q05", p.proj("requirement", rid).version, OWNER, "q05", p.prj,
                             guard_inputs={"session": True}))
    assert p.state("requirement", rid) == "WITHDRAWN"


def test_external_operations_are_composed_once_with_the_control_plane_clock(store):
    """S1.16.2 on the production plane: the executor and reconciler serve intent.execute / reconciler.enqueue, the
    maintenance slot re-observes UNKNOWN intents, and the I07 resolution needs B's ESCALATION bound to the intent
    (intent_binds). Claiming an intent (I01) also needs B's policy engine with an owner-signed bundle, which the
    production plane does not have until the policy key ceremony: I01 refuses (fail closed)."""
    from asmh.core.api import intent_binds, submit_intent
    clock = Clock()
    cp = ControlPlane(store, DIRECTORY, clock)
    assert "intent_reconcile" not in cp.maintenance(new_id("prj")).jobs
    seen = []

    class Ticket:
        def perform(self, intent, *, idempotency_key):
            seen.append(idempotency_key)
            return {"id": "T-1"}

        def observe(self, intent):
            return "PRESENT", {}
    rec = cp.external_operations({"TICKET": Ticket()})
    with pytest.raises(Conflict):
        cp.external_operations({"TICKET": Ticket()})
    prj = new_id("prj")
    assert "intent_reconcile" in cp.maintenance(prj).jobs and rec.reconcile_pending() == {}
    iid = submit_intent(cp.engine, "TICKET", "tracker:ops", {"title": "x"}, project_id=prj, actor=SVC,
                        origin="ops:1", idempotency_key="t1")
    clock.advance(days=30)                                      # the outbox row carries the store's wall time
    cp.dispatcher.drain()
    with store.read() as u:
        it = u.projections.get("side_effect_intent", iid)
        b = intent_binds(ReadViewOf(u), iid)                    # B's ESCALATION binds: only its bind keys
        assert canonical_binds(b) == b and len(b["artifact_digests"]) == 1
    assert it.state == "ABORTED" and seen == []                # I01 refused (no policy engine) -> I08, no call
    assert cp.owners["mismatch_resolution_recorded"] == "A" and cp.owners["policy_allow_current"] == "B"


def ReadViewOf(u):
    from asmh.core.api import ReadView
    return ReadView(u)


def test_design_stage_guards_hold_p07_on_the_composed_plane(store):
    """S1.16.1 part 2 on the production composition: a reviewed manual design record alone does not reach
    IMPLEMENTATION. P07 also needs SR-01 coverage derived from its K5 content, the architecture checks registered for
    THIS record (A) and a usable protected test for every tier-2 obligation in D's store (SR-15)."""
    p = Platform(store, deployed_phase=1)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    to_design(p)
    content = compilation(p, ("IF-APPROVE", "IF-AUDIT"))
    lost = dict(content, test_obligations=content["test_obligations"][:1])          # IF-AUDIT has no obligation
    d = new_id("art")
    rec = p.eng.put_record("design_compilation", d, {"project_id": p.prj, "content": lost}, project_id=p.prj,
                           actor=DESIGNER, idempotency_key="d1")
    apr = p.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW",
                              "target": f"artifact/{d}"}, binds={"artifact_digests": [design_record_digest(rec.data)]},
                              subject=("artifact", d), requested_by=SVC, required_role="reviewer")
    p.grant(apr, REVIEWER)

    def refused():
        with pytest.raises(PreconditionFailed) as exc:
            fire_project(p.eng, p.prj, "P07", actor=SVC, key=new_id("evt"))
        return set(failed_guards(exc))
    assert refused() == {"design_coverage_complete", "arch_checks_registered", "protected_suite_ready"}
    manual_design(p, content, rid=d, version=rec.version)                     # complete, reviewed, checks, tests
    assert p.owners["protected_suite_ready"] == p.owners["design_coverage_complete"] == "A"
    fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07")
    assert p.state("project", p.prj) == "IMPLEMENTATION"
    log = [r for r in p.protected_store(p.prj).access_log() if r.purpose == "P07"]
    assert log and all(r.allowed and r.principal == "service:asmh-verification-controller" for r in log)


def test_p10_trace_report_reads_node_versions_from_the_composed_plane(store):
    """S1.16.1 + B S1.12.1 (SR-11, G13): B's trace_report_complete on the production composition with A's node-version
    resolver. With no links the report is INCOMPLETE; with the interface realising the criterion (human semantic
    check), the merged commit implementing it and a protected test verifying it (behavioural PASS) it is COMPLETE;
    a new reviewed version of the interface makes every link to the old version stale."""
    from asmh.core.transitions import GuardContext
    from asmh.thread.trace import VALIDATOR_ID, TraceGraph
    commit = "c" * 40
    p = Platform(store, deployed_phase=1, trace_extra=lambda pid, t, i: "1" if (t, i) == ("TEST", "t_approve") else None)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    to_design(p)
    d = manual_design(p)
    fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07")
    p.eng.put_record("verified_baseline", new_id("art"), {"commit": commit, "verified_commit": commit},
                     project_id=p.prj, actor={"id": "asmh-integration-controller", "kind": "service"},
                     idempotency_key="b1")

    def guard():
        with p.store.read() as u:
            view = ReadView(u)
            ent = view.projection("project", p.prj)
            ctx = GuardContext(view, Command("project", p.prj, "P10", ent.version, SVC, "k", p.prj), "project", ent,
                               K2.transition("P10"), None)
            return p.eng.guards["trace_report_complete"](ctx)

    def current(t, i):
        with p.store.read() as u:
            return p.cp._trace_versions(ReadView(u), p.prj)(t, i)
    assert p.owners["trace_report_complete"] == "B" and guard()[0] is False
    graph = TraceGraph(p.eng, current, phase=1)
    (c1,) = p.criteria()
    iface = ("INTERFACE", "IF-APPROVE", current("INTERFACE", "IF-APPROVE"))
    agent = {"id": "planner-1", "kind": "agent_role"}

    def link(f, edge, t):
        lk = {"artifact_type": "TraceLink", "schema_version": "1.0.0-draft.3", "project_id": p.prj, "version": 1,
              "created_at": "2026-12-13T00:00:00.000Z", "produced_by": {"principal": agent}, "link_id": new_id("art"),
              "from": {"type": f[0], "id": f[1], "version": f[2]}, "to": {"type": t[0], "id": t[1], "version": t[2]},
              "edge": edge, "origin": "AGENT_PROPOSED",
              "artifact_version": {"source_commit": commit, "artifact_digest": "sha256:" + "ab" * 32},
              "evidence": [{"method": "EXPLICIT_ANNOTATION", "ref": "design record"}],
              "validation": {"status": "PROPOSED"}}
        graph.propose(lk, actor=agent, idempotency_key=lk["link_id"])
        return lk["link_id"]
    crit = ("CRITERION", c1, current("CRITERION", c1))
    l1 = link(iface, "realises", crit)
    l2 = link(("COMMIT", commit, commit), "implements", iface)
    l3 = link(("TEST", "t_approve", "1"), "verifies", crit)
    at = "2026-12-13T01:00:00.000Z"
    graph.validate(l1, by=REVIEWER, at=at, assurance={"semantic": "PASS"})
    graph.validate(l2, by={"id": VALIDATOR_ID, "kind": "service"}, at=at, assurance={})
    assert guard()[0] is False                                               # no behavioural evidence yet
    graph.validate(l3, by={"id": VALIDATOR_ID, "kind": "service"}, at=at, assurance={"behavioural": "PASS"})
    ok, why = guard()
    assert ok, why
    rec = p.proj("record:design_compilation", d)
    content = thaw(rec.data)["content"]
    content["interfaces"][0]["semantics"]["postconditions"] = ["the expense is APPROVED and audited"]
    manual_design(p, content, rid=d, version=rec.version)                    # reviewed new version of IF-APPROVE
    ok, why = guard()
    assert not ok and f"'unrealised_criteria': ['{c1}']" in why             # the realises link is stale now


def test_variant_expired_lease_a_late_result_is_refused_and_the_task_returns_to_ready(store):
    """S1.16.1 acceptance, negative variant expired_lease (reference negatives.expired_lease) on the composed engine:
    a result reported after lease expiry is refused (R12 coupled with T06, lease_token_current), the reaper returns
    the task to READY (T08 with R14), the next lease has a higher fencing token and the old token stays refused.
    Proves AT-FR-SM-12: negative variant expired_lease (a lease that expires between check and effect aborts the transition)."""
    p = Platform(store)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    p.clock.advance(seconds=301)                                                # past lease_expires
    with pytest.raises(PreconditionFailed, match=r"guards of \['T06'\] fail"):     # lease_token_current
        p.fire("execution_run", run, "R12", RUNTIME, token=tok)
    assert p.state("task", impl) == "RUNNING" and p.state("execution_run", run) == "RUNNING"
    assert impl in p.leases.reap() and p.state("task", impl) == "READY"
    p.tick()
    new_tok = lease_of(p.proj("task", impl).data).token
    assert new_tok > tok
    with pytest.raises(Conflict, match="stale"):
        PlannerAdmission(p.eng, p.leases).submit(impl, tok, {"objectives": [], "add_tasks": [],
                                                              "remove_task_ids": []}, idempotency_key="late")


def test_variant_stale_approval_a_superseded_requirement_cannot_be_leased(store):
    """S1.16.1 acceptance, negative variant stale_approval (the phase 1 parts of reference negatives.stale_approval;
    the release parts are runtime-disabled until phase 4): Q04 is refused until an APPROVED version supersedes the
    requirement; once it does, the READY build task bound to the old version is never leased (task_authorized is
    re-checked at T03; A's replanner invalidates it in the same transaction), and a SPEC grant bound to an older
    digest is refused (test_approval_bound_to_old_content_does_not_approve_the_new_content).
    Proves AT-FR-SM-12: negative variant stale_approval (phase 1 part) and RX3-03's Q04 half (supersede refused without an APPROVED successor)."""
    p = Platform(store)
    rid, impl = to_implementation(p)
    assert p.state("task", impl) in ("PENDING", "READY")                       # not leased yet
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("requirement", rid, "Q04", OWNER)
    assert failed_guards(exc) == ["new_version_approved"]
    approved_new_version(p, rid)
    p.fire("requirement", rid, "Q04", OWNER)
    assert p.state("task", impl) == "INVALIDATED"
    p.tick()
    assert lease_of(p.proj("task", impl).data).lease_id is None
    with pytest.raises((PreconditionFailed, Conflict)):
        p.fire("task", impl, "T03")


# ------------------------------------------------------------------------------------------------ trial conductor
# EXIT (S1.15.1, CR-0012): the conductor drives an evaluation project on the composed plane; the evaluation operator
# answers the CR-0012 approvals by its frozen rule; agent work enters only as proposals through the composed
# pipeline. The runtime transitions R01/R03/T04 are the declared FLOW_STANDINS (the Pi path is C's composed test).
OPERATOR_DIRECTORY = Directory({**{k: dict(v) for k, v in DIRECTORY.principals.items()},
                                "asmh-eval-operator": {"kind": "evaluation_operator", "roles": []},
                                "quinn": {"kind": "human", "roles": ["qa"]}})


def _eval_protocol(qa=None):
    """The packaged protocol, with SLICE-1's QA pre-attested manifest bound when `qa` (the pre-attestation) is given
    (the revision the owner approves once a human QA attested the slice), and an owner review of exactly that digest."""
    from asmh.evals.api import load_protocol
    from tests.dev.test_vertical_slice_protocol import approved     # owner-signed review, synthetic key (E07)
    p = thaw(load_protocol())
    if qa is not None:
        p["slices"][0]["qa_manifest"] = {"status": "QA_ATTESTED", "template_digest": qa["template_digest"],
                                         "obligation_digests": sorted(qa["obligations"].values())}
    return p, approved(p)


RUNTIME_GUARDS = ("proposals_settled", "run_result_valid", "runtime_negotiable")     # C's, real on PiTrial
SLICE_REF = "req_01JS1REF0000000000000000S1.AC1"   # the slice's reference criterion (protected in a real trial)


@functools.lru_cache(maxsize=1)
def _qa_key():
    """A synthetic SSH-Ed25519 key of the human QA (temp dir; the builder never holds a real QA key)."""
    d = workdirs.make("qa-key")          # owned: the paid driver sweeps unowned asmh-* entries
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "qa", "-f", str(d / "qa")], check=True)
    return d / "qa", (d / "qa.pub").read_text()


def qa_register():
    """The QA signer register the owner keeps (D's asmh.verify.qa_signers), holding the synthetic QA key."""
    from asmh.verify.qa_signers import QaSignerRegister, register_entry
    return QaSignerRegister([register_entry(_qa_key()[1], QA_HUMAN["id"], use="DEVELOPMENT", registered_by="owner",
                                            now="2026-12-13T10:00:00Z")])


def slice_preattestation():
    """SLICE-1's runtime manifest template and the digests the owner-approved protocol lists for it (CR-0012
    amendment 3): the template's checks name the reference criterion."""
    from asmh.verify.qa_signers import template_digests
    template = trial_manifest([SLICE_REF])
    return template, template_digests(template)


def signed_preattestation(template, protocol, *, criteria=None, scope="SLICE-1", key=None):
    """The human QA's SIGNED pre-attestation ({body, signature}) of `template` for the protocol digest `protocol`
    (checkpoint 12 review D1-D4): its reference criterion text equals the trial's criterion exactly."""
    from asmh.verify.qa_signers import attestation_body, register_entry, sign_attestation
    priv, pub = key or _qa_key()
    body = attestation_body(template, qa_identity=QA_HUMAN["id"],
                            key_id=register_entry(pub, "x", use="DEVELOPMENT", registered_by="t")["key_id"],
                            criteria=criteria or {SLICE_REF: crit()}, protocol_digest=protocol, scope=scope,
                            attested_at="2026-12-13T11:30:00Z", use="DEVELOPMENT")
    return sign_attestation(body, priv)


class ScriptedAgents:
    """The agent side of a trial with a scripted model: for each LEASED task with a REQUESTED run, the run starts
    (stand-in R01/R03/T04) and posts the task kind's scripted proposals on its B2 endpoint, once."""

    def __init__(self, p, b2, ids, script):
        self.p, self.b2, self.ids, self.script, self.done, self.acks = p, b2, ids, script, set(), []
        self.outputs: dict = {}
        self.results: dict = {}

    def output(self, ctx, digest):
        """D's test_body_of port for the scripted runs: the run's own output with that content digest."""
        return self.outputs.get((ctx.run.run_id, digest))

    def _started(self, run, t):
        """What the real runtime's RequestBuilder records at every run start (its `started` port, C's production
        record_run_context): the context bundle the run was started on. A scripted run's bundle is its task and run
        (no ContextBundles here); C02.checkpoints records a verified build run's candidate checkpoint on it."""
        from asmh.adapters.runflow import record_run_context
        from asmh.core.api import record_digest
        digest = record_digest({"scripted_context": t.entity_id, "run": run, "kind": t.data.get("kind")})
        record_run_context(self.p.eng)(run, {"task_id": t.entity_id, "mode": self.p.proj("execution_run", run).data.get(
            "mode"), "context_bundle": {"ref": f"scripted/{run}", "digest": digest}})
        if getattr(self.p.cp, "verification_service", None) is not None:        # which is shown every context, here the task alone (DEC28-04)
            self.p.cp.protected_store_of(self.p.prj).check_context(run=run, task=t.entity_id, items={f"task/{t.entity_id}": str(t.data.get("objective"))})

    def launch_all(self, pid):
        out = []
        for t in self.p.tasks():
            run = t.data.get("current_run_id")
            if t.state != "LEASED" or not run or t.entity_id in self.done:
                continue
            if self.p.state("execution_run", run) != "REQUESTED":
                continue
            self.done.add(t.entity_id)
            tok = run_task(self.p, t.entity_id)
            self._started(run, t)
            bearer = self.ids.issue(run_id=run, task_id=t.entity_id, project_id=pid, fencing_token=tok,
                                    audience="control_plane_run_api").token
            over = {}
            for kind, target, body, *files in self.script.get(t.data.get("kind"), lambda p, t: [])(self.p, t):
                if kind == "discovery_report.submit":
                    body = with_plan(self.p, body)
                if kind == "result":                                       # the run's own result fields
                    over.update(body)
                    continue
                for blob in (files[0] if files else ()):                   # the run's outputs, by content digest
                    self.outputs[(run, bytes_digest(blob))] = blob
                for _ in range(3):                                         # a real agent submits again what nobody could decide in time
                    r = _b2_call(self.p, self.b2, "proposals", run, bearer,
                                 {"task_id": t.entity_id, "proposal_id": new_id("prp"), "kind": kind,
                                  "target": {"entity": target}, "body": body})
                    if r.body.get("status") != "REJECTED" or "Unavailable (fail closed)" not in str(r.body.get("errors")):
                        break
                self.acks.append((t.data.get("kind"), kind, r.body.get("status"), r.body.get("errors") or r.body.get("detail")))
            res = {"task_id": t.entity_id, "status": "COMPLETED", "commit": "0" * 40, "changed_files": [],
                   "artifacts": [], "local_tests": [], "proposal_ids": [], "final_message": "done", "claims": [],
                   "usage": {"tokens_in": 10, "tokens_out": 5, "cost_usd": 0.0, "wall_seconds": 1.0}, **over}
            self.results[run] = res
            r = _b2_call(self.p, self.b2, "result", run, bearer, res)
            self.acks.append((t.data.get("kind"), "result", r.body.get("status"), r.body.get("errors")))
            out.append(run)
        validation_people(self.p, kinds=("DISCOVERY",))
        return out


def _research_plan(p, task=None):
    """A research plan that passes the RESEARCH row's submission check (LLD C09.2 plan_check, C's stage table), produced
    by `task`'s run when given (from phase 2 the research controller takes a plan only from the run that names itself)."""
    from tests.dev.stage_fixtures import research_plan_body
    body = research_plan_body(p.prj, "Which storage keeps the approval audit trail tamper-evident?")
    if task is not None:
        run = thaw(p.proj("task", task.entity_id).data)["current_run_id"]
        body["plan"]["produced_by"] = {**body["plan"]["produced_by"], "run_id": run, "task_id": task.entity_id,
                                       "principal": {"id": f"{task.data['role']}:{run}", "kind": "agent_role"}}
    return body


def _planning(p, t):
    """The planner's task graph with its capability list and SR-24 candidates (CR-0013)."""
    refs = thaw(p.tasks("DESIGN")[0].data["requirement_refs"])          # two at MEDIUM risk (SR-25)
    # CR-0019: the first increment's one IMPLEMENTATION task carries every mandatory criterion (CR-0021 trial: 7 drafts)
    item = dict(build_item(refs[0]["id"], getattr(p, "task_budget", BUDGET)), requirement_refs=refs,
                acceptance_criteria_refs=sorted(p.criteria()))
    sig = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
           "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}
    return [("task_graph.update", "task", {
        "objectives": ["o1"], "add_tasks": [item], "remove_task_ids": [],
        "capabilities": [{"id": "CAP-1", "name": "approve expense", "requirement_refs": refs}],
        "planning_cycle": {"candidates": [{"objective": "o1", "class": "GROWTH", "capability": "CAP-1", "signals": sig}]}})]


from tests.dev.test_verify_isolation import BB_TEST as _GENERIC     # noqa: E402  (a criterion with no HTTP request)


def _authored_body(p, criterion: str) -> bytes:
    """The scripted test author's test of ONE criterion, from its Given/When/Then alone (CR-0024: a test exercises the
    criterion's operation, observes its Then values and asserts them; a generic body passing for any criterion is what
    the controller's analysis refuses). The When names the request ("GET <path>"), the Then the HTTP status and, when
    given, the exact JSON body. A criterion with no HTTP request in its When gets the generic add test (the trial's
    CLI-only criteria are verified by the product journey, never by a protected test)."""
    import re
    with p.store.read() as u:
        crit = next((dict(c) for r in u.projections.list("requirement") if r.state == "APPROVED"
                     for c in thaw(r.data).get("acceptance_criteria") or () if c.get("id") == criterion), None)
    req = re.search(r"\b(GET|POST|PUT|DELETE)\s+(/\S*)", (crit or {}).get("when", ""))
    status = re.search(r"HTTP (\d{3})", (crit or {}).get("then", ""))
    if req is None or status is None:
        return _GENERIC
    body = re.search(r"JSON body (\{.*\})", crit["then"])
    lines = ["import json, os, urllib.error, urllib.request", "", "",
             "def _call(path):",
             "    req = urllib.request.Request(os.environ['ASMH_TARGET'] + path, method=%r)" % req.group(1),
             "    try:",
             "        with urllib.request.urlopen(req, timeout=10) as r:",
             "            return r.status, json.load(r)",
             "    except urllib.error.HTTPError as e:",
             "        return e.code, None", "", "",
             "def _expect(status, payload, want_status, want):",
             "    # run 44: real test authors assert through a module helper; the controller's analysis follows it",
             "    assert status == want_status",
             "    for k, v in want.items():",
             "        assert payload[k] == v", "", "",
             "def test_criterion():",
             "    # " + " / ".join(str(crit.get(k)) for k in ("given", "when", "then")),
             "    status, payload = _call(%r)" % req.group(2),
             "    _expect(status, payload, %s, %r)" % (status.group(1),
                                                     json.loads(body.group(1)) if body is not None else {})]
    if body is None and status.group(1) == "200":
        # a bare "HTTP 200" also holds of the controller's null candidates, which answer 200 to everything (CP19-02
        # vacuity): the test shows that the answer is this path's own
        lines += ["    other, _ = _call('/no-such-path')", "    assert other != 200"]
    return ("\n".join(lines) + "\n").encode()


def _protected_test(p, t):
    """The TEST_AUTHORING job's agent: one protected test for the ordered obligation, its body a run output."""
    from tests.dev.test_verify_protected_store import ptest
    d = thaw(t.data)
    o = p.cp._obligation(p.prj, d["test_order"]["obligation_id"])
    # the test is filed under the obligation's first criterion a request can observe (SR-15: one of its criteria); a
    # CLI-only criterion (build, install) is the product journey's, never a protected test's
    # and whose request names one of the obligation's own operations (D's operation_names, the reader the controller's
    # CR-0024 analysis uses): another criterion of the same requirement may name another interface's path
    from asmh.verify.test_analysis import operation_names
    ops = operation_names(o, p.cp._compilation(p.prj))
    ordered = list(d["test_order"]["criteria"])         # all of the obligation's, or the one no test exercises yet (E2E-04)
    bodies = {x: _authored_body(p, x) for x in ordered}
    c = next((x for x in ordered if bodies[x] is not _GENERIC and any(n in bodies[x].decode() for n in ops)),
             next((x for x in ordered if bodies[x] is not _GENERIC), ordered[0]))
    BODY = _authored_body(p, c)
    req = next(r for r in d["requirement_refs"] if r["id"] == c.split(".")[0])
    test = ptest(criterion=c, req=req["id"], oid=o["id"], interface=o["interfaces"][0], project_id=p.prj,
                 mode="BLACK_BOX", body=BODY)
    test["requirement"]["version"] = req["version"]
    test["authoring"]["job_task_id"] = t.entity_id
    if o.get("launch_settings"):          # CR-0020: the obligation's criterion is observed on a launch with the setting
        test["launch"] = {"settings": {n: "9090" for n in o["launch_settings"]}}
    return [("protected_test.submit", "artifact", {"test": test}, [BODY])]


def _product_repo(root):
    """The evaluation project's repository host (bare): `main` holds the control plane's empty initial commit
    (CR-0010 greenfield intake); every build works in its own clone, pushes its task branch, and reaches `main` only
    through D's integration controller."""
    from asmh.sched.integration.githost import init_bare
    from tests.dev import test_verify_service as TVS
    host = root / "product.git"
    init_bare(host)
    seed = root / "intake"
    TVS.git(root, "clone", "-q", str(host), str(seed))
    TVS.git(seed, "-c", "user.name=c", "-c", "user.email=c@x", "commit", "-q", "--allow-empty", "-m", "intake")
    TVS.git(seed, "push", "-q", "origin", "HEAD:main")
    return host


def _build(p, t):
    """The builder's run: the product (an add service over HTTP) committed on the task's branch in its own clone of
    the project repository and pushed; the result names its commit and claims the one criterion it implements; with
    merges composed the run also proposes the merge of that branch into main (D's merge.request)."""
    from tests.dev import test_verify_service as TVS
    ws, branch = p.work / t.entity_id, f"task/{t.entity_id}"
    TVS.git(p.work, "clone", "-q", str(p.product_repo), str(ws))
    TVS.git(ws, "checkout", "-q", "-B", branch, "origin/main")
    files = {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE, **TRIAL_FILES}
    for k, v in files.items():
        (ws / k).parent.mkdir(parents=True, exist_ok=True)
        (ws / k).write_text(v)
    TVS.git(ws, "add", "-A")
    TVS.git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", f"build {t.entity_id}")
    TVS.git(ws, "push", "-q", "origin", branch)
    sha = TVS.git(ws, "rev-parse", "HEAD")
    p.repos[t.data["current_run_id"]] = ws
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    out = [("result", None, {"commit": sha, "claims": [f"{crit}: a manager can approve a pending expense"]})]
    if getattr(p, "merges", False):
        out.insert(0, ("merge.request", "task", {"source_branch": branch, "target_branch": "main", "commit": sha}))
    return out


TRIAL_SERVER = '''
import http.server, json, os, sys, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from calc import add
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path in ("/ready", "/health"):
            return self._send(200, {"status": "UP"})
        if u.path == "/dependencies":
            return self._send(200, {"dependencies": {}})
        if u.path == "/add":
            q = urllib.parse.parse_qs(u.query)
            try:
                n = add(int(q["a"][0]), int(q["b"][0]))
                return self._send(200, {"sum": n, "result": n})     # TRIAL_REQUEST's {"sum"}; "result" for BB_TEST
            except (KeyError, ValueError):
                return self._send(400, {"error": "a and b are integers"})
        return self._send(404, {"error": "not found"})
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), H).serve_forever()
'''
TRIAL_FILES = {
    "server.py": TRIAL_SERVER,
    # owner decision 8: the verifier mounts the source read-only; the build writes into its output folder
    "build.sh": ("#!/bin/sh\nset -eu\nout=\"${ASMH_BUILD_OUT:?}\"\nmkdir -p \"$out/dist\"\n"
                 "tar -czf \"$out/dist/product.tar.gz\" server.py calc\n"),
    "install.sh": ("#!/bin/sh\n# install.sh ARTIFACT TARGET\nset -eu\nmkdir -p \"$2\"\n"
                   "if [ -d \"$1\" ]; then cp -R \"$1/server.py\" \"$1/calc\" \"$2/\"; else tar -xzf \"$1\" -C \"$2\"; fi\n"),
}
QA_HUMAN = {"kind": "human", "id": "quinn"}


def trial_manifest(criteria):
    """The application runtime manifest of the trial product (FR-VR-36), written and attested by QA: an API-only
    service; one mandatory API check per criterion (GET /add answers the sum)."""
    def check(i, c):
        return {"id": f"add-{i}", "criteria": [c], "channel": "API", "mandatory": True,
                "actions": [{"op": "api", "method": "GET", "path": "/add?a=2&b=3"}],
                "oracle": {"type": "EXPECTED_OUTPUT", "field": "body.result", "expected": 5}}
    return {"build": {"command": ["sh", "build.sh"], "artifact": "dist/product.tar.gz"}, "install": {"script": "install.sh"},
            "startup": {"command": ["python", "-I", "server.py"], "env": {"PORT": "8080"}},
            "dependencies": [],
            "readiness": {"port": 8080, "ready_path": "/ready", "health_path": "/health",
                          "dependencies_path": "/dependencies", "timeout_s": 20},
            "interfaces": {"api": [{"name": "add", "kind": "calculate"}], "pages": {}, "page_views": {},
                           "cli": [], "devices": []},
            "journeys": [], "checks": [check(i, c) for i, c in enumerate(sorted(criteria), 1)],
            "resource_budgets": {}, "monitoring": {}, "cleanup": {}, "environment": {"network": "DENY_EXCEPT_DECLARED"},
            "profile": {"category": "SERVICE", "adapters": ["API"], "oracles": ["EXPECTED_OUTPUT"]}}


# An unattended real-model development run has nobody to answer an escalation or an owner approval: once only a person
# can move the project, the trial ends AWAITING_HUMAN after this much waiting instead of idling to the wall limit (run
# 11, 49481603027: all agent work was done ~20 minutes in, then ~75 minutes passed waiting on open ESCALATIONs).
# owner 2026-12-16 (run 31): a development run that is stuck must not wait 90 minutes. Runs that progressed took up
# to 37 minutes; a run with live agents and no milestone for 15 minutes ends NO_PROGRESS with its blockers.
REAL_MODEL_WALL_S = 3600.0
REAL_MODEL_IDLE_S = 900.0
REAL_MODEL_HUMAN_WAIT_S = 300.0
REAL_MODEL_POLL_S = 5.0
SCRIPTED_PI_WALL_S, SCRIPTED_PI_POLL_S = 1500.0, 0.5       # the scripted model on Pi containers or microVMs
# owner card 2026-12-16 19:51 UTC (run 40) "Review after the run": a real-model run whose spec carries prohibitions
# writes the source review packet on the runner (asmh.evals.source_review) and ends AWAITING_HUMAN as usual; the person
# reviews and signs afterwards (tools/reviewer_cli.py source-review). No extra waiting inside the run; a decision file
# that is already there when the run asks is still honoured.
SOURCE_REVIEW_WAIT_S = 0.0


TRIAL_PRODUCT = {"build_command": ("python", "-m", "compileall", "-q", "."),
                 "service_command": ("python", "-I", "/ws/server.py"), "service_port": 8080, "timeout_s": 60}


# the trial project's committed K5 profile_ids; None: the project names no profile. A C++ product needs ["cpp-native"] (phase 2)
TRIAL_PROFILES: list | None = None
# how the trial's project starts: on an empty repository, or (a slice on an existing one) {"kind": "BROWNFIELD", "repository": <its origin>}
TRIAL_START: dict = {"kind": "GREENFIELD"}


def trial_verification_environment() -> dict | None:
    """What C's `verification-environment` context item states, from TRIAL_PRODUCT (what the verifier starts) and
    D's black-box executor (asmh.verify.service: candidate container with network alias `candidate`, /ws mounted
    read-only, non-root, read-only root filesystem). None for a product that is no service (a library, a command)."""
    if "service_command" not in TRIAL_PRODUCT:
        return None
    return {"service_command": list(TRIAL_PRODUCT["service_command"]), "service_port": TRIAL_PRODUCT["service_port"],
            "host": "candidate", "workspace": "/ws", "read_only": True, "user": "non-root"}


def _cite(p, *ids):
    """CR-0021: request locators for the trial request's parts (asmh.req.api.request_parts / request_statements)."""
    from asmh.req.api import request_parts, request_statements
    text = REQUEST_TEXT.get(p.prj) or project_request(p.prj)[1]["text"]
    d = {x["id"]: x["digest"] for x in request_parts(text)} | {s["id"]: s["digest"] for s in request_statements(text)}
    return [{"source_id": "request", "kind": "SECTION", "value": i, "excerpt_digest": d[i]} for i in ids]


def _gwt(given, when, then):
    return {"given": given, "when": when, "then": then}


def _trial_drafts(p):
    """CR-0021: the trial ELICITATION covers every part of TRIAL_REQUEST (S1..S7), each value in a criterion, the
    $PORT condition in a Given, the negatives as prohibitions. A non-trial project's default request is one part."""
    if REQUEST_TEXT.get(p.prj) != TRIAL_REQUEST["text"]:
        return [{"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                 "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                 "source_refs": _cite(p, "S1"), "assumption_ids": []}]
    health = _gwt("the service is ready", "a client sends GET /health", "the response is HTTP 200")
    rows = [
        ("Add endpoint", ("S1", "S2.a", "S2.b", "S2.c"),
         [_gwt("server.py is started", "a client sends GET /add?a=2&b=3 on port 8080",
               'the response is HTTP 200 with JSON body {"sum": 5}')], ()),
        ("Port setting", ("S2.d",),
         [_gwt("server.py is started with $PORT set to 9090", "a client sends GET /add?a=1&b=1 on port 9090",
               'the response is HTTP 200 with JSON body {"sum": 2}')], ()),
        ("Bad input", ("S3",),
         [_gwt("the service is running", "a client sends GET /add?a=x&b=1", "the response is HTTP 400")], ()),
        ("Health", ("S4", "S7"), [health], ()),
        ("Build", ("S5.a",),
         [_gwt("a checkout of the repository root", "build.sh is run there",
               "dist/product.tar.gz is written and contains server.py")], ()),
        ("Install", ("S5.b",),
         [_gwt("the tarball written by build.sh", "`install.sh ARTIFACT TARGET` is run with ARTIFACT that tarball",
               "TARGET contains server.py")], ()),
        ("Scope", ("S6",), [health],
         ("no other endpoints are served", "no persistence: nothing is written to disk",
          "no authentication is required")),
    ]
    return [{"title": t, "statement": f"The service: {t.lower()}.", "kind": "FUNCTIONAL", "priority": "MANDATORY",
             "acceptance_criteria": c, "prohibitions": list(pro), "source_refs": _cite(p, *ids), "assumption_ids": []}
            for t, ids, c, pro in rows]


def _trial_discovery_report(pid):
    """The trial project's discovery report: GREENFIELD (the product starts from the empty intake commit of
    _product_repo, CR-0010 greenfield baseline 0), so it names no brownfield repository baseline (the schema example
    names a placeholder commit no repository holds)."""
    r = discovery_report(pid)
    r["report"].pop("brownfield_baseline", None)
    return r


VALIDATION_PLAN = {"acceptance_roles": ["product owner"], "accessibility": [], "usability": [{"criterion": "a user reaches the goal of the journey", "journey_ids": ["J1"]}],
                   "outcome_measures": [{"id": "O1", "metric_id": "M1", "owner": "product owner", "baseline": "3 days", "reading_window_days": 30}]}


def with_plan(p, body):
    """What an agent's form asks for from phase 3 on (CR-0121): the product validation plan. The scripted reports are written for phase 2."""
    if p.cp.engine.enabled_phase < 3 or "product_validation_plan" in body["report"]:
        return body
    return {**body, "report": {**body["report"], "product_validation_plan": VALIDATION_PLAN, "stakeholders": [
        {"id": "S1", "role": "product owner", "interest": "the product does what was asked", "contact_ref": person(p, "owner")}]}}


def person(p, role, *, but=()):
    """The first person of the plane's directory with this role."""
    return next(name for name, who in p.cp.directory.principals.items() if who["kind"] == "human" and role in who["roles"] and name not in but)


def validation_people(p, *, kinds=("DISCOVERY", "REVIEW")):
    """STAND-IN, the persons by script, from phase 3 on (CR-0121): the owner reads and approves a discovery report (the evaluation operator's word is not a
    person's) and accepts each increment; a reviewer who accepts none evaluates each obligation. Each through the plane's own approval service."""
    from asmh.discovery.api import EVALUATION, SUBJECT
    if p.cp.engine.enabled_phase < 3:
        return []
    owner, done = person(p, "owner"), []
    who = {SUBJECT: lambda: owner, EVALUATION: lambda: person(p, "reviewer", but=(owner,))}
    for a in p.listing("approval"):
        kind, subject = a.data.get("kind"), (a.data.get("subject") or {}).get("type")
        if a.state != "REQUESTED" or kind not in kinds or not (kind == "DISCOVERY" or subject in who):
            continue
        by = owner if kind == "DISCOVERY" else who[subject]()
        p.cp.approvals.grant(a.entity_id, {"id": by, "kind": "human"}, a.data["binds_digest"], acknowledged_assumptions=a.data.get("required_acknowledgements") or ())
        done.append((kind, subject, a.data["subject"]["id"]))
    return done


def existing_repository_discovery(p, t):
    """The scripted discovery of a project on an existing repository: it names the index its context gives it (S2.1.1)."""
    r = discovery_report(p.prj)
    r["report"]["brownfield_baseline"] = {**p.cp.baseline_index(p.prj), "existing_capabilities": ["what the repository already does"]}
    return [("discovery_report.submit", "artifact", r)]


def _trial_elicitation(p, t):
    out = [("requirement.draft", "artifact", d) for d in _trial_drafts(p)] \
        + [("elicitation_report.submit", "artifact", {"report": elicitation_report(p.prj)})]
    if p.cp.design_compiler is None:
        return out
    from tests.dev.phase2_trial import trial_requirements
    return trial_requirements(out)


def _trial_design(p, t):
    """The trial product is an HTTP service. Phase 2: one interface per operation and per script."""
    if p.cp.design_compiler is None or REQUEST_TEXT.get(p.prj) != TRIAL_REQUEST["text"]:
        return [("design_compilation.submit", "artifact", {"compilation": compilation(p, kind="API_OPERATION")})]
    from tests.dev.phase2_trial import trial_design
    return trial_design(p, t)


TRIAL_SCRIPT = {
    "DISCOVERY": lambda p, t: [("discovery_report.submit", "artifact", _trial_discovery_report(p.prj))],
    "ELICITATION": _trial_elicitation,
    "RESEARCH": lambda p, t: [("research_plan.update", "artifact", _research_plan(p, t))],
    "DESIGN": _trial_design,
    "PLANNING": _planning,
    "VERIFICATION_JOB": _protected_test,
    "IMPLEMENTATION": _build,
}


def _latest_build_repo(p, pid):
    """The work tree of the project's latest verified build (the integrated candidate until a merge exists)."""
    builds = [t for t in p.tasks() if t.data.get("project_id") == pid and t.state == "SUCCEEDED"
              and t.data.get("kind") in ("IMPLEMENTATION", "REPAIR")]
    if not builds:
        return None
    last = max(builds, key=lambda t: str((t.data.get("verification_job") or {}).get("verified_at") or ""))
    return p.repos.get(last.data.get("current_run_id"))


def _loaded(trust, bundle):
    from asmh.policy.api import PolicyBundleRegistry
    registry = PolicyBundleRegistry(trust)
    registry.load(bundle)
    return registry


def _policy_engine(registry, store):
    """B's PolicyEngine over the signed base bundle (synthetic test keys, as every policy test): I01 re-decides
    each intent's K6 action, e.g. git.merge is ALLOW only for the integration controller (asmh.merge)."""
    from asmh.policy.api import PolicyEngine
    return PolicyEngine(registry, store)


class MergePolicy:                      # B's policy engine port for git.merge: the base bundle's asmh.merge rule
    """Only the integration controller merges (it is the only caller); protected `main` is the only target."""
    def __call__(self, kind, branch):
        return kind == "MERGE" and branch == "main"


def scripted_profile() -> dict:
    """K5 model profile of the scripted route's model (C05.2), priced exactly as that route's gateway charges."""
    from asmh.router.api import gateway_pricing, validate_profile
    from tests.dev.test_pi_adapter import ROUTE
    from tests.dev.test_runflow import MODEL
    d = json.loads((Path(__file__).resolve().parents[2]
                    / "asmh/schemas/examples/artifacts/model-profile/valid-min.json").read_text())
    d.update({k: MODEL[k] for k in ("provider", "model_id", "model_version")},
             context_window=1_000_000, max_output_tokens=128_000, inputs=["TEXT"],
             data_class_permissions=sorted(ROUTE.data_classes),
             pricing=gateway_pricing(ROUTE.gateway.prices[MODEL["model_id"]]))
    validate_profile(d)
    return d


TASK_KINDS = ("DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING", "DESIGN", "IMPLEMENTATION", "REPAIR", "OPERATIONS",
              "VERIFICATION_JOB")        # K5 common taskKind


TRIAL_EFFORT = "high"       # RUN-04: said in every request of a paid run, never left to the provider's default of the day


def trial_routing(profiles, model_doc, profile_ref, prices) -> dict:
    """The routing port a trial binds (S1.6.5, FR-MR-01): one pinned entry per K5 task kind naming the trial's model
    and its profile from the C05.2 store under its digest, the providers allowed per data class, and the gateway's
    served models. The accepted table is this one, so routing_gate records it for the project and refuses any later
    change that comes without an evaluation report (FR-MR-03)."""
    reasoning = (profiles(profile_ref) or {}).get("reasoning") or {}
    effort = {"effort": TRIAL_EFFORT} if TRIAL_EFFORT in (reasoning.get("levels") or ()) else {}
    pin = {"provider": model_doc["provider"], "model_id": model_doc["model_id"],
           "model_version": model_doc["model_version"],
           "model_profile": {"ref": profile_ref, "digest": profiles.digest(profile_ref)}, "params": effort}
    classes = ("SOURCE_CODE", "SPEC", "PROJECT_MEMORY", "TEST_DATA")
    table = {"entries": {k: dict(pin) for k in TASK_KINDS},
             "data_class_providers": {c: [model_doc["provider"]] for c in classes},
             "eval_report_ref": "sha256:" + "0" * 64}
    return {"table": table, "data_classes_of": lambda task: ["SOURCE_CODE"], "accepted": table,
            "reports": lambda ref: None, "verify_report": lambda r: False,
            "served": lambda provider, model_id: model_id in prices}


def _call_reservation_of(engine, route, model_id):
    """The per-call reservation port for admission check 9, from what the gateway actually reserved in the project
    (record:budget_reservation `maximum`, purpose model: the largest for the task's kind, else the largest of any
    kind), else the gateway's floor for an empty context (4096 + the route's max_tokens limit at its prices)."""
    def of(task):
        best: dict = {}
        with engine.store.read() as u:
            for r in u.projections.list("record:budget_reservation"):
                d = r.data
                if d.get("project_id") != task.get("project_id") or d.get("purpose") != "model":
                    continue
                t = u.projections.get("task", str(d.get("task_id")))
                kind = None if t is None else t.data.get("kind")
                m = dict(d.get("maximum") or {})
                for key in (kind, "*"):
                    if float(m.get("cost_usd", 0)) > float(best.get(key, {}).get("cost_usd", 0)):
                        best[key] = m
        got = best.get(task.get("kind")) or best.get("*")
        if got:
            return {"cost_usd": float(got.get("cost_usd", 0)), "tokens": int(got.get("tokens", 0))}
        price, mo = route.gateway.prices[model_id], route.gateway.max_output_tokens
        return {"cost_usd": round((4096 * price.input_per_mtok * 1.25 + mo * price.output_per_mtok) / 1e6, 6),
                "tokens": 4096 + mo}
    return of


class PiRuntime:
    """The trial's agent side on C's real runtime: PiTrial (a real Pi container per run on the composed plane: C's
    local negotiation and run guards, B's sandbox manager, B's K6 decision for every tool call, the budgeted model
    gateway, the run endpoints into the proposal pipeline) with C's ScriptedAgent as the model behind the gateway,
    the only double. A task kind's script becomes the agent's tool calls: proposals through `propose`, a build's files
    through `write` and its commit through `shell`; the runtime itself submits the K1 result naming that commit.
    Plans are fixed at launch from committed state (the model socket answers on its own thread)."""
    TASK_BUDGET = {"tokens": 400000, "cost_usd": 1.0, "wall_seconds": 3600}     # one Pi call reserves body + 12,288
    PROJECT_BUDGET = {"tokens": 4000000, "cost_usd": 10.0, "wall_seconds": 36000}  # synthetic: no model is billed

    def __init__(self, work, clock, microvm=None, real_model=None):
        if real_model is not None:
            # checkpoint 23 CP23-06: the real-model trial's PAID composition re-checks the $0 replay gate itself
            # (bound to this generation's reservation, run attempt, runner and the current governance), immediately
            # before anything paid is composed, so no path that skips the launch script's check spends anything
            from asmh.evals.replay_gate import require_gate_pass
            require_gate_pass(repo=ROOT, reservation=real_model.get("ledger_run"))
        from asmh.adapters.api import PiTrial
        # `real_model` (KVM runner only, tests/dev/kvm_real_model_trial.py): {"route": a provider ModelRoute whose
        # key is read from the runner's key file, "ledger": the aggregate model-spend ledger, "ledger_run": its OPEN
        # reservation}. No ScriptedAgent then: every model call of every agent run goes to the provider through B's
        # budgeted gateway (PinnedHTTPS), and the trial is development evidence, never a qualified result.
        self.real_model = real_model
        if real_model is not None:     # the project's budget account is the hard cap on the run's total model spend
            # Dollars are the binding limit on a provider run. Token caps are sized for agentic runs that resend
            # their context on every call. Runs 9 and 10 each reached 400K tokens in one DESIGN run, at USD 0.05
            # (Haiku) and well under USD 1 (Sonnet), and stopped with BUDGET_EXHAUSTED. The dollar caps are unchanged.
            self.PROJECT_BUDGET = {**self.PROJECT_BUDGET, "cost_usd": float(real_model["budget_usd"]),
                                   "tokens": 40_000_000}
            # Run 17: a Sonnet DESIGN run spent USD 0.68 and its next call's worst-case reservation (USD 0.46: the
            # resent context plus the full output allowance) no longer fit a USD 1 task budget, so the task was
            # suspended BUDGET_EXHAUSTED with the project budget mostly unspent. A control-plane task may now spend
            # 40% of the run's budget; planned build tasks size their own budgets from observed spend (C cp16m).
            # Run 43 (49920591244): with the whole request specified (19 criteria) one DESIGN call reserved USD 1.09,
            # so a USD 1.48 task (40% of 3.70) was suspended after its accepted compilation (spent 0.47 + 1.09 > 1.48),
            # as run 38's DESIGN was at 1.16. A control-plane task may now spend 60%: it still holds one spent share
            # plus a worst-case call, and the gateway's run budget caps the run's total spend whatever tasks hold.
            self.TASK_BUDGET = {**self.TASK_BUDGET, "cost_usd": round(0.6 * float(real_model["budget_usd"]), 2),
                                "tokens": 4_000_000}
        from tests.dev.test_pi_adapter import PROFILE
        self.work = Path(work)
        (self.work / "model").mkdir(parents=True, exist_ok=True)
        (self.work / "model").chmod(0o777)
        self.sock = self.work / "model" / "model.sock"
        # `microvm` {"artefacts": the pinned firecracker + kernel dir}: every agent run boots in B's Firecracker
        # microVM (KVM runner only; CP15-01), the plane records what booted. Not a conformance test: C's composed
        # qualification (C1) is exercised on the real image by tests/dev/test_pi_composed_qualification.py; a
        # production trial calls PiTrial.qualify before launch_all
        kw = {}
        if microvm:
            from asmh.security.api import MicrovmRuntime, MicrovmSandboxBackend
            # the VMs' vsock relay sockets live under the runs root: keep it short (AF_UNIX paths are <= 107 bytes)
            vms = microvm.get("runs_root") or str(workdirs.make("vms", short=True))
            kw = {"runtime": MicrovmRuntime(microvm["artefacts"], vms), "sandbox_backend": MicrovmSandboxBackend}
            if microvm.get("image"):            # an agent image with this product's toolchain (S2.7.4)
                kw["image"] = microvm["image"]
        self.trial = PiTrial(root=self.work / "pi", model_profiles=[PROFILE], clock=lambda: clock.at,
                             require_qualification=False, **kw)
        self.agent, self.p, self.plans = None, None, {}

    def bind(self, p, ids, pipeline, script):
        from asmh.adapters.api import ScriptedAgent
        from asmh.adapters.pi.model_channel import unix_transport
        from asmh.security.api import ScriptedTransport
        from asmh.security.api import RunRequirements
        from tests.dev.k1_support import POLICY_BUNDLE
        from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, PROFILE, ROUTE
        from tests.dev.test_runflow import MODEL
        self.p, self.script = p, script
        rm = self.real_model
        # a $0 drill of the real-model composition: everything below as in a paid run, C's ScriptedAgent as the provider
        scripted = rm is not None and rm.get("scripted_upstream")
        if rm is None or scripted:
            self.agent = ScriptedAgent(self.sock, lambda kind, task_id: self.plans.get(task_id, [("text", "no plan")]))
        # the routed model is the one the pinned profile describes, version included: a context bundle is refused otherwise
        model_doc = MODEL if rm is None else {k: rm["profile"][k] for k in ("provider", "model_id", "model_version")}
        if rm is not None and rm.get("model_id", model_doc["model_id"]) != model_doc["model_id"]:
            raise RuntimeError(f"the profile describes {model_doc['model_id']}, not {rm['model_id']}")
        if rm is None:
            gateway = p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
                                             transports={ROUTE.name: ScriptedTransport(unix_transport(self.sock))},
                                             requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"})))
        else:
            gateway = p.cp.model_gateway_for(ledger_run=rm["ledger_run"], ledger=rm["ledger"], routes=(rm["route"],),
                                             transports=scripted(self.sock) if scripted else dict(rm.get("transports") or {}),
                                             requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"})),
                                             ledger_path=rm.get("ledger_path"),
                                             reservation_purpose=rm.get("reservation_purpose"),
                                             # N2-02: the generation's one cumulative gateway cap (its allowance)
                                             process_budget=rm.get("process_budget"))
            if rm.get("tap"):
                gateway = rm["tap"](gateway)
        # C05.2 model-profile store (S1.6.8) and the usage-record producer priced from it (S1.14.4)
        from asmh.api.api import RunUsageRecorder
        from asmh.router.api import ModelProfiles
        self.profiles = ModelProfiles({PROFILE: rm["profile"] if rm is not None else scripted_profile()})
        self.usage = RunUsageRecorder(p.cp.engine, self.profiles)
        bind_kw = {"profiles": self.profiles} if "profiles" in inspect.signature(self.trial.bind).parameters else {}
        if "verification_environment" in inspect.signature(self.trial.bind).parameters:
            # run 24: the builder is told how D's black-box executor runs its product (the same mapping the
            # verifier uses: build_jobs reads TRIAL_PRODUCT), so it listens where the protected tests connect
            bind_kw["verification_environment"] = lambda task: trial_verification_environment()
        if "test_environment" in inspect.signature(self.trial.bind).parameters:
            # run 25: test authors are told how D's black-box driver reaches the service (asmh.verify.service
            # blackbox: ASMH_TARGET, ASMH_TARGET_HOST, ASMH_TARGET_PORT), so a protected test never dials localhost
            bind_kw["test_environment"] = lambda task: {"runner": "pytest", "target_env": "ASMH_TARGET",
                                                        "host_env": "ASMH_TARGET_HOST", "port_env": "ASMH_TARGET_PORT"}
        if rm is not None:
            # S1.14.2: a real-model run's runtime spans (each tool call: name, exit code, output size) reach C's
            # collector through the authenticated run API, so a stalled run can be explained (run 18)
            from asmh.api.telemetry import Collector
            p.telemetry = bind_kw["telemetry"] = Collector(pricing=lambda model: None)
            # admission check 9 (ws-a-cp18r): what one model call of a task reserves (real-model run 22)
            p.cp.call_reservation_for = _call_reservation_of(p.cp.engine, rm["route"], model_doc["model_id"])
        self.trial.bind(p.cp, model_gateway_for=gateway, usage=self.usage, **bind_kw,
                        run_identity=ids, policy=p.cp.run_permissions(confinement_of=self.trial.confinement_of), policy_bundle=lambda r: POLICY_BUNDLE,
                        # S1.6.5: the run path's model port is the routing table (C cp17q), as in a production trial
                        routing=trial_routing(self.profiles, model_doc, PROFILE,
                                              (rm["route"] if rm is not None else ROUTE).gateway.prices),
                        profile_document={**model_doc, "data_class_permissions": ["SPEC", "SOURCE_CODE", "PROJECT_MEMORY",
                                                                              "TEST_DATA"]},
                        gateway_allows=lambda dc: True, state_dirs=(str(self.work / "state"),), pipeline=pipeline,
                        repo_of=lambda pid: p.product_repo,
                        # C4: this harness holds no hidden grader material, and the trial's QA reference criterion
                        # is matched exactly to the requirement the agents already hold (amendment 3)
                        qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [],
                        # CR-0020: D's launch configuration is composed, so agents are told how to declare startup
                        # settings, request a launch in a test and read settings when built (C cp17a)
                        launch_configuration=True)

    # ---------------------------------------------------------------- the conductor's launcher port
    @property
    def telemetry(self):
        """The runtime's composed collector (PiTrial.bind default), as the production runner's launcher exposes it."""
        return getattr(self.trial, "telemetry", None)

    def launch_all(self, pid):
        if self.agent is None:                   # the provider answers: no scripted plans
            return self.trial.launch_all(pid)
        for t in self.p.tasks():
            run = t.data.get("current_run_id")
            if t.state == "LEASED" and run and t.entity_id not in self.plans \
                    and self.p.state("execution_run", run) == "REQUESTED":
                self.plans[t.entity_id] = self.plan(t)
        out = self.trial.launch_all(pid)
        validation_people(self.p, kinds=("DISCOVERY",))
        return out

    def plan(self, t):
        kind = t.data.get("kind")
        if kind == "IMPLEMENTATION":
            return _pi_build(self.p, t)
        acts = []
        # "<kind>@pi": the kind's script where the scripted double acts on the plane directly (a run's own tool call here)
        for k, target, body, *files in self.script.get(f"{kind}@pi", self.script.get(kind, lambda p, t: []))(self.p, t):
            if k == "result":
                continue
            if k == "tool":
                acts.append((k, target, body))
                continue
            if k == "discovery_report.submit":
                body = with_plan(self.p, body)
            for n, blob in enumerate(files[0] if files else (), 1):     # a run output, named by digest in the body
                name = f"output-{n}.{'md' if k == 'research_report.submit' else 'py'}"      # a report is prose
                acts.append(("output", name, blob.decode() if isinstance(blob, bytes) else blob))
                body = _replace_value(body, bytes_digest(blob if isinstance(blob, bytes) else blob.encode()),
                                      f"{{{{output:{name}}}}}")
            acts.append((k, {"entity": target} if target else None, body))
        return acts + [("text", f"{kind}: submitted.")]

    # ---------------------------------------------------------------- ports for the owners' workers
    def repo_of(self, task_data):
        """D's build_jobs: the builder's work tree holding the run's commit (checkpoint 29: the task's own checkout of
        the verified baseline when the project's merges are composed, PiTrial.task_workspace_path)."""
        return self.trial.run_workspace_path(task_data["current_run_id"])

    def candidate_source_of(self, task_id):
        """D's IntegrationWorker fetches the requested commit from the task's work tree (the sandbox never pushes)."""
        return self.trial.task_workspace_path(task_id)

    def test_body_of(self, ctx, digest):
        """D's committer port: the bytes the proposing run uploaded under that digest (C's authenticated outputs)."""
        return self.trial.test_body_of(ctx, digest)

    @property
    def acks(self):
        with self.p.store.read() as u:
            out = []
            for a in u.projections.list("record:proposal_ack"):
                t = u.projections.get("task", a.data.get("task_id"))
                out.append((t and t.data.get("kind"), a.data.get("kind"), a.data.get("status"),
                            thaw(a.data.get("ack") or {}).get("errors")))
            return out

    def close(self, *, stopped=False):
        self.trial.close(stopped=stopped)
        if self.agent is not None:
            self.agent.close()


def _pi_build(p, t):
    """The builder's run on the real runtime: the trial product written into the run's workspace (a clone of the
    project repository), committed with the shell tool, and (with merges composed) the merge of that commit proposed;
    the runtime's K1 result names the commit."""
    from tests.dev import test_verify_service as TVS
    files = {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE, **TRIAL_FILES}
    acts = [("write", k, v) for k, v in files.items()] + [("commit", f"build {t.entity_id}")]
    if getattr(p, "merges", False):
        acts.append(("merge.request", None, {"source_branch": f"task/{t.entity_id}", "target_branch": "main",
                                             "commit": "{{commit}}"}))
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    return acts + [("claim", crit, "a manager can approve a pending expense"),
                   ("text", "Built the add service and committed it.")]


def _replace_value(v, old, new):
    if isinstance(v, dict):
        return {k: _replace_value(x, old, new) for k, x in v.items()}
    if isinstance(v, list):
        return [_replace_value(x, old, new) for x in v]
    return new if v == old else v


class _Phase2Reviewer:
    """The phase 2 decisions of a SCRIPTED trial that the evaluation operator's frozen rule (CR-0012) leaves to a person,
    decided by the synthetic reviewer: the architecture selection (S2.6.3), the test of a tier 1 obligation of the design compiler (the rule decides tier 2
    only) and the design's requirement mapping (S2.5.2). Never composed for a real-model run. Everything else: `op`."""

    def __init__(self, p, op):
        self.p, self.op = p, op

    def __getattr__(self, name):
        return getattr(self.op, name)

    def decide(self, a):
        from asmh.evals.conductor import HumanDecision
        subj = a.get("subject") or {}
        if self.p.cp.design_compiler is not None:
            if a.get("kind") == "REVIEW" and subj.get("type") == "design_mapping":
                return HumanDecision(grant=True, principal=dict(REVIEWER))
            if a.get("kind") == "REVIEW" and subj.get("type") == "artifact" and self.p.proj(
                    "record:architecture_comparison", subj.get("id")) is not None:          # SR-25: an architect's
                return HumanDecision(grant=True, principal=dict(REVIEWER))
            if a.get("kind") == "TEST_REVIEW" and subj.get("type") == "protected_test" and self.p.protected_store(
                    a["project_id"]).review_facts(PROTECTED_CONTROLLER, subj["id"], purpose="scripted trial test review"
                                                  )["obligation_id"].startswith("TO-U-"):
                return HumanDecision(grant=True, principal=dict(REVIEWER))
        return self.op.decide(a)


class TrialSourceReviewer:
    """The human source reviewer of a SCRIPTED trial (CR-0017 part 2): a CR-0021 trial spec carries the request's
    prohibitions, each checked by a person's judged review of the source; the evaluation operator never decides one
    (it leaves it open). In a scripted trial the synthetic human reviewer "rita" (DIRECTORY, role reviewer) decides
    every checklist item PASS through D's HumanJudgedReview.decide, exactly the person's path. Never composed for a
    real-model run: there an unattended run waits on a real person (AWAITING_HUMAN). Every other approval: `op`."""

    REVIEWER = {"kind": "human", "id": "rita"}

    def __init__(self, p, op):
        self.p, self.op = p, op

    def decide(self, a):
        subj = a.get("subject") or {}
        if subj.get("type") == "verification_methods":          # how each criterion is verified: the same synthetic person
            from tests.dev.methods_signed import answer
            answer(self.p.cp, thaw(a))
            return None                  # signed with the synthetic reviewer's key and applied by the runner's own port
        if a.get("kind") != "REVIEW" or subj.get("type") != "judged_review":
            return self.op.decide(a)
        from asmh.verify.api import HumanJudgedReview
        with self.p.store.read() as u:
            rec = u.projections.get("record:judged_review", subj.get("id"))
        items = {i["item"]: "PASS" for i in (rec.data.get("checklist") or ())} if rec is not None else {}
        from tests.dev.owner_signing import signed_source_review
        signed = signed_source_review(a["project_id"], subj["id"], thaw(rec.data), a["id"], items) if items else None
        HumanJudgedReview(self.p.eng, self.p.cp.approvals, human_roles=OPERATOR_DIRECTORY.human_roles).decide(
            a["project_id"], subj["id"], dict(self.REVIEWER), items, notes="scripted trial source review", signed=signed)
        return None                      # decided (granted or denied) by the review itself, not by the conductor


class MethodsSigned:
    """`op`, and the synthetic reviewer's yes to how each criterion is verified, for a scripted trial whose own people do not answer it."""

    def __init__(self, p, op):
        self.p, self.op = p, op

    def __getattr__(self, name):
        return getattr(self.__dict__["op"], name)

    def decide(self, a):
        if (a.get("subject") or {}).get("type") != "verification_methods":
            return self.op.decide(a)
        return TrialSourceReviewer(self.p, self.op).decide(a)


class TrialRequirementReviewer:
    """DEVELOPMENT stand-in for the human REQUIREMENT_REVIEW (C06.7, FR-RQ-13; checkpoint 23 B2) of a SCRIPTED trial.
    The REVIEW approval of a `requirement_review` is decided by the synthetic owner "olivia" (DIRECTORY: a human with
    the owner role, no author of the set) with a PASS verdict AND evidence for every checklist item, through the
    conductor's HumanDecision (C's record_quality_review, then B's grant by the same human), labelled `use`
    DEVELOPMENT in the review record: development evidence, never qualified. The evaluation operator never decides it
    (it leaves it open). Never composed for a real-model run: there an unattended run waits on a real person
    (AWAITING_HUMAN). Every other approval and attribute: the wrapped port."""

    REVIEWER = OWNER

    def __init__(self, p, inner):
        self.p, self.inner = p, inner

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def decide(self, a):
        from asmh.evals.conductor import HumanDecision
        subj = a.get("subject") or {}
        if a.get("kind") != "REVIEW" or subj.get("type") != "requirement_review":
            return self.inner.decide(a)
        with self.p.store.read() as u:
            rec = u.projections.get("record:requirement_review", subj.get("id"))
        items = list(rec.data.get("items") or ()) if rec is not None else []
        return HumanDecision(grant=True, principal=dict(self.REVIEWER), use="DEVELOPMENT",
                             reason="scripted DEVELOPMENT requirement review (C06.7)",
                             verdicts={i: {"verdict": "PASS", "evidence": f"scripted development review of {i}"}
                                       for i in items})


def trial(store, *, script=TRIAL_SCRIPT, rounds=40, evidence=None, human=None, work=None,
          merges=False, merge_ports=None, policy_registry=None, pi=None, resume=None, persistent=False,
          host_factory=None, world=None, registration=None, microvm=None, real_model=None, dev_qa=True,
          policy_bundle=None, source_review=None, conductor_opts=None, test_review=None, dependencies=None,
          log_anchor=None, requirement_review=None, data_protection=None, plane_kw=None, extra_workers=None,
          before_first_call=None, qa_review=None, project_owners=None, synthetic_admission=None, project_id=None, protocol_review=None, clock=None,
          verification_service=None):
    """An evaluation project on the composed plane driven by the conductor: scripted agents, the CR-0012 operator
    (or `human(op)`), D's verification worker and protected-test orders as composed workers.

    `dev_qa` (default True): the trial's spec covers every TRIAL_REQUEST part (CR-0021), so it carries the request's
    mandatory prohibitions, and the owner's CR-0012 amendment 3 decision leaves a project with a mandatory prohibition to
    a human QA, never to the operator's pre-attested slice registration; the trial's QA identity registers through D's
    human-QA path (DEVELOPMENT stand-in, labelled). The operator's pre-attested path is tested directly
    (op.register_manifests tests below). dev_qa=False keeps the operator path (it then leaves the manifest open).

    `clock`: the plane clock of a NEW trial (default: the fixed day of the tests); a resumed one goes on with the carried clock.

    `policy_bundle` ((PolicyTrust, signed bundle dir); instead of `policy_registry`): the plane's own registry, as
    ControlPlane.policy_registry composes it, with the durable high water in this plane's event log, so the bundle's
    activation is recorded where B's observed_controls reads it (kvm-eval 49499935246: decisions answered by a bundle
    "never activated over the durable high water" when the registry came pre-loaded without it).

    `pi`: run every agent task on C's real runtime instead (PiTrial: real Pi containers, C's three run guards, B's
    sandbox manager, B's K6 permission decisions for every tool call, the budgeted model gateway) with C's
    ScriptedAgent as the model behind the gateway: the model is the only double. Needs `policy_registry`.

    `verification_service` (owner decision I of 2026-12-27): the session with the verification controller's process, which then holds the
    protected tests, verifies, validates the product and signs (tests/dev/protected_composition.ControllerZone).
    `persistent`: D's persistent protected store under a controller-only root next to the work tree (review A4/RC3).
    `resume` (A4 restart drill): {"project": id, "clock": the world's clock, "agents": the model double's state}:
    compose a FRESH plane on the same store files and work directory and drive the existing project on from committed
    state (no create, no P01, the product repository already exists). Only the model double's memory is carried.
    The C02.7 recovery runs before the conductor's first round.
    `conductor_opts`: extra Conductor arguments (CP19-01: `durable_limits`, `human_wait_s`).
    `requirement_review` (checkpoint 23 TB-2; asmh.evals.requirement_review.RequirementReviewChannel): the owner's
    channel for the stakeholder map and the REQUIREMENT_REVIEW on the runner, as the source review's: the plane gets
    the governance register (ControlPlane.reviewer_trust) and the review directory (ControlPlane.requirement_review_dir,
    so its `signed_requirement_review` maintenance job writes the packets and ingests the owner's signed files), the
    register's ACTIVE OWNER_APPROVER identities join the directory as owners, and NO development stand-in decides
    (no DEVELOPMENT map, no TrialRequirementReviewer, scripted agents or not): the project waits at REQUIREMENTS for
    the owner's signatures (AWAITING_HUMAN). A real-model run always composes it (tests/dev/kvm_real_model_trial.py).
    `log_anchor` (checkpoint 23 F-core-02): the runner's signed event-log anchor (asmh.evals.trial_resume
    log_anchor_of). A fresh trial starts the plane (ControlPlane.start: the anchor's bootstrap binds the empty store)
    before anything is written; a resume verifies the kept store against it in ControlPlane.start.
    `dependencies` (checkpoint 19 section 9, B's dependency scenario): {"registry", "org", "admission_policy",
    "wheelhouse"[, "environment"]}: B's production dependency controller of the trial project is composed before the
    first agent run (cp.dependency_controller, so an agent's dependency.add reaches it through the proposal pipeline),
    the verifier installs admitted closures through it (VerifierService(dependencies=ctl.install), on the microVM
    executor too) and the merge checks recheck the merge tree's admissions (dependency_check_of). Needs a policy engine.
    `before_first_call` (independent review CP33-IR02): fn(platform) called once, after the plane's recovery (the signed log
    anchor and its witness verified), the policy activation and every component's composition, and before any agent run is
    launched or relaunched, so nothing can reach a model provider before it returns. What it raises ends the trial.
    `qa_review` (independent review CP33-IR04; asmh.evals.qa_review.QaManifestChannel): the person's QA channel instead of the
    `dev_qa` stand-in: the project waits (a declared human dependency) until the runtime manifest a QA key of the channel's
    register signed is registered; no stand-in writes, attests or registers one.
    `project_owners` (review finding SW4-07): the human owners of the new project, whose own signed data admission the driver
    takes in `before_first_call`; None: the synthetic owner admits the synthetic trial request. With `synthetic_admission` that
    owner does so although owners are given: a development run whose register names the people who sign owner operations (V-VD-01).
    `project_id`: the id a new project gets, when the driver needs it before the plane exists (its signer's certificates name it).
    `protocol_review` (owner decision EV2-09): (protocol, verified ProtocolReview): the evaluation protocol as packaged with the owner's
    own signed review of it (tests/dev/owner_protocol.py), instead of the review a synthetic key signs. No synthetic QA pre-attestation is
    bound into it, so the QA of such a trial is `dev_qa` or `qa_review`, never the operator's pre-attested registration.
    `data_protection` (checkpoint 24 round 4): fn(platform) called on the new plane before anything is written: the
    production root's data-protection composition (asmh.evals.deployment.compose_data_protection), whose status a
    development run records in its report (tests/dev/kvm_real_model_trial.py).
    `plane_kw`: extra ControlPlane ports of the trial (S2.7.6: `research_settings`). `extra_workers`: fn(platform) -> {name:
    fn(project id)}, the slice's own turns beside the plane's workers.
    `evidence` may be a ProjectEvidencePath (B's deployed signer path: evidence_path_from_client per project).
    `test_review`: fn(p, inner human port) -> asmh.evals.test_review_packet.QualificationTestReview (CP19-05): the
    human TEST_REVIEW qualification path composed as on the production runner (its worker requests the reviews of
    the verified candidate, it decides them from the person's signed file, and its gate is a completion fact).
    `host_factory(path)`: the product repository's GitHost (a crash drill wraps it). `world`: a list that receives
    (platform, agents) before the conductor runs, so a drill that crashes the process can still carry its state.
    `microvm` (with `pi`, KVM runner only): {"artefacts": pinned firecracker + kernel dir, "rootfs": D's trial rootfs}:
    every agent run boots in B's Firecracker microVM and every verification step runs on D's microVM executor.
    `registration`: the trial's register start-line digest in its evaluation data (a registered trial: the conductor
    keeps its limits and counts in committed state, re-review M08).
    `dev_qa` (real-model DEVELOPMENT runs only, with `merges`): the QA stand-in of dev_qa_register registers the
    request-derived runtime manifest instead of the operator registering the slice's pre-attested template (the
    agents' own criteria cannot match the slice's fixed reference criterion)."""
    from asmh.evals.operator import RuleCheck
    from asmh.evals.api import protocol_digest
    if protocol_review is not None:
        if merges and not dev_qa and qa_review is None:
            raise ValueError("an owner-signed protocol carries no pre-attested QA manifest: give dev_qa or qa_review")
        (proto, review), template, pre = protocol_review, None, None
    else:
        template, digests = slice_preattestation()
        proto, review = _eval_protocol(digests)
        pre = signed_preattestation(template, protocol_digest(proto))
    rule = RuleCheck(proto, review)
    if policy_bundle is not None:
        if policy_registry is not None:
            raise ValueError("give policy_bundle or policy_registry, not both")
        from asmh.policy.api import PolicyBundleRegistry
        policy_registry = PolicyBundleRegistry(policy_bundle[0])   # high water and load once the plane exists
    versions: list = []                      # D's committed-state provider, bound once the engine exists
    sysev: list = []                         # D's P12 reader, bound once the plane exists
    clock = resume["clock"] if resume else clock or Clock()
    work = work or Path(tempfile.mkdtemp())
    runtime = PiRuntime(work, clock, microvm=microvm, real_model=real_model) if pi else None
    # a composed source review (SourceReviewPort) or qualification test review (CP19-05) adds the owner-registered
    # reviewers to the identity directory
    extra: dict = {}
    for port in (source_review, test_review, requirement_review):      # TB-2: the owner's requirement review too
        for k, v in getattr(port, "principals", {}).items():
            have = extra.setdefault(k, {"kind": v["kind"], "roles": []})
            have["roles"] = sorted(set(have["roles"]) | set(v.get("roles") or ()))
    directory = Directory({**{k: dict(v) for k, v in OPERATOR_DIRECTORY.principals.items()},
                           **{k: dict(v) for k, v in extra.items()
                              if k not in OPERATOR_DIRECTORY.principals}}) if extra else OPERATOR_DIRECTORY
    p = Platform(store, clock, directory=directory, operator_rule_current=rule, evidence=evidence,
                 current_versions_of=lambda pid, d: versions[0](pid, d),
                 system_evidence=lambda view, pid: sysev[0](view, pid) if sysev else [],
                 **({"policy_engine": _policy_engine(policy_registry, store)} if policy_registry else {}),
                 **(runtime.trial.control_plane_kwargs() if runtime else {}),
                 **({"sandbox_roots": (work,)} if persistent else {}),
                 **({"protected_root": work.parent / f"{work.name}-protected"} if persistent and verification_service is None else {}),
                 **({"verification_service": verification_service} if verification_service is not None else {}),
                 **({"log_anchor": log_anchor} if log_anchor is not None else {}),
                 **({"reviewer_trust": trust} if (trust := next((t for x in (requirement_review, source_review)
                                                                 if (t := getattr(x, "trust", None)) is not None), None)) is not None else {}),
                 **({"requirement_review_dir": requirement_review.review_dir} if requirement_review is not None else {}), **dict(plane_kw or {}))
    p.extra_workers = extra_workers
    p.requirement_review = requirement_review
    if data_protection is not None:        # the production root's data protection, before the plane's first write
        p.data_protection = data_protection(p)
    store._clock = p.clock.dt              # one clock for the store's outbox stamps and the plane (both wall time live)
    if log_anchor is not None and not resume:
        p.recovery = p.cp.start()          # F-core-02: the anchor's first bootstrap binds the empty trial store
    p.prj = resume["project"] if resume else project_id or new_id("prj")
    if policy_bundle is not None:                       # ControlPlane.policy_registry: durable high water, then load
        p.cp.policy_registry(policy_bundle[0], project_id=p.prj)
        policy_registry.load(policy_bundle[1])
    if resume and resume.get("protected"):              # carried objects get the NEW plane's ports (no old handle)
        for st in resume["protected"].values():
            st.operator_allowed = p.cp.operator_allowed
        p.cp.protected_stores.update(resume["protected"])
    from asmh.evals.api import protocol_digest
    from asmh.verify.api import verification_versions
    # checkpoint 23 Fverify-03 setup: until the verification plane is composed (it replaces both readers with its
    # env-bound ones) nothing is verified and no live environment is known: nothing is current
    versions.append(verification_versions(p.eng, p.cp.protected_store_of, policy_digest_of=lambda pid: POL,
                                          environment_digest_of=None))
    if evidence is not None:
        from asmh.thread.api import evidence_status
        from asmh.verify.api import system_evidence
        sysev.append(system_evidence(evidence_store_of=evidence.store, protected_store_of=p.cp.protected_store_of,
                                     evidence_status=evidence_status, policy_digest_of=lambda pid: POL,
                                     environment_digest_of=None))
        p.sysev = sysev                     # run 37: rebound with the product suite once product validation exists
    p.policy_registry, p.before_first_call = policy_registry, before_first_call
    p.task_budget = runtime.TASK_BUDGET if runtime else BUDGET
    p.registration = registration
    p.authority = trial_authority(proto) if registration else {}        # CP16-03
    if not resume:
        _new_trial_project(p, proto, runtime, owners=project_owners, synthetic_admission=synthetic_admission)
    else:       # the admission the first process signed as the trial's synthetic owner is re-verified at every use
        trust_synthetic_owner(p.cp, OWNER["id"])
        REQUEST_TEXT[p.prj] = TRIAL_REQUEST["text"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    agents: list = []
    p.work, p.repos = work, (resume["agents"]["repos"] if resume else {})
    p.product_repo = (work / "product.git") if resume else _product_repo(p.work)
    p.host_factory, p.world = host_factory, world
    p.microvm = microvm
    return _trial_rest(p, store, rule, template, pre, proto, runtime, ids, agents, evidence, script, rounds, human,
                       merges, merge_ports, policy_registry, versions, resume, dev_qa=dev_qa, source_review=source_review,
                       conductor_opts=conductor_opts, test_review=test_review, dependencies=dependencies, qa_review=qa_review)


@pytest.fixture
def plane_declaration_stand_in(monkeypatch):
    """The registered plane-level trials here carry a stand-in authorization (trial_authority) and so a stand-in for
    the protected-input declaration resolved from its sources: the real declaration from authenticated records is C's
    (asmh.context declare_protected_inputs_from_records), tested in test_conductor_protected_inputs.py."""
    from asmh.evals.conductor import Conductor
    monkeypatch.setattr(Conductor, "_declare_protected_inputs", lambda self: None)


def trial_authority(proto) -> dict:
    """A registered trial's CP16-03 authorization and authority recheck for these plane-level trials (trial t1, arm
    F, the trial protocol). The authorization is a sealed stand-in here: how it is established from the owner's
    approval, the slice qualification and the current key register, and refused when any of them no longer holds, is
    tested in tests/dev/test_trial_results.py against real signed records."""
    from asmh.evals import results
    from asmh.evals.api import protocol_digest
    from asmh.evals.protocol import seal_snapshot
    from asmh.core.api import freeze
    from types import SimpleNamespace

    class PlaneAuthorization(results.TrialAuthorization):
        def recheck(self, p, trust):            # the stand-in rests on no signed records: nothing to re-establish
            return []
    conf = "sha256:" + "c" * 64
    a = PlaneAuthorization("t1", "batch-plane", "F", "S1-T1", 0, "SLICE-1", protocol_digest(proto),
                           "sha256:" + "1" * 64, "sha256:" + "2" * 64, "sha256:" + "3" * 64,
                           freeze({"commit": "a1" * 20, "tree": "b2" * 20}), "sha256:" + "e" * 64, 100.0,
                           freeze({}), freeze({}), "2026-12-14T08:30:00Z", protected_roots_digest="sha256:" + "7" * 64)
    object.__setattr__(a, "_authority", (None, None, SimpleNamespace(arm_configurations={"F": {"config_digest": conf}})))
    a = seal_snapshot(a, results._SEALED)
    seen = {"harness_candidate": {"commit": "a1" * 20, "tree": "b2" * 20}, "environment_digest": "sha256:" + "e" * 64,
            "config_digest": conf, "runtime": {"isolation": "microvm", "qualified": True,
                                               "adapter_digest": "sha256:" + "ad" * 32}, "budget_usd": 5.0,
            "protected_roots": "sha256:" + "7" * 64,
            "mechanism": {"kind": "ASMH", "config_digest": conf, "problems": []}}
    # CP17-06: the composed recheck (protocol, key register, observed execution) and the protected-input sources;
    # the declaration from those sources is C's, tested in test_conductor_protected_inputs.py
    return {"authorization": a, "authority": lambda: [], "protocol_of": lambda: proto, "trust_of": lambda: None,
            "execution_of": lambda: seen, "protected_sources": {"stand-in": True}}


# The trial product's request (K5 api/request-submit): what a real-model run reads in its context bundle. The scripted
# agents ignore it; the real-model development runs (tests/dev/kvm_real_model_trial.py) have nothing else to go on.
TRIAL_REQUEST = {"text": "Build a small HTTP service in Python (standard library only). `server.py` listens on port 8080 "
                         "(or $PORT when set) and answers GET /add?a=<integer>&b=<integer> with HTTP 200 and the JSON "
                         "body {\"sum\": a+b}. A request with a missing or non-integer parameter gets HTTP 400. GET "
                         "/health answers HTTP 200 once the service is ready. Packaging: `build.sh` (run from the "
                         "repository root) writes dist/product.tar.gz containing server.py, and `install.sh ARTIFACT "
                         "TARGET` installs server.py into the directory TARGET from ARTIFACT, which is either that "
                         "tarball or a directory holding server.py. No other endpoints, no persistence, no "
                         "authentication. Users: developers who call it from scripts."}



def elicitation_report(project_id):
    """The ELICITATION run's deliverable (C's completion gate, CR-0016 part 1): the K5 minimal example, READY_FOR_SPEC."""
    r = json.loads((ROOT / "asmh/schemas/examples/artifacts/elicitation-report/valid-min.json").read_text())
    r.update(project_id=project_id, assumptions=[], ambiguities=[], validation_outcome="READY_FOR_SPEC")
    return r

def dev_qa_manifest(criteria, *, prohibitions=(), interfaces=None):
    """DEVELOPMENT ONLY (real-model development runs; owner card 2026-12-14 on who registers the QA manifest): the
    runtime manifest a QA stand-in writes from TRIAL_REQUEST alone, before and independently of anything the agents
    write. Its checks are the request's observable behaviour; as the stand-in cannot read the agents' criteria, every
    check names every mandatory criterion (coarse, strict mapping: one failing check fails every criterion). Never
    used in a qualified trial: there a human QA pre-attests per slice (CR-0012 amendment 3).

    CR-0017 (owner cards 2026-12-15 09:03/09:04 UTC; run 11 found both gaps):
    * part 1: when the APPROVED design keeps durable state (D's K07 rule over `interfaces`, unchanged), the request's
      installer is exercised as a declared cli command (install, restart, the installed server.py is there and reads
      $PORT, as the request requires) under the STATE_MODEL oracle;
    * CR-0018: the same install journey runs whenever a criterion is realised only through CLI_COMMAND interfaces;
    * part 2: every mandatory specification prohibition is a critical item of one mandatory JUDGED review of the
      source. Its verdict comes only from a HUMAN reviewer through the judged-review approval (D's
      HumanJudgedReview); the stand-in never decides it, so an unattended run waits on a person there."""
    from asmh.verify.api import cli_only_criteria
    from asmh.verify.manifest import design_state
    # RM-44 (CR-0022 owner review of affected results, 2026-12-17): a check names only criteria it can observe. The
    # API checks never observe a criterion the design realises only through CLI_COMMAND interfaces (packaging,
    # installation), and the install journey observes only those; before, every check and the journey named EVERY
    # criterion, so a passing API check was recorded as evidence for install criteria it never exercised (runs 36/37).
    cli = set(cli_only_criteria(list(interfaces or ()))) & set(criteria)
    api_criteria = sorted(set(criteria) - cli) or sorted(criteria)

    def check(cid, path, field, expected):
        return {"id": cid, "criteria": api_criteria, "channel": "API", "mandatory": True,
                "actions": [{"op": "api", "method": "GET", "path": path}],
                "oracle": {"type": "EXPECTED_OUTPUT", "field": field, "expected": expected}}
    m = trial_manifest(criteria)
    m["readiness"] = {"port": 8080, "ready_path": "/health", "health_path": "/health",
                      "dependencies_path": "/health", "timeout_s": 20}
    m["checks"] = [check("dev-sum", "/add?a=2&b=3", "body.sum", 5),
                   check("dev-sum-negative", "/add?a=-4&b=10", "body.sum", 6),
                   check("dev-missing-parameter", "/add?a=2", "code", 400),
                   check("dev-non-integer", "/add?a=x&b=3", "code", 400)]
    oracles = ["EXPECTED_OUTPUT"]
    # CR-0018 (owner 2026-12-15 22:17 UTC card "Product validation journey"): packaging/install criteria the approved
    # design realises only through CLI_COMMAND interfaces are verified by this journey too, stateful design or not
    if design_state(list(interfaces) if interfaces is not None else None) == "STATEFUL" \
            or cli_only_criteria(list(interfaces or ())):
        # run 34: a repository script is named through the frozen source tree (D: the command runs in the target)
        m["interfaces"]["cli"] = [{"name": "install", "argv": ["sh", "{source}/install.sh", "{artifact}", "{target}"],
                                   "timeout_s": 120}]
        m["journeys"] = [{"id": "dev-install-restart", "criteria": sorted(cli) or sorted(criteria), "mandatory": True,
                          "steps": [{"do": "cli", "command": "install"}, {"do": "restart"},
                                    {"do": "expect_stored", "file": {"path": "server.py", "contains": "PORT"}}]}]
        oracles.append("STATE_MODEL")
    if prohibitions:
        m["checks"].append({
            "id": "dev-prohibition-review", "criteria": sorted(criteria), "channel": "API", "mandatory": True,
            "actions": [], "corroborate": [{"op": "source"}],
            "oracle": {"type": "JUDGED", "family": "code-review",
                       "checklist": [{"item": f"the source honours specification prohibition {p}", "critical": True,
                                      "prohibition": p} for p in sorted(prohibitions)]}})
        oracles.append("JUDGED")
    m["profile"] = dict(m["profile"], oracles=oracles)
    return m


def dev_qa_register(pv, pid) -> list[str]:
    """DEVELOPMENT QA stand-in (see dev_qa_manifest): once the project's mandatory criteria are APPROVED and no ACTIVE
    manifest is bound to them, the trial's QA identity attests and registers the request-derived manifest through D's
    ordinary human-QA path (K07 attestation, FR-VR-36 registration). Labelled in every report as DEVELOPMENT."""
    req = pv.requirements(pid)
    # run 33 (49765288788): registered before DESIGN, the manifest knew no interfaces, so it had no CR-0018 install
    # journey and the CLI-only criteria never got evidence (P10 stalled). The stand-in now registers only against a
    # current design and registers a new version when the current design's CLI-only criteria are not all named by a
    # mandatory cli-then-file journey of the ACTIVE manifest (a design compiled after registration).
    if not req.mandatory_criteria or req.approved_interfaces is None:
        return []
    from asmh.verify.api import cli_only_criteria
    from asmh.verify.manifest import cli_observations
    cli = set(cli_only_criteria(list(req.approved_interfaces)))
    if not cli <= req.known_criteria:            # after a changed requirement, until its design is there: the old design names the old criteria
        return []
    ready = pv.manifest_ready(pid)[0]
    m = pv.registry(pid).active(req.digest).manifest if ready else {}
    if ready and all(c in _cli_journey_criteria(m) or any(cli_observations(m, c, checks=req.cli_checks, interfaces=req.approved_interfaces)) for c in cli):
        return []
    m = dev_qa_manifest(sorted(set(req.mandatory_criteria) | cli), prohibitions=req.mandatory_prohibitions,
                        interfaces=req.approved_interfaces)
    reg = pv.registry(pid)
    reg.attest_obligations(list(m["checks"]) + list(m.get("journeys") or ()), QA_HUMAN)   # journeys too (CR-0018)
    r = reg.register(m, req, produced_by=QA_HUMAN)
    return [f"DEVELOPMENT QA stand-in registered runtime manifest {r.id} for {len(req.mandatory_criteria)} criteria"
            + (f" ({len(cli)} CLI-only criteria by the install journey)" if cli else "")
            + (" (new version: the current design's CLI-only criteria were not covered)" if ready else "")]


def _cli_journey_criteria(manifest) -> set:
    """Criteria named by a mandatory journey that runs a declared cli command and then checks a stored file (CR-0018)."""
    out = set()
    for j in manifest.get("journeys") or ():
        steps = [s.get("do") for s in j.get("steps") or ()]
        if j.get("mandatory", True) and "cli" in steps and "expect_stored" in steps[steps.index("cli"):]:
            out.update(j.get("criteria") or ())
    return out


def _new_trial_project(p, proto, runtime, owners=None, synthetic_admission=None):
    """The trial's project with its ACCEPTED request (TRIAL_REQUEST, bound by K5 request_ref), then P01. `owners` are kept in its
    record: only they sign owner operations on it (V-VD-01). `synthetic_admission` (default: no owners are given): OWNER's synthetic
    key admits the data, and OWNER is then one of the owners."""
    if synthetic_admission is None:
        synthetic_admission = owners is None
    if owners and synthetic_admission:
        owners = [OWNER["id"], *(o for o in owners if o != OWNER["id"])]
    from asmh.core.api import TRIAL_RUNNER
    from asmh.evals.api import protocol_digest
    REQUEST_TEXT[p.prj] = TRIAL_REQUEST["text"]
    p.eng.create("project", p.prj, project_id=p.prj, actor=TRIAL_RUNNER, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "request_ref": accept_request(p.eng, p.prj),
                       # the trial product starts from an empty repository (one intake commit): GREENFIELD, so the
                       # discovery report needs no brownfield baseline (real-model run 3: refused as brownfield)
                       **TRIAL_START,
                       **({"profile_ids": list(TRIAL_PROFILES)} if TRIAL_PROFILES is not None else {}),
                       "budget": runtime.PROJECT_BUDGET if runtime else PROJECT_BUDGET,
                       **({"planning_budget": runtime.TASK_BUDGET} if runtime else {}),
                       **({"owners": [{"kind": "human", "id": o} for o in owners]} if owners else {}),
                       "evaluation": {"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F",
                                      "slice": "SLICE-1",
                                      **({"registration": p.registration} if p.registration else {})}}))
    # checkpoint 27 CP26-02 (CR-0025): the trial product is the synthetic TRIAL_REQUEST fixture, admitted by its owner
    if synthetic_admission:
        admit_synthetic(p.cp, p.prj, by=OWNER)
    fire_project(p.eng, p.prj, "P01", actor=TRIAL_RUNNER, key="p01")
    if getattr(runtime, "real_model", None) is None and getattr(p, "requirement_review", None) is None:
        # checkpoint 23 B2 (C06.7): the stakeholder map is confirmed at discovery by the owner; in a SCRIPTED trial by
        # the DEVELOPMENT owner stand-in (labelled DEVELOPMENT, never qualified evidence)
        p.req.record_stakeholder_map(p.prj, stakeholder_map(), recorded_by=OWNER, use="DEVELOPMENT",
                                     idempotency_key=f"map-{p.prj}")


def _trial_rest(p, store, rule, template, pre, proto, runtime, ids, agents, evidence, script, rounds, human, merges,
                merge_ports, policy_registry, versions, resume, dev_qa=False, source_review=None, conductor_opts=None,
                test_review=None, dependencies=None, qa_review=None):
    from asmh.evals.conductor import Conductor
    from asmh.evals.operator import EvaluationOperator
    from tests.dev.k1_support import POLICY_BUNDLE
    decide = p.cp.policy_engine.decide if policy_registry else ProposalDecider()   # K6 proposal.commit
    if runtime:
        ports = {"test_body_of": runtime.test_body_of}
        runtime.bind(p, ids, p.cp.proposal_pipeline(decide=decide, verify_ports=ports), script)
        agents.append(runtime)
    else:
        ports = {"test_body_of": lambda ctx, d: agents[0].output(ctx, d)}      # the scripted runs' outputs
        b2 = p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                                pipeline=p.cp.proposal_pipeline(decide=decide, verify_ports=ports))
        agents.append(ScriptedAgents(p, b2, ids, script))
        if p.cp.phase2_research is not None:           # a research report's body is an output of the run that wrote it
            p.cp.phase2_research.output_of = lambda run, d: agents[0].outputs.get((run, d))
        if p.cp.run_work_tree_of is None:
            # as PiTrial.bind composes the trial's run_workspace_path: a scripted build run's work tree is its clone
            p.cp.run_work_tree_of = lambda run_id: p.repos.get(run_id)
        if resume:
            agents[0].done, agents[0].outputs, agents[0].results = (set(resume["agents"]["done"]),
                                                                    dict(resume["agents"]["outputs"]),
                                                                    dict(resume["agents"]["results"]))
    op = op_rule = EvaluationOperator(store, rule, test_facts=p.cp.protected_test_facts,
                                      qa_manifests={"SLICE-1": (template, pre)} if pre else {}, operator_allowed=p.cp.operator_allowed,
                                      record=p.cp.engine.put_record)
    p.cp.test_reviews.left_to_sign = lambda: op_rule.left_to_sign          # the owner is asked to sign what its rule leaves to a person
    if getattr(runtime, "real_model", None) is None and getattr(p, "requirement_review", None) is None:
        # checkpoint 23 B2: the human REQUIREMENT_REVIEW of a SCRIPTED trial is decided by the DEVELOPMENT stand-in
        # (labelled, never qualified evidence); a real-model run waits for a real person (the operator never decides it)
        # and so does any trial with the owner's requirement review channel (TB-2: signed files only)
        op = TrialRequirementReviewer(p, op)
    build_job = plane = None
    install = None
    if dependencies is not None:            # B's dependency controller, composed before any agent run (section 9)
        if not policy_registry:
            raise ValueError("dependencies need the plane's policy engine (policy_registry or policy_bundle)")
        ctl = p.dependency_controller = p.cp.dependency_controller(p.prj, **dict(dependencies))
        install = ctl.install
        merge_ports = {"dependency_check_of": p.cp.dependency_check_of, **dict(merge_ports or {})}
    if evidence is not None:
        # CP19-07: the verification and integration plane is composed by production code (D's plane.py), the same
        # composition EXIT's production runner uses; the harness only supplies its trusted ports
        from asmh.adapters.api import run_result_of as c_run_result_of       # C: the durable K1 run result
        from asmh.sched.integration.githost import GitHost
        from asmh.sched.integration.plane import verification_plane
        from asmh.thread.api import evidence_status
        from asmh.verify.service import DockerExecutor
        if isinstance(evidence, ProjectEvidencePath):
            evidence.store(p.prj)           # the deployed signer path of the trial project (its producer below)
        service = p.cp.verification_service
        executor = None if service is not None else (p.cp.verification_executor(artefacts=p.microvm["artefacts"], rootfs=p.microvm["rootfs"],
                                                require_microvm=True) if getattr(p, "microvm", None) else DockerExecutor())
        # CP19-02 (operator rule v6): every TEST_REVIEW needs the controller's null-candidate vacuity run, through the
        # same executor that verifies the candidates: the plane registers it for this project (cold review N2-15)
        plane = verification_plane(
            p.cp, p.prj, executor=executor, service=service, workdir=p.work, evidence_producer=evidence.producer,
            evidence_store_of=evidence.store, evidence_status=evidence_status,
            policy={"version": "1.0.0-phase1.1", "digest": POL}, harness_version="0.1.0",
            product_of=lambda pid: TRIAL_PRODUCT,
            repo_of=(runtime.repo_of if runtime else lambda d: p.repos.get(d.get("current_run_id"))),
            run_result_of=c_run_result_of,
            system_repo_of=lambda pid: p.product_repo if merges else _latest_build_repo(p, pid),
            merges=bool(merges), host=(p.host_factory or GitHost)(p.product_repo) if merges else None,
            repo_name="asmh-product", protected_branches=("main",), policy_allows=MergePolicy(),
            human_roles=OPERATOR_DIRECTORY.human_roles,
            qa_signers=qa_review.signers if qa_review is not None else qa_register,
            candidate_source_of=runtime.candidate_source_of if runtime else None, merge_ports=merge_ports,
            **({"dependencies": install} if install is not None else {}))
        vc, build_job = plane.controller, plane.build_job
        p.plane = plane                     # CP20-02: a new process's qualification review reads its product reader
        versions[0] = plane.versions
        if getattr(p, "sysev", None):       # P12 reads the CLI records only with the product suite in force
            p.sysev[0] = plane.system_evidence
    else:
        vc = p.cp.verification(None, None)
    jobs = p.cp.protected_test_jobs(p.task_budget)

    def said(acts):
        return [" ".join(str(x) for x in (a.get("action"), a.get("task") or a.get("obligation"),
                                          a.get("failed") or a.get("reason") or "") if x) for a in acts
                if a.get("action") not in ("JOB_OPEN",)]
    def repository_step(pid):                         # phase 2, as VerificationPlane.workers does: the index comes before the builds
        job = p.cp.repositories.get(pid)
        return job.step(pid) if job is not None else []
    workers = {"operator": lambda pid: op.submit_specs(pid, p.cp.requirements),     # CR-0012 amendment 1
               "protected_tests": lambda pid: said(jobs.order_missing(pid)),
               "test_reviews": lambda pid: said(a for a in jobs.bind_reviews(pid) if a.get("action") != "WAITING"),
               # CP19-01: the workers that run sandboxes take their turn without the plane's mutation lock, as the
               # production plane composes them (asmh.sched.integration.plane VerificationPlane.workers)
               "verification": sandbox_worker(lambda pid: said(repository_step(pid)) + said(vc.work(pid, build_job=build_job)))}
    if evidence is not None:
        tm = p.cp.trace_maintainer()
        turns = plane.workers()           # V-SDD-02: the plane's own workers, as every plane runs them; here only their wording differs
        workers["verification"] = sandbox_worker(lambda pid: said(turns["verification"](pid)))
        workers["trace"] = lambda pid: [f"{a['action']} {a.get('edge') or a.get('reason')}" for a in tm.step(pid)]
        if "dependencies" in turns:       # the owner's decisions on the named source archives: first in the round, as in the plane
            workers = {"dependencies": lambda pid: [a["action"] for a in turns["dependencies"](pid)], **workers}
        if "phase2" in turns:             # constraints, architecture, quality, trace of a tested merge tree, before the merge decision
            workers["phase2"] = sandbox_worker(lambda pid: [" ".join(str(a[k]) for k in ("action", "item", "gate", "edge", "result", "reason") if a.get(k))
                                                            for a in turns["phase2"](pid)])
        if merges:
            pv = p.pv = plane.product

            # CR-0012 amendment 3: the operator registers the slice template a human QA pre-attested (never attests)
            if qa_review is not None:                  # CP33-IR04: a person's signed manifest, or the project waits
                workers["qa manifest (signed by the QA person)"] = lambda pid: qa_review.step(pv, pid)
                p.qa_review = qa_review
            elif dev_qa:
                workers["qa manifest (DEVELOPMENT QA stand-in)"] = lambda pid: dev_qa_register(pv, pid)
            else:
                workers["qa manifest (operator)"] = lambda pid: op.register_manifests(pid, pv)
            p.merges = True
            workers["integration"] = sandbox_worker(lambda pid: [" ".join(str(a.get(k)) for k in ("action", "intent", "reason") if a.get(k))
                                                  + (f" {a['reasons']}" if a.get("reasons") else "")
                                                  + (f" cli_evidence={a['cli_evidence']}" if a.get("cli_evidence") else "")
                                                  + (f" cli_evidence_missing={a['cli_evidence_missing']}"
                                                     if a.get("cli_evidence_missing") else "")
                                                  for a in turns["integration"](pid)])
        workers["system"] = sandbox_worker(lambda pid: [" ".join(str(a.get(k)) for k in ("action", "outcome", "reason")
                                                                 if a.get(k))
                                                        for a in turns["system"](pid)])
    if p.extra_workers is not None:
        workers.update(p.extra_workers(p))
    # the synthetic reviewer never decides for a real run: there the person reviews on the runner (`source_review`:
    # fn(p, op) -> asmh.evals.source_review.RunnerSourceReviewer) or nobody does (the operator leaves it open)
    real = getattr(runtime, "real_model", None) is not None
    # phase 2: decisions the operator leaves to a person (ApprovalReviewPort: a real one, by signed files)
    attended = real or getattr(source_review, "decides_approvals", False)      # there the person also signs how each criterion is verified
    if not attended:
        op = _Phase2Reviewer(p, op)
    reviewer = source_review(p, op if attended else MethodsSigned(p, op)) if source_review else op if real else TrialSourceReviewer(p, op)
    p.source_reviewer = reviewer if source_review else None
    extra = SOURCE_REVIEW_WAIT_S if p.source_reviewer is not None else 0.0
    port = human(op if real else MethodsSigned(p, op)) if human else reviewer
    qualification = {}
    p.test_reviewer = None
    if test_review is not None:                            # CP19-05: the qualification path, as production composes it
        p.test_reviewer = port = test_review(p, port)
        if plane is not None:          # CP20-02: as the production runner binds it, D's product reader of this plane
            p.test_reviewer.bind_product_qualification(p.prj, plane.product_qualification)
        workers["qualification test review"] = p.test_reviewer.step
        qualification = {"qualification": p.test_reviewer.problems}
    if qa_review is not None and merges:       # CP33-IR04: the missing signed manifest is a person's open work, never a stall
        qualification["human_dependencies"] = {"qa manifest": lambda pid: qa_review.needs(p.pv, pid)}
    # conductor_opts override the defaults below (e.g. a scripted trial whose plane clock moves while it waits)
    p.conductor = Conductor(p.cp, p.prj, human=port, launcher=agents[0], workers=workers, **qualification,
                            max_rounds=rounds, **{**(({"poll_s": REAL_MODEL_POLL_S, "wall_limit_s": REAL_MODEL_WALL_S + extra, "idle_limit_s": REAL_MODEL_IDLE_S, "human_wait_s": REAL_MODEL_HUMAN_WAIT_S + extra,
                                                     # run 23: the plane's clock moves with the runner's while the
                                                     # conductor waits, so a retry backoff elapses (C03.5)
                                                     "wait": lambda s: (time.sleep(s), p.clock.advance(seconds=s))}
                                                    if runtime.real_model
                                                   # CP19-01 drill: a Pi run that failed retryably waited out its
                                                   # whole wall limit on a frozen plane clock (the backoff never
                                                   # elapsed); the plane's clock moves with the runner's here too
                                                   else {"poll_s": SCRIPTED_PI_POLL_S, "wall_limit_s": SCRIPTED_PI_WALL_S,
                                                         "wait": lambda s: (time.sleep(s), p.clock.advance(seconds=s))})
                                                   if runtime
                                                  else {"wait": lambda s: None}),
                               **p.authority, **dict(conductor_opts or {})})
    if p.world is not None:
        p.world.append((p, agents[0]))
    stopped = False
    try:
        if resume:                                         # C02.7 on start of the new process
            # checkpoint 23 F-core-02: through ControlPlane.start (the signed log anchor first, once per plane),
            # never the bare RecoveryManager entry (which an anchored plane refuses)
            # with a `before_first_call` the recovery completes first, then the hook, and only then the REQUESTED runs are
            # launched again (CP33-IR02: relaunched inside the recovery they would reach the provider before both)
            held = p.before_first_call is not None
            p.recovery = p.cp.start(relaunch=None if held else lambda: agents[0].launch_all(p.prj))
        if p.before_first_call is not None:
            p.before_first_call(p)
            if resume:
                agents[0].launch_all(p.prj)
        rec = p.conductor.run()
        p.cp.anchor_due(force=True)                        # F-core-01: the orderly end's head signed (0: no anchor)
    except BaseException as exc:      # run 39: the caller's report reads the plane of a trial that crashed mid-loop, or
        # was stopped by a signal (CORE-02: KeyboardInterrupt and SystemExit are no Exception)
        exc.trial_plane = (p, op)
        stopped = not isinstance(exc, Exception)
        raise
    finally:
        try:
            if getattr(p, "before_close", None) is not None:
                p.before_close()
        finally:
            if runtime:
                runtime.close(stopped=stopped)
    return p, rec, op, agents[0]


def carried(p, agents):
    """What a restart drill carries across processes: the world's clock and the model double's memory. Nothing of the
    control plane (with `persistent`, the protected stores are D's files and "protected" stays empty)."""
    return {"project": p.prj, "clock": p.clock,
            "agents": {"repos": dict(p.repos), "done": set(agents.done), "outputs": dict(agents.outputs),
                       "results": dict(agents.results)},
            "protected": dict(getattr(p.cp, "protected_stores", {}))}


def test_trial_without_verification_composed_fails_closed_at_the_increment(store):
    """S1.15.1 / CR-0012 negative: the same trial with no evidence store, verifier, merge path or system verification
    composed. The operator still decides exactly its rule's steps (and submits the spec, amendment 1), but nothing
    passes for lack of a component. Checkpoint 19 review CP19-02 (operator rule v6), before/after: without the
    verification controller's executor no protected test's vacuity can be verified, so the operator DENIES every
    TEST_REVIEW (vacuity NOT_RUN, rule version 5 granted them) and the trial STALLS at P07 naming the unreviewed
    tests; no task is SUCCEEDED without independent verification."""
    p, rec, op, agents = trial(store, plane_kw={"deployed_phase": 1})
    assert not rec.errors and rec.outcome == "STALLED" and rec.final_state == "DESIGN", (rec.outcome, rec.final_state)
    reqs = p.listing("requirement")        # CR-0021: one requirement per group of TRIAL_REQUEST parts (7)
    reviews = [a for a in p.listing("approval") if a.data.get("kind") == "TEST_REVIEW"]
    assert [(d.kind, d.outcome) for d in op.log] == ([("DISCOVERY", "GRANT")] + [("SPEC_SUBMIT", "SUBMIT")] * len(reqs)
                                                    + [("SPEC", "GRANT")] * len(reqs) + [("REVIEW", "GRANT")] * 2
                                                    + [("TEST_REVIEW", "DENY")] * len(reviews))
    assert len(reqs) == 7 and len(reviews) == 3      # one protected test per critical criterion (E2E-04)
    assert all(d.checks.get("vacuity_verified", "").startswith("NOT_RUN") for d in op.log if d.kind == "TEST_REVIEW")
    assert {t.state for t in p.tasks()} == {"VERIFYING"}
    specs = [a for a in p.listing("approval") if a.data.get("kind") == "SPEC"]
    assert len(specs) == len(reqs) and all(
        a.state == "GRANTED" and a.data["approver"] == {"id": "asmh-eval-operator", "kind": "service"} for a in specs)
    assert all(r.data["spec_submitted_by"] == {"id": "asmh-eval-operator", "kind": "service"} for r in reqs)
    p07 = next(b for b in rec.blockers if b.get("transition") == "P07")
    assert any("protected_suite_ready" in f and "unreviewed" in f for f in p07["failed"]), p07


def test_the_plane_composes_the_consultation_checkpoint_only_with_a_work_tree_port(store, tmp_path):
    """C batch 22: with `run_work_tree_of` (run id -> its host Git work tree) the plane gives RequirementsService the
    RUN checkpointer, so a blocking consultation is checkpointed before T07; without it there is no port and T07 stays
    refused by checkpoint_current (fail closed). The checkpointer itself fails closed for a run with no start bundle."""
    assert Platform(store, workspace_of=lambda run: tmp_path).cp.requirements.checkpoint is None
    p = Platform(InMemoryStateStore(), run_work_tree_of=lambda run_id: tmp_path)
    assert callable(p.cp.requirements.checkpoint)
    with pytest.raises(Conflict, match="no recorded start context bundle"):
        p.cp.requirements.checkpoint("run_unknown")


def test_the_trial_project_carries_its_accepted_request_into_the_discovery_context(store):
    """Real-model run 2 (2026-12-14): the DISCOVERY agent got a context bundle with only its objective, because the
    trial project had `request_accepted` but no request. The trial now records its request as the request API does,
    and C's TaskContext puts it in the bundle of the project's runs."""
    from asmh.context.bundle import BundleStore
    from asmh.context.task_context import TaskContext
    p, rec, op, agents = trial(store, rounds=3)
    from asmh.req.api import request_ref_of
    pj = p.proj("project", p.prj)
    req = p.proj("record:project_request", pj.data["request_ref"]["artifact_id"])
    assert req.data["status"] == "ACCEPTED" and req.data["text"] == TRIAL_REQUEST["text"]
    from asmh.req.api import is_brownfield
    assert not is_brownfield(thaw(pj.data))           # real-model run 3: the empty trial repository is greenfield
    assert request_ref_of(req) == pj.data["request_ref"]
    ctx = TaskContext(store, bundles=BundleStore(), model_of=lambda t: ("m", {}), gateway_allows=lambda c: True,
                      proposal_kinds_of=lambda r, k: ())
    with store.read() as u:
        (item,) = ctx._request(u, pj.data)
    assert item.ref == f"request/{req.entity_id}" and TRIAL_REQUEST["text"][:40] in item.text
    assert req.entity_id in item.text and pj.data["request_ref"]["digest"] in item.text      # cite as request_ref


@needs_grader
def test_trial_conductor_runs_the_whole_loop_to_a_verified_increment(store, evidence, base_registry, tmp_path):
    """S1.15.1 (EXIT) / CR-0012 amendments 1-2: the phase 1 loop on the composed plane, from an accepted request to a
    verified increment, driven only by the conductor: scripted agents (the model is the only double), the evaluation
    operator by its frozen rule (DISCOVERY, the SPEC submit act, SPEC, registering the slice's runtime manifest that a
    human QA pre-attested (amendment 3), the two REVIEWs, TEST_REVIEW), and the owners' workers: D verifies every task in the real isolated executor and
    signs the evidence with B's producer; D orders and binds the protected test; the builder's merge request goes
    through D's integration verification, the MERGE_CANDIDATE product validation in the real product sandbox, B's I01
    re-decision on the signed base bundle (only the integration controller may merge) and A's side-effect executor;
    D records the verified baseline; B's trace maintainer derives realises, verifies and implements; P10 fires; D's
    system verification of the merged main passes and P12's system_evidence_current holds (DONE). Nothing is fired by
    hand, nothing is stood in."""
    earlier = set(USED_STANDINS)
    USED_STANDINS.clear()
    try:
        p, rec, op, agents = trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                                   policy_registry=base_registry, plane_kw={"deployed_phase": 1})
        used = set(USED_STANDINS)
    finally:
        USED_STANDINS.update(earlier)
    assert not rec.errors, rec.errors
    assert rec.outcome == "DONE" and rec.final_state == "VERIFICATION", (rec.outcome, rec.blockers)
    assert rec.completion and not any(rec.completion.values()), rec.completion       # E10: every fact holds
    # the B2-scripted agents post to the run endpoints without a runtime, so only C's three run guards are stood in
    # here; test_trial_on_the_real_runtime_* runs the same loop on PiTrial with none
    assert used == set(RUNTIME_GUARDS), f"the loop ran on other stand-ins: {sorted(used - set(RUNTIME_GUARDS))}"
    kinds = {t.data.get("kind"): t.state for t in p.tasks()}
    assert kinds == dict.fromkeys(("DISCOVERY", "ELICITATION", "RESEARCH", "DESIGN", "VERIFICATION_JOB", "PLANNING",  # AT-FR-TG-07: POSITIVE pre-spec-tasks-reach-succeeded
                                   "IMPLEMENTATION"), "SUCCEEDED"), kinds
    assert all(st == "ACCEPTED" for _, _, st, _ in agents.acks), agents.acks
    decided = [(d.kind, d.outcome) for d in op.log]
    n = len(p.listing("requirement"))       # CR-0021: the spec covers every TRIAL_REQUEST part (7 requirements)
    reviews = [a for a in p.listing("approval") if a.data.get("kind") == "TEST_REVIEW"]
    assert decided == ([("DISCOVERY", "GRANT")] + [("SPEC_SUBMIT", "SUBMIT")] * n + [("SPEC", "GRANT")] * n
                       + [("REVIEW", "GRANT")] * 2 + [("TEST_REVIEW", "GRANT")] * len(reviews)), decided
    # one per criterion a client can observe, the PORT-launched one included (CR-0020); E2E-04: never one test for several
    # criteria; build and install are the product journey's (CR-0018)
    assert n == 7 and len(reviews) == 5
    assert all(not any(d.checks.values()) for d in op.log)
    # the spec carries the request's prohibitions, so the manifest is a human QA's (CR-0012 A3: never the operator's)
    # and every prohibition's judged source review is a human reviewer's (CR-0017), none the operator's
    (man,) = p.listing("record:runtime_manifest")
    assert "asmh-eval-operator" not in json.dumps(thaw(man.data), default=str)
    judged = p.listing("record:judged_review")
    assert judged and all(x.data["status"] == "DECIDED" and x.data["decided_by"] == TrialSourceReviewer.REVIEWER
                          for x in judged)
    att = p.listing("record:obligation_attestation")       # the human QA attests; the operator never does
    assert att and all(x.data["by"] == f"human:{QA_HUMAN['id']}" for x in att)
    fired = [x["action"].split()[-1] for x in rec.actions if x["actor"] == "triggers" and x["action"].startswith("project")]
    assert fired == ["P02", "P03", "P05", "P07", "P10"], fired
    (mr,) = p.listing("record:merge_request")
    assert mr.data["status"] == "MERGED" and mr.data["reconciliation"]["status"] == "MATCH"
    (intent,) = p.listing("side_effect_intent")
    assert intent.data["kind"] == "MERGE" and intent.state in ("CONFIRMED", "RECONCILED")
    from asmh.sched.integration.controller import latest_verified_baseline
    base = latest_verified_baseline(p.eng, p.prj)
    impl = p.task_of("IMPLEMENTATION")
    assert base["verified_commit"] == impl.data["verification_job"]["candidate"]
    assert base["commit"] == mr.data["reconciliation"]["merge_commit"]
    edges = sorted({x.data["edge"] for x in p.listing("record:trace_link") if x.data["validation"]["status"] == "VALIDATED"})
    # checkpoint 24 round 2 (FR-DT-02): the loop also derives requirement -> criterion and approval -> requirement
    assert edges == ["approves", "derives", "implements", "realises", "verifies"], edges
    (sv,) = p.listing("record:system_verification")
    assert sv.data["outcome"] == "PASS"
    assert p.conductor.verified_increment() is True


# ------------------------------------------------------------------ checkpoint 12 review E08-E10: trial lifecycle
class _Clockwork:
    """A fake monotonic clock that the conductor's `wait` advances (no sleeping in tests)."""
    def __init__(self):
        self.t = 0.0

    def wait(self, s):
        self.t += s

    def __call__(self):
        return self.t


def test_a_changing_worker_report_is_not_progress_but_a_durable_token_is(store):
    """E08: a worker whose report differs every round (descriptive chatter) does not keep a stuck trial alive: the
    conductor still stops after one quiet round and classifies it. A durable progress source whose committed-state
    token changes is progress, and every change is in the record."""
    from asmh.evals.conductor import Conductor
    p, rec, op, _ = trial(store)
    assert rec.outcome == "STALLED"
    n = iter(range(10 ** 6))
    chatter = Conductor(p.cp, p.prj, **p.authority, human=op, workers={"chatter": lambda pid: [f"still waiting {next(n)}"]},
                        max_rounds=25, wait=lambda s: None)
    r = chatter.run()
    assert r.outcome == "STALLED" and r.rounds == 1 and r.progress == [], (r.outcome, r.rounds)
    assert any(a["actor"] == "chatter" for a in r.actions)                 # recorded, never counted
    m = iter(range(10 ** 6))
    moving = Conductor(p.cp, p.prj, **p.authority, human=op, progress_sources={"ledger": lambda pid: next(m)}, max_rounds=5,
                       wait=lambda s: None)
    r = moving.run()
    assert r.outcome == "ROUND_LIMIT" and [x["source"] for x in r.progress] == ["ledger"] * 5
    assert set(p.cp.progress_sources(p.prj)) == {"protected_store"}         # no evidence store composed here


@pytest.mark.usefixtures("plane_declaration_stand_in")
def test_a_registered_trial_keeps_its_limits_and_counts_in_committed_state(store):
    """Re-review M08: a registered trial's limits and cumulative rounds and human waiting live in committed state
    (record:trial_limits). A restarted conductor continues the counts; one with other limits is refused; a final
    outcome is never re-run; a verified increment committed after the wall limit is WALL_LIMIT, never DONE."""
    from datetime import timedelta
    from asmh.core.api import PolicyDenied
    from asmh.evals.conductor import LIMITS_RECORD, Conductor
    reg = "sha256:" + "ab" * 32
    p, rec, op, _ = trial(store, registration=reg)
    lim = p.proj(f"record:{LIMITS_RECORD}", p.prj).data
    assert (lim["max_rounds"], lim["wall_limit_s"], lim["rounds"]) == (40, 4 * 3600.0, rec.rounds), dict(lim)
    assert lim["started_at"] and lim["outcome"] is None and rec.outcome == "STALLED"
    with pytest.raises(PolicyDenied, match="registered limits"):
        Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=400, wait=lambda s: None).run()
    with pytest.raises(PolicyDenied, match="registered limits"):
        Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=40, human_wait_s=10 ** 6, wait=lambda s: None).run()
    again = Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=40, wait=lambda s: None).run()
    assert again.rounds == rec.rounds + 1 and p.proj(f"record:{LIMITS_RECORD}", p.prj).data["rounds"] == again.rounds
    # completion is judged on committed time: inside the limit DONE, after it WALL_LIMIT (and that is final)
    from asmh.evals.conductor import COMPLETION_FACTS

    def completed_at(c, when):                              # the facts hold, observed on an event committed `when`
        c.completion = lambda: dict.fromkeys(COMPLETION_FACTS, "")
        real = c.completion_snapshot
        c.completion_snapshot = lambda: (lambda s: s and {**s, "event": {**s["event"], "ts": when.isoformat()}})(real())
    c = Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=40, wait=lambda s: None)
    t0 = c.trial_started_at()
    completed_at(c, t0 + timedelta(hours=5))
    late = c.run()
    assert late.outcome == "WALL_LIMIT"
    assert p.proj(f"record:{LIMITS_RECORD}", p.prj).data["outcome"] == "WALL_LIMIT"
    c2 = Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=40, wait=lambda s: None)
    completed_at(c2, t0 + timedelta(minutes=5))
    assert c2.run().outcome == "WALL_LIMIT"                 # a restart never turns a late completion into DONE
    # a registered trial that ran into its round limit stays there after a restart
    q, r, op2, _ = trial(InMemoryStateStore(), registration=reg, rounds=2)
    assert r.outcome == "ROUND_LIMIT", r.outcome
    after = Conductor(q.cp, q.prj, **q.authority, human=op2, max_rounds=2, wait=lambda s: None).run()
    assert after.outcome == "ROUND_LIMIT" and after.rounds == r.rounds == 2 and not after.actions


@pytest.mark.usefixtures("plane_declaration_stand_in")
def test_round_and_wait_commencement_is_committed_before_the_work(store):
    """Re-review CP15-05: a registered trial commits a round as used before its work starts, and an open human wait
    (with its start on the plane's clock) before it waits. A crash in either leaves the commitment behind: the
    restarted conductor counts the interrupted round, charges the interrupted wait up to the restart, records the
    interruption and clears it. A DONE trial's completion time is the exact committed event at which the
    completion facts held, read before and after the facts."""
    from asmh.evals.conductor import LIMITS_RECORD, Conductor
    reg = "sha256:" + "cd" * 32
    p, rec, op, _ = trial(store, registration=reg)
    lim = lambda: p.proj(f"record:{LIMITS_RECORD}", p.prj).data            # noqa: E731
    before = int(lim()["rounds"])

    class Crash(BaseException):
        pass

    c = Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=40, wait=lambda s: None)

    def crashing_round(r):
        assert lim()["round_open"] == r.rounds and lim()["rounds"] == r.rounds     # committed before the work
        raise Crash()
    c.round = crashing_round
    with pytest.raises(Crash):
        c.run()
    assert lim()["round_open"] == before + 1 and lim()["rounds"] == before + 1
    again = Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=40, wait=lambda s: None).run()
    assert lim()["round_open"] is None and lim()["interrupted"] == 1
    assert again.rounds >= before + 2                                       # the interrupted round stays used
    # a crash during a human wait: charged up to the restart on the plane's clock
    w = Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=40, wait=lambda s: None)
    w.no_progress_reason = lambda r: "AWAITING_HUMAN"
    w.pending_human = lambda: [{"kind": "ESCALATION"}]
    w.round = lambda r: False

    def crash_wait(s):
        assert lim()["wait_open_at"] is not None                            # committed before waiting
        raise Crash()
    w.wait = crash_wait
    with pytest.raises(Crash):
        w.run()
    used = float(lim()["human_wait_used_s"])
    p.clock.advance(minutes=10)
    r = Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=40, wait=lambda s: None).run()
    assert lim()["wait_open_at"] is None and lim()["interrupted"] == 2
    assert float(lim()["human_wait_used_s"]) >= used + 600.0 and r.human_wait_s >= used + 600.0
    # DONE: the completion time is the committed event the facts were observed on
    q, _, op2, _ = trial(InMemoryStateStore(), registration=reg)
    d = Conductor(q.cp, q.prj, **q.authority, human=op2, max_rounds=40, wait=lambda s: None)
    from asmh.evals.conductor import COMPLETION_FACTS
    d.completion = lambda: dict.fromkeys(COMPLETION_FACTS, "")
    head = d.completion_event()
    out = d.run()
    got = q.proj(f"record:{LIMITS_RECORD}", q.prj).data
    assert out.outcome == "DONE" and thaw(got["completion_event"]) == head
    assert got["completed_at"] == datetime.fromisoformat(head["ts"].replace("Z", "+00:00")).isoformat()
    from asmh.evals.conductor import event_of
    assert event_of(q.cp.store, q.prj, head["id"]) == head


def _completed_trial(store, reg="sha256:" + "ce" * 32, **kw):
    """A registered trial whose completion facts are forced to hold (the conductor's own reading of them is what is
    under test), and a helper that commits one unrelated event of the project."""
    from asmh.evals.conductor import COMPLETION_FACTS, Conductor
    q, _, op, _ = trial(store, registration=reg)
    holds = {"v": True}
    c = Conductor(q.cp, q.prj, **q.authority, human=op, max_rounds=40, wait=lambda s: None, **kw)
    c.completion = lambda: dict.fromkeys(COMPLETION_FACTS, "" if holds["v"] else "invalidated")
    n = {"i": 0}

    def commit_event():
        n["i"] += 1
        from asmh.core.api import new_id
        q.cp.engine.put_record("trial_probe", new_id("art"), {"n": n["i"]}, project_id=q.prj,
                               actor=dict(SVC), idempotency_key=f"probe:{n['i']}")
    return q, c, holds, commit_event


@pytest.mark.usefixtures("plane_declaration_stand_in")
def test_done_persists_the_one_completion_snapshot_it_validated(store):
    """Checkpoint 16 review CP15-05: the completion snapshot validated against the limits is the one persisted with
    DONE (event identity, time, facts digest), in one transaction that refuses when anything else was committed
    after it. The checkpoint 16 conductor read the completion event twice (validation, then recording), so an event
    committed in between moved the recorded completion away from the validated one."""
    from asmh.core.api import record_digest
    from asmh.evals.conductor import LIMITS_RECORD
    q, c, holds, commit_event = _completed_trial(store)
    seen = []
    real = c.snapshot_within_limits

    def between(rec, snap):                     # an event commits between validation and final recording
        seen.append(snap["event"])
        if len(seen) == 1:
            commit_event()
        return real(rec, snap)
    c.snapshot_within_limits = between
    out = c.run()
    got = thaw(q.proj(f"record:{LIMITS_RECORD}", q.prj).data)
    assert out.outcome == "DONE" and len(seen) == 2 and seen[0] != seen[1]
    assert got["completion_event"] == seen[1] and got["completion_snapshot"]["event"] == seen[1]
    assert got["completion_snapshot"]["facts_digest"] == record_digest(got["completion_snapshot"]["facts"])
    assert got["completed_at"] == datetime.fromisoformat(seen[1]["ts"].replace("Z", "+00:00")).isoformat()


@pytest.mark.usefixtures("plane_declaration_stand_in")
def test_mandatory_facts_invalidated_after_the_snapshot_never_become_done(store):
    """CP15-05: evidence invalidated concurrently (an event after the snapshot that makes a fact fail) refuses the
    DONE write; the next look sees the failed fact, so the trial does not end DONE and no snapshot is persisted."""
    from asmh.evals.conductor import LIMITS_RECORD
    q, c, holds, commit_event = _completed_trial(store)

    def invalidate(rec, snap):
        holds["v"] = False
        commit_event()
        return True
    c.snapshot_within_limits = invalidate
    c.round = lambda rec: False
    c.live_runs = lambda: []
    c.no_progress_reason = lambda rec: "STALLED"
    c.blockers = lambda: []
    out = c.run()
    got = thaw(q.proj(f"record:{LIMITS_RECORD}", q.prj).data)
    assert out.outcome == "STALLED" and got["outcome"] is None and got.get("completion_snapshot") is None


@pytest.mark.usefixtures("plane_declaration_stand_in")
def test_a_crash_while_persisting_done_leaves_nothing_and_a_restart_keeps_the_outcome(store):
    """CP15-05: a crash inside the final write rolls it back (no half-written outcome); the restarted conductor
    decides from a new snapshot. Once DONE is persisted, a later restart keeps the original completion identity and
    time even after the project moved on, and cannot reset the trial's limits."""
    from asmh.evals.conductor import LIMITS_RECORD, Conductor
    q, c, holds, commit_event = _completed_trial(store)
    lim = lambda: thaw(q.proj(f"record:{LIMITS_RECORD}", q.prj).data)      # noqa: E731

    class Crash(BaseException):
        pass
    real_save = c._save

    def crashing_save(rec, *, then=None, **extra):
        if extra.get("outcome") == "DONE":
            def boom(ctx):
                then(ctx)
                raise Crash()
            return real_save(rec, then=boom, **extra)
        return real_save(rec, then=then, **extra)
    c._save = crashing_save
    with pytest.raises(Crash):
        c.run()
    assert lim()["outcome"] is None and lim().get("completion_snapshot") is None
    again = Conductor(q.cp, q.prj, **q.authority, human=c.human, max_rounds=40, wait=lambda s: None)
    again.completion = c.completion
    first = again.run()
    done = lim()
    assert first.outcome == "DONE" and done["completion_snapshot"]["event"] == done["completion_event"]
    commit_event()                                           # the project moves on after the trial ended
    later = Conductor(q.cp, q.prj, **q.authority, human=c.human, max_rounds=40, wait=lambda s: None)
    later.completion = c.completion
    assert later.run().outcome == "DONE"
    assert lim()["completion_event"] == done["completion_event"] and lim()["completed_at"] == done["completed_at"]
    with pytest.raises(PolicyDenied, match="registered limits"):
        Conductor(q.cp, q.prj, **q.authority, human=c.human, max_rounds=99, wait=lambda s: None).run()


@pytest.mark.usefixtures("plane_declaration_stand_in")
def test_completion_at_the_deadline_counts_and_one_moment_later_does_not(store):
    """CP15-05 / M08 on the snapshot: an increment committed exactly wall_limit_s after the trial's first event is
    within the limits; one microsecond later it is WALL_LIMIT."""
    from datetime import timedelta
    from asmh.evals.conductor import TrialRecord
    q, c, holds, commit_event = _completed_trial(store)
    t0 = c.trial_started_at()
    at = lambda dt: {"event": {"seq": 1, "id": "e", "ts": (t0 + dt).isoformat()}}     # noqa: E731
    rec = TrialRecord(q.prj)
    assert c.snapshot_within_limits(rec, at(timedelta(seconds=c.wall_limit_s)))
    assert not c.snapshot_within_limits(rec, at(timedelta(seconds=c.wall_limit_s, microseconds=1)))
    rec.rounds = c.max_rounds + 1
    assert not c.snapshot_within_limits(rec, at(timedelta(seconds=1)))


def test_pending_human_work_waits_reports_and_resumes_instead_of_stalling(store):
    """E09: an open approval only a person can decide (the operator leaves an ESCALATION open) is not a stall: the
    conductor waits for it within `human_wait_s`, reports AWAITING_HUMAN with what is pending and the time spent;
    once the owner decides through the approval service a new conductor on the same project resumes from committed
    state. A declared human dependency (the slice's QA manifest) is pending human work the same way."""
    from asmh.evals.conductor import Conductor
    p, rec, op, _ = trial(store)
    digest = p.proj("project", p.prj).data["discovery_report_digest"]
    rid = p.approvals.request(project_id=p.prj, kind="ESCALATION", scope={"action": "approve.ESCALATION",
                              "target": f"project/{p.prj}"}, binds={"artifact_digests": [digest]},
                              subject=("project", p.prj), requested_by=SVC, required_role="owner")
    clock = _Clockwork()
    r = Conductor(p.cp, p.prj, **p.authority, human=op, wait=clock.wait, monotonic=clock, poll_s=60, human_wait_s=600).run()
    assert r.outcome == "AWAITING_HUMAN" and r.human_wait_s == 600, (r.outcome, r.human_wait_s)
    assert [x.get("approval") for x in r.pending_human] == [rid] and r.pending_human[0]["kind"] == "ESCALATION"
    assert r.completion["no_open_approvals"] and r.completion["project_in_verification"]
    p.grant(rid, OWNER)                                    # a person answers through B's service, outside the trial
    r = Conductor(p.cp, p.prj, **p.authority, human=op, wait=clock.wait, monotonic=clock, poll_s=60, human_wait_s=600).run()
    assert r.outcome == "STALLED" and not r.pending_human and not r.completion["no_open_approvals"]
    qa = Conductor(p.cp, p.prj, **p.authority, human=op, wait=clock.wait, monotonic=clock, poll_s=60, human_wait_s=120,
                   human_dependencies={"qa_manifest": lambda pid: [{"kind": "HUMAN_QA_MANIFEST",
                                                                    "reason": "no exact criterion match"}]}).run()
    assert qa.outcome == "AWAITING_HUMAN" and qa.pending_human == [
        {"dependency": "qa_manifest", "kind": "HUMAN_QA_MANIFEST", "reason": "no exact criterion match"}]
    assert qa.human_wait_s == 120


def test_runtime_unavailable_is_an_infrastructure_failure_and_budget_suspension_a_budget_failure(store):
    """E09: a launcher that cannot start the runtime ends the trial as INFRASTRUCTURE_FAILURE (not STALLED); a task
    suspended for budget ends it as BUDGET_EXHAUSTED (at matched budget that is the arm's result)."""
    from types import SimpleNamespace
    from asmh.core.interfaces.errors import Unavailable
    from asmh.evals.conductor import Conductor, TrialRecord
    p, rec, op, _ = trial(store)

    class Down:
        def launch_all(self, pid):
            raise Unavailable("runtime image not available")
    r = Conductor(p.cp, p.prj, **p.authority, human=op, launcher=Down(), wait=lambda s: None).run()
    assert r.outcome == "INFRASTRUCTURE_FAILURE" and r.errors[0]["actor"] == "launcher"

    class View:
        def __init__(self, tasks):
            self.projections = SimpleNamespace(list=lambda t: tasks if t == "task" else [])

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    suspended = SimpleNamespace(state="SUSPENDED", data={"project_id": "prj_x", "suspension_reason": "BUDGET_EXHAUSTED"})
    cp = SimpleNamespace(store=SimpleNamespace(read=lambda: View([suspended])))
    c = Conductor(cp, "prj_x", human=op, progress_sources={})
    assert c.no_progress_reason(TrialRecord("prj_x")) == "BUDGET_EXHAUSTED"


def test_runtime_manifest_reader_needs_the_active_manifest_bound_to_the_current_requirements():
    """E10 / P12 runtime_manifest_current from committed state: none registered, or the ACTIVE (latest) manifest
    bound to another requirements digest (STALE), is refused; only the latest one counts."""
    from types import SimpleNamespace
    from unittest import mock
    from asmh.sched import composition as C

    def view(*rows):
        recs = [SimpleNamespace(data={"record": {"project_id": "prj_a", "manifest_version": v, "requirements_digest": d}})
                for v, d in rows]
        return SimpleNamespace(projections=lambda t: recs if t == "record:runtime_manifest" else [])
    with mock.patch.object(C, "requirements_view", lambda v, pid: SimpleNamespace(digest="sha256:cur")):
        assert C.runtime_manifest_of_records(view(), "prj_a")[0] is False
        assert C.runtime_manifest_of_records(view((1, "sha256:cur")), "prj_a") == (True, "")
        assert C.runtime_manifest_of_records(view((1, "sha256:cur"), (2, "sha256:old")), "prj_a")[0] is False
        assert C.runtime_manifest_of_records(view((1, "sha256:cur")), "prj_b")[0] is False


@needs_grader
def test_done_needs_every_phase1_completion_fact(store, evidence, base_registry, tmp_path):
    """E10: DONE is the explicit list of phase 1 completion facts on committed state, not the absence of selected P12
    reasons. After a DONE trial, each later fact that breaks one (an OPEN mandatory defect, a failed system
    verification, a newer baseline that is not a reconciled merge, an open approval) takes DONE away, named."""
    from asmh.core.api import new_id
    p, rec, op, _ = trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                          policy_registry=base_registry)
    assert rec.outcome == "DONE" and not any(rec.completion.values()), rec.completion
    c = p.conductor

    def put(kind, data):
        rid = new_id("art")
        p.eng.put_record(kind, rid, {"project_id": p.prj, **data}, project_id=p.prj, actor=SVC, idempotency_key=rid)
    put("defect_ticket", {"ticket_id": "dt_1", "record": {"mandatory": True}, "status": "OPEN", "order": 9})
    assert c.completion()["no_open_mandatory_defects"] == "OPEN mandatory defects ['dt_1']" and not c.verified_increment()
    put("system_verification", {"outcome": "FAIL", "candidate": "x", "gaps": [], "criteria_without_evidence": [],
                                "verified_at": "2999-01-01T00:00:00Z"})
    assert c.completion()["system_verification_of_baseline"].startswith("latest system verification is FAIL")
    put("verified_baseline", {"sequence": 2, "merge_request": "art_missing", "commit": "y"})
    assert c.completion()["verified_baseline"] == "baseline 2 is not a MERGED, reconciled merge request"
    digest = p.proj("project", p.prj).data["discovery_report_digest"]
    rid = p.approvals.request(project_id=p.prj, kind="ESCALATION", scope={"action": "approve.ESCALATION",
                              "target": f"project/{p.prj}"}, binds={"artifact_digests": [digest]},
                              subject=("project", p.prj), requested_by=SVC, required_role="owner")
    assert c.completion()["no_open_approvals"] == f"open approvals ['{rid}']"


@needs_grader
@pytest.mark.parametrize("stop_at", [2, 5, 8, 11])
def test_the_composed_trial_survives_a_restart_and_resumes_to_done(evidence, base_registry, tmp_path, stop_at,
                                                                    producer, verifier):  # noqa: F811
    """Review A4: crash/restart of the composed application. The whole loop runs on a SQLite store and stops after
    `stop_at` conductor rounds; every in-process object of the control plane is dropped and the store closed. A fresh
    plane is composed on the same files (event log, B's evidence store, the product repository, the work tree), C02.7
    recovery runs, and a new conductor drives the same project from committed state to DONE with every completion
    fact. The chain verifies and the live projections equal the rebuild from the log after the restart. D's protected
    test store is the persistent one (SQLite, sealed): its admitted test and bound review survive with the rest."""
    from asmh.core.api import SqliteStateStore
    from asmh.core.transitions import rebuild
    db, work = tmp_path / "trial.db", tmp_path / "w"
    s1 = SqliteStateStore(db)
    p, rec, op, agents = trial(s1, evidence=evidence, rounds=stop_at, work=work, merges=True,
                               policy_registry=base_registry, persistent=True)
    assert rec.outcome == "ROUND_LIMIT" and not rec.errors, (rec.outcome, rec.errors)
    carry = carried(p, agents)
    assert carry["protected"] == {}                        # D's persistent store: nothing of the plane is carried
    evidence.close()
    s1.close()
    del p, op, agents
    s2 = SqliteStateStore(db)
    ev2 = Evidence(producer, verifier, evidence.root)
    try:
        p, rec, op, agents = trial(s2, evidence=ev2, rounds=60, work=work, merges=True, policy_registry=base_registry,
                                   resume=carry, persistent=True)
        assert p.recovery.chain_ok and not p.recovery.read_only
        assert not rec.errors, rec.errors
        assert rec.outcome == "DONE" and not any(rec.completion.values()), (rec.outcome, rec.completion, rec.blockers)
        assert s2.verify_chain().ok
        with s2.read() as u:
            live = u.projections.digest()
        assert rebuild(s2) == live
        assert {t.data.get("kind"): t.state for t in p.tasks()} == dict.fromkeys(
            ("DISCOVERY", "ELICITATION", "RESEARCH", "DESIGN", "VERIFICATION_JOB", "PLANNING", "IMPLEMENTATION"),
            "SUCCEEDED")
        (mr,) = p.listing("record:merge_request")
        assert mr.data["status"] == "MERGED" and len(p.listing("side_effect_intent")) == 1      # merged exactly once
    finally:
        ev2.close()
        s2.close()


# ------------------------------------------------------------------ checkpoint 13 re-review A4/E09: composed recovery
class _Died(BaseException):
    """The control-plane process dies here (nothing in the plane may catch it)."""


def _resume(db, evidence, producer, verifier, base_registry, work, carry, **kw):
    """Compose a FRESH plane on the same files and drive the same project on (C02.7 recovery first)."""
    from asmh.core.api import SqliteStateStore
    s2 = SqliteStateStore(db)
    ev2 = Evidence(producer, verifier, evidence.root)
    out = trial(s2, evidence=ev2, work=work, merges=True, policy_registry=base_registry, resume=carry,
                persistent=True, **{"rounds": 60, **kw})
    return (*out, s2, ev2)


def _crashed(db, evidence, base_registry, work, **kw):
    """Run the trial on a SQLite store until the process dies (`_Died`); return the platform and the model double
    as they were at that moment, with the store and evidence store closed."""
    from asmh.core.api import SqliteStateStore
    s1, world = SqliteStateStore(db), []
    with pytest.raises(_Died):
        trial(s1, evidence=evidence, work=work, merges=True, policy_registry=base_registry, persistent=True,
              world=world, **{"rounds": 60, **kw})
    p, agents = world[0]
    return p, agents, s1


def _intents(store):
    with store.read() as u:
        return [(i.entity_id, i.state) for i in u.projections.list("side_effect_intent")]


@needs_grader
def test_a_crash_after_the_merge_reaches_the_host_settles_by_reconciliation_never_a_second_merge(
        evidence, base_registry, tmp_path, producer, verifier):  # noqa: F811
    """A4/E09 external effects: the process dies after Git moved the protected branch and before the executor
    recorded the outcome (the intent stays EXECUTING). The restarted plane moves it to UNKNOWN, the reconciler finds
    the merge commit carrying the intent's trailer (PRESENT), and the loop ends DONE with exactly one merge commit
    on the branch and one intent."""
    from asmh.sched.integration.githost import GitHost
    died = []

    class DiesAfterTheMerge(GitHost):
        def update_branch(self, branch, new, expected_old):
            super().update_branch(branch, new, expected_old)
            if not died:
                died.append(new)
                raise _Died("process died after the merge reached the host")
    db, work = tmp_path / "trial.db", tmp_path / "w"
    p, agents, s1 = _crashed(db, evidence, base_registry, work, host_factory=DiesAfterTheMerge)
    merged = died[0]
    assert GitHost(p.product_repo).head("main") == merged
    assert [st for _, st in _intents(s1)] == ["EXECUTING"]
    carry = carried(p, agents)
    evidence.close()
    s1.close()
    del p
    p, rec, op, agents, s2, ev2 = _resume(db, evidence, producer, verifier, base_registry, work, carry)
    try:
        assert p.recovery.intents_unknown and not rec.errors, (p.recovery, rec.errors)
        assert rec.outcome == "DONE" and not any(rec.completion.values()), (rec.outcome, rec.completion, rec.blockers)
        (iid, st), = _intents(s2)
        assert st == "CONFIRMED", st
        host = GitHost(p.product_repo)
        assert host.head("main") == merged and host.merge_commit_for("main", iid) == merged   # merged exactly once
        (mr,) = p.listing("record:merge_request")
        assert mr.data["status"] == "MERGED" and s2.verify_chain().ok
    finally:
        ev2.close()
        s2.close()


@needs_grader
def test_a_model_call_in_flight_at_a_crash_is_charged_at_its_reserved_maximum_after_restart(
        evidence, base_registry, tmp_path, producer, verifier):  # noqa: F811
    """A4/E09 budgets: the discovery run reserved a model call through the plane's BudgetControl (the gateway's port)
    and the process died before the call settled. Recovery books that reservation at its maximum on the run and
    project accounts (spend after the restart is never less than before), frees it, and the task's expired lease is
    reaped so a new run finishes the trial: DONE with no reservation left open."""
    from asmh.core.api import ReadView, budget_account
    CALL = {"tokens": 100, "cost_usd": 0.05, "wall_seconds": 1}
    held = []

    def discovery(p, t):
        run = t.data.get("current_run_id") or p.proj("task", t.entity_id).data["current_run_id"]
        if not held:
            held.append(p.cp.budget.reserve_or_suspend(run, CALL, purpose="model", idempotency_key="call-1"))
            raise _Died("process died during the model call")
        return TRIAL_SCRIPT["DISCOVERY"](p, t)
    db, work = tmp_path / "trial.db", tmp_path / "w"
    p, agents, s1 = _crashed(db, evidence, base_registry, work, script={**TRIAL_SCRIPT, "DISCOVERY": discovery})
    (task,) = [t for t in p.tasks() if t.data.get("kind") == "DISCOVERY"]
    agents.done.discard(task.entity_id)                      # the model double's call never finished either
    with s1.read() as u:
        spent0 = budget_account(ReadView(u), "project", p.prj)["spent"]["cost_usd"]
    carry = carried(p, agents)
    carry["clock"].advance(hours=2)                          # the dead process's lease runs out
    evidence.close()
    s1.close()
    del p
    p, rec, op, agents, s2, ev2 = _resume(db, evidence, producer, verifier, base_registry, work, carry)
    try:
        assert p.recovery.budget_settled == (held[0],), p.recovery
        with s2.read() as u:
            v = ReadView(u)
            r = u.projections.get("record:budget_reservation", held[0]).data
            acc = budget_account(v, "project", p.prj)
            open_ = [x.entity_id for x in u.projections.list("record:budget_reservation")
                     if x.data.get("state") == "RESERVED"]
        assert r["state"] == "SETTLED" and r["actual"]["cost_usd"] == 0.05 and r["recovered"]
        assert acc["spent"]["cost_usd"] >= spent0 + 0.05 and acc["reserved"]["cost_usd"] == 0 and not open_
        assert rec.outcome == "DONE" and not rec.errors, (rec.outcome, rec.errors, rec.blockers)
    finally:
        ev2.close()
        s2.close()


@needs_grader
def test_a_run_lost_after_its_discovery_report_does_not_keep_the_trial_from_ending(evidence, base_registry, tmp_path,
                                                                                    producer, verifier):  # noqa: F811
    """KVM run 52094790818: the process died after the discovery report was committed and before its run ended. After the restart the
    owner says yes while that run still holds its lease: the project waits for the task, which is cancelled once its run is lost (no second
    report, no second question), and the trial ends DONE.
    Before, the project moved on, the task could never run again, and the trial ended STALLED with everything else done."""
    died = []

    def discovery(p, t):
        yield from TRIAL_SCRIPT["DISCOVERY"](p, t)
        if not died:
            died.append(t.entity_id)
            raise _Died("process died after the report")
    db, work = tmp_path / "trial.db", tmp_path / "w"
    script = {**TRIAL_SCRIPT, "DISCOVERY": discovery}
    p, agents, s1 = _crashed(db, evidence, base_registry, work, script=script)
    assert p.state("task", died[0]) == "RUNNING" and p.proj("project", p.prj).data["discovery_report_digest"]
    agents.done.discard(died[0])                             # the double's run never finished either
    carry = carried(p, agents)
    evidence.close()
    s1.close()
    del p
    p, rec, op, agents, s2, ev2 = _resume(db, evidence, producer, verifier, base_registry, work, carry, rounds=400,
                                          conductor_opts={"wait": lambda s: carry["clock"].advance(seconds=max(s, 60))})
    try:
        assert rec.outcome == "DONE" and not rec.errors, (rec.outcome, rec.errors, rec.blockers)
        assert p.state("task", died[0]) == "CANCELLED"
        granted = [x for x in p.listing("approval") if x.data.get("kind") == "DISCOVERY" and x.state == "GRANTED"]
        assert len(granted) == 1, "the owner was asked again for the same report"
        ended = p.proj("task", died[0]).data                                 # what tests/dev/e05_sdlc.py unfinished_tasks accepts, and why
        assert ended["cancel_reason"] == "its discovery report is approved" and p.state("execution_run", ended["current_run_id"]) == "EXPIRED"
    finally:
        ev2.close()
        s2.close()


class _Absent:
    """A person who has not answered approvals of `kinds` yet; the operator decides the rest."""

    def __init__(self, op, kinds):
        self.op, self.kinds, self.seen = op, set(kinds), []

    def decide(self, a):
        if a.get("kind") in self.kinds:
            self.seen.append(a["id"])
            return None
        return self.op.decide(a)


@needs_grader
def test_a_pending_human_approval_survives_a_restart_and_is_answered_once(evidence, base_registry, tmp_path,
                                                                          producer, verifier):  # noqa: F811
    """A4/E09 human waiting: the trial waits on an open SPEC approval nobody has answered; the process stops there
    (pending items reported). A fresh plane finds the same open approval from committed state, nothing re-requests
    it, the person answers it after the restart and the trial ends DONE with exactly one SPEC approval."""
    from asmh.core.api import SqliteStateStore
    db, work = tmp_path / "trial.db", tmp_path / "w"
    s1, absent = SqliteStateStore(db), []
    p, rec, op, agents = trial(s1, evidence=evidence, rounds=30, work=work, merges=True,
                               policy_registry=base_registry, persistent=True,
                               human=lambda op: absent.append(_Absent(op, {"SPEC"})) or absent[-1])
    pending = [x["approval"] for x in rec.pending_human if "approval" in x]
    n = len(p.listing("requirement"))       # CR-0021: one SPEC approval per requirement (7), all waiting
    assert rec.outcome == "ROUND_LIMIT" and n == 7 and len(pending) == n and absent[0].seen, (rec.outcome,
                                                                                              rec.pending_human)
    assert p.conductor.no_progress_reason(rec) == "AWAITING_HUMAN"
    carry = carried(p, agents)
    evidence.close()
    s1.close()
    del p
    p, rec, op, agents, s2, ev2 = _resume(db, evidence, producer, verifier, base_registry, work, carry)
    try:
        assert rec.outcome == "DONE" and not rec.errors, (rec.outcome, rec.errors, rec.blockers)
        specs = [a for a in p.listing("approval") if a.data.get("kind") == "SPEC"]
        assert sorted(a.entity_id for a in specs) == sorted(pending) and all(a.state == "GRANTED" for a in specs), specs
        assert ("SPEC", "GRANT") in [(d.kind, d.outcome) for d in op.log]
    finally:
        ev2.close()
        s2.close()


@needs_grader
def test_the_plane_composes_the_verification_executor_and_never_downgrades_a_microvm(store, tmp_path):
    """D7 (checkpoint 14 re-review): the plane's verifier executor comes from D's composition helper. Without a
    microVM configured it is the Docker executor (CONTAINER_NOT_MICROVM); a qualified trial that requires a microVM is
    refused on such a plane; a configured microVM that cannot start (no KVM here, unpinned artefacts) is refused at
    composition, never replaced by Docker."""
    from asmh.verify.api import DockerExecutor, ExecutorUnavailable
    p = Platform(store, Clock())
    assert isinstance(p.cp.verification_executor(), DockerExecutor)
    with pytest.raises(ExecutorUnavailable, match="required"):
        p.cp.verification_executor(require_microvm=True)
    with pytest.raises(ExecutorUnavailable, match="together"):
        p.cp.verification_executor(artefacts=tmp_path)
    with pytest.raises(ExecutorUnavailable):
        p.cp.verification_executor(artefacts=tmp_path, rootfs=tmp_path / "rootfs.ext4")


def test_the_plane_records_what_every_microvm_agent_run_booted_in_its_own_engine(store, tmp_path):
    """CP15-01: composing the sandbox manager over a backend whose agent runtime boots microVMs (B's MicrovmRuntime)
    binds the runtime's isolation recorder to THIS plane's engine, so record:run_isolation (written by the sandbox
    manager at boot and exit) lands where the trial resolver reads it. A runtime already recording into another
    plane is refused. The boot itself runs on the KVM runner (tests/dev/kvm_eval_trial.py)."""
    from types import SimpleNamespace
    from asmh.core.api import PolicyDenied
    from asmh.security.api import IsolationRecorder, MicrovmRuntime
    p = Platform(store, Clock())
    rt = MicrovmRuntime(tmp_path / "artefacts", tempfile.mkdtemp(prefix="asmh-vms-"))   # short: AF_UNIX limit
    assert rt.recorder is None
    p.cp.sandboxes(SimpleNamespace(adapter=SimpleNamespace(runtime=rt)), state_dirs=(str(tmp_path / "state"),))
    assert isinstance(rt.recorder, IsolationRecorder) and rt.recorder.engine is p.eng
    other = Platform(InMemoryStateStore(), Clock())
    with pytest.raises(PolicyDenied, match="another control plane"):
        other.cp.sandboxes(SimpleNamespace(adapter=SimpleNamespace(runtime=rt)), state_dirs=(str(tmp_path / "s2"),))


def test_a_restart_never_extends_the_trial_deadline(evidence, base_registry, tmp_path, producer, verifier):  # noqa: F811
    """A4/E09 deadlines: the trial's wall limit is anchored on the project's first committed event. After a restart
    past that deadline the new conductor ends the trial at WALL_LIMIT before its first round, however long the new
    process has run; before the deadline it carries on."""
    from asmh.core.api import SqliteStateStore
    db, work = tmp_path / "trial.db", tmp_path / "w"
    s1 = SqliteStateStore(db)
    p, rec, op, agents = trial(s1, evidence=evidence, rounds=5, work=work, merges=True,
                               policy_registry=base_registry, persistent=True)
    assert rec.outcome == "ROUND_LIMIT" and not p.conductor.past_deadline()
    started = p.conductor.trial_started_at()
    carry = carried(p, agents)
    carry["clock"].advance(seconds=p.conductor.wall_limit_s + 1)
    evidence.close()
    s1.close()
    del p
    p, rec, op, agents, s2, ev2 = _resume(db, evidence, producer, verifier, base_registry, work, carry)
    try:
        assert p.conductor.trial_started_at() == started
        assert rec.outcome == "WALL_LIMIT" and rec.rounds == 0, (rec.outcome, rec.rounds)
    finally:
        ev2.close()
        s2.close()

def _operator_world(store, *, evaluation=True, review_ok=True, rule=None):
    from asmh.core.api import TRIAL_RUNNER
    from asmh.evals.api import protocol_digest
    from asmh.evals.operator import EvaluationOperator, RuleCheck
    proto, review = _eval_protocol()
    if not review_ok:
        from asmh.evals.protocol import verify_protocol_review
        from tests.dev.test_vertical_slice_protocol import signed_review, trust
        review = verify_protocol_review(signed_review(proto, body_over={"protocol_digest": "sha256:" + "0" * 64}),
                                        trust())
    rc = rule or RuleCheck(proto, review)
    p = Platform(store, directory=OPERATOR_DIRECTORY, operator_rule_current=rc)
    p.prj = new_id("prj")
    data = {"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
            "budget": PROJECT_BUDGET}
    if evaluation:
        data["evaluation"] = {"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F"}
    data["request_ref"] = accept_request(p.eng, p.prj)
    p.eng.create("project", p.prj, project_id=p.prj, actor=TRIAL_RUNNER if evaluation else SVC,
                 idempotency_key="c", data=k5_project(**(data or {})))
    return p, EvaluationOperator(store, rc, record=p.eng.put_record)


def _discovery_request(p, report=None, **kw):
    """The discovery report on the project and a DISCOVERY approval bound to its digest (as C's submit_discovery)."""
    from asmh.core.api import record_digest
    rep = report or discovery_report(p.prj)["report"]
    digest = record_digest(rep)
    p.eng.record_data("project", p.prj, {"discovery_report": rep, "discovery_report_digest": digest},
                      expected_version=p.proj("project", p.prj).version, project_id=p.prj, actor=SVC, note="report")
    return p.approvals.request(project_id=p.prj, kind="DISCOVERY", scope={"action": "approve.DISCOVERY",
                               "target": f"project/{p.prj}"}, binds={"artifact_digests": [digest]},
                               subject=("project", p.prj), requested_by=SVC, **kw)


def _refused_by_operator_guards(p, rid):
    """A forced operator grant is refused by B's operator guards (not by anything incidental such as the binds)."""
    from asmh.evals.operator import OPERATOR
    with pytest.raises(PreconditionFailed) as exc:
        p.approvals.grant(rid, OPERATOR, p.proj("approval", rid).data["binds_digest"])
    failed = exc.value.extensions.get("failed")
    if failed is None:                     # refused before the transition: the CR-0012 K5 overlay rejects the record
        assert "cannot be recorded as a K5 approval" in exc.value.detail, exc.value.detail
    else:
        assert all(f.split(":")[0] in ("approver_authorised", "separation_of_duties") for f in failed), failed
    assert p.state("approval", rid) == "REQUESTED"


def _open(p, rid):
    a = p.proj("approval", rid)
    return {**thaw(a.data), "id": rid, "state": a.state}


def test_operator_is_refused_on_a_production_project_and_r3_stays_human(store):
    """C1/C5: on a project without evaluation data (production, and the R3 functional run) the operator leaves every
    approval open, and B's guards refuse it even if it is forced to act; the owner can still decide it."""
    from asmh.evals.operator import OPERATOR
    p, op = _operator_world(store, evaluation=False)
    rid = _discovery_request(p)
    assert op.decide(_open(p, rid)) is None and op.log[-1].outcome == "LEFT_OPEN"
    assert "not an evaluation project" in op.log[-1].reason
    _refused_by_operator_guards(p, rid)
    p.grant(rid, OWNER)
    assert p.state("approval", rid) == "GRANTED"


def test_operator_is_refused_with_an_unapproved_or_stale_protocol_digest(store):
    """C2 and stale digests: a review bound to another digest, or a protocol carrying another rule digest, means the
    rule is not in force: the operator leaves the approval open and B's guard refuses a forced grant."""
    from asmh.evals.operator import OPERATOR, RuleCheck
    p, op = _operator_world(store, review_ok=False)
    rid = _discovery_request(p)
    assert op.decide(_open(p, rid)) is None and "not owner-approved" in op.log[-1].reason
    _refused_by_operator_guards(p, rid)
    proto, review = _eval_protocol()
    stale = RuleCheck(proto, review, rule={**__import__("asmh.evals.operator", fromlist=["x"]).load_rule(),
                                           "version": 99})
    assert stale({"evaluation": dict(p.proj("project", p.prj).data["evaluation"])})[1].startswith(
        "the approved protocol carries another operator rule digest")


@pytest.mark.parametrize("kind,role", [("ESCALATION", "owner"), ("TEST_REVIEW", "owner"), ("ASK", "owner"),
                                       ("RISK_ACCEPTANCE", "owner"), ("REVIEW", "owner")])
def test_operator_leaves_unauthorized_kinds_and_roles_open(store, kind, role):
    """C6 unauthorized kinds/roles: anything outside DISCOVERY/owner, SPEC/owner, REVIEW/reviewer and (amendment 2)
    TEST_REVIEW/reviewer stays open (it expires, expiry counts as deny) and a forced decision is refused by B."""
    from asmh.evals.operator import OPERATOR
    p, op = _operator_world(store)
    try:
        rid = p.approvals.request(project_id=p.prj, kind=kind, scope={"action": f"approve.{kind}",
                                  "target": f"project/{p.prj}"}, binds={}, subject=("project", p.prj),
                                  requested_by=SVC, required_role=role)
    except (ValidationError, PolicyDenied):
        return                                       # the kind/role pair cannot even be requested
    assert op.decide(_open(p, rid)) is None and "not an operator decision" in op.log[-1].reason
    _refused_by_operator_guards(p, rid)


def test_operator_denies_a_test_review_that_is_not_about_an_admitted_protected_test(store):
    """CR-0012 amendment 2: TEST_REVIEW/reviewer is an operator decision, but only for a protected test D's store
    admitted; any other subject is denied with the failed check recorded (never granted)."""
    p, op = _operator_world(store)
    rid = p.approvals.request(project_id=p.prj, kind="TEST_REVIEW", scope={"action": "approve.TEST_REVIEW",
                              "target": f"project/{p.prj}"}, binds={}, subject=("project", p.prj),
                              requested_by=SVC, required_role="reviewer")
    d = op.decide(_open(p, rid))
    assert d is not None and d.grant is False and op.log[-1].outcome == "DENY"
    assert op.log[-1].checks["test_admitted"].startswith("no admitted protected test")


def test_operator_is_never_requester_or_author_and_never_a_human(store):
    """C6 separation of duties: as requester or author the operator leaves the approval open and B refuses a forced
    grant; the directory never reports it as a human principal."""
    from asmh.evals.operator import OPERATOR
    p, op = _operator_world(store)
    rid = _discovery_request(p, authors=["asmh-eval-operator"])
    assert op.decide(_open(p, rid)) is None and "requester or an author" in op.log[-1].reason
    _refused_by_operator_guards(p, rid)
    assert not OPERATOR_DIRECTORY.is_human("asmh-eval-operator")


def test_operator_denies_when_a_check_fails_and_records_why(store):
    """The rule grants only when every check passes: a discovery report with no journey is denied, with the failed
    check in the decision log and the denial recorded by B as the operator's (CR-0012 overlay)."""
    p, op = _operator_world(store)
    rep = discovery_report(p.prj)["report"]
    rep["journeys"] = []
    rid = _discovery_request(p, rep)
    from asmh.evals.conductor import Conductor
    c = Conductor(p.cp, p.prj, human=op, max_rounds=1, wait=lambda s: None)
    c.run()
    assert p.state("approval", rid) == "DENIED"
    (d,) = op.log
    assert d.outcome == "DENY" and d.checks["discovery_report_has_journeys_and_seeds"]


@pytest.mark.parametrize("recorded", [True, False])
def test_operator_acknowledges_only_assumptions_recorded_in_the_elicitation_report(store, recorded):
    """Owner decision 2026-12-15 (CR-0012 amendment 4; real-model run 49424123662 stalled because the operator's SPEC
    grant could not acknowledge ASM-1): the operator acknowledges, with its SPEC grant, exactly the required UNVALIDATED
    assumptions that the project's elicitation report records, and lists them in its durable decision record. An
    assumption the report does not record means no grant (DENY with the reason). B's Q02 check is unchanged."""
    p, op = _operator_world(store)
    task = {"id": new_id("tsk"), "project_id": p.prj, "kind": "ELICITATION", "role": "planner"}
    rid = p.req.draft(task, {"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                             "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                             "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                             "assumption_ids": []}, idempotency_key="d1")
    p.req.attach_review(p.prj)
    if recorded:
        p.eng.put_record("elicitation_report", new_id("art"),
                         {"project_id": p.prj, "report": {"assumptions": [
                             {"id": "ASM-1", "statement": "amounts are integers", "basis": "AGENT_INFERENCE",
                              "risk_if_wrong": "LOW", "validation_status": "UNVALIDATED"}]}},
                         project_id=p.prj, actor=SVC, idempotency_key="er")
    from asmh.evals.conductor import Conductor
    from asmh.evals.operator import DECISION_RECORD, allowed_pairs
    role = allowed_pairs(op.rule)["SPEC"]
    from asmh.core.api import ReadView
    with p.cp.store.read() as u:
        binds = p.cp.subject_binds["requirement"](ReadView(u), rid)              # what Q01's effect binds
    apr = p.approvals.request(project_id=p.prj, kind="SPEC", scope={"action": "approve.SPEC",
                              "target": f"requirement/{rid}"}, binds=binds,
                              subject=("requirement", rid), requested_by=SVC, required_role=role,
                              required_acknowledgements=["ASM-1"])
    Conductor(p.cp, p.prj, human=op, max_rounds=1, wait=lambda s: None).run()
    dec = thaw(p.proj(f"record:{DECISION_RECORD}", apr).data)
    if recorded:
        assert p.state("approval", apr) == "GRANTED"
        assert list(p.proj("approval", apr).data["acknowledged_assumptions"]) == ["ASM-1"]
        assert dec["outcome"] == "GRANT" and list(dec["acknowledged_assumptions"]) == ["ASM-1"]
    else:
        assert p.state("approval", apr) == "DENIED"
        assert dec["outcome"] == "DENY" and "ASM-1" in dec["checks"]["assumptions_recorded"]
        assert "acknowledged_assumptions" not in dec


def test_operator_writes_a_durable_decision_record_before_a_grant_and_fails_closed_without_one(store):
    """E01: every operator decision is an event-log record (record:operator_decision keyed by approval id) carrying
    the outcome, the checks, the rule digest, the approval's binds digest and the protocol digest, written before
    the grant takes effect, so B's guard can bind the grant to it. Without a record port the operator decides
    nothing (the approval stays open for a human), and a repeated decision does not write a second record."""
    from asmh.evals.api import protocol_digest
    from asmh.evals.operator import DECISION_RECORD, OPERATOR, EvaluationOperator
    p, op = _operator_world(store)
    rid = _discovery_request(p)
    d = op.decide(_open(p, rid))
    assert d is not None and d.grant is True
    rec = p.proj(f"record:{DECISION_RECORD}", rid)
    assert rec.data["outcome"] == "GRANT" and rec.data["decided_by"] == OPERATOR["id"]
    assert rec.data["binds_digest"] == p.proj("approval", rid).data["binds_digest"]
    assert rec.data["protocol_digest"] == protocol_digest(_eval_protocol()[0])
    assert rec.data["rule_digest"] == op.digest and rec.data["checks"] and not any(rec.data["checks"].values())
    assert rec.data["required_role"] == "owner" and rec.data["content_digest"].startswith("sha256:")
    v = rec.version
    op.decide(_open(p, rid))
    assert p.proj(f"record:{DECISION_RECORD}", rid).version == v            # idempotent per (approval, binds)
    rid2 = _discovery_request(p)
    bare = EvaluationOperator(store, op.rule_check)
    assert bare.decide(_open(p, rid2)) is None and "no durable decision record" in bare.log[-1].reason
    assert p.state("approval", rid2) == "REQUESTED"


def test_operator_report_counts_every_outcome_and_audits_every_act():
    """C4 / E02: decisions by kind for every outcome (SUBMIT and REGISTER included, no KeyError). C3 / E03: the audit
    population is every act the operator took (approvals, SPEC_SUBMIT, REGISTER_MANIFEST), never LEFT_OPEN; the
    sample (10 percent, at least 3) is fixed by the batch id and the population digest, not by a caller's seed."""
    from asmh.evals.operator import OperatorDecision, audit_clearance, audit_sample, operator_report
    from tests.dev.test_vertical_slice_protocol import trust
    log = [OperatorDecision(f"apr_{i}", "SPEC", "GRANT" if i % 4 else "DENY", {}, "sha256:x") for i in range(30)]
    log += [OperatorDecision(f"req_{i}", "SPEC_SUBMIT", "SUBMIT", {}, "sha256:x") for i in range(6)]
    log += [OperatorDecision(f"prj_{i}", "REGISTER_MANIFEST", "REGISTER", {}, "sha256:x") for i in range(4)]
    log.append(OperatorDecision("apr_x", "ESCALATION", "LEFT_OPEN", {}, "sha256:x", "not an operator decision"))
    b = audit_sample(log, batch_id="batch-1")
    assert b.population == 40 and len(b.sample) == 4 and all(d["outcome"] != "LEFT_OPEN" for d in b.sample)
    assert b == audit_sample(list(reversed(log)), batch_id="batch-1")          # order-independent, reproducible
    assert audit_sample(log, batch_id="batch-2").seed != b.seed
    kinds = {d["kind"] for n in range(30) for d in audit_sample(log, batch_id=f"b{n}").sample}
    assert {"SPEC_SUBMIT", "REGISTER_MANIFEST"} <= kinds                       # non-approval acts are sampled too
    with pytest.raises(ValueError):
        audit_sample(log, batch_id="")
    from tests.dev.test_vertical_slice_protocol import REGISTER_DIGEST, signed_completion
    from asmh.evals.api import load_protocol, protocol_digest
    clear = audit_clearance(b, signed_completion(b, minutes=24), {}, trust(), protocol_digest=protocol_digest(
        load_protocol()), register_digest=REGISTER_DIGEST, trials={})
    rep = operator_report(log, audit=b, clearance=clear, human_review_rate=75)
    assert rep["decisions"]["SPEC"] == {"GRANT": 22, "DENY": 8, "LEFT_OPEN": 0, "SUBMIT": 0, "REGISTER": 0, "PENDING": 0}
    assert rep["decisions"]["SPEC_SUBMIT"]["SUBMIT"] == 6 and rep["decisions"]["REGISTER_MANIFEST"]["REGISTER"] == 4
    assert rep["decisions"]["ESCALATION"]["LEFT_OPEN"] == 1 and rep["audit_cost_usd"] == 30.0
    assert rep["audit"]["population_digest"] == b.population_digest and rep["qualification_blocked_for"] == []
    with pytest.raises(ValueError):
        operator_report([*log, OperatorDecision("x", "SPEC", "MAYBE", {}, "s")], audit=b, clearance=clear,
                        human_review_rate=75)


def test_a_material_disagreement_blocks_until_a_signed_resolution_names_it():
    """C3 / E04 / N01: the disagreements come from the owner's signed audit completion. A material one blocks its
    trials; a `resolved_by` label, an unsigned, altered, mismatched or wrongly signed resolution keeps the block; an
    owner-signed OPERATOR_UPHELD clears it; OPERATOR_OVERRULED clears only the trials it names as re-validated."""
    from asmh.evals import reviewers as R
    from asmh.evals.api import load_protocol, protocol_digest
    from asmh.evals.operator import AuditDisagreement, audit_clearance, audit_sample, resolution_body
    from tests.dev.test_vertical_slice_protocol import (REGISTER_DIGEST, TRIALS, _cred, audit_log, signed_completion,
                                                        trust)
    b = audit_sample(audit_log(), batch_id="batch-1")
    x, y = (e["approval_id"] for e in b.sample[:2])
    verdicts = {x: {"verdict": "DISAGREE", "material": True, "trials": ["t1", "t2"]},
                y: {"verdict": "DISAGREE", "material": False, "trials": ["t3"]}}        # not material: never blocks
    pd = protocol_digest(load_protocol())
    comp = signed_completion(b, verdicts)
    d1 = AuditDisagreement("batch-1", x, ("t1", "t2"), True, decision_version=None)

    def clear(res, t, trials=TRIALS):
        return audit_clearance(b, comp, res, t, protocol_digest=pd, register_digest=REGISTER_DIGEST, trials=trials)

    def resolution(dis, outcome="OPERATOR_UPHELD", revalidated=(), resolver="Prateek", signer=None, edit=None):
        body = resolution_body(dis, outcome=outcome, revalidated_trials=revalidated, resolver=resolver,
                               resolved_at="2026-12-14T09:00:00Z",
                               affected_evidence={k: TRIALS[k]["evidence"] for k in dis.trials})
        entry, cred = _cred(signer or resolver, R.OWNER_APPROVER)
        sig = cred.sign(body)
        body = {**body, **(edit or {})}
        return {"format": "asmh-audit-resolution/1", "body": body, "signature": sig,
                "signer": {"identity": signer or resolver, "key_id": entry["key_id"]}}

    t = trust(("mallory", R.OWNER_APPROVER))
    assert clear({}, t).blocked_trials == {"t1", "t2"}
    assert clear({d1.digest: {"resolved_by": "someone"}}, t).blocked_trials == {"t1", "t2"}
    assert clear({d1.digest: resolution(d1)}, t).blocked_trials == frozenset()
    assert clear({d1.digest: resolution(d1, edit={"outcome": "OPERATOR_UPHELD", "decision": "apr_99"})}, t).blocked_trials
    assert clear({d1.digest: resolution(d1, signer="mallory")}, t).blocked_trials          # signer is not the resolver
    other = AuditDisagreement("batch-1", x, ("t1",), True)
    assert clear({d1.digest: resolution(other)}, t).blocked_trials == {"t1", "t2"}
    assert clear({d1.digest: resolution(d1, "OPERATOR_OVERRULED", ["t1"])}, t).blocked_trials == {"t2"}
    unreg = trust()                                                          # resolver key not in the register
    assert clear({d1.digest: resolution(d1, resolver="mallory")}, unreg).blocked_trials
    # M06: a resolution binds the evidence of the affected trials; evidence changed since keeps the block
    moved = {**TRIALS, "t2": {**TRIALS["t2"], "evidence": "sha256:" + "9" * 64}}
    assert clear({d1.digest: resolution(d1)}, t, trials=moved).blocked_trials == {"t1", "t2"}
    # a disagreement whose scope leaves out the trial of the decision's own project blocks every trial
    stray = signed_completion(b, {x: {"verdict": "DISAGREE", "material": True, "trials": ["t2"]}})
    cl = audit_clearance(b, stray, {}, t, protocol_digest=pd, register_digest=REGISTER_DIGEST, trials=TRIALS)
    assert cl.blocked_trials == set(TRIALS) and "every trial blocked" in cl.reasons[0]


def test_no_audit_is_never_a_clean_audit_and_the_completion_binds_exactly_its_batch():
    """Re-review N01/N02: a clearance needs the owner's signed audit completion covering exactly this batch: batch
    id, protocol digest, final register digest, population digest, seed, every sampled decision with a verdict, time
    and minutes. No record, another batch, register, protocol or population, a missing verdict, a decision added or
    dropped, an altered body, another signer or a non-owner key: refused."""
    from asmh.core.api import PolicyDenied
    from asmh.evals import reviewers as R
    from asmh.evals.api import load_protocol, protocol_digest
    from asmh.evals.operator import audit_clearance, audit_sample
    from tests.dev.test_vertical_slice_protocol import REGISTER_DIGEST, audit_log, signed_completion, trust
    pd = protocol_digest(load_protocol())
    b = audit_sample(audit_log(), batch_id="batch-1")
    t = trust(("mallory", R.OWNER_APPROVER), ("asmh-svc", R.EVALUATION_SERVICE))
    ok = audit_clearance(b, signed_completion(b, minutes=18), {}, t, protocol_digest=pd,
                         register_digest=REGISTER_DIGEST, trials={})
    assert ok.verified and ok.blocked_trials == frozenset() and ok.audit_minutes == 18
    assert (ok.protocol_digest, ok.register_digest, ok.population_digest) == (pd, REGISTER_DIGEST, b.population_digest)
    other_batch = audit_sample(audit_log(), batch_id="batch-2")
    grown = audit_sample(audit_log(13), batch_id="batch-1")                  # the population changed since the audit
    bad = [None, {"resolved_by": "owner"},
           signed_completion(other_batch),
           signed_completion(b, register="sha256:" + "1" * 64),
           signed_completion(b, protocol_digest_="sha256:" + "2" * 64),
           signed_completion(b, sampled_edit=lambda xs: xs[0].update(verdict=None)),
           signed_completion(b, sampled_edit=lambda xs: xs.pop()),
           signed_completion(b, sampled_edit=lambda xs: xs.append({**xs[0], "decision": "apr_99"})),
           signed_completion(b, sampled_edit=lambda xs: xs[0].update(verdict="AGREE", material=True)),
           signed_completion(b, edit={"audit_minutes": 1}),                  # altered after signing
           signed_completion(b, signer="mallory"),                           # not the auditor it names
           signed_completion(b, auditor="asmh-svc"),                         # an evaluation-service key
           signed_completion(b, minutes=-1)]
    for rec in bad:
        with pytest.raises((PolicyDenied, ValueError)):
            audit_clearance(b, rec, {}, t, protocol_digest=pd, register_digest=REGISTER_DIGEST, trials={})
    with pytest.raises(PolicyDenied):
        audit_clearance(grown, signed_completion(b), {}, t, protocol_digest=pd, register_digest=REGISTER_DIGEST,
                        trials={})


# ------------------------------------------------------------------ CR-0012 amendment 3: REGISTER_MANIFEST by the operator
def _manifest_world(store, *, bound=True, evaluation=True, slice_id="SLICE-1", criterion=None, given="same"):
    """An evaluation project (trial runner) whose requirement is APPROVED by the owner, D's ProductValidation on it and
    the operator holding SLICE-1's QA pre-attested template (or `given`: a tampered one, or none)."""
    from asmh.evals.api import protocol_digest
    from asmh.evals.operator import EvaluationOperator, RuleCheck
    from asmh.verify.api import ProductValidation
    template, digests = slice_preattestation()
    proto, review = _eval_protocol(digests if bound else None)
    pre = signed_preattestation(template, protocol_digest(proto))
    rc = RuleCheck(proto, review)
    p = Platform(store, directory=OPERATOR_DIRECTORY, operator_rule_current=rc)
    ev = {"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F",
          **({"slice": slice_id} if slice_id else {})}
    elic = to_requirements(p, evaluation=ev if evaluation else None)
    rid, apr = approved_requirement(p, elic, criterion)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    pv = ProductValidation(p.eng, p.clock.iso, services_of=lambda pid: {}, human_roles=OPERATOR_DIRECTORY.human_roles,
                           qa_signers=qa_register)
    qa = {"same": (template, pre), "none": None}.get(given, given) if isinstance(given, str) else given
    if callable(qa):                                    # built from this world's template and protocol digest
        qa = qa(template, protocol_digest(proto))
    op = EvaluationOperator(store, rc, qa_manifests={"SLICE-1": qa} if qa else {},
                            operator_allowed=p.cp.operator_allowed, record=p.eng.put_record)
    return p, op, pv, rid


def test_the_development_qa_stand_in_registers_the_request_derived_manifest_once(store):
    """Real-model DEVELOPMENT runs: for criteria the agents wrote (no exact match with the slice's reference criterion,
    so the operator leaves it open), the QA stand-in attests and registers the request-derived manifest through D's
    human-QA path: every check names every mandatory criterion, the attester and registrar are the trial's QA
    identity, and nothing is registered again while the manifest is ACTIVE for the same requirements."""
    p, op, pv, rid = _manifest_world(store, criterion=crit(then="the expense status is APPROVED and the approver is recorded"))
    assert op.register_manifests(p.prj, pv)[0].startswith("left the runtime manifest")  # inexact: left for a human QA
    assert pv.manifest_ready(p.prj)[0] is False
    assert dev_qa_register(pv, p.prj) == []             # run 33: nothing before a current design (no interfaces known)
    to_design(p)
    p.tick()
    manual_design(p)
    (msg,) = dev_qa_register(pv, p.prj)
    assert msg.startswith("DEVELOPMENT QA stand-in registered runtime manifest")
    assert pv.manifest_ready(p.prj) == (True, "")
    (man,) = p.listing("record:runtime_manifest")
    rec = man.data["record"]
    assert rec["produced_by"]["principal"] == QA_HUMAN
    crits = set(pv.requirements(p.prj).mandatory_criteria)
    assert crits and all(set(c["criteria"]) == crits for c in rec["manifest"]["checks"])
    assert {c["id"] for c in rec["manifest"]["checks"]} == {"dev-sum", "dev-sum-negative", "dev-missing-parameter",
                                                            "dev-non-integer"}
    atts = p.listing("record:obligation_attestation")
    journeys = rec["manifest"].get("journeys") or []                 # attested too (CR-0017/CR-0018 journeys)
    assert len(atts) == 4 + len(journeys) and {a.data["by"] for a in atts} == {"human:quinn"}
    assert dev_qa_register(pv, p.prj) == []


def test_run33_a_design_with_cli_only_criteria_after_registration_gets_a_manifest_with_the_install_journey(store):
    """Run 33 (49765288788): the stand-in registered its manifest before DESIGN (no interfaces known), so it had no
    CR-0018 install journey, the CLI-only criteria never got journey evidence and P10 stalled. Now the stand-in waits
    for a current design, and when the ACTIVE manifest lacks a mandatory cli-then-file journey for a CLI-only criterion
    of the current design it registers a new version that has one; nothing is registered again once it is covered."""
    from asmh.arch.api import current_design_record
    from asmh.core.api import ReadView, new_id, thaw
    p, op, pv, rid = _manifest_world(store, criterion=crit(then="the expense status is APPROVED and the approver is recorded"))
    op.register_manifests(p.prj, pv)
    assert dev_qa_register(pv, p.prj) == []                        # no design yet: nothing registered
    req = pv.requirements(p.prj)                                   # run 33's early manifest, as the old stand-in made it
    early = dev_qa_manifest(req.mandatory_criteria, prohibitions=req.mandatory_prohibitions, interfaces=None)
    assert not _cli_journey_criteria(early)
    pv.registry(p.prj).attest_obligations(early["checks"], QA_HUMAN)
    pv.registry(p.prj).register(early, req, produced_by=QA_HUMAN)
    to_design(p)
    p.tick()
    manual_design(p)
    with p.store.read() as u:
        rec = current_design_record(ReadView(u), p.prj)
    content = thaw(rec.data)["content"]
    content["interfaces"] = [dict(i, kind="CLI_COMMAND", name="install",          # an install script, not served
                                  signature={"command": "sh install.sh ARTIFACT TARGET"}) for i in content["interfaces"]]
    p.eng.put_record("design_compilation", rec.entity_id, {"project_id": p.prj, "content": content},
                     project_id=p.prj, actor=DESIGNER, idempotency_key=new_id("evt"), expected_version=rec.version)
    ok, why = pv.manifest_ready(p.prj)                             # D cp42: ACTIVE but no longer fits the design
    assert ok is False and "CLI-only criteria" in why, why
    (msg,) = dev_qa_register(pv, p.prj)
    assert "CLI-only criteria by the install journey" in msg       # D cp42: the ordinary not-ready path re-registers
    req = pv.requirements(p.prj)
    assert f"{rid}.AC1" in _cli_journey_criteria(pv.registry(p.prj).active(req.digest).manifest)
    assert dev_qa_register(pv, p.prj) == []


def test_operator_registers_the_qa_preattested_slice_manifest_and_never_attests(store):
    p, op, pv, rid = _manifest_world(store)
    assert op.register_manifests(p.prj, pv) == ["registered the QA pre-attested SLICE-1 manifest"]
    assert pv.manifest_ready(p.prj) == (True, "")
    (d,) = op.log
    assert (d.kind, d.outcome) == ("REGISTER_MANIFEST", "REGISTER") and not any(d.checks.values())
    (man,) = p.listing("record:runtime_manifest")
    assert man.data["registrar"] == {"id": "asmh-eval-operator", "kind": "service"}
    assert man.data["attestation"]["qa"] == QA_HUMAN                      # the human QA stays the attester (K07)
    from asmh.evals.api import protocol_digest
    _, digests = slice_preattestation()
    assert thaw(man.data["mappings"]) == [{"requirement": {"id": rid, "version": 1}, "criterion": f"{rid}.AC1",
                                           "reference_criterion": SLICE_REF,
                                           "obligations": sorted(digests["obligations"].values()),
                                           "protocol_digest": protocol_digest(op.rule_check.protocol)}]
    assert not p.listing("record:obligation_attestation")                 # nothing attested by the operator
    assert "given" not in str(man.data["mappings"])                       # only digests of the protected reference
    assert op.register_manifests(p.prj, pv) == [] and len(op.log) == 1    # registered once


def test_operator_leaves_the_manifest_to_a_human_qa_without_an_exact_criterion_match(store):
    """Owner decision 12:00 UTC: exact match after NFC and whitespace only; a case difference is a different text."""
    p, op, pv, _ = _manifest_world(store, criterion=crit(then="The expense status is APPROVED and an audit entry is recorded"))
    out = op.register_manifests(p.prj, pv)
    assert out and out[0].startswith("left the runtime manifest") and pv.manifest_ready(p.prj)[0] is False
    (d,) = op.log
    assert d.outcome == "LEFT_OPEN" and "no exact authorised mapping" in d.checks["registered_by_d"]
    assert not p.listing("record:runtime_manifest")


def test_whitespace_only_differences_still_match_exactly(store):
    c = crit()
    p, op, pv, _ = _manifest_world(store, criterion={k: "  " + v.replace(" ", "   ") + " " for k, v in c.items()})
    assert op.register_manifests(p.prj, pv) == ["registered the QA pre-attested SLICE-1 manifest"]


@pytest.mark.parametrize("world, failed", [
    ({"bound": False}, "slice_qa_manifest_bound_in_protocol"),             # the approved protocol binds no digests
    ({"slice_id": None}, "trial_names_a_protocol_slice"),                  # the trial names no slice
    ({"slice_id": "SLICE-9"}, "trial_names_a_protocol_slice"),
    ({"given": "none"}, "preattested_template_available")])
def test_operator_registers_nothing_without_a_bound_slice_template(store, world, failed):
    p, op, pv, _ = _manifest_world(store, **world)
    op.register_manifests(p.prj, pv)
    (d,) = op.log
    assert d.outcome == "LEFT_OPEN" and d.checks[failed] and pv.manifest_ready(p.prj)[0] is False


def test_a_modified_template_or_forged_attestation_is_refused_and_left_for_a_human_qa(store, tmp_path):
    """Amendment 3 item 6 with review D1-D4: a modified obligation, a body altered after signing, a signature by a key
    that is not in the QA register (no human QA), an attestation of another protocol digest or another slice: each is
    refused by D and left for a human QA; the operator never attests (it holds no QA key and only registers)."""
    rogue = tmp_path / "rogue"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "rogue", "-f", str(rogue)], check=True)
    rogue_key = (rogue, (tmp_path / "rogue.pub").read_text())

    def modified(template, protocol):
        changed = thaw(template)
        changed["checks"][0]["oracle"]["expected"] = 6
        return changed, signed_preattestation(template, protocol)

    def altered(template, protocol):
        att = thaw(signed_preattestation(template, protocol))
        att["body"]["qa"]["identity"] = "olivia"                                  # not what the QA signed
        return template, att

    cases = {"modified": modified, "altered": altered,
             "rogue key": lambda t, pd: (t, signed_preattestation(t, pd, key=rogue_key)),
             "other protocol": lambda t, pd: (t, signed_preattestation(t, "sha256:" + "b" * 64)),
             "other slice": lambda t, pd: (t, signed_preattestation(t, pd, scope="SLICE-2"))}
    for name, given in cases.items():
        p, op, pv, _ = _manifest_world(InMemoryStateStore(), given=given)
        op.register_manifests(p.prj, pv)
        (d,) = op.log
        assert d.outcome == "LEFT_OPEN" and d.checks["registered_by_d"], (name, d.checks)
        assert not p.listing("record:runtime_manifest"), name


def test_operator_never_registers_on_a_production_project(store):
    p, op, pv, _ = _manifest_world(store, evaluation=False)
    assert op.register_manifests(p.prj, pv) == [] and op.log == [] and pv.manifest_ready(p.prj)[0] is False


# ------------------------------------------------------------------ checkpoint 13 re-review N06: crash-safe operator acts
class _Crash(BaseException):
    """A process death between two steps (not an AsmhError: nothing may catch and record it)."""


class _CrashingPort:
    """Wraps an owner's port; `method` dies before or after the real call."""
    def __init__(self, real, method, when):
        self._real, self._method, self._when = real, method, when

    def __getattr__(self, name):
        attr = getattr(self._real, name)
        if name != self._method:
            return attr

        def call(*a, **kw):
            if self._when == "before":
                raise _Crash()
            out = attr(*a, **kw)
            raise _Crash()
        return call


def _fresh_operator(op):
    from asmh.evals.operator import EvaluationOperator
    return EvaluationOperator(op.store, op.rule_check, qa_manifests=op.qa_manifests,
                              operator_allowed=op.operator_allowed, record=op.record)


@pytest.mark.parametrize("when", ["before", "after"])
def test_a_crash_around_the_manifest_registration_never_drops_the_act_from_the_audit(store, when):
    """N06: the REGISTER_MANIFEST act is durable (PENDING, intended REGISTER) before D registers anything. A death
    before or after the registration leaves it in the population; the batch cannot be sampled while it is PENDING;
    after a restart the act is finalised from committed state (after) or performed and finalised (before)."""
    from asmh.evals.operator import DECISION_RECORD, audit_sample, decision_population
    p, op, pv, _ = _manifest_world(store)
    with pytest.raises(_Crash):
        op.register_manifests(p.prj, _CrashingPort(pv, "register_preattested", when))
    rec = p.proj(f"record:{DECISION_RECORD}", p.prj)
    assert (rec.data["kind"], rec.data["outcome"], rec.data["intended"]) == ("REGISTER_MANIFEST", "PENDING", "REGISTER")
    assert pv.manifest_ready(p.prj)[0] is (when == "after")
    pop = decision_population(store, [p.prj])
    assert [e["outcome"] for e in pop] == ["PENDING"]                        # the act is in the population
    with pytest.raises(ValueError, match="PENDING"):
        audit_sample(pop, batch_id="batch-1")                                 # and blocks the sample until reconciled
    op2 = _fresh_operator(op)                                                 # the restarted process
    out = op2.register_manifests(p.prj, pv)
    rec = p.proj(f"record:{DECISION_RECORD}", p.prj)
    assert rec.data["outcome"] == "REGISTER" and "intended" not in rec.data and pv.manifest_ready(p.prj)[0]
    assert len(p.listing("record:runtime_manifest")) == 1                    # registered exactly once
    assert (out == []) is (when == "after") and bool(rec.data.get("reconciled")) is (when == "after")
    b = audit_sample(decision_population(store, [p.prj]), batch_id="batch-1")
    assert b.population == 1 and b.sample[0]["outcome"] == "REGISTER"


def _rewrite_pending(p, rid, **change):
    """Stand in for a PENDING act that intended another effect than the one committed (test only)."""
    from asmh.evals.operator import DECISION_RECORD, OPERATOR
    rec = p.proj(f"record:{DECISION_RECORD}", rid)
    p.eng.put_record(DECISION_RECORD, rid, {**thaw(rec.data), **change}, project_id=rec.data["project_id"],
                     actor=dict(OPERATOR), idempotency_key=f"test-rewrite:{rid}:{rec.version}",
                     expected_version=rec.version)


@pytest.mark.parametrize("change", [{"requirements_digest": "sha256:" + "1" * 64},
                                    {"template_digest": "sha256:" + "2" * 64}, {"template_digest": None}])
def test_a_pending_manifest_act_reconciles_only_against_its_exact_registration(store, change):
    """Re-review CP15-06: a PENDING REGISTER_MANIFEST act is finalised only by the operator's registration that binds
    the act's recorded requirements digest and protocol-approved template; any other registration leaves it PENDING
    (blocking the audit sample). The finalised record names the matched manifest."""
    from asmh.evals.operator import DECISION_RECORD
    p, op, pv, _ = _manifest_world(store)
    with pytest.raises(_Crash):
        op.register_manifests(p.prj, _CrashingPort(pv, "register_preattested", "after"))
    _rewrite_pending(p, p.prj, **change)
    _fresh_operator(op).reconcile(p.prj, product_validation=pv)
    assert p.proj(f"record:{DECISION_RECORD}", p.prj).data["outcome"] == "PENDING"
    q, op2, pv2, _ = _manifest_world(InMemoryStateStore())
    with pytest.raises(_Crash):
        op2.register_manifests(q.prj, _CrashingPort(pv2, "register_preattested", "after"))
    _fresh_operator(op2).reconcile(q.prj, product_validation=pv2)
    done = q.proj(f"record:{DECISION_RECORD}", q.prj).data
    m = q.listing("record:runtime_manifest")[0]
    assert done["outcome"] == "REGISTER" and done["reconciled_effect"] == {"manifest_id": m.entity_id,
                                                                           "manifest_digest": m.data["digest"]}


@pytest.mark.parametrize("change", [{"requirement_version": 99}, {"review_binding_digest": "sha256:" + "3" * 64}])
def test_a_pending_spec_submit_reconciles_only_against_its_exact_submission(store, change, monkeypatch):
    """Re-review CP15-06: a PENDING SPEC_SUBMIT is finalised only by the committed DRAFT -> submitted transition of
    that requirement at the act's recorded version and review binding, by the operator. A submission of another
    version or review, or by someone else, never finalises it."""
    from asmh.evals.operator import DECISION_RECORD, EvaluationOperator, RuleCheck
    from asmh.evals.api import protocol_digest
    monkeypatch.setattr(EvaluationOperator, "_whole_set", staticmethod(lambda *a: True))   # the act alone: this task never runs
    proto, review = _eval_protocol(None)
    rc = RuleCheck(proto, review)
    p = Platform(store, directory=OPERATOR_DIRECTORY, operator_rule_current=rc)
    elic = to_requirements(p, evaluation={"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F"})
    task = {**thaw(elic.data), "id": elic.entity_id}
    rid = p.req.draft(task, {"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                             "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                             "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                             "assumption_ids": []}, idempotency_key="d1")
    p.req.attach_review(p.prj)
    op = EvaluationOperator(store, rc, operator_allowed=p.cp.operator_allowed, record=p.eng.put_record)
    with pytest.raises(_Crash):
        op.submit_specs(p.prj, _CrashingPort(p.cp.requirements, "submit_attached_spec", "after"))
    _rewrite_pending(p, rid, **change)
    _fresh_operator(op).reconcile(p.prj, requirements=p.cp.requirements)
    assert p.proj(f"record:{DECISION_RECORD}", rid).data["outcome"] == "PENDING"
    assert p.state("requirement", rid) == "PROPOSED"          # the submission happened; it is not this act's effect


@pytest.mark.parametrize("when", ["before", "after"])
def test_a_crash_around_the_spec_submit_never_drops_the_act_from_the_audit(store, when, monkeypatch):
    """N06 for the other act with an external effect (SPEC_SUBMIT, amendment 1): PENDING before Q01, finalised from
    the requirement's committed state after a restart, or submitted then finalised; never lost, never doubled."""
    from asmh.evals.operator import DECISION_RECORD, EvaluationOperator, RuleCheck, audit_sample, decision_population
    from asmh.evals.api import protocol_digest
    monkeypatch.setattr(EvaluationOperator, "_whole_set", staticmethod(lambda *a: True))   # the act alone: this task never runs
    proto, review = _eval_protocol(None)
    rc = RuleCheck(proto, review)
    p = Platform(store, directory=OPERATOR_DIRECTORY, operator_rule_current=rc)
    elic = to_requirements(p, evaluation={"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F"})
    task = {**thaw(elic.data), "id": elic.entity_id}
    rid = p.req.draft(task, {"title": "Approve expense", "statement": "A manager can approve a pending expense.",
                             "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()],
                             "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                             "assumption_ids": []}, idempotency_key="d1")
    p.req.attach_review(p.prj)
    op = EvaluationOperator(store, rc, operator_allowed=p.cp.operator_allowed, record=p.eng.put_record)
    with pytest.raises(_Crash):
        op.submit_specs(p.prj, _CrashingPort(p.cp.requirements, "submit_attached_spec", when))
    rec = p.proj(f"record:{DECISION_RECORD}", rid)
    assert (rec.data["outcome"], rec.data["intended"]) == ("PENDING", "SUBMIT")
    assert (p.state("requirement", rid) == "DRAFT") is (when == "before")
    with pytest.raises(ValueError, match="PENDING"):
        audit_sample(decision_population(store, [p.prj]), batch_id="batch-1")
    out = _fresh_operator(op).submit_specs(p.prj, p.cp.requirements)
    rec = p.proj(f"record:{DECISION_RECORD}", rid)
    assert rec.data["outcome"] == "SUBMIT" and p.state("requirement", rid) == "PROPOSED"
    assert out == ([] if when == "after" else [f"submitted SPEC of {rid}"])
    if when == "after":                                       # CP15-06: the final record names the exact transition
        eff = rec.data["reconciled_effect"]
        assert eff["requirement"] == rid and eff["version"] == rec.data["requirement_version"]
    assert [e["outcome"] for e in decision_population(store, [p.prj])] == ["SUBMIT"]


# ---------------------------------------------------------------- admission check 9's per-call reservation port
# (ws-a-cp18r, real-model run 22) as the real-model harness composes it
from contextlib import contextmanager as _cm  # noqa: E402
from types import SimpleNamespace as _NS  # noqa: E402

from asmh.security.gateway import GatewayConfig as _GC, Price as _Price  # noqa: E402
from asmh.security.model_routes import ModelRoute as _MR  # noqa: E402

_RES_ROUTE = _MR("anthropic", _GC("api.anthropic.com", {"m": _Price(2.0, 10.0)}, 10.0, lambda: "k"),
                   frozenset({"SOURCE_CODE"}), "US", True, 30)


def _res_engine(rows, tasks):
    class P:
        def list(self, entity):
            return [_NS(data=r) for r in rows] if entity == "record:budget_reservation" else []

        def get(self, machine, eid):
            return _NS(data={"kind": tasks[eid]}) if machine == "task" and eid in tasks else None

    @_cm
    def read():
        yield _NS(projections=P())
    return _NS(store=_NS(read=read))


def _res_row(task, usd, tokens, pid="prj_1", purpose="model"):
    return {"project_id": pid, "purpose": purpose, "task_id": task, "maximum": {"cost_usd": usd, "tokens": tokens}}


def test_with_no_call_yet_the_port_gives_the_gateway_floor_at_the_route_limit():
    of = _call_reservation_of(_res_engine([], {}), _RES_ROUTE, "m")
    assert of({"project_id": "prj_1", "kind": "IMPLEMENTATION"}) == {"cost_usd": 0.65024, "tokens": 68096}


def test_the_port_gives_the_largest_reservation_of_the_kind_else_of_any_kind_in_the_project():
    rows = [_res_row("t1", 0.5, 90000), _res_row("t1", 0.76, 112106), _res_row("t2", 0.9, 150000),
            _res_row("t3", 5.0, 1, pid="prj_other"), _res_row("t2", 9.0, 1, purpose="judge")]
    of = _call_reservation_of(_res_engine(rows, {"t1": "IMPLEMENTATION", "t2": "DESIGN"}), _RES_ROUTE, "m")
    assert of({"project_id": "prj_1", "kind": "IMPLEMENTATION"}) == {"cost_usd": 0.76, "tokens": 112106}
    assert of({"project_id": "prj_1", "kind": "REPAIR"}) == {"cost_usd": 0.9, "tokens": 150000}


def test_a_failed_task_inside_its_retry_backoff_is_a_timed_wait_not_a_stall():
    """Real-model run 49620859955: the conductor reported STALLED one round after the first build task failed
    verification (T13), while the scheduler's retry backoff (C03.5) had not elapsed. Such a task is waited for."""
    from datetime import datetime, timedelta, timezone
    from asmh.evals.conductor import Conductor
    now = datetime(2026, 12, 15, 19, 0, tzinfo=timezone.utc)
    rows = [_NS(entity_id="t-wait", state="FAILED_RETRYABLE",
                data={"project_id": "prj_1", "retry_backoff": {"attempt": 0, "not_before": now.timestamp() + 20}}),
            _NS(entity_id="t-due", state="FAILED_RETRYABLE",
                data={"project_id": "prj_1", "retry_backoff": {"attempt": 0, "not_before": now.timestamp() - 1}}),
            _NS(entity_id="t-other", state="FAILED_RETRYABLE",
                data={"project_id": "prj_2", "retry_backoff": {"attempt": 0, "not_before": now.timestamp() + 20}}),
            _NS(entity_id="t-run", state="READY",
                data={"project_id": "prj_1", "retry_backoff": {"attempt": 0, "not_before": now.timestamp() + 20}})]

    @_cm
    def read():
        yield _NS(projections=_NS(list=lambda entity: rows if entity == "task" else []))
    clock = {"at": now}
    cp = _NS(store=_NS(read=read), clock=_NS(dt=lambda: clock["at"]))
    c = Conductor(cp, "prj_1", human=None)
    assert c.pending_retries() == ["t-wait"]
    clock["at"] = now + timedelta(seconds=21)
    assert c.pending_retries() == []
    assert Conductor(cp, "prj_1", human=None, clock=None).clock is not None   # the plane's clock by default


def test_run28_a_complete_design_with_cli_only_criteria_gets_no_in_run_coverage_finding(store):
    """Real-model run 28: C's in-run coverage check renders every non-verdict key of A's derive_coverage as a finding,
    and CR-0018's informational list sat in that dict, so a COMPLETE design whose packaging criteria are realised only
    by CLI_COMMAND interfaces (tier 1, verified by the product-validation journey) was refused in run."""
    from asmh.adapters.stages import _design_coverage
    p = Platform(store)
    to_planning(p)
    comp = compilation(p)
    comp["interfaces"] = [dict(i, kind="CLI_COMMAND") for i in comp["interfaces"]]
    comp["test_obligations"] = [dict(o, tier=1) for o in comp["test_obligations"]]
    with p.store.read() as u:
        view = ReadView(u)
        assert DS.derive_coverage(comp, DS.approved_criteria(view, p.prj))["verdict"] == "COMPLETE"
        assert DS.criteria_by_product_validation(comp, DS.approved_criteria(view, p.prj)) == p.criteria()
        assert _design_coverage(view, {"project_id": p.prj}, "DESIGN", {"compilation": comp}) == []
        # the same design without its tier 1 obligation is still refused in run
        bare = dict(comp, test_obligations=[])
        assert any("criteria_without_test_obligation" in f
                   for f in _design_coverage(view, {"project_id": p.prj}, "DESIGN", {"compilation": bare}))


def test_a_live_run_that_moves_no_milestone_ends_the_trial_no_progress(store):
    """Owner 2026-12-16 (run 31): an agent looping on refused proposals commits events (budget reservations,
    refusals) every round but moves no task, run or project state and gets nothing ACCEPTED. With idle_limit_s the
    trial ends NO_PROGRESS naming the live run instead of running to the wall limit; without it, it keeps waiting."""
    from asmh.evals.conductor import Conductor
    p, _, op, _ = trial(store)
    t = {"now": 0.0}

    def tick(s):
        t["now"] += s

    def conductor(**kw):
        c = Conductor(p.cp, p.prj, **p.authority, human=op, wait=tick, monotonic=lambda: t["now"], poll_s=60.0,
                      max_rounds=100, wall_limit_s=10 ** 6, **kw)
        c.round = lambda rec: (tick(60.0), 1)[1]     # a minute per round; events committed (the loop's refusals)
        c.live_runs = lambda: ["run_looping"]
        return c
    rec = conductor(idle_limit_s=900.0).run()
    assert rec.outcome == "NO_PROGRESS" and {"live_run": "run_looping", "idle_s": 960} in rec.blockers, rec.blockers
    assert 900 < t["now"] <= 1020
    t["now"] = 0.0
    assert conductor().run().outcome == "ROUND_LIMIT"          # without the limit it would wait for the wall limit
