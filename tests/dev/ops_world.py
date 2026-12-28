"""The world of the phase 6 tests: a real transition engine at phase 6 with the real approval guards, the real WaitBounds and
the real operations loop.

STAND-IN, by name: `StandInRelease` answers for the release path (C15) through the `ReleaseFacts` interface: which release
serves, what was merged into it, and what the running product answers. The release records themselves are engine records.
The test of the joined path replaces it with the real one.
"""
from __future__ import annotations

from asmh.core.api import Command, InMemoryStateStore, ReadView, TransitionEngine, new_id, record_digest, thaw
from asmh.core.statemachines import k2
from asmh.ops import api as ops
from asmh.ops.maintenance import ITEM, Maintenance
from asmh.ops.resilience import BUDGET_RISK, Resilience
from asmh.policy.approvals import ApprovalGuards, ApprovalService, Directory, dispatch_by_machine, make_effects
from asmh.sched.composition import project_binds
from asmh.sched.waits import WAIT_SUBJECT, WaitBounds, wait_binds
from tests.dev.k5_fixtures import k5_entity, k5_project
from tests.dev.test_integration_flow import Clock

K2 = k2()
SVC = {"id": "asmh-control-plane", "kind": "service"}
OWNER = {"id": "olivia", "kind": "human"}
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]


class StandInRelease:
    def __init__(self, clock):
        self.clock, self.found = clock, {}
        self.now, self.canary, self.previous = None, [], {}
        self.replaced = False                       # a promotion has taken all traffic of `now`, and is not yet confirmed as the serving one
        self.merged, self.refused, self.answers, self.rolled_back = {}, {}, {}, []
        self.sboms = {}

    def serving(self, view, project_id):
        return self.now

    def exposed(self, view, project_id):
        return [r for r in (None if self.replaced else self.now, *self.canary) if r]

    def rollback_target(self, view, release_id):
        return self.previous.get(release_id)

    def merged_tasks(self, view, release_id):
        return dict(self.merged.get(release_id, {}))

    def decision(self, view, release_id):
        return list(self.refused.get(release_id, ()))

    def sbom(self, release_id):
        return self.sboms[release_id]

    def scan(self, release_id):
        found = self.found.get(release_id, ())
        if isinstance(found, Exception):
            raise found
        return ops.Scan(release_id, f"report-{release_id}", self.clock.iso(), self.clock.iso(), tuple(found))

    def look(self, release_id):
        a = self.answers.get(release_id, "HEALTHY")
        a = a.pop(0) if isinstance(a, list) else a
        if isinstance(a, Exception):
            raise a
        return ops.HealthLook(release_id, a, "GET /health/one", "200" if a == "HEALTHY" else "500", "2026-12-12T09:00:00Z")

    def rollback(self, release_id, *, incident_id, reason):
        if (release_id, incident_id) not in self.rolled_back:
            self.rolled_back.append((release_id, incident_id))


class Evidence:
    """The project's verified evidence store, by obligation (STAND-IN; the store itself is tested by its owner)."""

    def __init__(self):
        self.records = {}

    def verified(self, project_id, obligation_id):
        return list(self.records.get(obligation_id, ()))


class StandInTests:
    """The protected tests and the controller's evidence about them (STAND-IN of asmh.sched.release_path ObligationTests)."""

    def __init__(self):
        self.now, self.runs = {}, {}

    def obligation(self, view, project_id, obligation_id):
        o = self.now.get(obligation_id)
        return None if o is None else {"design": {"id": "art_design", "version": 3}, "digest": record_digest(o["text"]), "tests": list(o["tests"])}

    def ran(self, view, project_id, release_id, obligation_id):
        tests = self.runs.get((release_id, obligation_id))
        return None if tests is None else {"commit": "c" * 40, "outcome": "FAIL" if "FAIL" in tests.values() else "PASS", "evidence": ["evd_1"], "tests": dict(tests)}


class World:
    def __init__(self, store=None, *, phase=6, risk="LOW", policy=ops.OpsPolicy(), **project):
        self.store, self.clock = store or InMemoryStateStore(), Clock()
        binds = {"project": project_binds, WAIT_SUBJECT: wait_binds, "release": lambda view, rid: {"artifact_digests": [record_digest([rid])]}}
        binds.update({BUDGET_RISK: Resilience.risk_binds, ITEM: Maintenance.risk_binds})
        g = ApprovalGuards(Directory({"olivia": {"kind": "human", "roles": ["owner"]}}), binds, clock=self.clock.dt)
        guards = {p: (lambda ctx: True) for p in PREDICATES}
        guards.update(g.guards())
        for name, parts in g.machine_scoped().items():
            guards[name] = dispatch_by_machine(name, parts)
        self.facts, self.evidence, self.tests = StandInRelease(self.clock), Evidence(), StandInTests()
        self.roles = {"olivia": {"owner"}, "quinn": {"qa"}, "rey": {"reviewer"}}
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(make_effects(binds, clock=self.clock.dt))
        self.eng = TransitionEngine(self.store, guards=guards, effects=effects, enabled_phase=phase)
        self.waits = WaitBounds(self.eng, clock=self.clock.dt)
        self.approvals = ApprovalService(self.eng, clock=self.clock.dt)
        self.design = "sha256:" + "d" * 64                       # of the approved design in force
        self.ops = ops.Operations(self.eng, design=lambda view, project_id: self.design, facts=self.facts, evidence=self.evidence, clock=self.clock, waits=self.waits,
                                  approvals=self.approvals, policy=policy, tests=self.tests,
                                  roles=lambda who: frozenset(self.roles.get(who, ())))
        self.eng.effects.update(self.ops.effects())
        self.prj = new_id("prj")
        self.eng.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_project(request_accepted=True, owner="olivia", risk_class=risk, **project))

    # ---- state
    def read(self, fn):
        with self.store.read() as u:
            return fn(ReadView(u))

    def proj(self, machine, eid):
        return self.read(lambda v: v.projection(machine, eid))

    def all(self, machine):
        return self.read(lambda v: list(v.projections(machine)))

    def set(self, machine, eid, state=None, **data):
        """A fixture write past the state machine, for what another component does."""
        p = self.proj(machine, eid)
        to = state or p.state
        with self.store.transaction() as u:
            self.eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", self.prj), machine, eid, to,
                                   k5_entity(machine, {**thaw(p.data), **data}, to), p.version, causation_id=None, note="fixture")

    def new(self, machine, state, **data):
        eid = new_id({"task": "tsk", "release": "rel", "requirement": "req"}[machine])
        self.eng.create(machine, eid, project_id=self.prj, actor=SVC, idempotency_key="c", data=k5_entity(machine, data))
        self.set(machine, eid, state)
        return eid

    # ---- the release path's part
    def serve(self, *tasks, exposed_only=False):
        """A release that holds the merged changes of `tasks`, serving production (or only as a canary)."""
        rid = self.new("release", "CANARY" if exposed_only else "DEPLOYED")
        old = self.facts.merged.get(self.facts.now, {})
        self.facts.merged[rid] = {**old, **{t: new_id("int") for t in tasks}}
        if exposed_only:
            self.facts.canary.append(rid)
        else:
            self.facts.previous[rid], self.facts.now = self.facts.now, rid
        return rid

    def tick(self, **advance):
        self.clock.advance(**(advance or {"seconds": 30}))
        return self.ops.operations_look(self.prj)

    # ---- incidents and their work
    def incident(self, iid):
        return thaw(self.proj("record:incident", iid).data)

    def opened(self, kind=None):
        return [i for i in self.read(lambda v: self.ops.open_incidents(v, self.prj)) if kind in (None, i.kind)]

    def repair(self, iid, *, by=None, state="SUCCEEDED", **data):
        """A REPAIR task as the plan's committer writes it once `repair_refusal` said None."""
        by = by or self.incident(iid)["task"]
        return self.new("task", state, **{"kind": "REPAIR", "role": "builder", "repairs_incident": iid,
                                          "created_by": {"id": by, "kind": "agent_role"}, **data})

    def answer(self, approval, yes=True):
        rec = self.approvals.record(approval)
        if yes:
            self.approvals.grant(approval, OWNER, rec["binds_digest"])
        else:
            self.approvals.deny(approval, OWNER)


def alert(clock, **kw):
    return ops.Alert(**{"source": "prometheus", "service": "expenses", "signal": "http_5xx_ratio", "ts": clock.iso(),
                        "severity": "SEV3", "labels": {"route": "/expenses", "pod": "a-1"}, "value": 0.2, **kw})


def evidence_ref(content="log"):
    return {"artifact_id": new_id("art"), "digest": record_digest({"c": content})}
