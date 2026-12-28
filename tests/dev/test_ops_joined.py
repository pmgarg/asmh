"""Phase 6 on the real release path (AT-FR-OP-03, AT-FR-OP-04, FR-RL-06): the operations loop over the real release machine, build service, signatures,
Trivy scan, container target, health question and rollback of asmh.release, through JOIN's `ServingFacts`.

STAND-INS, by name: those of tests/dev/release_run.py (the ten gates, the approving person of a release, the merged tree's composition, product
validation) and `Joined.repaired`, which writes the REPAIR task and the merge record that the planner and the integration controller write. The
rule that an incident suspends production is the real one (asmh.sched.release_tree).
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from asmh.core.api import Command, ReadView, new_id, projection, thaw
from asmh.ops import api as ops
from asmh.ops.resilience import RECOVERY, RESTORE
from asmh.policy.approvals import ApprovalService
from asmh.release.api import CONTROLLER, DrillCopy
from asmh.release.facts import ReleaseFacts
from asmh.release.model import PRODUCTION
from asmh.sched.release_machine import ServingFacts
from asmh.sched.release_tree import ReleaseTree
from asmh.sched.waits import WaitBounds
from tests.dev import release_world as W
from tests.dev import test_drill_copy as D
from tests.dev.k5_fixtures import k5_entity, k5_project
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.ops_world import OWNER, SVC
from tests.dev.release_run import BUNDLE, Run
from tests.dev.test_drill_copy import copies  # noqa: F401 - a fixture


@pytest.fixture(autouse=True)
def _later_phase_machines_use_phase1_data(monkeypatch):
    use_phase1_data_profile_for_later_phases(monkeypatch)


@pytest.fixture(scope="module")
def zones(tmp_path_factory):
    at = tmp_path_factory.mktemp("zones")
    z = W.Zones(at, W.Product(at))
    yield z
    z.close()


class Wall:
    """The clock of the deployed parts: these run in real time."""

    @staticmethod
    def dt():
        return datetime.now(timezone.utc)

    def ts(self):
        return self.dt().timestamp()


class Stored:
    """The operations part's reader over the real evidence store: every verified record of an obligation that is not revoked."""

    def __init__(self, store):
        self.store = store

    def verified(self, project_id, obligation_id):
        gone = self.store.revoked_ids()
        return [r for r in self.store.all_evidence() if r["project_id"] == project_id and r.get("obligation_id") == obligation_id and r["id"] not in gone]


class Joined(Run):
    def __init__(self, at, zones, risk="HIGH", drilled=False):
        super().__init__(at, zones)
        self.clock = Wall()
        self.engine.create("project", W.PROJECT, project_id=W.PROJECT, actor=SVC, idempotency_key="c",
                           data=k5_project(project_id=W.PROJECT, request_accepted=True, owner="olivia", risk_class=risk))
        self.approvals = ApprovalService(self.engine, clock=self.clock.dt)
        path = ReleaseFacts(self.engine, records=zones.records, envelope=zones.store.get, watch=self.watch, pipeline=self.pipeline,
                            rescan=zones.service.rescan, look_type=ops.HealthLook, scan_type=ops.Scan, finding_type=ops.Finding)
        self.facts = ServingFacts(self.machine, path)
        self.ops = ops.Operations(self.engine, facts=self.facts, evidence=Stored(self.evidence), clock=self.clock,
                                  waits=WaitBounds(self.engine, clock=self.clock.dt), approvals=self.approvals)
        self.engine.effects.update(self.ops.effects())
        cp = self.machine.cp
        cp.operations, cp.clock = self.ops, self.clock
        self.promotion_refusals = self.ops.promotion_refusals
        if not drilled:
            self.ops.promotion_refusals = lambda *_: []               # STAND-IN in the tests that are not about the drills
        real = ReleaseTree(cp)
        self.machine.tree.problems = lambda view, rid, stage, tree_only=False: (
            [] if tree_only or stage != PRODUCTION else real._operations(view, W.PROJECT, rid))

    def read(self, fn):
        with self.store.read() as u:
            return fn(ReadView(u))

    def tick(self):
        r = self.ops.operations_look(W.PROJECT)
        self.work()
        return r

    def production(self):
        return [(r.release_id, r.percent) for r in self.target.running(PRODUCTION)]

    def down(self, rid):
        self.target._docker("stop", "-t", "0", next(r["container"] for r in self.target._state(PRODUCTION)["active"] if r["release_id"] == rid))

    def gates_written(self, rid):
        """STAND-IN for asmh.sched.release_gates, which writes what the gates said on the release; here with the signed evidence of `Run._gates`."""
        rel, said = self.read(lambda v: (v.projection("release", rid), self._gates(v, rid)))
        self.engine.record_data("release", rid, {"gates": [{**thaw(g), "state": said[g["gate"]].state, "evidence_ids": list(said[g["gate"]].evidence_ids)}
                                                           for g in rel.data["gates"]]}, expected_version=rel.version, project_id=W.PROJECT,
                                actor=CONTROLLER, note="gates evaluated")

    def repaired(self, version, task):
        """STAND-IN for the planner, the builder and the integration controller: a finished REPAIR task of this OPERATIONS task, its merge, and a
        release whose tree was made from it."""
        tid, intent = new_id("tsk"), new_id("int")
        self.engine.create("task", tid, project_id=W.PROJECT, actor=SVC, idempotency_key="c", data=k5_entity("task", {
            "kind": "REPAIR", "role": "builder", "project_id": W.PROJECT, "created_by": {"id": task, "kind": "agent_role"}, **(
                {"repairs_incident": i} if (i := self.read(lambda v: v.projection("task", task)).data["authorization_basis"].get("incident_id")) else {})}))
        p = self.read(lambda v: v.projection("task", tid))
        with self.store.transaction() as u:
            self.engine._write_entity(u, Command("task", tid, "", 0, SVC, "", W.PROJECT), "task", tid, "SUCCEEDED",
                                      k5_entity("task", thaw(p.data), "SUCCEEDED"), p.version, causation_id=None, note="fixture")
            u.projections.put(projection("execution_run", new_id("run"), "SUCCEEDED", 1, {"project_id": W.PROJECT, "task_id": tid}), expected_version=0)
        self.engine.put_record("merge_request", new_id("art"), {"task": tid, "intent": intent, "status": "MERGED"}, project_id=W.PROJECT,
                               actor=SVC, idempotency_key=intent)
        made = self.product.composition
        self.product.composition = lambda *a: replace(made(*a), merges=("int_1", intent))
        try:
            return self.merged(version)
        finally:
            self.product.composition = made


@pytest.fixture
def run(tmp_path, zones):
    r = Joined(tmp_path, zones)
    yield r
    r.target.remove()


@W.needs_build
def test_a_release_that_fails_in_production_is_taken_back_and_only_its_repair_ends_the_incident(run):
    """Proves AT-FR-OP-03 on the real release path: a real question, a real incident, a real rollback, a suspended production, a repair."""
    one, two = run.merged("1"), None
    assert run.go(one) == "DEPLOYED"
    two = run.merged("2")
    assert run.go(two) == "DEPLOYED" and run.production() == [(two, 100)]
    quiet = run.tick()
    assert [x.status for x in quiet.looked] == ["HEALTHY"] and quiet.opened == () and quiet.problems == (), quiet
    run.down(two)
    r = run.tick()
    assert r.rollbacks == (two,) and r.problems == (), r  # AT-FR-OP-03: POSITIVE a-failing-release-is-rolled-back-by-the-loop
    (inc,) = run.read(lambda v: run.ops.open_incidents(v, W.PROJECT))
    assert (inc.kind, inc.severity, inc.release_id) == ("PRODUCTION_HEALTH_FAILURE", "SEV1", two)
    assert run.go(two) == "ROLLED_BACK" and run.production() == [(one, 100)]
    assert run.tick().rollbacks == () and run.read(lambda v: run.facts.rollback_target(v, one)) is None
    three = run.merged("3")                                                        # any other change waits: production is suspended
    assert run.go(three) != "DEPLOYED" and run.production() == [(one, 100)]  # AT-FR-OP-03: NEGATIVE no-other-release-while-the-incident-is-open
    four = run.repaired("4", inc.task_id)
    assert run.read(lambda v: run.ops.repairs(v, four, inc.incident_id)) and not run.read(lambda v: run.ops.repairs(v, three, inc.incident_id))
    assert run.go(four) == "DEPLOYED" and run.production() == [(four, 100)], run.pipeline.waiting(four)
    r = run.tick()
    (asked,) = r.asked
    assert r.resolved == () and run.read(lambda v: run.ops.open_incidents(v, W.PROJECT))
    run.approvals.grant(asked, OWNER, run.approvals.record(asked)["binds_digest"])
    assert run.tick().resolved == (inc.incident_id,) and run.read(lambda v: run.ops.open_incidents(v, W.PROJECT)) == []


@W.needs_build
def test_a_known_vulnerability_of_a_real_scan_gets_a_task_and_ends_with_the_release_that_no_longer_has_it(run):
    """Proves AT-FR-OP-04 with the real Trivy report over the real SBOM of each release; and FR-OP-06: without drills nothing is promoted."""
    old = run.product.commit
    run.product.commit = lambda version: old(version, package=("requests", "2.31.0"), files={"shop/server.py": W.SERVER.format(version=version).replace(
        "import greeting", "class greeting: TEXT = 'x'")})
    try:
        one = run.merged("1")
    finally:
        run.product.commit = old
    assert run.go(one) == "DEPLOYED", run.pipeline.waiting(one)
    # work on a lesser one starts a month before its day; the wall clock cannot be moved, so the day is made nearer
    run.ops.maintenance.policy = replace(run.ops.policy, vulnerability_days=dict.fromkeys(("CRITICAL", "HIGH", "MEDIUM", "LOW"), 7))
    r = run.tick()
    assert r.problems == (), r
    items = [thaw(p.data["record"]) for p in run.read(lambda v: run.ops.maintenance.items(v, W.PROJECT))]
    assert items and all(i["kind"] == "VULNERABILITY_ALERT" and i["affected_releases"] == [one] and i["affected_components"] == ["requests@2.31.0"]
                         and i["severity"] in ("MEDIUM", "LOW") and i["due_by"] for i in items), items
    why = run.read(lambda v: run.promotion_refusals(v, W.PROJECT, one, run.clock.dt()))
    assert any("no operations declaration" in x for x in why)
    for _ in items:                                                                 # each item gets the task that plans its repair
        run.tick()
    open_ = run.read(lambda v: run.ops.maintenance.items(v, W.PROJECT))
    tasks = [p.data["tasks"][-1] for p in open_ if p.data["tasks"]]
    assert len(tasks) == len(items)
    two = run.repaired("2", tasks[0])                                               # one release without the vulnerable package
    assert run.go(two) == "DEPLOYED", run.pipeline.waiting(two)
    run.gates_written(two)
    assert run.tick().problems == ()
    told = [p for p in run.read(lambda v: v.projections("approval")) if p.state == "REQUESTED" and "Have you told" in p.data["scope"]["target"]]
    assert told and run.read(lambda v: run.ops.maintenance.items(v, W.PROJECT)), "the users were not told yet"
    for a in told:
        run.approvals.grant(a.entity_id, OWNER, a.data["binds_digest"])
    run.tick()
    assert run.read(lambda v: run.ops.maintenance.items(v, W.PROJECT)) == []  # AT-FR-OP-04: POSITIVE a-real-scan-to-a-repair-release-ends-the-item


@W.needs_build
def test_a_release_goes_to_production_only_after_the_real_drills_on_its_isolated_copy(tmp_path, zones, monkeypatch):
    """Proves AT-FR-OP-06 on the real release path: the owner's targets, the real drills on a copy of the release file, their signed records in the
    real evidence store, and the answer to gate item OPS-3. The product keeps its data in SQLite."""
    monkeypatch.setattr(W, "MANIFEST", {**D.RUNTIME, "dependencies": [{"name": "store", "kind": "sqlite"}]})
    text = D.SERVER.replace("{failing}", "503").replace("{keep}", "False").replace("{asks}", "False").replace("{journal}", "DELETE").replace(
        "{kind}", "ThreadingHTTPServer")
    old = zones.product.commit
    monkeypatch.setattr(zones.product, "commit", lambda version: old(version, files={"shop/server.py": text.format(version=version)}))
    run = Joined(tmp_path, zones, drilled=True)
    try:
        run.engine.put_record("runtime_manifest", new_id("art"), {"record": {"project_id": W.PROJECT, "manifest_version": 1, "manifest": W.MANIFEST}},
                              project_id=W.PROJECT, actor=SVC, idempotency_key="rm")
        asked = run.ops.declare(W.PROJECT, {
            "services": [{"name": "shop", "objective": 0.99, "window_days": 28}],
            "dependencies": [{"name": "store", "critical": True, "without": "REFUSES", "recovery_s": 60}],
            "drills": {"interval_days": 90, "rto_s": 120, "rpo_s": 60}, "disclosure": {"contact": "security@shop.example", "policy": "an answer in five days"},
            "runbook": {n: {"seen_by": "the health question", "steps": ["take the release back"]} for n in ("shop", "store")}})
        run.approvals.grant(asked, OWNER, run.approvals.record(asked)["binds_digest"])
        assert run.tick().problems == ()
        one = run.merged("1")
        assert run.go(one) != "DEPLOYED" and run.production() == []
        assert any("drill: it was never done" in x for x in run.read(lambda v: run.promotion_refusals(v, W.PROJECT, one, run.clock.dt())))
        assert run.read(lambda v: run.ops.monitoring_answer(v, W.PROJECT, one))[0] is None
        copy = DrillCopy(W.PROJECT, manifest=lambda rid: run.read(lambda v: thaw(v.projection("record:release_manifest", rid).data)), file=zones.service.file)
        got = run.ops.run_drills(W.PROJECT, one, copy, sign=lambda r: run.evidence.append_evidence(run.producer.produce(r)), bundle=lambda: BUNDLE, version="1")
        assert {o for o, _ in got.values()} == {"PASS"} and len(got) == 4, got
        run.tick()                                                                  # the scan of what waits for production
        assert run.read(lambda v: run.promotion_refusals(v, W.PROJECT, one, run.clock.dt())) == []
        assert run.read(lambda v: run.ops.monitoring_answer(v, W.PROJECT, one))[0] == "PASS"
        assert run.go(one) == "DEPLOYED" and run.production() == [(one, 100)], run.pipeline.waiting(one)
    finally:
        run.target.remove()


@W.needs_grader
def test_the_real_copy_of_a_product_without_data_passes_with_its_recovery_time(copies):
    """AT-FR-OP-06 for a product that stores nothing (CR-0133, proposed), on the real isolated copy."""
    outcome, details = D.drilled(copies(design=D.RATES, source=D.STATELESS.replace("{keeps}", "pass"), **D.NO_STORE), {})
    assert outcome[RESTORE] == outcome[RECOVERY] == "PASS", details
    assert '"stored": "NOTHING"' in details[RESTORE] and '"rto_s"' in details[RECOVERY] and "rpo_s" not in details[RECOVERY]
