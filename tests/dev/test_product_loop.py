"""Product validation inside the build loop (S1.18.2/S1.18.4 with S1.17.1; FR-VR-36, FR-VR-37, K04): durable sessions and
defect tickets, the RequirementsView from committed state, and the integration worker running the MERGE_CANDIDATE session of the
exact merge tree before it authorises. The product runtime is the reference kernel's simulated product through the same act()
contract (the Docker product sandbox itself is covered by tests/dev/test_product_validation.py); the merge tree is verified in
the real isolated executor and merged through A's side-effect executor."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ReadView, TransitionEngine, new_id, thaw
from asmh.sched.integration.worker import IntegrationWorker
from asmh.verify import journeys as J
from asmh.verify.manifest import RequirementsView, RuntimeManifestRegistry
from asmh.verify.product_loop import ProductValidation, requirements_view
from asmh.verify.product_store import ProductEvidenceStore
from asmh.verify.product_validation import ProductValidationService
from asmh.verify.threat_model import requirements_digest
from tests.dev import test_integration_controller as TIC
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV
from tests.dev.test_integration_controller import A, World, task
from tests.dev.test_integration_worker import job
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation

QA = TPV.QA
ROLES = TPV.ROLES
CLOCK = "2026-12-13T13:00:00Z"
MANIFEST = TPV.SIM_MANIFEST


def runner(broken_merge=False):
    """The simulated product; with ``broken_merge`` the merged tree (frozen as .../merge) breaks a list operation that the
    candidate alone does not (REGRESSION_AFTER_INTEGRATION)."""
    def run(snapshot, m, packaged):
        bad = broken_merge and getattr(snapshot, "root", None) is not None and snapshot.root.name == "merge"
        p = TPV.RPV.SimProduct(TPV.RPV.SAMPLE_PRODUCT, {"BROKEN_OP:list_expenses"} if bad else set(), packaged=packaged)
        obs = J.validate(m, p.act)
        return obs, J.derive_product_verdict(obs, m), TPV.SEP, f"art:{snapshot.commit}", []
    return run


# ------------------------------------------------------------------ durable sessions and tickets
def svc(engine, faults=None):
    reg = RuntimeManifestRegistry(TPV.PROJECT, TPV.CLOCK, human_roles=lambda i: ROLES.get(i, ()), engine=engine)
    store = ProductEvidenceStore(TPV.PROJECT, TPV.CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    return ProductValidationService(TPV.PROJECT, TPV.CLOCK, reg, store, {}, human_roles=lambda i: ROLES.get(i, ()),
                                    runner=TPV.sim_runner(faults or {}), engine=engine)


TREE, TREE2, CAND, V1 = ("1" * 40, "2" * 40, "3" * 40, "4" * 40)              # an engine records full source commits


def test_sessions_and_tickets_survive_a_restart_of_the_controller():
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    s = svc(eng, {TREE: ["BROKEN_OP:list_expenses"]})
    s.registry.attest_obligations(MANIFEST["journeys"] + MANIFEST["checks"], QA)
    s.registry.register(MANIFEST, TPV.REQV, produced_by=TPV.AGENT)
    bad = s.validate(TPV.Snap(TREE), "MERGE_CANDIDATE", TPV.REQV, environment=TPV.ENV, candidate_alone=TPV.Snap(CAND))
    assert bad.verdict == "FAIL" and bad.record["defect_tickets"]
    again = svc(eng)                                                 # a restarted conductor: nothing in memory
    assert [x.id for x in again.sessions] == [bad.id] and again.current(TREE, "MERGE_CANDIDATE", TPV.REQV, TPV.ENV).verdict == "FAIL"
    assert again.open_mandatory_defects(TREE) == s.open_mandatory_defects(TREE) != []
    ok, why, _ = again.merge_check(TPV.REQV, TPV.ENV)("t", TREE)
    assert not ok and "FAIL" in why
    good = again.validate(TPV.Snap(TREE2), "MERGE_CANDIDATE", TPV.REQV, environment=TPV.ENV, candidate_alone=TPV.Snap(CAND))
    assert good.id != bad.id and good.verdict == "PASS"              # numbering continues after the restart
    third = svc(eng)
    assert [x.id for x in third.sessions] == [bad.id, good.id]
    assert third.merge_check(TPV.REQV, TPV.ENV)("t", TREE2)[0]
    assert third.merge_check(TPV.REQV, dict(TPV.ENV, image="other"))("t", TREE2)[0] is False   # environment changed


def test_a_session_and_its_tickets_are_stored_together_or_not_at_all(monkeypatch):
    """P2B-07: a stop between the two left a FAIL session naming tickets that do not exist; as it is current, it never ran again."""
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    s = svc(eng, {TREE: ["BROKEN_OP:list_expenses"]})
    s.registry.attest_obligations(MANIFEST["journeys"] + MANIFEST["checks"], QA)
    s.registry.register(MANIFEST, TPV.REQV, produced_by=TPV.AGENT)
    write = eng._write_entity

    def stop_at_a_ticket(u, cmd, etype, *a, **k):
        if etype == "record:defect_ticket":
            raise KeyboardInterrupt("the process is stopped here")
        return write(u, cmd, etype, *a, **k)
    monkeypatch.setattr(eng, "_write_entity", stop_at_a_ticket)
    with pytest.raises(KeyboardInterrupt):
        s.validate(TPV.Snap(TREE), "MERGE_CANDIDATE", TPV.REQV, environment=TPV.ENV, candidate_alone=TPV.Snap(CAND))
    monkeypatch.undo()
    again = svc(eng, {TREE: ["BROKEN_OP:list_expenses"]})
    assert again.sessions == [] and again.tickets == {}                       # so the tree is validated again
    bad = again.validate(TPV.Snap(TREE), "MERGE_CANDIDATE", TPV.REQV, environment=TPV.ENV, candidate_alone=TPV.Snap(CAND))
    assert set(svc(eng).tickets) == set(bad.record["defect_tickets"]) != set()


def test_a_ticket_closed_after_a_restart_stays_closed():
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    s = svc(eng, {V1: ["DEAD_CONTROL:add-expense"]})
    s.registry.attest_obligations(MANIFEST["journeys"] + MANIFEST["checks"], QA)
    s.registry.register(MANIFEST, TPV.REQV, produced_by=TPV.AGENT)
    first = s.validate(TPV.Snap(V1), "INCREMENT", TPV.REQV, environment=TPV.ENV)
    tids = list(first.record["defect_tickets"])
    assert tids
    r = svc(eng)                                                     # restart, then the same subject passes later
    r.runner = TPV.sim_runner({})
    later = r.validate(TPV.Snap(V1), "INCREMENT", TPV.REQV, environment=TPV.ENV)
    assert later.verdict == "PASS"
    with pytest.raises(PolicyDenied):
        svc(eng).close_ticket(tids[0], TPV.AGENT, "fixed")
    for tid in tids:
        svc(eng).close_ticket(tid, QA, "flaky control, re-checked")
    assert {svc(eng).tickets[t].status for t in tids} == {"CLOSED"} and svc(eng).open_mandatory_defects(V1) == []


# ------------------------------------------------------------------ requirements view and environment from committed state
def test_requirements_view_and_environment_come_from_committed_records():
    p = IF.Platform(InMemoryStateStore())
    rid, _t = IF.to_implementation(p)
    pv = ProductValidation(p.eng, p.clock.iso, services_of=lambda pid: {}, human_roles=lambda i: ROLES.get(i, ()))
    with p.eng.store.read() as u:
        v = ReadView(u)
        rv = requirements_view(v, p.prj)
        assert rv.digest == requirements_digest(v, p.prj)
    assert rv.mandatory_criteria == (f"{rid}.AC1",) and f"{rid}.AC1" in rv.known_criteria
    comp = compilation(p.prj, rid, [("TO-ADD", 2, [f"{rid}.AC1"])])
    # CP23 setup: the shared compilation() helper now yields a routable API_OPERATION design (CP22-05); this test needs
    # a UI design first, then an API one, to show the runtime kinds (and the browser image) follow the committed design
    comp["interfaces"] = [dict(i, kind="UI_VIEW") for i in comp["interfaces"]]
    IF.manual_design(p, comp, review=False)
    assert pv.requirements(p.prj).approved_interfaces == tuple(comp["interfaces"])
    assert pv.runtime_interfaces(p.prj) == ["UI_VIEW"] and pv.service(p.prj).browser_image is not None
    api = copy.deepcopy(comp)
    api["interfaces"] = [dict(i, kind="API_OPERATION") for i in api["interfaces"]]
    IF.manual_design(p, api, review=False)
    assert pv.runtime_interfaces(p.prj) == ["API_OPERATION"]
    assert pv.service(p.prj).browser_image is None and pv.environment(p.prj)["browser_image"] is None
    assert pv.manifest_ready(p.prj)[0] is False                      # QA has not registered a manifest yet


# ------------------------------------------------------------------ the integration worker runs the merge-tree session


def api_design(w):
    comp = compilation(TIC.PRJ, "req_01J00000000000000000000001", [("TO-ADD", 2, ["req_01J00000000000000000000001.AC1"])])
    comp["interfaces"] = [dict(i, kind="API_OPERATION") for i in comp["interfaces"]]
    w.engine.put_record("design_compilation", new_id("art"), {"project_id": TIC.PRJ, "content": comp}, project_id=TIC.PRJ,
                        actor={"id": "designer", "kind": "human"}, idempotency_key=new_id("evt"))


def product_world(tmp_path, broken_merge=False):
    w = World(tmp_path)
    api_design(w)
    pv = ProductValidation(w.engine, lambda: CLOCK, services_of=lambda pid: {}, human_roles=lambda i: ROLES.get(i, ()),
                           runner=runner(broken_merge), workdir=tmp_path)
    w.ctl.checks.product_validation = lambda t, tree: pv.merge_check(TIC.PRJ)(t, tree)
    wk = IntegrationWorker(lambda pid: w.ctl, w.svc, job_of=job, clock=lambda: CLOCK, product=pv)
    return w, pv, wk


def register(pv):
    m = copy.deepcopy(MANIFEST)
    for j in m["journeys"]:
        j["criteria"] = []                                           # the world has no requirements (no known criteria)
    reg = pv.registry(TIC.PRJ)
    reg.attest_obligations(m["journeys"] + m["checks"], QA)
    reg.register(m, pv.requirements(TIC.PRJ), produced_by=TPV.AGENT)


@needs_grader
def test_the_worker_waits_for_the_manifest_then_validates_the_merge_tree_and_merges(tmp_path):
    w, pv, wk = product_world(tmp_path)
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "WAITING" and "QA registers" in a["reason"], a
    assert w.ctl.requests[mr].integration.outcome == "PASS"          # the merge tree was verified; nothing authorised yet
    register(pv)
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "AUTHORISED", a
    tree = w.ctl.requests[mr].binding["tree"]
    s = pv.current_merge_session(TIC.PRJ, tree)
    assert s is not None and s.verdict == "PASS" and s.record["comparisons"]["candidate_alone"]["verdict"] == "PASS"
    assert w.ctl.requests[mr].binding["product_validation"] == {"session": s.id, "evidence_digest": s.record["evidence_digest"]}
    w.d.drain()                                                      # I01 rechecks the persisted session, then merges
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "MERGED" and len(pv.service(TIC.PRJ).sessions) == 1


@needs_grader
def test_a_merge_tree_that_regresses_is_refused_with_its_session(tmp_path):
    w, pv, wk = product_world(tmp_path, broken_merge=True)
    register(pv)
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "REFUSED" and any("K04" in x and "FAIL" in x for x in a["reasons"]), a
    tree = w.ctl.requests[mr].integration.record["tree"]
    s = pv.current_merge_session(TIC.PRJ, tree)
    assert s.verdict == "FAIL" and pv.service(TIC.PRJ).open_mandatory_defects(tree)
    assert w.repo.host.head("main") == w.repo.main


def test_no_runtime_interface_means_no_session(tmp_path):
    w = World(tmp_path)
    comp = compilation(TIC.PRJ, "req_01J00000000000000000000001", [("TO-ADD", 2, ["req_01J00000000000000000000001.AC1"])])
    comp["interfaces"] = [dict(i, kind="LIBRARY_API") for i in comp["interfaces"]]
    w.engine.put_record("design_compilation", new_id("art"), {"project_id": TIC.PRJ, "content": comp}, project_id=TIC.PRJ,
                        actor={"id": "designer", "kind": "human"}, idempotency_key=new_id("evt"))
    pv = ProductValidation(w.engine, lambda: CLOCK, services_of=lambda pid: {}, runner=runner())
    assert pv.runtime_interfaces(TIC.PRJ) == [] and pv.requirements(TIC.PRJ) == RequirementsView(
        pv.requirements(TIC.PRJ).digest, (), frozenset(), (), tuple(thaw(comp["interfaces"])))
