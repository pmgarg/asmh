"""S2.8.1 / S2.8.3 on the running control plane (phase 2): exploration job, defect tickets, regression scenarios, routing.

The control plane is the composed one (``Platform``, ``verification_plane``), over a real SQLite store. The full cycle runs once
with the real product in the Docker product sandbox, and its probes with the reference kernel's simulated product through the
same ``act()`` contract.

TRUST ANCHORS: tickets, sessions, scenarios and routes count only as the verification controller committed them for this project
(event log against projection). Probes: ABSENT (no scenario, no store, no job in an injected runner), EMPTY (no tickets: no task),
OLDER COPY / ALTERED (a projection put back or changed is refused), FOREIGN PROJECT (another project sees and routes nothing),
an agent as reviewer, a denied TEST_REVIEW, and phase 1 (nothing of this exists)."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import (AsmhError, Conflict, InMemoryStateStore, PolicyDenied, ReadView, SqliteStateStore, Unavailable,
                           ValidationError, thaw)
from asmh.sched.integration.plane import verification_plane
from asmh.sched.phase2_product import ProductDefects, compose
from asmh.verify import journeys as J
from asmh.verify.phase2_product import session_verdict
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_verification_plane import _ports
from tests.dev.test_verify_test_jobs import compilation

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_at_audit_product as TPA  # noqa: E402
from test_product_runtime import SERVICES, needs_grader  # noqa: E402

V1, V2, V3, V4, V5 = "1" * 40, "2" * 40, "3" * 40, "4" * 40, "5" * 40  # the builds: a session names a full source commit

QUINN, RITA = {"kind": "human", "id": "quinn"}, {"kind": "human", "id": "rita"}
REQV, ENV = TPV.REQV, TPV.ENV
RC = "RELEASE_CANDIDATE"


def sim(faults, run_job=True):
    """The simulated product as the sandbox stand-in; it runs the phase 2 job like the real sandbox does."""
    def run(snapshot, m, packaged, extend=None):
        p = TPV.RPV.SimProduct(TPV.RPV.SAMPLE_PRODUCT, set(faults.get(snapshot.commit, ())), packaged=packaged)
        obs = J.validate(m, p.act)
        if extend is not None and run_job:
            extend(obs, p.act, m)
        return obs, J.derive_product_verdict(obs, m), TPV.SEP, f"art:{snapshot.commit}", []
    return run


def world(store, phase=2):
    p = IF.Platform(store, directory=IF.OPERATOR_DIRECTORY, deployed_phase=phase)
    IF.to_implementation(p)
    return p


def service(p, faults, pid=None, manifest=TPV.SIM_MANIFEST, register=True, **kw):
    from asmh.verify.product_loop import ProductValidation
    pv = ProductValidation(p.eng, p.clock.iso, services_of=lambda _: {}, human_roles=p.cp.directory.human_roles,
                           runner=sim(faults, **kw), phase2=compose(p.cp))
    s = pv.service(pid or p.prj)
    if register:
        s.registry.attest_obligations(manifest["journeys"] + manifest["checks"], QUINN)
        s.registry.register(manifest, REQV, produced_by=TPV.AGENT)
    return s


def defect_tasks(p, pid=None):
    with p.store.read() as u:
        return [t for t in ReadView(u).projections("task") if t.data.get("project_id") == (pid or p.prj)
                and any(r.get("type") == "DEFECT_TICKET" for r in t.data.get("reason") or () if hasattr(r, "get"))]


def binding(p):
    """An approved criterion of the project and an obligation of its current design that covers it."""
    c = p.criteria()[0]
    comp = thaw(p.cp._compilation(p.prj))
    return {"criterion": c, "obligation_id": next(o["id"] for o in comp["test_obligations"] if c in o["criteria"])}


def grant(p, sid, approval=None):
    e = ProductDefects(p.cp, p.prj).phase2.suite(p.prj).entries[sid]
    p.grant(approval or e.approval, RITA)
    return e


def cycle(p, s, bad, good, stage):
    """session FAIL -> tickets -> task -> review -> grant -> ADMITTED -> PASS session of a later build -> closed routes."""
    first = s.validate(bad, stage, REQV, environment=ENV)
    assert first.verdict == "FAIL", first.record["reasons"]
    d = ProductDefects(p.cp, p.prj)
    found = d.tickets()
    assert set(found) == set(first.record["defect_tickets"]) and found
    suite = d.phase2.suite(p.prj)
    assert set(suite.entries) == {t["record"]["regression_test"] for t in found.values()}     # each defect has its scenario
    assert {e.status for e in suite.entries.values()} == {"PROPOSED"}
    d.step()
    tasks = defect_tasks(p)
    assert tasks and sorted(r["id"] for t in tasks for r in t.data["reason"]) == sorted(found)    # each ticket routed once
    n = len(tasks)
    d.step()
    assert len(defect_tasks(p)) == n and {r["status"] for r in d.routes().values()} == {"ROUTED"}
    store = p.protected_store(p.prj)
    before = len(store.inventory({"kind": "service", "id": "asmh-verification-controller"}, purpose="t"))
    sid = next(i for i, e in sorted(suite.entries.items()) if e.scenario.get("form", "REPLAY") == "REPLAY")
    with pytest.raises(PolicyDenied):
        d.review(sid, {"kind": "agent_role", "id": "builder-1"}, decision="ACCEPT", reason="looks right", **binding(p))
    with pytest.raises(ValidationError):
        d.review(sid, RITA, decision="ACCEPT", reason="ok", **{**binding(p), "criterion": "req_other.AC1"})
    assert len(store.inventory({"kind": "service", "id": "asmh-verification-controller"}, purpose="t")) == before
    d.review(sid, RITA, decision="ACCEPT", reason="a real defect of this criterion", **binding(p))
    d.step()
    e = d.phase2.suite(p.prj).entries[sid]
    assert e.status == "SUBMITTED" and not store.usable_for_pass(e.handle)                 # it decides nothing before the grant
    d.step()
    assert d.phase2.suite(p.prj).entries[sid].status == "SUBMITTED"
    grant(p, sid)
    d.step()
    assert d.phase2.suite(p.prj).entries[sid].status == "ADMITTED" and store.usable_for_pass(e.handle)
    assert {r["status"] for r in d.routes().values()} == {"ROUTED"}                        # admission closes nothing
    later = s.validate(good, stage, REQV, environment=ENV)
    assert later.verdict == "PASS", later.record["reasons"]
    assert set(later.record["regressions"].values()) == {"NOT_RECURRED"}
    d.step()
    routes = d.routes()
    assert {r["status"] for r in routes.values()} == {"CLOSED"}
    assert {r["closed_by"]["session"] for r in routes.values()} == {later.id}
    return d, sid, first, later


@pytest.fixture
def sq(tmp_path):
    s = SqliteStateStore(tmp_path / "p.db")
    yield s
    s.close()


def test_a_defect_goes_from_session_to_a_closed_route_through_review_and_a_later_pass_session(sq):
    p = world(sq)
    s = service(p, {V1: ["DEAD_CONTROL:add-expense"], V3: ["DEAD_CONTROL:add-expense"]})
    _d, sid, _f, _l = cycle(p, s, TPV.Snap(V1), TPV.Snap(V2), "INCREMENT")
    n = len(defect_tasks(p))
    # a restarted control plane reads the same suite, tickets and routes, and opens nothing again
    p2 = IF.Platform(sq, clock=p.clock, directory=IF.OPERATOR_DIRECTORY, deployed_phase=2)
    p2.prj = p.prj
    d = ProductDefects(p2.cp, p.prj)
    assert d.phase2.suite(p.prj).entries[sid].status == "ADMITTED"
    d.step()
    assert len(defect_tasks(p)) == n and {r["status"] for r in d.routes().values()} == {"CLOSED"}
    # the defect comes back on a third build: the session FAILS and the route reopens with a new task
    again = s.validate(TPV.Snap(V3), "INCREMENT", REQV, environment=ENV)
    assert again.verdict == "FAIL" and again.record["regressions"][sid] == "RECURRED"
    d.step()
    assert "REOPENED" in {r["status"] for r in d.routes().values()} and len(defect_tasks(p)) > n


def test_a_removed_control_leaves_the_admitted_test_open_and_the_reason_names_what_a_person_must_do(sq):
    """Review 4, CV8: a build without the recorded control neither passes nor hides why."""
    p = world(sq)
    s = service(p, {V1: ["DEAD_CONTROL:add-expense"]})
    d, sid, _f, _l = cycle(p, s, TPV.Snap(V1), TPV.Snap(V2), "INCREMENT")
    product = TPV.RPV.SimProduct(TPV.RPV.SAMPLE_PRODUCT, set(), packaged=False)
    gone = lambda a: {"status": "FAIL", "error": "no such control"} if a.get("control") == "add-expense" else product.act(a)  # noqa: E731
    replays = d.phase2._replays(p.prj, set(), gone, TPV.SIM_MANIFEST)
    assert replays[sid]["outcome"] == "NOT_CHECKED" and replays[sid]["admitted"]
    v = session_verdict({"phases": {"START": "PASS"}, "replays": replays, "exploration": {}}, {"verdict": "PASS", "reasons": []})
    (why,) = [r for r in v["reasons"] if r.startswith("regression replay")]
    assert v["verdict"] == "UNVERIFIABLE" and "add-expense" in why and "A person must act" in why and "under the recorded name" in why
    assert d.phase2.regressions({sid: "NOT_CHECKED"}, {"replays": replays}) == {sid: "NOT_CHECKED"}


@pytest.mark.parametrize("left", ["obligation", "criterion of the obligation", "criterion", "requirement version"])
def test_an_acceptance_whose_binding_left_is_put_to_a_person_again_and_keeps_no_other_waiting(sq, monkeypatch, left):
    """V-P2-02: it could not be submitted, reviewed again or withdrawn; a criterion that left ended the round for every scenario."""
    p = world(sq)
    s = service(p, {V1: ["DEAD_CONTROL:add-expense", "DUPLICATE_EFFECT:create_expense"], V3: []})
    assert s.validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV).verdict == "FAIL"
    d = ProductDefects(p.cp, p.prj)
    sid, other = sorted(d.phase2.suite(p.prj).entries)[:2]
    status = lambda i: d.phase2.suite(p.prj).entries[i].status  # noqa: E731
    b, statements = binding(p), p.cp.phase2.statements
    for i in (sid, other):
        d.review(i, RITA, decision="ACCEPT", reason="real", **b)
    with monkeypatch.context() as m:
        m.setattr(p.cp, "_compilation", lambda _pid: None)                       # a redesign is under way: nothing is decided on no design
        d.step()
        assert status(sid) == status(other) == "REVIEWED"
    ob, criteria, real = p.cp._obligation, p.cp._approved_criteria, ReadView.projection
    with monkeypatch.context() as m:
        suite = d.phase2.suite(p.prj)
        suite._change(suite.entries[other], review={**suite.entries[other].review, "obligation_id": "TO-OTHER"})         # only the other's still holds
        good = dict(ob(p.prj, b["obligation_id"]), id="TO-OTHER")
        if left == "obligation":
            m.setattr(p.cp, "_obligation", lambda pid, o: good if o == "TO-OTHER" else None)
        elif left == "criterion of the obligation":
            m.setattr(p.cp, "_obligation", lambda pid, o: good if o == "TO-OTHER" else {**ob(pid, o), "criteria": []})
        else:
            m.setattr(p.cp, "_obligation", lambda pid, o: good if o == "TO-OTHER" else ob(pid, o))
            if left == "criterion":
                m.setattr(p.cp, "_approved_criteria", lambda pid: [c for c in criteria(pid) if c != b["criterion"]])
            else:
                rid = b["criterion"].partition(".")[0]

                def newer(view, kind, i):
                    q = real(view, kind, i)
                    return SimpleNamespace(data={**thaw(q.data), "version": 9}, version=9, state=q.state) if (kind, i) == ("requirement", rid) else q
                m.setattr(ReadView, "projection", newer)
        out = d.step()
        alone = left.startswith(("obligation", "criterion of"))                   # then the other's own binding holds, so it goes on
        assert {a["scenario"] for a in out if a["action"] == "SCENARIO_ASKED_AGAIN"} == ({sid} if alone else {sid, other})
        assert (status(sid), status(other)) == ("PROPOSED", "SUBMITTED" if alone else "PROPOSED")
        (q,) = [q for q in statements.questions(p.prj) if q["content"]["id"] == sid]
        assert q["id"] == f"{sid}-again-1" and q["content"]["lapsed"][0]["review"]["reason"] == "real" and "any more" in q["content"]["lapsed"][0]["why"]
        d.step()                                                                  # asked once, not each round
        assert status(sid) == "PROPOSED" and len(d.phase2.suite(p.prj).entries[sid].lapsed) == 1
    statements.answer(p.prj, q, {"decision": "ACCEPT", "reason": "still real", **b}, RITA)       # the person binds it to what is in force now
    d.step()
    assert status(sid) == "SUBMITTED"


@pytest.mark.parametrize("answered", [False, True])
def test_a_stop_after_the_review_request_asks_no_second_time(sq, monkeypatch, answered):
    """The request was committed, the scenario's own record not: the open (or granted) request of this very test is taken up again."""
    p = world(sq)
    service(p, {V1: ["DEAD_CONTROL:add-expense"]}).validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV)
    d = ProductDefects(p.cp, p.prj)
    sid = sorted(d.phase2.suite(p.prj).entries)[0]                                # the only one a person reviews here
    d.review(sid, RITA, decision="ACCEPT", reason="real", **binding(p))

    def asks():
        with p.store.read() as u:
            return [a for a in ReadView(u).projections("approval") if a.data.get("kind") == "TEST_REVIEW"]

    class Stopped(BaseException):
        pass
    suite = type(d.phase2.suite(p.prj))

    def stop(self, e, **over):
        raise Stopped
    with monkeypatch.context() as m:
        m.setattr(suite, "_change", stop)
        with pytest.raises(Stopped):
            d.step()
    (first,) = asks()
    if answered:
        p.cp.approvals.grant(first.entity_id, RITA, first.data["binds_digest"])
    d = ProductDefects(p.cp, p.prj)
    d.step()
    e = d.phase2.suite(p.prj).entries[sid]
    assert [a.entity_id for a in asks()] == [first.entity_id] == [e.approval] and e.status == "SUBMITTED"
    if answered:
        d.step()
        assert d.phase2.suite(p.prj).entries[sid].status == "ADMITTED"


def test_a_persons_yes_to_a_scenario_reaches_the_service_with_their_signature(sq, monkeypatch, tmp_path):
    """DEC28-01: in an evaluation project too, whose operator leaves this review to a person, the owner is asked to sign, and what they signed
    goes to the verification controller's service, which takes no person's word without it."""
    import functools
    import json

    from asmh.evals.open_requests import put_otherwise
    from asmh.evals.protocol import protocol_digest
    from asmh.evals.operator import EvaluationOperator, HumanDecision, RuleCheck
    from tests.dev import test_p2_owner_round_questions as R
    from tests.dev.owner_signing import owner_key, owner_register
    proto, review = IF._eval_protocol()
    monkeypatch.setattr(IF, "to_requirements", functools.partial(IF.to_requirements, evaluation={
        "protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F"}))
    p = world(sq)
    service(p, {V1: ["DEAD_CONTROL:add-expense"]}).validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV)
    d = ProductDefects(p.cp, p.prj)
    sid = sorted(d.phase2.suite(p.prj).entries)[0]
    d.review(sid, RITA, decision="ACCEPT", reason="real", **binding(p))
    store, given = p.protected_store(p.prj), []

    class Service:
        def __getattr__(self, name):
            return getattr(store, name)

        def owner_questions(self, *, asked, keep):
            return {}

        def record_review(self, principal, handle, approval, *, signed=None):
            given.append(signed)
            if signed is None:
                raise PolicyDenied("a person's yes counts here with their own signature only")
            store.record_review(principal, handle, approval)
    remote = Service()
    p.cp.protected_store_of = lambda pid: remote
    d.step()
    e = d.phase2.suite(p.prj).entries[sid]
    ask = {**p.cp.approvals.record(e.approval), "id": e.approval}
    op = EvaluationOperator(p.store, RuleCheck(proto, review), test_facts=lambda *a: pytest.fail("the rule judges no scenario"), record=p.eng.put_record)
    assert not isinstance(op.decide(ask), HumanDecision) and [x.outcome for x in op.log] == ["LEFT_OPEN"]
    p.cp.owner_operations = R.OwnerOperations(p.cp, tmp_path / "state/owner-operations", trust_of=lambda: owner_register(R.KEY[0], owner_key()[0]),
                                              clock=lambda: R.datetime.now(R.timezone.utc))
    p.cp.directory.principals[R.KEY[1].identity] = {"kind": "human", "roles": ["owner", "reviewer"]}
    p.cp.owner_operations.step(p.prj)
    (row,) = json.loads((tmp_path / "state/owner-operations" / p.prj / "questions.json").read_text())["tests"]
    assert (row["test"], row["approval"]) == (e.handle, e.approval) and put_otherwise(p.cp, p.prj, ask)          # asked once, in the form that counts
    assert row["read"].endswith(f"controller_reading {e.handle}") and p.cp.test_reviews.unread(p.prj) == [e.handle]
    got, said, _signed, out = R._round(tmp_path, monkeypatch, "yes", "YES it finds the defect again")             # the owner's signing round
    assert out["delivered"] == got["items"] == [f"protected-test/{p.prj}/{e.handle}/{row['digest']}"] and e.handle in str(got["notes"])
    assert row["of"]["binds"]["artifact_digests"][0] in "".join(said) and "Not taken" in "".join(said)
    assert "applied" in p.cp.owner_operations.step(p.prj)[0]
    d.step()
    assert given and given[-1]["body"]["target"]["test"] == e.handle and d.phase2.suite(p.prj).entries[sid].status == "ADMITTED"


def test_one_scenario_the_store_refuses_keeps_no_other_and_no_route_waiting(sq, monkeypatch):
    p = world(sq)
    s = service(p, {V1: ["DEAD_CONTROL:add-expense", "DUPLICATE_EFFECT:create_expense"]})
    s.validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV)
    d = ProductDefects(p.cp, p.prj)
    ids = sorted(d.phase2.suite(p.prj).entries)
    for i in ids:
        d.review(i, RITA, decision="ACCEPT", reason="real", **binding(p))
    suite, real = type(d.phase2.suite(p.prj)), type(d.phase2.suite(p.prj)).submit

    def submit(self, store, sid, **kw):
        if sid == ids[0]:
            raise ValidationError("the store refuses this one")
        return real(self, store, sid, **kw)
    monkeypatch.setattr(suite, "submit", submit)
    out = d.step()
    assert [a for a in out if a["action"] == "WAITING"] == [{"action": "WAITING", "scenario": ids[0], "reason": "ValidationError: the store refuses this one"}]
    assert {d.phase2.suite(p.prj).entries[i].status for i in ids[1:]} == {"SUBMITTED"} and defect_tasks(p)


def test_the_maintenance_round_runs_the_defect_work_and_the_task_is_scheduled(sq):
    p = world(sq)
    s = service(p, {V1: ["DEAD_CONTROL:add-expense"]})
    s.validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV)
    jobs = p.cp.maintenance(p.prj)
    assert "product_defects" in jobs.jobs
    jobs.run_due()
    (t,) = [x for x in defect_tasks(p) if x.data["kind"] == "PLANNING"]
    p.tick()
    assert p.state("task", t.entity_id) == "LEASED"                                        # the scheduler admits and leases it
    # the planner of that task, and only of it, reads the defects it is asked to repair
    from asmh.context.task_context import TaskContext
    text = _items(TaskContext, p, t)
    assert "product-defects" in text and "DEAD" not in text["product-defects"]
    other = next(x for x in p.tasks("PLANNING") if x.entity_id != t.entity_id)
    assert "product-defects" not in _items(TaskContext, p, other)


def _items(cls, p, task):
    src = cls.__new__(cls)
    src.max_chars = 100_000
    with p.store.read() as u:
        return {i.ref: i.text
                for i in src._product_defects(u, p.prj, {}, thaw(task.data))}


def test_phase_1_has_no_job_no_scenario_and_no_route(sq):
    p = world(sq, phase=1)
    assert compose(p.cp) is None and "product_defects" not in p.cp.maintenance(p.prj).jobs
    with pytest.raises(Unavailable):
        ProductDefects(p.cp, p.prj)
    r = service(p, {V1: ["DEAD_CONTROL:add-expense"]}).validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV).record
    assert r["verdict"] == "FAIL" and "job" not in (r.get("exploration") or {})
    with p.store.read() as u:
        assert not list(ReadView(u).projections("record:regression_scenario"))
    assert defect_tasks(p) == []


def test_a_session_whose_runner_did_not_run_the_job_is_unverifiable(sq):
    p = world(sq)
    r = service(p, {}, run_job=False).validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV)
    assert r.verdict == "UNVERIFIABLE" and any("exploratory validation job: NOT_RUN" in x for x in r.record["reasons"])


def test_a_pass_on_the_defective_build_or_at_another_stage_closes_nothing(sq):
    p = world(sq)
    faults = {V1: ["DEAD_CONTROL:add-expense"]}
    s = service(p, faults)
    s.validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV)
    d = ProductDefects(p.cp, p.prj)
    d.step()
    faults.clear()                                            # the same build suddenly passes: not a later candidate
    assert s.validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV).verdict == "PASS"
    d.step()
    assert {r["status"] for r in d.routes().values()} == {"ROUTED"}
    s.validate(TPV.Snap(V2), RC, REQV, environment=ENV)     # another stage's session
    d.step()
    assert {r["status"] for r in d.routes().values()} == {"ROUTED"}


def test_a_denied_review_rejects_the_scenario_and_a_spec_gap_goes_to_clarification(sq):
    p = world(sq)
    s = service(p, {V1: ["DEAD_CONTROL:add-expense", "BROKEN_OP:list_expenses"]})
    s.validate(TPV.Snap(V1), "INCREMENT", REQV, environment=ENV)
    d = ProductDefects(p.cp, p.prj)
    d.step()
    a, b = sorted(i for i, e in d.phase2.suite(p.prj).entries.items() if e.scenario.get("form", "REPLAY") == "REPLAY")[:2]
    d.review(a, RITA, decision="ACCEPT", reason="r", **binding(p))
    d.step()
    e = d.phase2.suite(p.prj).entries[a]
    p.approvals.deny(e.approval, RITA)
    d.step()
    assert d.phase2.suite(p.prj).entries[a].status == "REJECTED"
    assert not p.protected_store(p.prj).usable_for_pass(e.handle)
    d.review(b, RITA, decision="SPEC_GAP", reason="the requirement does not say this")
    d.step()
    tid = next(t for t, x in d.tickets().items() if x["record"]["regression_test"] == b)
    assert d.routes()[tid]["route"] == "REQUIREMENT_CLARIFICATION"
    assert "ELICITATION" in {t.data["kind"] for t in defect_tasks(p)}


@pytest.mark.parametrize("record", ["regression_scenario", "defect_ticket", "defect_route"])
def test_altered_older_and_foreign_records_are_refused(sq, tmp_path, record):
    p = world(sq)
    s = service(p, {V1: ["DEAD_CONTROL:add-expense"], V3: ["DEAD_CONTROL:add-expense"]})
    cycle(p, s, TPV.Snap(V1), TPV.Snap(V2), "INCREMENT")
    assert ProductDefects(p.cp, "prj_01J0000000000000000000000Z").tickets() == {}             # another project: nothing
    import json
    db = sqlite3.connect(tmp_path / "p.db")
    row = _row(db, f"record:{record}")
    table, idc, col, rid, raw = row
    for change in (raw.replace(V1, "f" * 40), None):
        if change is None:                                                                    # the older copy, put back
            old = json.loads(raw)
            old["version"] = 1
            if record == "regression_scenario":
                old["status"], old["handle"], old["approval"], old["review"] = "PROPOSED", None, None, None
            else:
                old["status"] = {"defect_ticket": "CLOSED", "defect_route": "ROUTED"}[record]
            change = json.dumps(old)
        if change == raw:
            continue
        db.execute(f"UPDATE {table} SET {col}=? WHERE {idc}=?", (change, rid))
        db.commit()
        with pytest.raises((Conflict, AsmhError)):
            ProductDefects(p.cp, p.prj).step()
        db.execute(f"UPDATE {table} SET {col}=? WHERE {idc}=?", (raw, rid))
        db.commit()
    ProductDefects(p.cp, p.prj).step()
    db.close()


def _row(db, etype):
    for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        cols = [c[1] for c in db.execute(f"PRAGMA table_info({table})")]
        if {"entity_type", "entity_id"} <= set(cols) and "proj" in table:
            col = next(c for c in cols if c in ("data", "data_json", "body", "json"))
            rid, raw = db.execute(f"SELECT entity_id, {col} FROM {table} WHERE entity_type=? ORDER BY entity_id", (etype,)).fetchone()
            return table, "entity_id", col, rid, raw
    raise AssertionError("no projection table")


def _ui_design(p, rid):
    """The approved design declares pages: only then are they observed in the browser adapter (FR-VR-35)."""
    comp = compilation(p.prj, rid, [("TO-ADD", 2, [f"{rid}.AC1"])])
    comp["interfaces"] = [dict(i, kind="UI_VIEW") for i in comp["interfaces"]]
    with p.store.read() as u:
        (old,) = [x for x in u.projections.list("record:design_compilation") if x.data.get("project_id") == p.prj]
    IF.manual_design(p, comp, rid=old.entity_id, version=old.version, review=False)


@needs_grader
def test_the_real_product_on_the_composed_plane(tmp_path, producer, verifier):  # noqa: F811
    """The composed verification plane, Docker product sandbox and browser adapter: the exploratory job runs in every session, a
    seeded dead control becomes a defect with reproduction steps, and its admitted scenario is replayed on the fixed build."""
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "plane.db")
    try:
        p = IF.Platform(store, evidence=ev, directory=IF.OPERATOR_DIRECTORY, deployed_phase=2)
        rid, _task = IF.to_implementation(p)
        _ui_design(p, rid)
        plane = verification_plane(p.cp, p.prj, **_ports(p, ev, tmp_path, services_of=lambda pid: SERVICES))
        s = plane.product.service(p.prj)
        assert s.phase2 is not None and plane.product.environment(p.prj)["phase2"]["exploration"]
        m = TPA.at_manifest()
        s.registry.attest_obligations(m["journeys"] + m["checks"], QUINN)
        s.registry.register(m, REQV, produced_by=TPV.AGENT)
        for n in ("bad", "good"):
            (tmp_path / n).mkdir()
        _d, sid, first, later = cycle(p, s, TPA.snapshot(tmp_path / "bad", "dead_control"), TPA.snapshot(tmp_path / "good"), RC)
        for sess in (first, later):
            b = s.store.get({"kind": "service", "id": "asmh-verification-controller"}, "evidence", sess.record["evidence_digest"],
                            purpose="gate")
            assert b["exploration"]["job"]["actions"] > 0 and b["exploration"]["job"]["model_usage"] in (None, 0, {}, [])
        assert b["replays"][sid]["outcome"] == "NOT_RECURRED" and b["replays"][sid]["admitted"]
        steps = {t.record["class"]: t.record["reproduction"] for t in s.tickets.values()}
        assert steps["CONTROL_NO_EFFECT"]
    finally:
        store.close()
        ev.close()


def test_the_store_in_memory_and_an_unknown_ticket_change_nothing():
    p = world(InMemoryStateStore())
    d = ProductDefects(p.cp, p.prj)
    assert d.step() == [] and d.tickets() == {} and defect_tasks(p) == []                  # empty: no task is invented


def test_a_person_withdraws_a_test_that_no_longer_applies_only_after_its_ticket_closed(sq):
    """CR-0068: who, why, when and which test are kept; the session no longer replays it and names it."""
    from asmh.core.api import Conflict
    p = world(sq)
    s = service(p, {V1: ["DEAD_CONTROL:add-expense"]})
    snap = TPV.Snap(V1)
    d, sid, _f, later = cycle(p, s, snap, TPV.Snap(V2), "INCREMENT")
    fixed, d._fix = d._fix, lambda *_a, **_k: None                                               # no later build passed without the defect yet
    with pytest.raises(Conflict, match="the defect is OPEN"):
        d.withdraw(sid, RITA, reason="the button was removed")
    d._fix = fixed
    gone = lambda a: {"status": "FAIL", "error": "no such control"} if a.get("control") == "add-expense" else {"status": "PASS"}  # noqa: E731
    before = d.phase2.identity(TPV.SIM_MANIFEST, d.phase2.withdrawn(p.prj))
    for who, why, err in ((RITA, " ", ValidationError), ({"kind": "agent_role", "id": "builder-1"}, "gone", PolicyDenied),
                          ({"kind": "service", "id": "asmh-verification-controller"}, "gone", PolicyDenied)):
        with pytest.raises(err):
            d.withdraw(sid, who, reason=why)
    assert sid in d.phase2._replays(p.prj, set(), gone, TPV.SIM_MANIFEST)
    handle, store = d.phase2.suite(p.prj).entries[sid].handle, p.protected_store(p.prj)      # a changed requirement retires no scenario
    assert handle not in store.requirement_superseded({"kind": "service", "id": "asmh-verification-controller"}, binding(p)["criterion"].split(".")[0])
    assert store.usable_for_pass(handle)
    w = d.withdraw(sid, RITA, reason="the button was removed on purpose")
    e = d.phase2.suite(p.prj).entries[sid]                                                 # read again from the committed record
    assert e.status == "WITHDRAWN" and e.withdrawal == w and w["by"]["id"] == RITA["id"] and w["test"] == e.handle and w["digest"] == e.scenario["digest"]
    assert e.review["decision"] == "ACCEPT"
    with pytest.raises(ValidationError):
        d.withdraw(sid, RITA, reason="again")
    assert sid not in d.phase2._replays(p.prj, {sid}, gone, TPV.SIM_MANIFEST) and d.phase2.withdrawn(p.prj) == [sid]
    assert d.phase2.identity(TPV.SIM_MANIFEST, [sid]) != before                             # an older session is judged again
    after = s.validate(TPV.Snap(V3), "INCREMENT", REQV, environment=ENV)
    assert after.verdict == "PASS" and later.verdict == "PASS"
    bundle = s.store.get({"kind": "service", "id": "asmh-verification-controller"}, "evidence", after.record["evidence_digest"], purpose="t")
    assert bundle["exploration"]["job"]["withdrawn_regressions"] == [sid]


@pytest.mark.parametrize("review", ["ACCEPT", "REJECT", "SPEC_GAP", "DENIED"])
@pytest.mark.parametrize("other_defect", [False, True])
def test_a_control_removed_as_the_repair_lets_a_person_withdraw_once_the_rest_of_the_build_passed(sq, monkeypatch, other_defect, review):
    """CR-0068, the owner's answer to W3 of review 6: no build ever passes the test again, so the rest of the build decides."""
    import copy
    less = TPV.RPV.SAMPLE_PRODUCT
    had = TPV.full(copy.deepcopy(dict(TPV.SIM_MANIFEST)))
    had["interfaces"]["pages"]["expenses"].append({"id": "quick-add", "api": "create_expense"})
    faults = {V1: ["DEAD_CONTROL:quick-add"], V3: ["DEAD_CONTROL:add-expense"] if other_defect else []}

    def runner(snapshot, m, packaged, extend=None):
        base = {**less, "interfaces": had["interfaces"]} if snapshot.commit == V1 else less
        product = TPV.RPV.SimProduct(base, set(faults[snapshot.commit]), packaged=packaged)
        obs = J.validate(m, product.act)
        extend(obs, product.act, m)
        return obs, J.derive_product_verdict(obs, m), TPV.SEP, f"art:{snapshot.commit}", []
    monkeypatch.setattr(sys.modules[__name__], "sim", lambda *_a, **_k: runner)
    p = world(sq)
    s = service(p, {}, manifest=had)
    judge = lambda commit: s.validate(TPV.Snap(commit), "INCREMENT", REQV, environment=ENV)  # noqa: E731
    first = judge(V1)
    d = ProductDefects(p.cp, p.prj)
    (sid,) = [d.tickets()[t]["record"]["regression_test"] for t in first.record["defect_tickets"]]
    d.step()
    if review in ("REJECT", "SPEC_GAP"):                                                      # W6 of review 6: nobody could end these
        d.review(sid, RITA, decision=review, reason="no test needed")
    else:
        d.review(sid, RITA, decision="ACCEPT", reason="real", **binding(p))
        d.step()
        if review == "ACCEPT":
            grant(p, sid)
        else:
            p.approvals.deny(d.phase2.suite(p.prj).entries[sid].approval, RITA)
    d.step()
    assert d.phase2.suite(p.prj).entries[sid].status == ("ADMITTED" if review == "ACCEPT" else "REJECTED")
    with pytest.raises(Conflict, match="the defect is OPEN"):                                 # no later build at all
        d.withdraw(sid, RITA, reason="the button was removed")
    s.registry.register(TPV.SIM_MANIFEST, REQV, produced_by=TPV.AGENT)
    later = judge(V3)
    if other_defect:
        assert later.verdict == "FAIL"
        with pytest.raises(Conflict, match="the defect is OPEN"):
            d.withdraw(sid, RITA, reason="the button was removed")
        return
    assert later.verdict == "UNVERIFIABLE" and f"asmh regressions withdraw {p.prj} {sid}" in str(later.record["reasons"])
    with pytest.raises(PolicyDenied):
        d.withdraw(sid, {"kind": "agent_role", "id": "builder-1"}, reason="the button was removed")
    assert d.withdraw(sid, RITA, reason="the button was removed")["digest"]
    e = d.phase2.suite(p.prj).entries[sid]                                                    # the person's review stays on record
    assert e.status == "WITHDRAWN" and e.review["decision"] == ("ACCEPT" if review == "DENIED" else review)
    assert judge(V3).verdict == "PASS"


def test_a_removed_control_blocks_no_build_after_the_withdrawal_and_a_returning_defect_gets_a_new_test(sq, monkeypatch):
    """CR-0068, the case it was written for (review 6, W1 and W2): repaired in v2, removed on purpose in v3."""
    import copy
    less = TPV.RPV.SAMPLE_PRODUCT
    more = copy.deepcopy(less)
    more["interfaces"]["pages"]["expenses"].append({"id": "quick-add", "api": "create_expense"})
    had = TPV.full(copy.deepcopy(dict(TPV.SIM_MANIFEST)))
    had["interfaces"]["pages"] = copy.deepcopy(more["interfaces"]["pages"])
    faults = {V1: ["DEAD_CONTROL:quick-add"], V4: ["DEAD_CONTROL:quick-add"]}

    def runner(snapshot, m, packaged, extend=None):
        product = TPV.RPV.SimProduct(less if snapshot.commit == V3 else more, set(faults.get(snapshot.commit, ())), packaged=packaged)
        obs = J.validate(m, product.act)
        extend(obs, product.act, m)
        return obs, J.derive_product_verdict(obs, m), TPV.SEP, f"art:{snapshot.commit}", []
    monkeypatch.setattr(sys.modules[__name__], "sim", lambda *_a, **_k: runner)
    p = world(sq)
    s = service(p, {}, manifest=had)
    judge = lambda svc, commit: svc.validate(TPV.Snap(commit), "INCREMENT", REQV, environment=ENV)  # noqa: E731
    d, sid, _f, _l = cycle(p, s, TPV.Snap(V1), TPV.Snap(V2), "INCREMENT")
    s.registry.register(TPV.SIM_MANIFEST, REQV, produced_by=TPV.AGENT)                      # the removal is in the approved manifest
    before = judge(s, V3)
    assert before.verdict == "UNVERIFIABLE" and "withdraw" in str(before.record["reasons"])
    d.withdraw(sid, RITA, reason="the button was removed on purpose")
    for svc in (s, service(p, {}, register=False)):                                          # also read again from the store
        after = judge(svc, V3)
        assert after.verdict == "PASS", after.record["reasons"]
    s.registry.register(had, REQV, produced_by=TPV.AGENT)
    back = judge(s, V4)
    (tid,) = back.record["defect_tickets"]
    new = d.tickets()[tid]["record"]["regression_test"]
    assert back.verdict == "FAIL" and new != sid
    assert {i: e.status for i, e in d.phase2.suite(p.prj).entries.items()} == {sid: "WITHDRAWN", new: "PROPOSED"}
    d.step()
    assert d.routes()[tid]["status"] == "ROUTED"
    d.review(new, RITA, decision="ACCEPT", reason="it is offered again", **binding(p))
    d.step()
    grant(p, new)
    d.step()
    assert d.phase2.suite(p.prj).entries[new].status == "ADMITTED"
    assert judge(s, V5).verdict == "PASS"
