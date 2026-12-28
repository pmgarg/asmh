"""CR-0077 (P2B-04): a person records that an exploration finding is no defect. On the composed plane, with the simulated product."""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import pytest

from asmh.arch.api import current_design_record, design_record_digest
from asmh.core.api import PolicyDenied, ReadView, Unavailable, ValidationError, new_id
from asmh.evals.reviewers import ReviewerRegister
from asmh.sched import phase2_product as PP
from asmh.verify import controller_phase2 as C2
from asmh.verify import explorer_job as EJ
from asmh.verify import journeys as J
from asmh.verify import regression_scenarios as RS
from asmh.verify.phase2_product import deciders, session_identity, session_verdict
from asmh.verify.product_loop import requirements_view
from tests.dev import test_product_validation as TPV
from tests.dev.test_p2_product_defects import ENV, REQV, RITA, V1, V2, V3, defect_tasks, service, sq, world  # noqa: F401

OWNER = {"kind": "human", "id": "olivia"}
FALSE = {"class": "CONTROL_NO_EFFECT", "where": "add-expense", "mandatory": True, "detail": "", "reproduction": [
    {"action": {"op": "click", "control": "add-expense"}, "observation": {"status": "PASS"}}]}


SIGNED = "sha256:" + "5" * 64                # the digest of the signed decision that carries the word
SHOWN = {"basis": "IFC-1", "signed": SIGNED, "covers": ["sha256:" + "6" * 64], "observed": {"sessions": [{"session": "pvs-1", "evidence": "sha256:" + "1" * 64, "candidate": V1}]}}


def stand_in(faults, finding=FALSE):
    """The simulated product; for a commit of ``faults`` its exploration also reports the finding that is no defect (and what else is wrong)."""
    def run(snapshot, m, packaged, extend=None):
        p = TPV.RPV.SimProduct(TPV.RPV.SAMPLE_PRODUCT, set(faults.get(snapshot.commit, ())), packaged=packaged)
        obs = J.validate(m, p.act)
        if snapshot.commit in faults:
            obs["exploration"]["findings"].append(copy.deepcopy(finding))
        extend(obs, p.act, m)
        return obs, J.derive_product_verdict(obs, m), TPV.SEP, f"art:{snapshot.commit}", []
    return run


def _judge(s, commit):
    return s.validate(TPV.Snap(commit), "INCREMENT", REQV, environment={**ENV, "phase2": s.phase2.identity(None, (), deciders(s.phase2.no_defects(s.project_id)))})


@pytest.fixture
def plane(sq, monkeypatch):  # noqa: F811
    p, versions = world(sq), {"design": 1, "requirements": [{"id": "req_x", "version": 1}]}
    monkeypatch.setattr(PP, "versions_in_force", lambda _cp, _pid: dict(versions))
    monkeypatch.setattr(p.cp, "_approved_criteria", lambda _pid: ["req_x.AC1"])
    monkeypatch.setattr(p.cp, "_compilation", lambda _pid: {"version": 1, "interfaces": [{"id": "IFC-1"}], "requirement_versions": []})
    return p, versions


def _svc(p, faults, finding=FALSE, **kw):
    s = service(p, {}, **kw)
    s.runner = stand_in(faults, finding)
    return s


def _dead(p):
    s = _svc(p, {V1: ()})
    first = _judge(s, V1)
    assert first.verdict == "FAIL"
    d = PP.ProductDefects(p.cp, p.prj)
    d.step()
    return s, d, first


def test_a_decided_finding_stays_on_record_and_fails_no_build_while_the_versions_hold(plane):
    p, versions = plane
    s, d, first = _dead(p)
    for sid, e in list(d.phase2.suite(p.prj).entries.items()):
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="the button is disabled until the form is filled in", basis="req_x.AC1", signed=SIGNED)
    d.step()
    assert {t["status"] for t in d.tickets().values()} == {"CLOSED"} and {r["status"] for r in d.routes().values()} == {"CLOSED"}
    n = len(defect_tasks(p))
    s2 = _svc(p, {V2: ()}, register=False)
    second = _judge(s2, V2)
    assert second.verdict == "PASS" and not second.record["defect_tickets"], second.record["reasons"]
    assert second.record["binding"]["environment"] != first.record["binding"]["environment"]
    said, plan = s2.phase2.no_defects(p.prj), json.loads(json.dumps(s2.phase2.plan(p.prj, ())))           # the verification service has the plan only
    assert said and session_identity(None, plan) == s2.phase2.identity(None, (), deciders(said)) != s2.phase2.identity(None)
    d.step()
    assert len(defect_tasks(p)) == n and {t["status"] for t in d.tickets().values()} == {"CLOSED"}
    versions["design"] = 2                                            # another design: the finding counts again, and a person is asked again
    third = _judge(_svc(p, {V3: ()}, register=False), V3)
    assert third.verdict == "FAIL" and third.record["defect_tickets"]
    d.step()
    assert any(e.status == "PROPOSED" for e in d.phase2.suite(p.prj).entries.values()) and len(defect_tasks(p)) > n


def test_only_a_person_decides_and_only_the_owner_on_a_severe_one(plane):
    p, _versions = plane
    s, d, _first = _dead(p)
    entries = d.phase2.suite(p.prj).entries
    sid = next(iter(sorted(entries)))
    with pytest.raises(PolicyDenied):
        d.review(sid, {"kind": "agent_role", "id": "builder-1"}, decision="NOT_A_DEFECT", reason="fine", basis="IFC-1", signed=SIGNED)
    with pytest.raises(ValidationError, match="reason"):
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason=" ", basis="IFC-1", signed=SIGNED)
    suite = d.phase2.suite(p.prj)
    e = suite.entries[sid]
    for cls, who, want in (("SERVER_ERROR", RITA, PolicyDenied), ("JOURNEY_FAILED", OWNER, ValidationError), ("CHECK_FAILED", OWNER, ValidationError),
                           ("START_FAILURE", OWNER, ValidationError)):
        e.scenario["class"] = cls
        with pytest.raises(want, match="CR-0077"):
            suite.review(sid, who, decision="NOT_A_DEFECT", reason="fine", **SHOWN, versions={"design": 1})
    e.scenario["class"] = "VIEW_MISMATCH"
    with pytest.raises(ValidationError, match="no design in force"):
        suite.review(sid, RITA, decision="NOT_A_DEFECT", reason="fine", **SHOWN, versions=None)
    assert suite.review(sid, RITA, decision="NOT_A_DEFECT", reason="fine", **SHOWN, versions={"design": 1})["decision"] == "NOT_A_DEFECT"


def test_a_decided_finding_hides_no_other_one_and_no_unfinished_exploration(plane):
    p, _versions = plane
    s, d, _first = _dead(p)
    for sid in list(d.phase2.suite(p.prj).entries):
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="as designed", basis="IFC-1", signed=SIGNED)
    d.step()
    other = _judge(_svc(p, {V2: ["LOST_ON_RESTART"]}, register=False), V2)
    assert other.verdict == "FAIL" and other.record["defect_tickets"], other.record["reasons"]
    obs = {"phases": {"START": "PASS"}, "exploration": {"job": {"format": "x"}, "incomplete": True, "findings": [
        {"class": "CONTROL_NO_EFFECT", "where": "add", "mandatory": False, "no_defect": "RT-1"}]}}
    assert any("NOT_RUN to completion" in r for r in session_verdict(obs, {"verdict": "PASS", "reasons": []})["reasons"])


def test_the_decision_names_its_basis_and_the_signed_sessions_and_candidates_it_is_about(plane):
    p, versions = plane
    _s, d, first = _dead(p)
    sid = next(iter(sorted(d.phase2.suite(p.prj).entries)))
    for basis in (None, "", "req_y.AC1"):
        with pytest.raises(ValidationError, match="CR-0077"):
            d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="as designed", basis=basis, signed=SIGNED)
    got = d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="as designed", basis="req_x.AC1", signed=SIGNED)
    assert got["basis"] == "req_x.AC1" and got["versions"] == versions
    assert got["observed"]["sessions"] == [{"session": first.id, "evidence": first.record["evidence_digest"], "candidate": V1}]


@pytest.mark.parametrize("got", [{"status": "PASS", "code": 500}, {"status": "UNKNOWN"}])
def test_another_answer_at_the_same_place_is_not_the_decided_finding(plane, got):
    p, _versions = plane
    _s, d, _first = _dead(p)
    for sid in list(d.phase2.suite(p.prj).entries):
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="as designed", basis="IFC-1", signed=SIGNED)
    d.step()
    other = {**FALSE, "reproduction": [{"action": {"op": "click", "control": "add-expense"}, "observation": got}]}
    assert _judge(_svc(p, {V2: ()}, finding=other, register=False), V2).verdict == "FAIL"


def test_a_finding_beside_a_failed_mandatory_check_cannot_be_called_no_defect(plane, monkeypatch):
    """A genuine mandatory defect is repaired, never explained away beside a finding."""
    p, _versions = plane
    _s, d, first = _dead(p)
    sid = next(iter(sorted(d.phase2.suite(p.prj).entries)))
    real = d.tickets()
    failed = {"class": "CHECK_FAILED", "where": "add-1", "mandatory": True, "occurrences": [{"session": first.id}], "regression_test": "RT-other"}
    monkeypatch.setattr(PP.ProductDefects, "tickets", lambda self: {**real, "dt-9": {"record": failed, "status": "OPEN"}})
    with pytest.raises(ValidationError, match="repaired first: CHECK_FAILED add-1"):
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="as designed", basis="IFC-1", signed=SIGNED)
    failed["mandatory"] = False
    assert d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="as designed", basis="IFC-1", signed=SIGNED)["decision"] == "NOT_A_DEFECT"


def _step(action, observation):
    return {"action": action, "observation": observation}


def _found(cls, where, *steps, detail="", **kw):
    return {"class": cls, "where": where, "mandatory": True, "detail": detail, "reproduction": list(steps), **kw}


def _call(args):
    return _found("CRASH", "call:mean", _step({"op": "call", "fn": "mean", "args": args}, {"outcome": "CRASH", "signal": 11}), source="native")


SEARCH, CREATE = {"op": "api", "name": "search", "body": {}}, {"op": "api", "name": "create"}
WRITE, SEEN = {"op": "api", "name": "create", "body": {"n": "milk"}}, {"op": "api", "name": "list"}


@pytest.mark.parametrize("first, second", [
    pytest.param(_call([None]), _call([[1.0, 2.0]]), id="a crash on other arguments"),
    pytest.param(_found("CRASH", "cli:tool", _step({"op": "cli", "command": "tool", "args": ["--odd"]}, {"exit_code": 139, "signal": 11})),
                 _found("CRASH", "cli:tool", _step({"op": "cli", "command": "tool", "args": ["a.csv"]}, {"exit_code": 139, "signal": 11})), id="a command"),
    pytest.param(_found("SERVER_ERROR", "create", _step({**CREATE, "body": {"n": "x" * 50}}, {"status": "FAIL", "code": 500})),
                 _found("SERVER_ERROR", "create", _step({**CREATE, "body": {"n": "milk"}}, {"status": "FAIL", "code": 500})), id="another body"),
    pytest.param(_found("VIEW_MISMATCH", "view search", _step(SEARCH, {"status": "PASS", "code": 200, "body": [{"id": "e1", "amount": 5}]})),
                 _found("VIEW_MISMATCH", "view search", _step(SEARCH, {"status": "PASS", "code": 200, "body": [{"id": "e1", "amount": -1}]})), id="another content"),
    pytest.param(_found("VIEW_MISMATCH", "create", _step(SEARCH, {"code": 200}), detail="[('search', 'e1', 'missing')]"),
                 _found("VIEW_MISMATCH", "create", _step(SEARCH, {"code": 200}), detail="[('search', None, 'every amount is wrong')]"), id="another reason"),
    pytest.param(_found("NOT_PERSISTED", "create", _step(WRITE, {"code": 201, "id": "e1"}), _step(SEEN, {"code": 200, "body": []})),
                 _found("NOT_PERSISTED", "create", _step({**WRITE, "body": {"n": "eggs"}}, {"code": 201, "id": "e1"}), _step(SEEN, {"code": 200, "body": []})),
                 id="another record is lost, and the view that shows it answers the same")])
def test_another_fault_at_the_same_place_is_never_hidden_by_the_decision(plane, first, second):
    """V-UE-01: the last action WITH its input, the whole answer and what the check said."""
    p, _versions = plane
    d = PP.ProductDefects(p.cp, p.prj)
    assert _judge(_svc(p, {V1: ()}, finding=first), V1).verdict == "FAIL"
    d.step()
    for sid in list(d.phase2.suite(p.prj).entries):
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="as designed for this input", basis="IFC-1", signed=SIGNED)
    d.step()
    assert _judge(_svc(p, {V2: ()}, finding=first, register=False), V2).verdict == "PASS"
    assert _judge(_svc(p, {V3: ()}, finding=second, register=False), V3).verdict == "FAIL"


def test_every_observation_the_decision_covers_is_shown_and_no_other_one_is_covered(plane, monkeypatch):
    """V-UE-01: two crashes of one function in one session are one ticket; the person sees both, and a third one counts."""
    p, _versions = plane
    d = PP.ProductDefects(p.cp, p.prj)

    def judge(commit, *calls, **kw):
        s = _svc(p, {commit: ()}, finding=calls[0], **kw)
        one = s.runner

        def run(snapshot, m, packaged, extend=None):
            def more(obs, act, mm):
                obs["exploration"]["findings"] += [copy.deepcopy(c) for c in calls[1:]]
                extend(obs, act, mm)
            return one(snapshot, m, packaged, more)
        s.runner = run
        return _judge(s, commit)
    assert judge(V1, _call([None]), _call([[1.0, 2.0]])).verdict == "FAIL"
    d.step()
    (sid,) = d.phase2.suite(p.prj).entries
    shown = p.cp.phase2.statements._shown(p.prj, sid)["no_defect"]["covers"]
    assert [o["steps"][-1]["action"]["args"] for o in shown] == [[None], [[1.0, 2.0]]]
    got = d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="outside the interface", basis="IFC-1", signed=SIGNED)
    assert got["covers"] == sorted(o["seen"] for o in shown) and got["signed"] == SIGNED
    d.step()
    assert judge(V2, _call([None]), _call([[1.0, 2.0]]), register=False).verdict == "PASS"
    assert judge(V3, _call([None]), _call([[3.0]]), register=False).verdict == "FAIL"


def test_the_exploration_hands_over_every_time_it_went_wrong_at_the_place():
    """V-UE-01: a finding holds one observation per class and place; the others at that place are kept with it, each once."""
    api = [{"name": "create", "entity": "item", "effect": "create", "required": ["n"], "http": {"method": "POST", "path": "/items"}}]
    bodies = [{"n": "milk"}, {"n": ""}, {"n": "milk"}, {"n": "x" * 2048}]
    log = [{"i": i, "action": {**CREATE, "body": b}, "observation": {"status": "FAIL", "code": 500 if b["n"] != "" else 400}, "digest": f"d{i}"}
           for i, b in enumerate(bodies)]
    every = EJ.every_observation("SERVER_ERROR", "create", log, {"api": api, "pages": {}})
    f = _found("SERVER_ERROR", "create", every[0][-1])
    RS.with_observations(f, every)
    assert [o[-1]["action"]["body"] for o in RS.observations(f["reproduction"])] == [{"n": "milk"}, {"n": "x" * 2048}]
    many = _found("SERVER_ERROR", "create", _step(CREATE, {"code": 500}))
    RS.with_observations(many, [[_step({**CREATE, "body": {"n": str(i)}}, {"code": 500})] for i in range(500)])
    assert len(RS.observations(many["reproduction"])) == RS.MAX_OBSERVATIONS + 1            # one more than a person can decide about


@pytest.mark.parametrize("a, b, same", [
    ({"id": "9f1c", "at": "2026-12-27T01:02:03Z", "n": "milk"}, {"id": "77ab", "at": "2026-12-28T10:00:00.123+00:00", "n": "milk"}, True),
    ({"day": "2026-12-27", "ms": 1798333323000}, {"day": "2026-12-28", "ms": "1798452000.25"}, True),
    ({"at": "2026-12-27T01:02:03Z"}, {"at": "2026-12-27T01:02:03Z"}, False), ({"at": "1970-01-01"}, {"at": "2026-12-28"}, False),
    ({"due": "2026-02-30"}, {"due": "2026-02-28"}, False), ({"host": "a", "digest": "x"}, {"host": "b", "digest": "y"}, False),
    ({"rows": ["k3x9q2", "k3x9q3"], "id": "k3x9q2"}, {"rows": ["k3x9q2", "k3x9q3"], "id": "k3x9q3"}, False),
    ({"rows": ["k3x9q2"], "records": {"k3x9q2": {"id": "k3x9q2", "n": "milk"}}}, {"rows": ["zz81mm"], "records": {"zz81mm": {"id": "zz81mm", "n": "milk"}}}, True),
    ({"stderr": "fault at 0x7ffe7f10 in /tmp/s1/x", "url": "http://localhost:4123/a"}, {"stderr": "fault at 0x7ffe9a00 in /tmp/s2/y", "url": "http://localhost:51234/a"}, True),
    ({"rows": ["k3x9q2"], "records": {"k3x9q2": {"n": "milk"}}}, {"rows": ["k3x9q2"], "records": {"k3x9q2": {"n": "eggs"}}}, False),
    ({"code": 200, "body": [{"id": 1}]}, {"code": 200, "body": [{"id": 1}, {"id": 2}]}, False), ({"total": 12}, {"total": 13}, False)])
def test_only_what_two_runs_of_one_product_answer_differently_is_left_out(a, b, same):
    """V-WD-02: the clock of the product is left out of an answer only where it tells the time of that exploration."""
    runs = ([1798333300, 1798333330], [1798451990, 1798452010])                            # 2026-12-27 01:01:40 and 2026-12-28 09:59:50
    one, two = (RS.seen("VIEW_MISMATCH", "list", [{**_step(SEEN, {"status": "PASS", "body": x, "latency_ms": at[0]}), "at": at}]) for x, at in zip((a, b), runs))
    assert (one == two) is same


@pytest.mark.parametrize("a, b", [
    ({"due": "2026-02-30"}, {"due": "2026-02-28"}), ({"host": ""}, {"host": "db1"}), ({"at": "x"}, {"at": "12:30"}), ({"i": -1}, {"i": 1}), ({"n": 1500000000}, {"n": 1500000001}),
    ({"path": "/tmp/in/broken.csv"}, {"path": "/tmp/in/good.csv"}), ({"addr": "0x0"}, {"addr": "0x7f"}), ({"digest": "bad"}, {"digest": "good"}), ({"mem_mb": -1}, {"mem_mb": 5}),
    ({"url": "http://localhost:9999/"}, {"url": "http://localhost:8080/"}), ({"id": "k3x9q2"}, {"id": "k3x9q9"}),
    ({"ref": "00000000-0000-0000-0000-000000000000"}, {"ref": "9f1c2d3e-0000-4000-8000-000000000001"})])
def test_an_input_is_compared_as_it_was_sent(a, b):
    """V-WD-02: only an id that the product had given before is left out of an input."""
    one, two = (RS.seen("SERVER_ERROR", "create", [{**_step({**CREATE, "body": x}, {"code": 500}), "at": [0, 4000000000]}]) for x in (a, b))
    assert one != two
    one, two = (RS.seen("SERVER_ERROR", "edit", [_step(CREATE, {"code": 201, "id": i}), _step({**CREATE, "name": "edit", "body": {"id": i, **a}}, {"code": 500})])
                for i in ("p7", "p8"))
    assert one == two


@pytest.mark.parametrize("kind, changes", [("action", True), ("list", False)])
def test_an_operation_without_a_body_is_an_input_unless_the_interface_calls_it_a_question(kind, changes):
    """V-YB-01: POST /clear sends nothing and changes everything; what it left out of the evidence was not compared."""
    api = [{"name": "create", "kind": "create", "entity": "item", "required": ["n"], "http": {"method": "POST", "path": "/items"}},
           {"name": "list", "kind": "list", "entity": "item", "http": {"method": "GET", "path": "/items"}},
           {"name": "between", "kind": kind, "entity": "item", "http": {"method": "POST", "path": "/clear"}}]

    def shown(*steps):
        log = [{"i": i, "action": a, "observation": o, "digest": f"d{i}"} for i, (a, o) in enumerate(steps)]
        (every,) = EJ.every_observation("NOT_PERSISTED", "create", log, {"api": api, "pages": {}}, [1798333300 + i for i in range(len(log))])
        return [e["action"]["name"] for e in every]
    ask = {"op": "api", "name": "list", "body": {}}
    made = ({"op": "api", "name": "create", "body": {"n": "milk"}}, {"status": "PASS", "code": 201, "id": "rec-77"})
    got = shown((ask, {"status": "PASS", "code": 200, "items": ["rec-10"]}), made, ({**ask, "name": "between"}, {"status": "PASS", "code": 200}),
                (ask, {"status": "PASS", "code": 200, "items": []}))
    assert ("between" in got) is changes and got[-1] == "list", got


def test_every_step_the_finding_rests_on_is_compared():
    """V-WD-02: of a mismatch between two views the wrong one can be the first."""
    api = [{"name": "create", "entity": "item", "effect": "create", "required": ["n"], "http": {"method": "POST", "path": "/items"}}]

    def of(rows, rid):
        steps = [_step({**CREATE, "body": {"n": "milk"}}, {"code": 201, "id": rid}), _step(SEEN, {"code": 200, "body": rows}), _step({"op": "db", "entity": "item"}, {"rows": [rid]})]
        return RS.seen("VIEW_MISMATCH", "view list", steps)
    assert of([], "item-1") == of([], "item-9") != of([{"id": "item-9", "n": "eggs"}], "item-9")
    log = [{"i": 0, "action": {**CREATE, "body": {"n": "milk"}}, "observation": {"code": 201, "id": "p7"}},
           {"i": 1, "action": {**CREATE, "body": {"id": "p7", "n": ""}}, "observation": {"status": "FAIL", "code": 500}}]
    (o,) = EJ.every_observation("SERVER_ERROR", "create", log, {"api": api, "pages": {}}, [100, 104])
    assert [(s["i"], s["given"], s["at"]) for s in o] == [(1, ["p7"], [100, 104])]


def test_no_statement_without_a_signature_calls_a_finding_no_defect(plane):
    """V-UE-02: a request through the API or the command line carries no signature, whoever wrote it."""
    p, _versions = plane
    _s, d, _first = _dead(p)
    sid = next(iter(sorted(d.phase2.suite(p.prj).entries)))
    said = {"decision": "NOT_A_DEFECT", "reason": "fine", "basis": "IFC-1"}
    p.eng.put_record("project_request", new_id("art"), {"project_id": p.prj, "status": "SUBMITTED", "submitted_by": RITA,
                                                        "change_of": f"regression_scenario/{sid}", "text": json.dumps(said)},
                     project_id=p.prj, actor=RITA, idempotency_key="u1")
    out = p.cp.phase2.statements.step(p.prj)
    assert out[0]["action"] == "STATEMENT_REFUSED" and "with a signature" in out[0]["reason"] and d.phase2.suite(p.prj).entries[sid].status == "PROPOSED"
    for signed in (None, "", "yes", "sha256:12"):
        with pytest.raises(PolicyDenied, match="with a signature"):
            d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="fine", basis="IFC-1", signed=signed)
    p.cp.phase2.statements.answer(p.prj, {"kind": "REGRESSION_SCENARIO", "id": sid, "content": {"id": sid}}, said, OWNER, signed=SIGNED)
    assert d.phase2.suite(p.prj).entries[sid].review["signed"] == SIGNED


# ------------------------------------------------------------------------ the verification service checks each decision itself (clause 7)
def sign(r, packet, verdict, statement=None, at=None):
    """The owner's signed answer to a packet, laid where the run reads it."""
    from asmh.evals import approval_review as AR
    from asmh.evals.reviewers import load_credential
    from tests.dev import test_cp23_trial_requirement_review as RR
    cred = load_credential(r.cred)
    body = AR.decision_body(packet, verdict, identity=cred.identity, role=cred.role, key_id=cred.key_id, statement=statement, reviewed_at=at)
    said = AR.sign_decision(body, cred, RR._confirm)
    (r.reviews / "approvals" / packet["approval_id"] / "decision.json").write_text(json.dumps(said))
    return said


def sign_design(p, r, at="2026-12-28T01:00:00Z"):
    """The owner approves the design in force in the signing round, as the design stage asks for it."""
    with p.store.read() as u:
        d = current_design_record(ReadView(u), p.prj)
    a = p.cp.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW", "target": f"artifact/{d.entity_id}"},
                               binds={"artifact_digests": [design_record_digest(d.data)]}, subject=("artifact", d.entity_id), requested_by={"id": "asmh-control-plane", "kind": "service"},
                               required_role="reviewer", authors=["system-designer"], idempotency_key=f"signed-review:{at}:{d.version}")
    r.turn()
    aid = a
    sign(r, json.loads((r.reviews / "approvals" / aid / "packet.json").read_text()), "APPROVE", at=at)
    r.turn()
    assert p.state("approval", aid) == "GRANTED", r.port.refused
    return design_record_digest(d.data)


@pytest.fixture(params=["first question"])
def signed_no_defect(tmp_path, request):
    """A finding of the exploration that the owner decided in the signing round, and what the plane hands a verification service about it."""
    from asmh.core.api import InMemoryStateStore
    from tests.dev import test_p2_internal_review_round_routes as R
    p = R.TD.world(InMemoryStateStore())
    p.cp.directory.principals[R.OWNER] = {"kind": "human", "roles": ["owner", "reviewer"]}
    r = R.Round(p, tmp_path)
    design = sign_design(p, r)
    _judge(_svc(p, {V1: ()}), V1)
    PP.ProductDefects(p.cp, p.prj).step()
    if request.param == "asked again":                              # a test was accepted for it, and what that named left the design (V-P2-02)
        suite = PP.ProductDefects(p.cp, p.prj).phase2.suite(p.prj)
        for e in list(suite.entries.values()):
            suite._change(e, lapsed=[{"review": {"decision": "ACCEPTED"}, "why": "its obligation is gone", "at": 0}])
    p.cp.phase2.statements.step(p.prj)
    r.turn()
    packets = [json.loads(f.read_text()) for f in sorted((r.reviews / "approvals").glob("*/packet.json"))]
    packet = next(k for k in packets if (k["content"].get("no_defect") or {}).get("possible"))
    asked, sid = packet["approval_id"], packet["content"]["id"]
    assert asked == sid + ("-again-1" if request.param == "asked again" else "")
    sign(r, packet, "NOT_A_DEFECT", {"reason": "it is disabled until the form is complete", "basis": packet["content"]["no_defect"]["bases"][0]["ref"]})
    r.turn()
    assert PP.ProductDefects(p.cp, p.prj).phase2.suite(p.prj).entries[sid].review["decision"] == "NOT_A_DEFECT"
    plan = json.loads(json.dumps(PP.ProductDefects(p.cp, p.prj).phase2.plan(p.prj, ())))
    return SimpleNamespace(p=p, r=r, sid=sid, plan=plan, packet=packet, tmp=tmp_path, design=design)


def _service(w, entries):
    """The service's side: its own copy of the reviewer register."""
    f = w.tmp / "service-reviewers.json"
    f.write_text(json.dumps(ReviewerRegister(entries).dump()))
    w.ledger = []
    return SimpleNamespace(service=SimpleNamespace(reviewers=f, entries=lambda _pid: w.ledger), project=w.p.prj)


def _decisions(w, s, plan):
    """As in a session whose manifest a QA person signed for the requirements in force."""
    with w.p.cp.store.read() as u:
        return C2.decisions(s, plan, requirements_view(ReadView(u), w.p.prj).digest)


@pytest.mark.parametrize("signed_no_defect", ["first question", "asked again"], indirect=True)
def test_the_service_counts_only_what_it_checked_itself(signed_no_defect):
    w = signed_no_defect
    entries = list(w.r.port.trust.register.entries)
    s = _service(w, entries)
    good = _decisions(w, s, w.plan)
    assert good["no_defects"] == w.plan["no_defects"] and deciders(good["no_defects"]) == [w.sid] and "not_counted" not in good
    assert _decisions(w, s, {"no_defects": {}}) == {"no_defects": {}}                       # nothing decided: no register is asked for

    def refused(plan=w.plan, service=s, seen=None):
        got = _decisions(w, service, plan)
        assert got["no_defects"] == {} and list(got["not_counted"]) == [w.sid], got
        return got["not_counted"][w.sid]

    def changed(change):
        plan = copy.deepcopy(w.plan)
        change(plan["decisions"][w.sid])
        return plan
    assert "no signed decision" in refused({**w.plan, "decisions": {}})                    # the plane's word alone
    assert "no signed decision" in refused({k: v for k, v in w.plan.items() if k != "decisions"})
    cover = lambda d: d["packet"]["content"]["no_defect"]["covers"][0]  # noqa: E731
    refused(changed(lambda d: cover(d).update({"where": "delete-everything"})))            # another finding than the one that was signed
    refused(changed(lambda d: d["packet"].update({"content": {"no_defect": {}}})))
    refused(changed(lambda d: d["decision"]["body"].update({"verdict": "ACCEPT"})))
    refused(changed(lambda d: d["packet"]["content"].update({"id": "RT-pvs-99-1"})))
    refused(changed(lambda d: d["decision"].update({"signature": "x"})))
    refused(changed(lambda d: d.update({"decision": None})))
    other = SimpleNamespace(**{**vars(s), "project": new_id("prj")})
    assert "something else" in refused(service=other)
    assert refused(service=_service(w, []))                                                # not registered at the service
    revoked = ReviewerRegister(entries).revoke(entries[0]["key_id"], "lost")
    assert "revoked" in refused(service=_service(w, revoked.entries))
    s = _service(w, entries)
    assert "for other requirements" in C2.decisions(s, w.plan, "sha256:" + "0" * 64)["not_counted"][w.sid]      # V-WDD-02: they changed since
    s.service.reviewers = None
    assert "no reviewer register" in refused(service=s)


def test_the_service_checks_itself_which_design_is_in_force(signed_no_defect):
    """DEC28 on CR-0077: before, that the version of the design was still the one of the decision was the control plane's word."""
    w = signed_no_defect
    s = _service(w, list(w.r.port.trust.register.entries))
    good = _decisions(w, s, w.plan)
    assert good["approved_design"]["digest"] == w.design == w.packet["content"]["no_defect"]["for_versions"]["design_digest"]
    assert good["approved_design"]["obligations"] and "design_review" not in good

    def refused(change=None, ledger=()):
        plan, w.ledger = copy.deepcopy(w.plan), list(ledger)
        if change is not None:
            change(plan["design_review"])
        got = _decisions(w, s, plan)
        assert got["no_defects"] == {} and list(got["not_counted"]) == [w.sid], got
        return got["not_counted"][w.sid]
    key = next(k for k in w.plan["design_review"]["packet"]["content"] if k.startswith("record:design_compilation/"))
    data = lambda d: d["packet"]["content"][key]  # noqa: E731
    assert "answers another packet" in refused(lambda d: data(d)["content"].update({"version": 99}))         # another design than the person was shown
    assert "answers another packet" in refused(lambda d: d["packet"].update({"content": {}}))
    assert "another packet" in refused(lambda d: d["packet"].update({"binds_digest": "sha256:" + "0" * 64}))
    refused(lambda d: d["decision"].update({"signature": "x"}))
    refused(lambda d: d["decision"]["body"].update({"verdict": "DENY"}))
    w.ledger = []
    none = _decisions(w, s, {**w.plan, "design_review": None})
    assert none["no_defects"] == {} and "no signed review of the design in force" in none["not_counted"][w.sid] and "approved_design" not in none

    def seen(digest, at):
        return {"kind": "PRODUCT", "design": {"id": "art_x", "digest": digest, "reviewed_at": at, "obligations": []}}
    assert "later than the one that was handed over" in refused(ledger=[seen("sha256:" + "d" * 64, "2026-12-28T02:00:00Z")])      # an older design again
    w.ledger = [seen("sha256:" + "d" * 64, "2026-12-28T00:00:00Z"), seen(w.design, "2026-12-28T01:00:00Z")]
    assert _decisions(w, s, w.plan)["no_defects"] == w.plan["no_defects"]


def test_a_decision_about_an_earlier_design_does_not_count_for_the_one_approved_now(signed_no_defect, monkeypatch):
    """The plane hands over the approval of the new design with the decision about the old one, whatever its own versions say."""
    from asmh.evals import api as EA
    w = signed_no_defect
    s = _service(w, list(w.r.port.trust.register.entries))
    real = EA.design_decision
    monkeypatch.setattr(EA, "design_decision", lambda *a, **k: {**real(*a, **k), "digest": "sha256:" + "e" * 64})
    assert "decided for another design" in _decisions(w, s, w.plan)["not_counted"][w.sid]


def test_the_service_takes_no_other_finding_under_a_signed_decision(signed_no_defect):
    """The signature covers the observations it names, not every finding the plane hangs on it."""
    w = signed_no_defect
    s = _service(w, list(w.r.port.trust.register.entries))
    more = {**w.plan, "no_defects": {**w.plan["no_defects"], "sha256:" + "7" * 64: [w.sid]}}
    assert _decisions(w, s, more)["no_defects"] == w.plan["no_defects"]


@pytest.mark.parametrize("other", ["RT-pvs-10-1", "RT-pvs-9-1", "a"])
def test_one_decision_that_counts_is_enough_whatever_its_name_is(signed_no_defect, other):
    """V-WDD-01: of two decisions about one observation the one whose id sorts last as text was handed over; when its key had ended, a new one
    never counted, and a right product could not be merged."""
    w = signed_no_defect
    s, (o, *_rest) = _service(w, list(w.r.port.trust.register.entries)), w.plan["no_defects"]
    ended = {**copy.deepcopy(w.plan["decisions"][w.sid])}
    ended["decision"]["signature"] = "x"
    for sids in ([other, w.sid], [w.sid, other]):
        got = _decisions(w, s, {**w.plan, "no_defects": {o: sids}, "decisions": {**w.plan["decisions"], other: ended}})
        assert got["no_defects"] == {o: [w.sid]} and list(got["not_counted"]) == [other]
    suite = RS.RegressionSuite.__new__(RS.RegressionSuite)
    suite.entries = {i: SimpleNamespace(review={"decision": "NOT_A_DEFECT", "covers": ["sha256:o"], "versions": {"design": n}})
                     for i, n in (("RT-pvs-9-1", 1), ("RT-pvs-10-1", 1), ("RT-pvs-11-1", 2))}
    assert suite.no_defects({"design": 1}) == {"sha256:o": ["RT-pvs-10-1", "RT-pvs-9-1"]} and suite.no_defects(None) == {}


def test_a_register_the_service_cannot_read_is_an_outage(signed_no_defect):
    w = signed_no_defect
    s = _service(w, [])
    s.service.reviewers.write_text("{")
    with pytest.raises(Unavailable, match="reviewer register"):
        _decisions(w, s, w.plan)


def test_a_reported_crash_counts_only_with_the_owners_key(signed_no_defect, monkeypatch):
    """Whoever holds a reviewer's key decides about a control without effect, not about a crash; checked at the service too."""
    from asmh.evals import api as EA
    w = signed_no_defect
    s = _service(w, list(w.r.port.trust.register.entries))
    said = copy.deepcopy(w.packet["content"]["no_defect"])
    role = ["INDEPENDENT_VERIFIER"]
    monkeypatch.setattr(EA, "no_defect_decision", lambda *_a, **_k: (said, role[0]))
    assert _decisions(w, s, w.plan)["no_defects"] == w.plan["no_defects"]
    for o in said["covers"]:
        o["class"] = "CRASH"
    plan = {**w.plan, "no_defects": {RS.seen("CRASH", o["where"], o["steps"]): [w.sid] for o in said["covers"]}}
    assert "does not decide on CRASH" in _decisions(w, s, plan)["not_counted"][w.sid]
    role[0] = "OWNER_APPROVER"
    assert _decisions(w, s, plan)["no_defects"] == plan["no_defects"]
    for o in said["covers"]:
        o["class"] = "CHECK_FAILED"                                                        # a check that failed is no finding a person can dismiss
    assert "does not decide on CHECK_FAILED" in _decisions(w, s, plan)["not_counted"][w.sid]


def test_a_decision_the_service_did_not_count_is_asked_again(plane, monkeypatch):
    """The way on: the finding fails the build once more under a ticket of its own, whose scenario a person can sign again; nothing waits in silence."""
    p, _versions = plane
    _s, d, _first = _dead(p)
    old = set(d.phase2.suite(p.prj).entries)
    for sid in old:
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="disabled until filled in", basis="req_x.AC1", signed=SIGNED)
    d.step()
    s2 = _svc(p, {V2: ()}, register=False)
    whole = s2.phase2.plan
    monkeypatch.setattr(s2.phase2, "plan", lambda *a: {**whole(*a), "no_defects": {}, "not_counted": {x: "PolicyDenied: the key is revoked" for x in old}})
    second = _judge(s2, V2)
    assert second.verdict == "FAIL" and "the key is revoked" in json.dumps(second.record)
    d2 = PP.ProductDefects(p.cp, p.prj)
    d2.step()
    new = {k: e.status for k, e in d2.phase2.suite(p.prj).entries.items() if k not in old}
    assert "OPEN" in {t["status"] for t in d2.tickets().values()} and set(new.values()) == {"PROPOSED"} and not d2.not_dismissible(next(iter(new)))


def test_a_new_decision_counts_although_an_ended_one_covers_the_same(plane, monkeypatch):
    """V-WDD-01 on the composed plane: the first decision is of session 9 and its key is revoked; the new one is of session 10, a name that sorts before."""
    p, _versions = plane
    commits = [f"{i:040x}" for i in range(1, 12)]
    for i in range(8):
        _judge(_svc(p, {}, register=not i), commits[i])

    def answer(d, status="PROPOSED"):
        d.step()
        for sid in (asked := [k for k, e in d.phase2.suite(p.prj).entries.items() if e.status == status]):
            d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="disabled until filled in", basis="req_x.AC1", signed=SIGNED)
        d.step()
        return asked

    def judged(commit, ended=()):
        s = _svc(p, {commit: ()}, register=False)
        whole = s.phase2.plan

        def plan(*a):                                                                      # what the service makes of the plan (test above)
            said = whole(*a)
            counts = {o: [x for x in sids if x not in ended] for o, sids in said["no_defects"].items()}
            return {**said, "no_defects": {o: sids for o, sids in counts.items() if sids}, "not_counted": {x: "the key is revoked" for x in ended}}
        monkeypatch.setattr(s.phase2, "plan", plan)
        return _judge(s, commit).verdict
    assert judged(commits[8]) == "FAIL"
    first = answer(PP.ProductDefects(p.cp, p.prj))
    assert first == ["RT-pvs-9-1"] and judged(commits[9], first) == "FAIL"
    assert answer(PP.ProductDefects(p.cp, p.prj)) == ["RT-pvs-10-1"] and judged(commits[10], first) == "PASS"
