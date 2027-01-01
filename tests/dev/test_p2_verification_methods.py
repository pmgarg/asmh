"""The signed check of how each criterion is verified (reviewer, 1 January 2027), where phase 2 has its own part: a design that the design compiler
wrote, what the controller measures itself, and a time limit that a signed calibration covers. The rest: test_verification_methods.py and
test_e07_methods_gates.py."""
from __future__ import annotations

import copy
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, PreconditionFailed, ReadView, thaw
from asmh.verify import controller_phase2
from asmh.verify.api import methods_problem, observation as OB
from tests.dev import signed_approvals as SA
from tests.dev import test_integration_flow as F
from tests.dev import test_verify_service as TVS
from tests.dev.methods_signed import sign_methods
from tests.dev.test_controller_authority import _session, opened  # noqa: F401 (fixture)
from tests.dev.test_controller_service import OBLIGATIONS, PRJ, zone  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence  # noqa: F401

R1 = TVS.REQ


def _asked(p):
    return [a for a in p.listing("approval") if a.data["subject"]["type"] == OB.SUBJECT]


def _p07(p):
    F.fire_project(p.eng, p.prj, "P07", actor=F.SVC, key=F.new_id("evt"))


def test_a_compiled_design_is_planned_only_after_the_person_s_yes_and_the_question_waits_for_its_review(monkeypatch):
    p = F.Platform(InMemoryStateStore())
    rid, apr = F.approved_requirement(p, F.to_requirements(p))
    p.grant(apr, F.OWNER)
    p.fire("requirement", rid, "Q02")
    F.to_design(p)
    rec = p.cp.design_compiler.commit(p.prj, F.compilation(p, ("IF-APPROVE",)), by=F.DESIGNER, idempotency_key=F.new_id("evt"))
    p.cp.design_stage.step(p.prj)
    assert not _asked(p)                                                                # the design itself is not reviewed yet
    (review,) = [a for a in p.listing("approval") if a.state == "REQUESTED" and a.data["subject"]["id"] == rec.entity_id]
    p.grant(review.entity_id, F.REVIEWER)
    monkeypatch.setattr(type(p.cp.design_compiler), "unsettled", lambda *a: "the design waits for the owner's extraction answers")
    p.cp.design_stage.step(p.prj)
    assert not _asked(p)                                                                # it may still be replaced
    monkeypatch.undo()
    p.cp.design_stage.step(p.prj), p.cp.design_stage.step(p.prj)
    (question,) = _asked(p)
    with p.store.read() as u:
        why = methods_problem(ReadView(u), p.prj, p.eng.confirmed_methods)
    assert "no person has confirmed" in why
    with pytest.raises(PreconditionFailed) as e:
        _p07(p)
    assert any(why in str(x) for x in e.value.extensions["failed"]), e.value.extensions["failed"]
    assert sign_methods(p.cp, p.prj) == question.entity_id
    F.protected_tests(p, thaw(rec.data)["content"])
    _p07(p)
    assert p.state("project", p.prj) == "IMPLEMENTATION"


def _timed():
    c = SA.design(PRJ, OBLIGATIONS, {R1: 1})
    for o in c["test_obligations"]:
        o["contract"]["timing"] = {"max_ms": 200}
    return c


def _port(says):
    return SimpleNamespace(calibrations=None, http=lambda obligation, texts: says[0])


def test_a_time_limit_has_a_way_only_while_the_service_itself_finds_a_calibration_in_force(zone, monkeypatch):  # noqa: F811
    """The records come with the yes; what they show is found by the service's own register (asmh/verify/controller_phase2.py `timed`)."""
    service, says = zone.service, [None]
    SA.show(service, SA.requirement(R1))
    service.ask("approve_design", compilation=_timed())
    signed = SA.methods(_timed(), SA.requirement(R1), timing=_port([None]))
    rows = signed["packet"]["content"][f"record:{OB.RECORD}/art_design"]["table"]["criteria"]
    assert all("RESPONSE_TIME" not in w["cannot"] and "only this" in w["also"]["RESPONSE_TIME"] for c in rows for w in c["ways"])
    with pytest.raises(PolicyDenied):                                                   # the same yes without any calibration
        service.ask("approve_methods", **signed)
    handed = []
    monkeypatch.setattr(controller_phase2, "timed", lambda session, rows: (handed.append(rows), (SimpleNamespace(port=_port(says)), None))[1])
    says[0] = "no calibration is in force"
    with pytest.raises(PolicyDenied):
        service.ask("approve_methods", **signed, timing={"calibrations": [], "http_calibrations": [], "use": None})
    assert _session(zone).approved.timing is None and service.ask("approved_now")["methods"] is None
    says[0] = None
    service.ask("approve_methods", **signed, timing={"calibrations": [], "http_calibrations": [], "use": None})
    assert handed and service.ask("approved_now")["methods"]
    test = {**TVS.ptest(TVS.C1, TVS.PROT1, "TO-ADD"), "project_id": PRJ}
    says[0] = "the calibration is older than 30 days"                                     # it ended after the yes: nothing rests on it any more
    assert service.ask("approved_now")["methods"] is None                                # so the plane shows its records again
    from asmh.verify.api import CONTROLLER
    with pytest.raises(PolicyDenied, match="no way"):
        service.store().admit(CONTROLLER, test, TVS.PROT1)
    says[0] = None
    service.store().admit(CONTROLLER, test, TVS.PROT1)


def test_what_the_controller_measures_itself_is_named_with_the_target_and_nothing_wider():
    fast = SA.requirement(R1, (1,), kind="NON_FUNCTIONAL", quality_characteristic="performance efficiency", target="p95 latency <= 200 ms")
    plain = SA.requirement("req_second", (1,))
    c = SA.design(PRJ, {"TO-A": [f"{R1}.AC1"], "TO-B": ["req_second.AC1"]}, {R1: 1, "req_second": 1})
    t = SA.methods(copy.deepcopy(c), fast, plain)["packet"]["content"][f"record:{OB.RECORD}/art_design"]["table"]
    rows = {r["criterion"]: r for r in t["criteria"]}
    assert rows[f"{R1}.AC1"]["target"] == {"measured": "RESPONSE_TIME", "text": "p95 latency <= 200 ms"} and "target" not in rows["req_second.AC1"]
    text = {s["criterion"]: s["text"] for s in OB.shown(t)}
    assert "this target and no other: p95 latency <= 200 ms (from the answer times" in text[f"{R1}.AC1"]
    assert "measures, before every merge" not in text["req_second.AC1"]
    assert all("RESPONSE_TIME" in w["cannot"] for r in rows.values() for w in r["ways"])          # a test does not; the line says what does
    from asmh.verify.quality_route import _kind
    assert {_kind("max module lines", "<=", "count"), _kind("p95 latency", "<=", "ms"), _kind("peak memory", "<=", "MB"), _kind("throughput", ">=", "rps")} == set(OB.MEASURED)


def test_a_no_goes_back_to_the_designer_with_the_persons_words_and_the_next_design_is_asked_again(evidence, base_registry, monkeypatch, tmp_path):  # noqa: F811
    """A whole scripted trial whose person first says no: one new design, one new question, and after the yes the product is built."""
    no, calls, plane = [], [], []
    yes = F.TrialSourceReviewer.decide

    def decide(self, a):
        if (a.get("subject") or {}).get("type") == OB.SUBJECT and not no:
            no.append(a["id"])
            plane[0].approvals.deny(a["id"], {"kind": "human", "id": "rita"}, notes="1: the port comes from another program")
            return None
        return yes(self, a)
    monkeypatch.setattr(F.TrialSourceReviewer, "decide", decide)

    def design(p, t):
        plane.append(p)
        calls.append(thaw(t.data).get("reason"))
        for kind, target, body in F._trial_design(p, t):
            body = copy.deepcopy(thaw(body))
            if len(calls) > 1:
                body["compilation"]["interfaces"][0]["semantics"]["postconditions"] = ["the sum of a and b is the answer"]
            yield kind, target, body
    p, rec, _op, agents = F.trial(InMemoryStateStore(), evidence=evidence, rounds=60, work=tmp_path / "w", merges=True, policy_registry=base_registry,
                                  script={**F.TRIAL_SCRIPT, "DESIGN": design})
    assert rec.outcome == "DONE", (rec.outcome, rec.final_state, rec.pending_human, [a for a in agents.acks if a[0] == "DESIGN"])
    asked = sorted(_asked(p), key=lambda a: a.last_seq)
    assert [a.state for a in asked] == ["DENIED", "GRANTED"] and len(calls) == 2, [(a.state, a.entity_id) for a in asked]
    (why,) = calls[1]
    assert why["type"] == "REVIEW_DENIED" and why["id"] == no[0] and "verification_methods" in why["findings"]
