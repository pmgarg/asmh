"""CR-0077 (P2B-04): a person records that an exploration finding is no defect. On the composed plane, with the simulated product."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.sched import phase2_product as PP
from asmh.verify import journeys as J
from tests.dev import test_product_validation as TPV
from tests.dev.test_p2_product_defects import ENV, REQV, RITA, V1, V2, V3, defect_tasks, service, sq, world  # noqa: F401

OWNER = {"kind": "human", "id": "olivia"}
FALSE = {"class": "CONTROL_NO_EFFECT", "where": "add-expense", "mandatory": True, "detail": "", "reproduction": [
    {"action": {"op": "click", "control": "add-expense"}, "observation": {"status": "PASS"}}]}


def stand_in(faults):
    """The simulated product; for a commit of ``faults`` its exploration also reports the finding that is no defect (and what else is wrong)."""
    def run(snapshot, m, packaged, extend=None):
        p = TPV.RPV.SimProduct(TPV.RPV.SAMPLE_PRODUCT, set(faults.get(snapshot.commit, ())), packaged=packaged)
        obs = J.validate(m, p.act)
        if snapshot.commit in faults:
            obs["exploration"]["findings"].append(copy.deepcopy(FALSE))
        extend(obs, p.act, m)
        return obs, J.derive_product_verdict(obs, m), TPV.SEP, f"art:{snapshot.commit}", []
    return run


def _judge(s, commit):
    return s.validate(TPV.Snap(commit), "INCREMENT", REQV, environment={**ENV, "phase2": s.phase2.identity(None, (), s.phase2.no_defects(s.project_id).values())})


@pytest.fixture
def plane(sq, monkeypatch):  # noqa: F811
    p, versions = world(sq), {"design": 1, "requirements": [{"id": "req_x", "version": 1}]}
    monkeypatch.setattr(PP, "versions_in_force", lambda _cp, _pid: dict(versions))
    return p, versions


def _svc(p, faults, **kw):
    s = service(p, {}, **kw)
    s.runner = stand_in(faults)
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
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="the button is disabled until the form is filled in")
    d.step()
    assert {t["status"] for t in d.tickets().values()} == {"CLOSED"} and {r["status"] for r in d.routes().values()} == {"CLOSED"}
    n = len(defect_tasks(p))
    s2 = _svc(p, {V2: ()}, register=False)
    second = _judge(s2, V2)
    assert second.verdict == "PASS" and not second.record["defect_tickets"], second.record["reasons"]
    assert second.record["binding"]["environment"] != first.record["binding"]["environment"]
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
        d.review(sid, {"kind": "agent_role", "id": "builder-1"}, decision="NOT_A_DEFECT", reason="fine")
    with pytest.raises(ValidationError, match="reason"):
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason=" ")
    suite = d.phase2.suite(p.prj)
    e = suite.entries[sid]
    for cls, who, want in (("SERVER_ERROR", RITA, PolicyDenied), ("JOURNEY_FAILED", OWNER, ValidationError), ("CHECK_FAILED", OWNER, ValidationError),
                           ("START_FAILURE", OWNER, ValidationError)):
        e.scenario["class"] = cls
        with pytest.raises(want, match="CR-0077"):
            suite.review(sid, who, decision="NOT_A_DEFECT", reason="fine", versions={"design": 1})
    e.scenario["class"] = "VIEW_MISMATCH"
    with pytest.raises(ValidationError, match="no design in force"):
        suite.review(sid, RITA, decision="NOT_A_DEFECT", reason="fine", versions=None)
    assert suite.review(sid, RITA, decision="NOT_A_DEFECT", reason="fine", versions={"design": 1})["decision"] == "NOT_A_DEFECT"


def test_a_decided_finding_hides_no_other_one_and_no_unfinished_exploration(plane):
    p, _versions = plane
    s, d, _first = _dead(p)
    for sid in list(d.phase2.suite(p.prj).entries):
        d.review(sid, OWNER, decision="NOT_A_DEFECT", reason="as designed")
    d.step()
    other = _judge(_svc(p, {V2: ["LOST_ON_RESTART"]}, register=False), V2)
    assert other.verdict == "FAIL" and other.record["defect_tickets"], other.record["reasons"]
    part = s.phase2
    obs = {"phases": {"START": "PASS"}, "exploration": {"job": {"format": "x"}, "incomplete": True, "findings": [
        {"class": "CONTROL_NO_EFFECT", "where": "add", "mandatory": False, "no_defect": "RT-1"}]}}
    assert any("NOT_RUN to completion" in r for r in part.verdict(obs, {"verdict": "PASS", "reasons": []})["reasons"])
