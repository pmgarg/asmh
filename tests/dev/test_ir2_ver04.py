"""VER-04 (owner decision 13): QA replaced a journey that a defect ticket is about. The ticket closes by that decision only when the
replacement and the replaced journey itself both pass on a new build. A passing replacement alone leaves it to a person, who sees how the
replaced one did; a wrong manifest still blocks nobody for good."""
from __future__ import annotations

import copy

import pytest

from asmh.verify import journeys as J
from asmh.verify.api import ProductValidation
from asmh.verify.manifest import RequirementsView
from tests.dev import test_product_validation as TPV
from tests.dev.test_product_validation import AGENT, C1, ENV, QA, REQV, SIM_MANIFEST, Snap, service

QB = {"kind": "human", "id": "qa-2"}         # another QA person: the author of a replacement never approves it (CR-0091)
TPV.ROLES.setdefault("qa-2", {"qa"})
ADD = {"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}}
LISTED = {"do": "expect_listed", "op": "list_expenses"}


def journey(jid, *steps):
    return {"id": jid, "criteria": [C1], "mandatory": True, "steps": [ADD, *steps, LISTED]}


def manifest(*extra, replacements=()):
    m = copy.deepcopy(SIM_MANIFEST)
    m["journeys"] += extra
    if replacements:
        m["replacements"] = [dict(r) for r in replacements]
    return m


WRONG = journey("J-wrong", {"do": "ui", "control": "nope", "body": {}})      # a control that is not in the design


def session(s, tree):
    return s.validate(Snap(tree), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap(tree + "-alone"))


def replace(s, right, by="J-right", decided_by=QB):
    m = manifest(right, replacements=[{"obligation": "J-wrong", "by": [by], "reason": "wrong control"}])
    s.registry.attest_obligations(m["journeys"], QA)
    s.registry.register(m, REQV, produced_by=AGENT, decided_by=decided_by, reason="J-wrong used a control outside the design")


@pytest.fixture
def s():
    x = service(manifest=manifest(WRONG))
    first = session(x, "T")
    assert first.verdict == "FAIL" and x.open_mandatory_defects("T")
    return x


def close(s, subject):
    """The person's decision about the one session that `closable_tickets` shows, as PRODUCT_VALIDATION's owner operation takes it."""
    for t, sess in s.closable_tickets():
        assert sess.record["binding"]["artifact"] == subject
        s.close_ticket(t.id, QA, "J-wrong used a control outside the design")


@pytest.mark.parametrize("name", ["J-right", "J-wrong"])               # another journey, or the same one corrected
@pytest.mark.parametrize("tree", ["T", "T2"])
def test_a_wrong_journey_that_was_replaced_waits_for_a_person_and_then_blocks_nothing(s, name, tree):
    tid, = s.open_mandatory_defects("T")
    replace(s, journey(name), by=name)
    again = session(s, tree)
    assert again.verdict == "PASS", again.record["reasons"]
    rt = s.tickets[tid].record["regression_test"]
    did = again.record["comparisons"]["replaced_obligations"][rt]
    assert did == {"obligation": "J-wrong", "of_manifest": 1, "by": [name], "manifest": 2, "decided_by": QB, "reason": "wrong control",
                   "replacement": "PASS", "original": "FAIL", "shown": False}
    assert again.record["regressions"][rt] == "RECURRED" and tid in s.open_mandatory_defects(tree) and not s.merge_check(REQV, ENV)("t", tree)[0]
    history = copy.deepcopy(s.tickets[tid].record)
    close(s, tree)
    assert s.merge_check(REQV, ENV)("t", tree)[0] and s.open_mandatory_defects() == []
    r = s.tickets[tid].record
    assert r["closed_by"] == again.id and r["closed_by_human"] == QA and {**r, **history} == r and r["verified_fixed_in"] == []
    assert session(s, "T3").verdict == "PASS" and s.merge_check(REQV, ENV)("t", "T3")[0]


RESTART = {"do": "restart"}


def replaced_after(faults, right=None):
    """T has a real defect that J-wrong (here a right journey) shows; QA then replaces that journey."""
    x = service(faults, manifest=manifest(journey("J-wrong", RESTART)))
    assert session(x, "T").verdict == "FAIL"
    tid = next(t.id for t in x.tickets.values() if t.record.get("where") == "J-wrong")
    replace(x, right or journey("J-right", RESTART, {"do": "ui", "control": "add-expense", "body": {"amount": 7, "payer": "bob"}}))
    return x, tid


REAL = {"T": {"LOST_ON_RESTART"}, "T-alone": {"LOST_ON_RESTART"}}


def test_the_ticket_closes_by_a_replacement_that_found_the_defect_when_the_old_journey_passes_too_on_a_new_build():
    s, tid = replaced_after(REAL)
    assert session(s, "T").verdict == "FAIL"                             # the replacement finds the same defect on the defective build
    before = copy.deepcopy(s.tickets[tid].record)
    fixed = session(s, "T2")
    r = s.tickets[tid].record
    assert fixed.verdict == "PASS" and s.tickets[tid].status == "CLOSED" and tid not in {t.id for t, _ in s.closable_tickets()}
    assert r["closed_by"] == fixed.id and r["closed_by_human"] == QB and r["close_reason"] == "OBLIGATION_REPLACED by J-right: wrong control"
    assert r["verified_fixed_in"] == ["T2"] and {k: r[k] for k in ("occurrences", "affected", "reproduction", "session")} == \
        {k: before[k] for k in ("occurrences", "affected", "reproduction", "session")}
    assert s.merge_check(REQV, ENV)("t", "T2")[0]


def waits_for_a_person(s, tid, tree, shown=False):
    """The ticket stays open, blocks nothing on the good build, both obligations go on being run there, and a person is asked."""
    good = session(s, tree)
    did = good.record["comparisons"]["replaced_obligations"][s.tickets[tid].record["regression_test"]]
    assert good.verdict == "PASS" and (did["replacement"], did["original"], did["shown"]) == ("PASS", "PASS", shown), did
    assert s.tickets[tid].status == "OPEN" and s.merge_check(REQV, ENV)("t", tree)[0] and (tid, good.id) in {(t.id, x.id) for t, x in s.closable_tickets()}


def test_a_replacement_nobody_saw_find_the_defect_waits_for_a_person_on_the_fixed_build():
    s, tid = replaced_after(REAL)
    waits_for_a_person(s, tid, "T2")
    close(s, "T2")
    assert s.tickets[tid].status == "CLOSED" and s.tickets[tid].record["closed_by_human"] == QA


def test_a_replacement_that_missed_the_defect_never_closes_its_ticket():
    """V-UA-05: "GET / answers 200" replaced the check that failed, passed on the next defective build and closed the ticket on the fixed one.
    The defect could come back and nothing looked at it."""
    s = service(manifest=manifest(journey("J-wrong")))

    def run(snapshot, m, packaged, inner=s.runner):
        obs, _, *rest = inner(snapshot, m, packaged)
        for j in obs["journeys"]:                                        # a defect of these builds that only this journey looks at
            if j["id"] == "J-wrong" and snapshot.commit.removesuffix("-alone") in ("T", "T2", "T4"):
                j.update(verdict="FAIL", reason="step 1: no version")
        return obs, J.derive_product_verdict(obs, m), *rest
    s.runner = run
    assert session(s, "T").verdict == "FAIL"
    tid, = s.open_mandatory_defects("T")
    replace(s, journey("J-right"))
    for bad, good in (("T2", "T3"), ("T4", "T5")):                       # after T3 the defect comes back in T4: both are still run
        assert session(s, bad).verdict == "PASS"
        assert tid in s.open_mandatory_defects(bad) and not s.merge_check(REQV, ENV)("t", bad)[0]
        waits_for_a_person(s, tid, good)


def test_another_definition_of_the_replacement_shows_nothing_for_the_one_in_force():
    s, tid = replaced_after(REAL)
    assert session(s, "T").verdict == "FAIL"
    m = manifest(journey("J-right"), replacements=[{"obligation": x, "by": ["J-right"], "reason": "easier"} for x in ("J-wrong", "J-right")])
    s.registry.attest_obligations(m["journeys"], QA)
    s.registry.register(m, REQV, produced_by=AGENT, decided_by=QB, reason="easier")
    waits_for_a_person(s, tid, "T2")


def test_another_stage_closes_nothing():
    s, tid = replaced_after(REAL)
    assert session(s, "T").verdict == "FAIL"
    assert s.validate(Snap("T2"), "INCREMENT", REQV, environment=ENV).verdict == "PASS"
    assert s.tickets[tid].status == "OPEN" and s.closable_tickets() == []
    assert s.tickets[tid].record["verified_fixed_in"] == ["T2"]
    assert session(s, "T2").verdict == "PASS" and s.tickets[tid].status == "CLOSED"


def test_a_replacement_that_fails_closes_nothing():
    bad = service({"T": {"LOST_ON_RESTART"}, "T-alone": {"LOST_ON_RESTART"}}, manifest=manifest(WRONG))
    session(bad, "T")
    tids = bad.open_mandatory_defects("T")
    replace(bad, journey("J-right", {"do": "restart"}))
    assert session(bad, "T").verdict == "FAIL"
    assert set(tids) <= set(bad.open_mandatory_defects("T")) and not bad.merge_check(REQV, ENV)("t", "T")[0]


def test_a_ticket_of_an_obligation_nobody_replaced_stays_open_and_unreplayed(s):
    """Negative controls: another decision does not answer it, and a changed manifest without one is refused."""
    other = next(iter(s.open_mandatory_defects("T")))
    s.tickets[other].record["where"] = "J-other"
    replace(s, journey("J-right"))
    later = session(s, "T2")
    assert later.verdict == "UNVERIFIABLE" and any("regression replay" in r for r in later.record["reasons"])
    assert other in s.open_mandatory_defects("T")
    with pytest.raises(TPV.ValidationError, match="without a listed replacement"):
        s.registry.register(manifest(), REQV, produced_by=AGENT)
    with pytest.raises(TPV.ValidationError, match="needs a decision by a human"):
        replace(s, journey("J-right-2"), by="J-right-2", decided_by=AGENT)


C2 = f"{TPV.REQ}.AC2"


def test_a_journey_with_an_open_ticket_never_leaves_with_its_criterion():
    """V-PA-03: a new requirement version dropped the wrong journey's criterion, the manifest dropped the journey, and its ticket
    blocked the same tree and every later one for good."""
    q2 = RequirementsView("sha256:" + "2" * 64, (C1, C2), frozenset({C1, C2}))
    s = service(manifest=manifest(), register=False)
    m = manifest({**copy.deepcopy(WRONG), "criteria": [C2]})
    s.registry.attest_obligations(m["journeys"], QA)
    s.registry.register(m, q2, produced_by=AGENT)
    s.validate(Snap("T"), "MERGE_CANDIDATE", q2, environment=ENV, candidate_alone=Snap("T-alone"))
    assert s.open_defect_obligations() == {"J-wrong"}

    def register(m, **kw):
        s.registry.attest_obligations(m["journeys"], QA)
        s.registry.register(m, REQV, produced_by=AGENT, open_defect_obligations=s.open_defect_obligations(), **kw)
    with pytest.raises(TPV.ValidationError, match="J-wrong of v1 without a listed replacement"):
        register(manifest())
    register(manifest(journey("J-right"), replacements=[{"obligation": "J-wrong", "by": ["J-right"], "reason": "criterion withdrawn"}]),
             decided_by=QB, reason="criterion withdrawn")
    assert session(s, "T2").verdict == "PASS" and session(s, "T").verdict == "PASS"
    close(s, "T")
    assert s.open_mandatory_defects() == [] and s.merge_check(REQV, ENV)("t", "T")[0]


def test_a_journey_already_dropped_is_still_answered_by_a_later_replacement():
    """The stuck project of the finding: v2 is registered without the journey; v3 lists the replacement."""
    q2 = RequirementsView("sha256:" + "2" * 64, (C1, C2), frozenset({C1, C2}))
    s = service(manifest=manifest(), register=False)
    for m, req in ((manifest({**copy.deepcopy(WRONG), "criteria": [C2]}), q2), (manifest(), REQV)):
        s.registry.attest_obligations(m["journeys"], QA)
        s.registry.register(m, req, produced_by=AGENT)
        s.validate(Snap("T"), "MERGE_CANDIDATE", req, environment=ENV, candidate_alone=Snap("T-alone"))
    assert session(s, "T2").verdict == "UNVERIFIABLE"
    m = manifest(journey("J-right"), replacements=[{"obligation": "J-wrong", "by": ["J-right"], "reason": "r"}])
    s.registry.attest_obligations(m["journeys"], QA)
    s.registry.register(m, REQV, produced_by=AGENT, decided_by=QB, reason="r", open_defect_obligations=s.open_defect_obligations())
    assert session(s, "T3").verdict == "PASS" and session(s, "T").verdict == "PASS"
    close(s, "T")
    assert s.open_mandatory_defects() == []


def test_a_corrected_operation_leaves_its_tickets_to_a_persons_decision():
    """VER-04 (b): the same tree passes once QA corrects an operation definition; only a named person closes its tickets, about
    exactly that session."""
    bad = manifest()
    next(o for o in bad["interfaces"]["api"] if o["kind"] == "create")["kind"] = "delete"
    s = service(manifest=bad)
    assert session(s, "T").verdict == "FAIL" and s.closable_tickets() == []
    m = manifest(replacements=[{"obligation": "operation:create_expense", "by": [manifest()["journeys"][0]["id"]], "reason": "it creates"}])
    s.registry.attest_obligations(m["journeys"], QA)
    s.registry.register(m, REQV, produced_by=AGENT, open_defect_obligations=s.open_defect_obligations(), decided_by=QB, reason="r")
    again = session(s, "T")
    assert again.verdict == "PASS" and not s.merge_check(REQV, ENV)("t", "T")[0]
    waiting = s.closable_tickets()
    assert {t.id for t, _ in waiting} == set(s.open_mandatory_defects("T")) and {x.id for _, x in waiting} == {again.id}
    pv = object.__new__(ProductValidation)
    pv.service = lambda _pid: s
    needs = pv.human_needs("p")
    target = {"ticket": needs[0]["ticket"], "session": needs[0]["session"], "reason": "the operation was declared wrong"}
    for change in ({"session": "pvs-1"}, {"ticket": "dt-none"}, {"reason": " "}, {"more": "x"}):
        with pytest.raises((TPV.ValidationError, TPV.PolicyDenied)):
            pv.close_ticket("p", {**target, **change}, QA)
    with pytest.raises(TPV.PolicyDenied, match="needs a QA, reviewer or owner decision"):
        pv.close_ticket("p", target, AGENT)
    for n in needs:
        first = pv.close_ticket("p", {**target, "ticket": n["ticket"]}, QA)
        assert pv.close_ticket("p", {**target, "ticket": n["ticket"]}, QA) == first          # retried after a crash
    with pytest.raises(TPV.ValidationError, match="not waiting"):
        pv.close_ticket("p", {**target, "reason": "another"}, QA)
    assert pv.human_needs("p") == [] and s.merge_check(REQV, ENV)("t", "T")[0]
