"""How each criterion is verified, as one table a person signs (review of 48bfbd9f, 1 January 2027): words can hide a need, so no route counts alone.
The register's half (a criterion without a way is put to nobody) and the person's half (a yes to exactly this design and these requirement
versions, criterion by criterion), on the design and the requirements of a scripted trial of the plane."""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import pytest

from asmh.arch.api import current_design_record
from asmh.core.api import InMemoryStateStore, ReadView, ValidationError, record_digest, thaw
from asmh.evals.approval_review import RunnerApprovalReviewer, decision_body, methods_of, sign_decision
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential
from asmh.sched.design_stage import approved_criterion_texts, approved_requirement_versions, compilation_of
from asmh.verify.api import CAPABILITIES, HUMAN_REVIEW, methods_problem, observation as OB
from tests.dev import test_cp23_trial_requirement_review as RR
from tests.dev import test_integration_flow as F
from tests.dev.test_integration_flow import evidence, producer, signer, verifier  # noqa: F401 (fixtures)
from tests.dev.methods_signed import trust_signer

OPEN = ["the rate is read from BANK", "the stock level is taken from STOCK_SYSTEM", "the cart is emptied when the shop closes for the day",
        "the overdue list shows loans whose due date is in the past", "the trip ends on 2027-01-31. Then the seat is free"]


@pytest.fixture
def plane(evidence):  # noqa: F811
    return F.trial(InMemoryStateStore(), evidence=evidence, rounds=8)[0]     # up to its design


def _facts(p) -> tuple:
    with p.store.read() as u:
        view = ReadView(u)
        rec = current_design_record(view, p.prj)
        comp = thaw(compilation_of(rec)[0])
        return (comp, record_digest(comp), approved_requirement_versions(view, p.prj),
                approved_criterion_texts(view, p.prj)), rec.entity_id


@pytest.fixture
def facts(plane):
    return copy.deepcopy(_facts(plane)[0])


def yes(t, criteria=None) -> dict:
    return {"digest": OB.table_digest(t), "criteria": OB.acknowledgements(t) if criteria is None else criteria}


# ------------------------------------------------------------------------------------------------------- the table
def test_every_criterion_in_force_has_a_row_with_its_way_and_what_that_way_cannot_do(facts):
    t = OB.table(*facts)
    assert [c["criterion"] for c in t["criteria"]] == sorted(facts[3]) and OB.without_way(t) == []
    assert {r["id"]: r["version"] for r in t["requirements"]} == facts[2] and t["design"] == facts[1]
    for c in t["criteria"]:
        assert c["ways"] and all(w["route"] in OB.WAYS and {"TIME", "RESPONSE_TIME"} <= set(w["cannot"]) for w in c["ways"]), c
    assert OB.table_digest(OB.table(*facts)) == OB.table_digest(t)


def test_the_limits_come_from_the_register_and_every_route_has_words(monkeypatch):
    assert set(OB.WAYS) == set(CAPABILITIES) - {HUMAN_REVIEW}
    for route in OB.WAYS:
        for k, (_, entry) in OB.LIMITS.items():
            assert (k in OB.cannot(route)) is not bool(entry and CAPABILITIES[route][entry]), (route, k)
    assert "DATABASE" in OB.cannot("BLACK_BOX_TEST") and all("OTHER_PROGRAM" in OB.cannot(r) for r in OB.WAYS) and "RESTART" not in OB.cannot("PRODUCT_JOURNEY")
    with pytest.raises(ValidationError):
        OB.cannot(HUMAN_REVIEW)


def test_nothing_counts_without_a_yes_to_exactly_this_table(facts):
    t = OB.table(*facts)
    assert "no person has confirmed" in OB.problems(t, [])[0]
    assert OB.problems(t, [yes(t)]) == []
    first, *rest = OB.acknowledgements(t)
    assert rest and OB.problems(t, [yes(t, rest)]) == [f"{first}: the person who confirmed the table did not name it"]
    assert OB.problems(t, [yes(t, rest), yes(t, [first])])                       # two halves are no whole


@pytest.mark.parametrize("change", ["words of a criterion", "words of the requirement", "version", "design", "register", "route"])
def test_a_change_of_what_was_confirmed_takes_the_yes_away(facts, change, monkeypatch):
    before = yes(OB.table(*facts))
    comp, design, versions, texts = facts
    t = next(iter(texts.values()))
    if change == "words of a criterion":
        t["then"] = str(t["then"]) + " as specified"
    elif change == "words of the requirement":
        for x in texts.values():
            x["requirement"]["statement"] = "The service answers the operation as specified."
    elif change == "version":
        rid = t["requirement"]["id"]
        versions[rid] += 1
        for r in comp["requirement_versions"]:
            r["version"] = versions[r["id"]]
        for x in texts.values():
            x["requirement"]["version"] = versions[x["requirement"]["id"]]
    elif change == "design":
        design = "sha256:" + "0" * 64
    elif change == "register":
        monkeypatch.setitem(CAPABILITIES["BLACK_BOX_TEST"], "concurrency", True)
    else:
        monkeypatch.setitem(OB.LIMITS, "OTHER_PROGRAM", ("use another program", None))
    now = OB.table(comp, design, versions, texts)
    assert OB.without_way(now) == [] and "no person has confirmed" in OB.problems(now, [before])[0]


# --------------------------------------------------------------------------------------- a yes gives no ability
def test_a_criterion_without_a_way_is_put_to_nobody_and_no_yes_covers_it(facts):
    comp, design, versions, texts = facts
    good = yes(OB.table(*facts))
    cid = sorted(texts)[0]
    texts[cid]["then"] = "the answer comes within 200 ms while 50 users send requests at the same time"
    t = OB.table(comp, design, versions, texts)
    assert any(w.startswith(f"{cid}: ") and "has no way" in w for w in OB.without_way(t))
    with pytest.raises(ValidationError, match="no person is asked"):
        OB.acknowledgements(t)
    forged = {"digest": OB.table_digest(t), "criteria": sorted(texts)}
    assert cid in OB.problems(t, [good, forged])[0]
    comp["test_obligations"] = [o for o in comp["test_obligations"] if cid not in o["criteria"]]
    assert f"{cid}: no obligation of the design verifies it" in OB.without_way(OB.table(comp, design, versions, texts))
    assert OB.without_way(OB.table({**comp, "test_obligations": []}, design, {}, {})) == ["no approved criterion is in force"]


def test_criteria_of_other_versions_or_of_no_requirement_make_no_table(facts):
    comp, design, versions, texts = facts
    with pytest.raises(ValidationError, match="in force"):
        OB.table(comp, design, {k: v + 1 for k, v in versions.items()}, texts)
    with pytest.raises(ValidationError, match="in force"):
        OB.table(comp, design, {**versions, "req_01J00000000000000000000009": 1}, texts)
    with pytest.raises(ValidationError, match="without the requirement"):
        OB.table(comp, design, versions, {**texts, "AC-X": {"given": "a", "when": "b", "then": "c"}})
    with pytest.raises(ValidationError):
        OB.table(comp, "", versions, texts)


# ------------------------------------------------------------------------------------------- on the plane, signed
class NobodyYet:
    """The scripted people of a trial, of whom none has answered how the criteria are verified."""

    def __init__(self, op):
        self.op = F.TrialSourceReviewer(op.p, op)

    def __getattr__(self, name):
        return getattr(self.__dict__["op"], name)

    def decide(self, a):
        return None if a["subject"]["type"] == OB.SUBJECT else self.op.decide(a)


@pytest.fixture
def asked(tmp_path, evidence):  # noqa: F811
    """A plane of its own, whose design stage has asked and waits; the key of the person, and the port."""
    entry, cred = RR._owner(tmp_path / "keys", F.REVIEWER["id"])
    p = F.trial(InMemoryStateStore(), evidence=evidence, rounds=8, human=NobodyYet)[0]     # up to its design
    trust_signer(p.cp, entry)
    got, design = _facts(p)
    t = OB.table(*got)
    (rid,) = [a.entity_id for a in p.listing("approval") if a.data["subject"]["type"] == OB.SUBJECT and a.state == "REQUESTED"]
    port = RunnerApprovalReviewer(p, SimpleNamespace(decide=lambda a: None), tmp_path / "rev", ReviewerTrust(ReviewerRegister([entry])), log=lambda x: None)

    def problem(*a, **k):
        with p.store.read() as u:
            return OB.problem(p.eng.confirmed_methods(ReadView(u), p.prj), *(a or got), **k)
    return SimpleNamespace(p=p, port=port, table=t, facts=got, problem=problem, cred=load_credential(cred), dir=tmp_path / "rev" / rid,
                           record=lambda: {**thaw((a := p.proj("approval", rid)).data), "id": rid, "state": a.state})


def _packet(asked) -> dict:
    asked.port.decide(asked.record())
    return json.loads((asked.dir / "packet.json").read_text())


def _put(asked, signed) -> str:
    (asked.dir / "decision.json").write_text(json.dumps(signed))
    asked.port.decide(asked.record())
    return asked.record()["state"]


def _answers(monkeypatch, *lines):
    left = list(lines)
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda *_: left.pop(0))
    return left


def test_one_typed_line_confirms_the_whole_table_and_opens_the_gate(asked, monkeypatch, capsys):
    packet, n = _packet(asked), len(asked.table["criteria"])
    assert list(packet["content"]) == [f"record:{OB.RECORD}/{asked.record()['subject']['id']}"] and methods_of(packet) == asked.table
    assert "Not sure about one is DENY" in packet["effect"] and "no person has confirmed" in asked.problem()
    left = _answers(monkeypatch, "yes", "ALL", f"ALL {n + 1}", f"all {n}")       # only the exact line is a yes
    signed = RR._cli().approval_review(asked.cred, packet, verdict=None, acknowledged=[], notes="", confirm=RR._confirm)
    said = capsys.readouterr().err
    assert not left and said.count("Not understood") == 3 and signed["body"]["verdict"] == "APPROVE"
    for c in asked.table["criteria"]:
        assert c["criterion"] in said and str(c["then"]) in said
    assert OB.LIMITS["OTHER_PROGRAM"][0] in said and OB.LIMITS["TIME"][0] in said
    assert _put(asked, signed) == "GRANTED", asked.port.refused
    assert asked.problem() is None and asked.problem(criteria=[asked.table["criteria"][0]["criterion"]]) is None
    assert "no criterion of the approved" in asked.problem(criteria=["AC-NONE"])
    comp, design, versions, texts = copy.deepcopy(asked.facts)
    texts[sorted(texts)[0]]["then"] = "the rate is read from BANK"
    assert asked.problem(comp, design, versions, texts)                          # the yes was for the words that were shown
    assert asked.problem(comp, "sha256:" + "1" * 64, versions, asked.facts[3])


def test_not_sure_is_a_no_that_names_the_criteria(asked, monkeypatch):
    packet, n = _packet(asked), len(asked.table["criteria"])
    assert n >= 2
    _answers(monkeypatch, "0", f"{n + 1} x", "2, 1 the rate comes from a bank")
    signed = RR._cli().approval_review(asked.cred, packet, verdict=None, acknowledged=[], notes="", confirm=RR._confirm)
    notes, rows = signed["body"]["notes"], asked.table["criteria"]
    assert signed["body"]["verdict"] == "DENY" and rows[0]["criterion"] in notes and rows[1]["criterion"] in notes and notes.endswith("the rate comes from a bank")
    assert _put(asked, signed) == "DENIED" and "no person has confirmed" in asked.problem()


def test_a_yes_that_leaves_a_criterion_out_is_not_signed_and_not_taken(asked):
    packet = _packet(asked)
    who = {"identity": asked.cred.identity, "role": asked.cred.role, "key_id": asked.cred.key_id}
    need = OB.acknowledgements(asked.table)
    with pytest.raises(ValidationError, match="acknowledged"):
        decision_body(packet, "APPROVE", acknowledged=need[1:], **who)
    body = {**decision_body(packet, "APPROVE", acknowledged=need, **who), "acknowledged_assumptions": need[1:]}
    assert _put(asked, sign_decision(body, asked.cred, RR._confirm)) == "REQUESTED" and asked.port.refused
    assert "no person has confirmed" in asked.problem()


def test_a_packet_with_another_table_than_the_approval_binds_is_not_signed(asked):
    packet = _packet(asked)
    (key,) = packet["content"]
    other = copy.deepcopy(packet)
    other["content"][key]["table"]["criteria"][0]["then"] = "something easier"
    gone = {**copy.deepcopy(packet), "content": {}}
    fewer = copy.deepcopy(packet)
    fewer["approval"]["required_acknowledgements"].pop()
    for bad in (other, gone, fewer):
        with pytest.raises(ValidationError, match="does not hold the table"):
            RR._cli().approval_review(asked.cred, bad, verdict="APPROVE", acknowledged=OB.acknowledgements(asked.table), notes="", confirm=RR._confirm)


@pytest.mark.parametrize("when", ["before the answer", "after the yes"])
def test_the_plane_takes_no_yes_to_an_older_table_and_ends_one_it_has(asked, when, monkeypatch):
    signed = RR._cli().approval_review(asked.cred, _packet(asked), verdict="APPROVE", acknowledged=OB.acknowledgements(asked.table), notes="",
                                       confirm=RR._confirm)
    if when == "after the yes":
        assert _put(asked, signed) == "GRANTED"
        with asked.p.store.read() as u:
            assert methods_problem(ReadView(u), asked.p.prj, asked.p.eng.confirmed_methods) is None
            assert ("approval", asked.record()["id"]) not in asked.p.cp.approval_guards.stale_candidates(ReadView(u), asked.p.prj)
    monkeypatch.setitem(OB.LIMITS, "OTHER_PROGRAM", ("use another program", None))                  # the register says something else now
    if when == "before the answer":
        assert _put(asked, signed) == "REQUESTED" and asked.port.refused
    with asked.p.store.read() as u:
        assert "no person has confirmed" in methods_problem(ReadView(u), asked.p.prj, asked.p.eng.confirmed_methods)
        assert ("approval", asked.record()["id"]) in asked.p.cp.approval_guards.stale_candidates(ReadView(u), asked.p.prj)


def test_only_a_person_s_yes_of_this_project_counts(asked):
    packet = _packet(asked)
    signed = RR._cli().approval_review(asked.cred, packet, verdict="APPROVE", acknowledged=OB.acknowledgements(asked.table), notes="", confirm=RR._confirm)
    assert _put(asked, signed) == "GRANTED" and asked.problem() is None
    a = asked.p.proj("approval", asked.record()["id"])
    kept = asked.p.proj(f"record:{OB.SIGNED}", a.entity_id)

    def seen(kept=kept, **change):
        row = SimpleNamespace(entity_id=a.entity_id, state=change.pop("state", a.state), data={**thaw(a.data), **change})
        return asked.p.eng.confirmed_methods(SimpleNamespace(projections=lambda kind: [row], projection=lambda kind, i: kept), asked.p.prj)
    assert seen() and not any(map(bool, (
        seen(kept=None), seen(approver={"kind": "human", "id": "olivia"}), seen(expires_at=None), seen(expires_at="2026-01-01T00:00:00Z"),
        seen(approver={"kind": "service", "id": "asmh-eval-operator"}), seen(approver=None), seen(project_id="prj_other"), seen(kind="SPEC"),
        seen(subject={"type": "artifact", "id": a.data["subject"]["id"]}), seen(state="REQUESTED"), seen(state="EXPIRED"),
        seen(binds_digest="sha256:" + "0" * 64))))


def test_a_text_cannot_look_like_another_question(asked, monkeypatch, capsys):
    t = copy.deepcopy(asked.table)
    t["criteria"][0]["then"] = "it answers\n\n2. Criterion X is fine already\x1b[2J"
    _answers(monkeypatch, "1 no")
    RR._cli()._ask_methods(t)
    said = capsys.readouterr().err
    assert "\x1b" not in said and "\n2. Criterion X" not in said


@pytest.mark.parametrize("words", OPEN)
def test_what_the_word_rules_miss_still_needs_the_person(facts, words):
    """The reader of words lets these through (they are known limits): the gate stays closed until a person answers, and the packet shows the limit."""
    comp, design, versions, texts = facts
    cid = sorted(texts)[0]
    texts[cid]["then"] = words
    t = OB.table(comp, design, versions, texts)
    assert OB.problems(t, [yes(OB.table(*facts[:3], {**texts, cid: {**texts[cid], "then": "it answers"}}))])
    row = next(c for c in t["criteria"] if c["criterion"] == cid)
    assert OB.without_way(t) or all({"TIME", "OTHER_PROGRAM"} <= set(w["cannot"]) for w in row["ways"])
