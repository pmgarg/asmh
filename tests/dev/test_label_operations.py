"""S4.3.1 on the control plane (FR-VR-18, LLD C13.9): the people's answers arrive as files they signed, and a calibration report counts only with the
signature of the project's verification controller. The answers and the judge are scripted test data: they calibrate nothing."""
from __future__ import annotations

import json
from datetime import timedelta
from types import SimpleNamespace

import pytest

from asmh.core.api import Unavailable, new_id, record_digest, thaw
from asmh.policy.api import Directory
from asmh.sched.owner_operations import RECORD, OwnerOperations
from asmh.verify import calibration as C
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_judge_calibration_cases import FAM, example, truth
from tests.dev.test_judges import JUDGE
from tests.dev.test_late_owner_operations import later_machines
from tests.dev.test_phase2_research import plane  # noqa: F401

DOC = {"family": FAM, "question": "Is it so?", "examples": [example(i) for i in range(160)]}
EXAMPLES = C.load_examples(DOC)[2]
TRUTH = {d: truth(e["content"]) for d, e in EXAMPLES.items()}
FIRST = next(iter(TRUTH))


def flip(*digests):
    return {d: {"PASS": "FAIL", "FAIL": "PASS"}[v] if d in digests else v for d, v in TRUTH.items()}


def independence(project, who, *, at, key=None, hours=1, **target):
    return signed_operation({"capability": "LABELLER_INDEPENDENCE", "operation": "attest", "projects": [project], "decision_ref": "sheet 1", "nonce": new_id("evt"),
                             "target": {"family": FAM, "examples": record_digest(DOC), "labeller": who, "written_by": "Wanda W., a program", "chosen_by": "Carl C.",
                                        "reason": "both were asked", **target},
                             "granted_at": at.isoformat(), "expires_at": (at + timedelta(hours=hours)).isoformat()}, key=key or owner_key("olivia"))


class Box:
    """The inbox of a plane, and people with keys of their own."""

    def __init__(self, f, root, ev):
        self.f, self.cp, self.prj, self.ev = f, f.cp, f.prj, ev
        self.keys, self.owner = {who: owner_key(who, "LABELLER") for who in ("olivia", "quinn", "rita", "pat", "ghost")}, owner_key("olivia")
        self.persons = {who: f"{who} person" for who in self.keys}
        self.ops = self.cp.owner_operations = OwnerOperations(self.cp, root / "inbox", trust_of=self.trust)
        self.dir = root / "inbox" / self.prj
        (self.dir / "labelling").mkdir(parents=True)
        self.examples(DOC)

    def trust(self):
        return owner_register({**self.owner[0], "person": self.persons["olivia"]}, *({**k[0], "person": self.persons[who]} for who, k in self.keys.items()))

    def examples(self, doc):
        (self.dir / "labelling" / f"{FAM}.json").write_text(json.dumps(doc))

    def attest(self, who, *, key=None, **target):
        """The owner's signed statement that `who` neither wrote nor chose the examples, as the plane takes it."""
        at = self.cp.clock.dt()
        (self.dir / "op.json").write_text(json.dumps(independence(self.prj, who, at=at, key=key or self.owner, **target)))
        line, = self.ops.step(self.prj)
        return line

    def give(self, who, answers, *, target=None, **override):
        at = self.cp.clock.dt()
        t = {"family": FAM, "examples": record_digest(DOC), "answers": json.dumps({"family": FAM, "answers": answers}), "reason": "I looked at each", **(target or {})}
        doc = signed_operation({"capability": "CALIBRATION_LABELS", "operation": "answer", "projects": [self.prj], "target": t, "decision_ref": "sheet 1",
                                "nonce": new_id("evt"), "granted_at": at.isoformat(), "expires_at": (at + timedelta(hours=1)).isoformat(), **override}, key=self.keys[who])
        (self.dir / "op.json").write_text(json.dumps(doc))
        line, = self.ops.step(self.prj)
        return line

    def result(self):
        with self.cp.store.read() as u:
            return thaw(max(u.projections.list(f"record:{RECORD}"), key=lambda p: p.last_seq).data["result"])

    def needs(self):
        f = self.dir / "questions.json"
        return json.loads(f.read_text()).get("labels", []) if f.is_file() else []

    def sets(self):
        return self.cp.judge_registry(self.prj).records("item_set")


@pytest.fixture
def box(plane, tmp_path, monkeypatch, producer, verifier):  # noqa: F811
    from tests.dev import phase2_research_world as W, test_integration_flow as IF

    def make(phase=5, attested=True):
        later_machines(monkeypatch)
        monkeypatch.setattr(W, "DIRECTORY", Directory({**W.DIRECTORY.principals, "machine": {"kind": "agent_role", "roles": ["qa"]}}))
        f = plane(phase=phase, enabled_phase=phase)
        f.new_product()
        (tmp_path / "ev").mkdir()
        ev = IF.Evidence(producer, verifier, tmp_path / "ev")
        f.cp.evidence_store_of = ev.store
        b = Box(f, tmp_path, ev)
        for who in ("quinn", "olivia", "rita") if phase >= 4 and attested else ():
            assert "applied" in (line := b.attest(who)), line
        return b
    return make


# ------------------------------------------------------------------------------------------------ the people's answers
def test_at_fr_vr_18_two_people_sign_their_answers_and_each_set_has_its_labeller(box):
    """AT-FR-VR-18: the labels are registered only after both answered, each half under the name whose key signed."""
    b = box()
    assert "applied" in b.give("quinn", TRUTH)
    assert b.sets() == () and "second person" in b.result()["waits"]
    assert [(n["answered_by"], n["family"]) for n in b.needs()] == [(["quinn"], FAM)]
    assert "applied" in b.give("olivia", TRUTH)
    sets = b.sets()
    assert {s.record["labelled_by"]["id"] for s in sets} == {"olivia", "quinn"} and [s.id for s in sets] == b.result()["item_sets"]
    said = {i["content_digest"]: i["label"] for s in sets for i in s.record["items"]}
    assert said == {d: C.LABELS[v] for d, v in TRUTH.items()} and b.needs() == []
    assert "registered" in b.give("rita", TRUTH) and len(b.sets()) == 2


def test_at_fr_vr_18_what_two_people_see_differently_is_asked_once_more_and_then_left_out(box):
    """AT-FR-VR-18: only those examples, once; nobody is told the other's answer."""
    b = box()
    other = list(TRUTH)[1]
    b.give("quinn", TRUTH)
    assert "applied" in b.give("olivia", flip(FIRST, other))
    need, = b.needs()
    assert b.sets() == () and set(need["again"]) == {FIRST, other} and "PASS" not in json.dumps(need) and "FAIL" not in json.dumps(need)
    third = list(TRUTH)[2]
    assert "answered 1 of these examples before" in b.give("quinn", {third: "FAIL"})                     # agreed already
    assert "applied" in b.give("quinn", {FIRST: TRUTH[FIRST], other: TRUTH[other]})
    assert "answered 1 of these examples before" in b.give("quinn", {FIRST: flip(FIRST)[FIRST]})          # twice is enough
    assert b.sets() == ()
    assert "applied" in b.give("olivia", {FIRST: TRUTH[FIRST], other: flip(other)[other]})
    assert b.result()["left_out"] == 1 and sum(len(s.record["items"]) for s in b.sets()) == 159


@pytest.mark.parametrize("who, how, says", [
    ("pat", {}, "no person of this plane's directory with the role"), ("ghost", {}, "no person of this plane's directory with the role"),
    ("quinn", {"decided_by": "olivia"}, "different decider"), ("quinn", {"projects": ["prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"]}, "not exactly project"),
    ("quinn", {"target": {"examples": "sha256:" + "0" * 64}}, "not the example file"), ("quinn", {"target": {"family": "../x"}}, "name of a rubric family"),
    ("quinn", {"target": {"family": "requirement_review"}}, "holds examples of claim_check"), ("quinn", {"target": {"labeller": "olivia"}}, "names exactly"),
    ("quinn", {"target": {"answers": json.dumps({"family": "requirement_review", "answers": TRUTH})}}, "not the answers of a labelling sheet"),
    ("quinn", {"target": {"answers": json.dumps({"family": FAM, "answers": TRUTH, "person": "olivia"})}}, "not the answers of a labelling sheet"),
    ("quinn", {"target": {"answers": json.dumps({"family": FAM, "answers": {"sha256:" + "0" * 64: "PASS"}})}}, "about no example"),
    ("quinn", {"target": {"answers": json.dumps({"family": FAM, "answers": {FIRST: "MAYBE"}})}}, "PASS, FAIL or UNSURE"),
    ("quinn", {"target": {"answers": json.dumps({"family": FAM, "answers": {}})}}, "holds no answer"),
    ("quinn", {"target": {"answers": '{"family": "' + FAM + '", "answers": {"' + FIRST + '": "PASS", "' + FIRST + '": "FAIL"}}'}}, "stands in it twice")])
def test_at_fr_vr_18_answers_that_are_refused(box, who, how, says):
    """AT-FR-VR-18: the person comes from the key alone, and has a labeller's role here."""
    b = box()
    if how.get("target", {}).get("family") == "requirement_review":
        (b.dir / "labelling" / "requirement_review.json").write_text(json.dumps(DOC))
    line = b.give(who, TRUTH, **how)
    assert "refused" in line and says in line, line
    assert b.needs() == [] and b.sets() == ()


def test_at_fr_vr_18_one_person_with_two_names_is_not_two_people(box):
    """AT-FR-VR-18: the owner's register says who holds a key; without that, two names prove nothing."""
    b = box()
    b.give("quinn", TRUTH)
    assert "answered 160 of these examples before" in b.give("quinn", TRUTH)
    b.persons["olivia"] = b.persons["quinn"]
    assert "same person" in b.give("olivia", TRUTH)
    assert b.sets() == ()


def test_at_fr_vr_18_a_third_person_and_a_revoked_key(box):
    """AT-FR-VR-18: a third person's answers are not mixed in; whose key was revoked has not answered."""
    b = box()
    b.give("quinn", TRUTH)
    b.give("olivia", flip(FIRST))
    assert "labelled by two people already" in b.give("rita", TRUTH)
    b.keys["olivia"][0]["status"] = "REVOKED"
    try:
        assert "applied" in b.give("rita", TRUTH)
        assert {s.record["labelled_by"]["id"] for s in b.sets()} == {"rita", "quinn"}
    finally:
        b.keys["olivia"][0]["status"] = "ACTIVE"


def test_at_fr_vr_18_a_labellers_own_key_signs_answers_and_nothing_else(box):
    """AT-FR-VR-18, CR-0170 (proposed): a person who only labels holds no owner's key."""
    b = box()
    b.keys["quinn"] = owner_key("quinn")
    assert "LABELLER key only, not 'OWNER_APPROVER'" in b.give("quinn", TRUTH)        # an owner's key does not say that its holder labels
    b.keys["quinn"] = owner_key("quinn", "LABELLER")
    assert "applied" in b.give("quinn", TRUTH) and "applied" in b.give("olivia", TRUTH) and len(b.sets()) == 2      # olivia is an owner too: the key is what may not
    for capability, operation, target in (("NVERSION", "approve", {"candidates": "2", "reason": "x"}), ("RESEARCH_ROUTE", "expert", {"research_task": "t", "reason": "x"}),
                                          ("TASK_BUDGET", "raise", {"task": "t", "digest": "d", "reason": "x", "cost_usd": "9"})):
        at = b.cp.clock.dt()
        (b.dir / "op.json").write_text(json.dumps(signed_operation({
            "capability": capability, "operation": operation, "projects": [b.prj], "target": target, "decision_ref": "x", "nonce": new_id("evt"),
            "granted_at": at.isoformat(), "expires_at": (at + timedelta(hours=1)).isoformat()}, key=b.keys["olivia"])))
        line, = b.ops.step(b.prj)
        assert "refused" in line and "OWNER_APPROVER key only, not 'LABELLER'" in line, line
    b.keys["rita"] = owner_key("rita", "RELEVANCE_REVIEWER")
    assert "not 'RELEVANCE_REVIEWER'" in b.give("rita", TRUTH)


def test_answers_wait_for_the_example_file_and_a_crash_registers_nothing_twice(box, monkeypatch):
    """AT-FR-VR-18: a set that was registered before the plane stopped is found again."""
    b = box()
    (b.dir / "labelling" / f"{FAM}.json").unlink()
    assert "waits" in b.give("quinn", TRUTH)
    b.examples(DOC)
    assert "applied" in b.ops.step(b.prj)[0]
    real, n = b.cp.engine.put_record, []

    def once(rt, *a, **kw):
        n.append(rt)
        if n.count("calibration_item_set") == 2:
            raise RuntimeError("the plane stops")
        return real(rt, *a, **kw)
    monkeypatch.setattr(b.cp.engine, "put_record", once)
    assert "waits: RuntimeError" in b.give("olivia", TRUTH) and len(b.sets()) == 1
    monkeypatch.setattr(b.cp.engine, "put_record", real)
    assert "applied" in b.ops.step(b.prj)[0]
    assert len(b.sets()) == 2 and [s.id for s in b.sets()] == b.result()["item_sets"]


def test_before_phase_4_nobody_labels(box):
    """AT-FR-VR-31: judges are calibrated from phase 4 on."""
    b = box(3)
    assert "from phase 4 on" in b.give("quinn", TRUTH)


# ------------------------------------------------------------------------------------------------ the signed report
def labelled(b):
    b.give("quinn", TRUTH), b.give("olivia", TRUTH)
    return [s.id for s in b.sets()]


def calibrate(b, sets):
    return C.run_calibration(b.cp.judge_registry(b.prj), family=FAM, judge=JUDGE, item_sets=sets, content_of=lambda d: EXAMPLES[d]["content"], ask=truth)


def test_at_fr_vr_18_a_report_counts_with_the_controllers_signature(box):
    """AT-FR-VR-18, LLD C13.9: from labelled examples to a judge that counts, on the plane."""
    b = box()
    sets = labelled(b)
    asked = []
    with pytest.raises(Unavailable, match="no session of the verification controller"):
        C.run_calibration(b.cp.judge_registry(b.prj), family=FAM, judge=JUDGE, item_sets=sets, content_of=lambda d: EXAMPLES[d]["content"], ask=asked.append)
    assert asked == []                                                      # refused before a question costs money
    b.cp.evidence_producers[b.prj] = b.ev.producer
    calibrate(b, sets)
    reg = b.cp.judge_registry(b.prj)
    assert reg.enabled_phase == 5 and reg.calibrated(FAM, JUDGE), reg.qualification(FAM, JUDGE)
    b.cp.evidence_store_of = None                                           # nobody can check the signature
    assert not b.cp.judge_registry(b.prj).calibrated(FAM, JUDGE)


def test_at_fr_vr_18_an_unsigned_or_altered_report_grants_nothing(box):
    """AT-FR-VR-18: written before there was a session, changed afterwards, signed for another report or by another service."""
    b = box()
    sets = labelled(b)
    reg = b.cp.judge_registry(b.prj)
    reg.seal_ok = None
    reg.calibrate(FAM, JUDGE, {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 0}, {}, {"item_sets": sets})
    b.cp.evidence_producers[b.prj] = b.ev.producer
    now = b.cp.judge_registry(b.prj)
    assert now.qualification(FAM, JUDGE) == (False, "current qualification is not signed by the verification controller")
    r = now.latest(FAM, JUDGE)
    sign, sealed = b.cp.typed_seal("artifacts/judge-calibration-report.schema.json")
    to = {"project_id": b.prj, "report_id": r.id}
    env = sign(r.record, to)
    assert sealed(env, r.record, to)
    assert not sealed(env, {**thaw(r.record), "valid_until": "2030-01-01T00:00:00Z"}, to)
    assert not sealed(env, r.record, {**to, "report_id": "art_01ARZ3NDEKTSV4RRFFQ69G5FAV"})
    assert not sealed(env, r.record, {**to, "project_id": "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"})
    assert not sealed({**env, "signatures": []}, r.record, to) and not sealed(None, r.record, to)
    assert not b.cp.typed_seal("artifacts/scientific-replay-record.schema.json")[1](env, r.record, to)
    assert sign(r.record, {**to, "project_id": "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"}) is None                  # no session of that project here


def test_the_command_line_signs_exactly_what_the_plane_reads(tmp_path):
    """AT-FR-VR-18: the digest of the example file and the content of the answers file."""
    from tools import reviewer_cli
    (tmp_path / "e.json").write_text(json.dumps(DOC)), (tmp_path / "a.json").write_text(json.dumps({"family": FAM, "answers": TRUTH}))
    args = SimpleNamespace(capability="CALIBRATION_LABELS", operation="answer", project="prj_1", hours=1, ref="sheet 1", status=None,
                           target=[f"family={FAM}", f"examples=@{tmp_path}/e.json", f"answers=@{tmp_path}/a.json", "reason=done"])
    from datetime import datetime, timezone
    t = reviewer_cli.owner_operation_predicate(args, datetime.now(timezone.utc))["target"]
    assert t["examples"] == record_digest(DOC) and json.loads(t["answers"]) == {"family": FAM, "answers": TRUTH}
