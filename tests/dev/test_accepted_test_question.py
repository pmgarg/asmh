"""CR-0024 amendment 1, clause 2 (V-QBA-03, V-QBA-04): a question left alone is put to the owner. When the spent rework bound's last test was
denied ONLY because a question about it is open, the owner's yes accepts exactly this test with its question recorded, the no is durable as
before. The yes is trusted from the approval entity (a human owner's GRANT, bound to the digest of the words it was asked with); every test here
takes one part of that away and the test stays refused."""
from __future__ import annotations

import stat

import pytest

from asmh.api.server import _view
from asmh.core.api import ReadView, record_digest, thaw
from asmh.evals import operator as O
from asmh.evals.conductor import Conductor, TrialRecord
from asmh.sched.api import wait_question
from asmh.verify.api import ANALYSIS_VERSION, accepted_test
from asmh.verify.jobs import CONTROLLER
from asmh.verify.product_loop import criteria_texts
from asmh.verify.test_jobs import MAX_REWORK, REWORK_RECORD, question_words
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp23_fix3_escalations import _asks, _decide, _denied_keys, _patch, _step
from tests.dev.test_test_review_rework import World, _projections
from tests.dev.test_verify_test_jobs import BUDGET

Q = 'capacity: not read, for the review of the test: the field "nr" is not the same in all of them (give it one value)'


def _operator_denies(w, handle, *, questions=(Q,), checks=None):
    rid = w.deny(handle)
    w.p.eng.put_record("operator_decision", rid, {
        "outcome": "DENY", "decided_by": "asmh-eval-operator", "checks": checks or {"vacuity_verified": Q, "test_admitted": ""},
        **({"questions": list(questions)} if questions else {})}, project_id=w.p.prj, actor=dict(O.OPERATOR), idempotency_key=f"od:{rid}")
    return rid


def _asked_in(tmp_path, **last):
    """As :func:`_asked`, on a plane whose owner has a folder."""
    w, w.last, _, _ = _asked(folder=tmp_path, **last)
    return w


def _asked(folder=None, **last):
    """The bound is spent and the last denial left only the question; returns (world, the last test, its denied review, the ask)."""
    w = World()
    w.p.cp.requirement_review_dir = folder
    w.p.cp.protected_store_of = lambda pid: w.pl.stores.get(pid)
    w.jobs = lambda: w.p.cp.protected_test_jobs(BUDGET)
    w.deny(w.submit())
    for i in range(MAX_REWORK):
        (task,) = [a["task"] for a in w.jobs().bind_reviews(w.p.prj) if a["action"] == "REWORK_ORDERED"]
        w.end(task)
        h = w.submit()
        rid = _operator_denies(w, h, **last) if i == MAX_REWORK - 1 else w.deny(h)
    _step(w)
    (ask,) = _asks(w.p, "REQUESTED")
    return w, h, rid, ask


def _facts(w, h):
    f = w.s.review_facts(CONTROLLER, h, purpose="t")
    return {**f, "vacuity": {"version": ANALYSIS_VERSION, "status": "OK", "body_digest": f["body_digest"], "review": [Q]}}


def _accepted(w, h, **over):
    f = {**_facts(w, h), **over}
    with w.p.store.read() as u:
        return O.EvaluationOperator._owner_accepted(u, w.p.prj, f, O.open_test_questions(f))


def _reviews(w):
    return [x.entity_id for x in _projections(w.p, "approval") if x.data.get("kind") == "TEST_REVIEW"]


def _said_yes():
    w, h, rid, ask = _asked()
    _decide(w.p, ask.entity_id, "GRANTED")
    assert [a["action"] for a in _step(w) if a["handle"] == h] == ["TEST_QUESTION_ACCEPTED"]
    return w, h, rid, ask


def test_the_owner_is_asked_about_the_test_its_question_and_what_a_yes_means():
    w, h, _, ask = _asked()
    with w.p.store.read() as u:
        words = wait_question(ReadView(u), ask.data)
    with w.p.store.read() as u:
        then = criteria_texts(ReadView(u), w.p.prj)[w.crit]["then"].rstrip(".")
    for part in (h, w.crit, f"THEN {then}", Q.split("test: ")[1], "YES accepts exactly this test, once", "the question stays in the result", "NO ends the work",
                 "has no folder for the owner"):
        assert part in words, words
    assert "capacity:" not in words                                              # the analysis's own names say nothing to an owner
    assert ask.data["required_role"] == "owner"


def _folder(w, tmp_path):
    w.p.cp.requirement_review_dir = tmp_path
    return tmp_path / w.p.prj / "test-questions"


def test_the_list_a_person_answers_from_shows_the_question():
    """V-TCA-02: K4's list of the open approvals; the target is for reading, the yes still counts for the digest only."""
    w, h, _, ask = _asked()
    row = _view(ask)
    assert "May this test stand" in row["scope"]["target"] and Q.split("test: ")[1] in row["scope"]["target"]
    _patch(w.p, "approval", ask.entity_id, scope={**thaw(ask.data)["scope"], "target": "persistent_wait/art_other: May this test stand"})
    _decide(w.p, ask.entity_id, "GRANTED")
    assert "TEST_QUESTION_ACCEPTED" not in [a["action"] for a in _step(w)] and _accepted(w, h) is None


@pytest.mark.parametrize("answer", ["GRANTED", "DENIED"])
def test_the_owner_reads_the_test_until_they_answered(tmp_path, answer):
    w = _asked_in(tmp_path)
    folder, (ask,), h = _folder(w, tmp_path), _asks(w.p, "REQUESTED"), w.last
    (f,) = folder.iterdir()
    with w.p.store.read() as u:
        words = wait_question(ReadView(u), ask.data)
    assert f"READ THE TEST FIRST: {f}" in words and stat.S_IMODE(f.stat().st_mode) == 0o600 and stat.S_IMODE(folder.stat().st_mode) == 0o700
    text = f.read_text()
    assert text.endswith(w.s.read_body(CONTROLLER, h, purpose="t").decode()) and "YES accepts exactly this test" in text and Q.split("test: ")[1] in text
    f.unlink()                                                                    # lost: it is there again as long as the ask is open
    _step(w)
    assert [x.name for x in folder.iterdir()] == [f.name] and f.read_text() == text
    _decide(w.p, ask.entity_id, answer)
    _step(w)
    assert not list(folder.iterdir())
    _step(w)
    assert not list(folder.iterdir())
    with w.p.store.read() as u:                                                   # no line of the test in the log
        body = [x.strip() for x in w.s.read_body(CONTROLLER, h, purpose="t").decode().splitlines() if len(x.strip()) > 20]
        said = str([thaw(p.data) for t in ("approval", "record:persistent_wait", f"record:{REWORK_RECORD}") for p in u.projections.list(t)])
    assert body and not [x for x in body if x in said]


def test_a_long_question_keeps_the_answers_and_the_place_of_the_test(tmp_path):
    long = Q + " and more" * 200
    w = _asked_in(tmp_path, questions=(long,), checks={"vacuity_verified": long})
    (ask,) = _asks(w.p, "REQUESTED")
    with w.p.store.read() as u:
        words = wait_question(ReadView(u), ask.data)
    (f,) = _folder(w, tmp_path).iterdir()
    assert len(words) <= 1000 and "NO ends the work" in words and str(f) in words and words.endswith("(all of it in that file)")
    assert f.read_text().count("and more") == 200


def test_a_long_criterion_hides_neither_the_place_nor_the_answers(tmp_path):
    body = {"handle": "t_1", "criterion": "req_1.AC1", "attempt": 3, "questions": [Q]}
    crit = {"given": "a user " * 200, "when": "The question: x", "then": "y"}
    head, asked = question_words(body, crit, short=300)
    assert len(head) < 800 and "NO ends the work" in head and asked == Q.split("test: ")[1]
    assert question_words(body, crit)[0].count("a user") == 200


def test_the_yes_accepts_this_test_and_orders_no_more_work():
    w, h, rid, ask = _said_yes()
    n = len(w.rework_tasks())
    yes = _accepted(w, h)
    assert yes == {"approval": ask.entity_id, "person": IF.OWNER["id"], "questions": [Q]}
    before = _reviews(w)
    assert [a["action"] for a in _step(w) if a["handle"] == h] == ["REQUESTED_NEW"]     # the same body, reviewed once more
    (new,) = set(_reviews(w)) - set(before)
    assert [a["action"] for a in _step(w) if a["handle"] == h] == ["REQUESTED"] and len(w.rework_tasks()) == n
    w.p.approvals.grant(new, IF.REVIEWER, w.p.approvals.record(new)["binds_digest"])
    assert [a["action"] for a in _step(w) if a["handle"] == h] == ["BOUND"] and w.s.usable_for_pass(h)
    assert _asks(w.p, "REQUESTED") == []


def test_the_report_of_a_real_trial_says_which_test_stands_on_a_yes():
    """V-TCA-01: not only "vacuity: OK"; and what a person still has to answer is in it with its words."""
    from tests.dev import kvm_real_model_trial as K
    w, h, _, ask = _asked()
    pending = Conductor(w.p.cp, w.p.prj, human=None).pending_human()
    said = K._left_to_people(TrialRecord(project_id=w.p.prj, pending_human=pending))
    assert "May this test stand" in str(said["pending_human"]) and said["accepted_questions"] == []
    _decide(w.p, ask.entity_id, "GRANTED")
    _step(w)
    _step(w)
    (new,) = [x.entity_id for x in _projections(w.p, "approval") if x.data.get("kind") == "TEST_REVIEW" and x.state == "REQUESTED"]
    yes = _accepted(w, h)
    w.p.eng.put_record("operator_decision", new, {"outcome": "GRANT", "decided_by": "asmh-eval-operator", "checks": {}, "accepted_questions": yes},
                       project_id=w.p.prj, actor=dict(O.OPERATOR), idempotency_key=f"od:{new}")
    real = type(w.s).review_facts
    w.s.review_facts = lambda who, handle, *, purpose: {**real(w.s, who, handle, purpose=purpose), **({"vacuity": {"status": "OK", "review": [Q]}} if handle == h else {})}
    got = K._protected_tests(w.p)
    (row,) = [r for r in got["tests"] if r["accepted_by"]]
    assert row["accepted_by"] == {"person": IF.OWNER["id"], "approval": ask.entity_id} and row["open_questions"] == [Q] and row["criterion"] == w.crit
    assert len(got["on_the_owners_yes"]) == 1 and IF.OWNER["id"] in got["on_the_owners_yes"][0]
    done = K._left_to_people(TrialRecord(project_id=w.p.prj, accepted_questions=Conductor(w.p.cp, w.p.prj, human=None).accepted_questions()))
    assert done["pending_human"] == [] and done["accepted_questions"][0]["questions"] == [Q] and done["accepted_questions"][0]["test"] == h


def test_the_no_is_durable_and_accepts_nothing():
    w, h, _, ask = _asked()
    n = len(_reviews(w))
    _decide(w.p, ask.entity_id, "DENIED")
    for _ in range(3):
        assert "REWORK_DENIED" in [a["action"] for a in _step(w)]
    assert len(_denied_keys(w.p)) == 1 and _accepted(w, h) is None and len(_reviews(w)) == n and _asks(w.p, "REQUESTED") == []


def test_a_review_denied_again_after_the_yes_is_a_new_matter_for_the_owner():
    """No loop: the yes is used for one new review; if that one is denied (another question), the owner is asked again, never the author."""
    w, h, _, ask = _said_yes()
    _step(w)
    n = len(w.rework_tasks())
    _operator_denies(w, h, questions=("another question",), checks={"vacuity_verified": "another question"})
    for _ in range(3):
        _step(w)
    (again,) = _asks(w.p, "REQUESTED")
    assert again.entity_id != ask.entity_id and len(w.rework_tasks()) == n


@pytest.mark.parametrize("last", [{"questions": ()}, {"questions": (), "checks": {"vacuity_verified": "VACUOUS"}}])
def test_a_yes_to_a_test_that_failed_a_check_is_another_round_of_work_and_accepts_nothing(last):
    w, h, _, ask = _asked(**last)
    _decide(w.p, ask.entity_id, "GRANTED")
    assert "REWORK_RELEASED" in [a["action"] for a in _step(w)] and _accepted(w, h) is None


def test_questions_beside_no_failed_check_of_the_operator_are_not_read():
    """A record that is no denial of the operator carries no questions, whatever it says."""
    w, h, _, ask = _asked()
    from asmh.verify.test_jobs import open_questions
    rid = "apr_" + "0" * 26
    w.p.eng.put_record("operator_decision", rid, {"outcome": "DENY", "decided_by": "somebody", "checks": {"x": Q}, "questions": [Q]},
                       project_id=w.p.prj, actor=dict(O.OPERATOR), idempotency_key="other")
    with w.p.store.read() as u:
        assert open_questions(ReadView(u), rid) == []


@pytest.mark.parametrize("over", [{"handle": "pt_other"}, {"body_digest": "sha256:" + "0" * 64}, {"requirement": {"id": "x", "version": 1}}])
def test_the_yes_holds_for_exactly_this_test(over):
    w, h, _, _ = _said_yes()
    assert _accepted(w, h, **over) is None


def test_the_yes_holds_for_exactly_these_questions():
    w, h, _, _ = _said_yes()
    f = _facts(w, h)
    assert _accepted(w, h, vacuity={**f["vacuity"], "review": [Q, "one more"]}) is None
    assert _accepted(w, h, analysis={"ok": True, "review": ["values: not read"]}) is None      # a question of the other check


@pytest.mark.parametrize("change", ["words", "older_copy", "state", "agent", "operator_kind", "role", "kind", "other_project", "no_approval", "absent"])
def test_a_yes_that_the_owner_did_not_give_is_none(change):
    """Absent, altered together with its record, of somebody who is no person, revoked, or of another matter."""
    w, h, _, ask = _said_yes()
    (slot,) = [r for r in _projections(w.p, f"record:{REWORK_RECORD}") if r.data.get("status") == "ACCEPTED"]
    d = thaw(slot.data)
    etype = f"record:{REWORK_RECORD}"
    if change == "words":
        d["asked"]["details"]["questions"] = [Q, "one the owner never saw"]
        _patch(w.p, etype, slot.entity_id, asked=d["asked"])
    elif change == "older_copy":                       # a yes of an earlier round of work, which asked nothing about a test
        d["asked"]["details"].pop("questions")
        _patch(w.p, etype, slot.entity_id, asked=d["asked"])
    elif change == "state":
        _patch(w.p, "approval", ask.entity_id, state="REVOKED")
    elif change == "agent":
        _patch(w.p, "approval", ask.entity_id, approver={"id": IF.OWNER["id"], "kind": "agent"})
    elif change == "operator_kind":
        _patch(w.p, "approval", ask.entity_id, approver=dict(O.OPERATOR))
    elif change == "role":
        _patch(w.p, "approval", ask.entity_id, required_role="reviewer")
    elif change == "kind":
        _patch(w.p, "approval", ask.entity_id, kind="REVIEW")
    elif change == "other_project":
        _patch(w.p, "approval", ask.entity_id, project_id="prj_other")
    elif change == "no_approval":
        _patch(w.p, etype, slot.entity_id, accepted="apr_" + "1" * 26)
    else:
        _patch(w.p, etype, slot.entity_id, asked=None)
    with w.p.store.read() as u:
        f = _facts(w, h)
        assert accepted_test(ReadView(u), w.p.prj, h, f["body_digest"], f["requirement"]) is None


def test_the_ask_binds_the_words_the_owner_saw():
    w, h, _, ask = _asked()
    esc = w.p.cp.waits.record(w.p.prj, _denied_key(w))["escalation"]
    from asmh.verify.test_jobs import owner_answer
    assert ask.data["binds"]["artifact_digests"][0] == record_digest(owner_answer(esc)) and esc["details"]["questions"] == [Q]


def _denied_key(w):
    return "test-rework:" + w.reworks()[0]["key"]


# ------------------------------------------------------------------------------------------------ which checks a yes can answer
VAC = {"version": ANALYSIS_VERSION, "body_digest": "sha256:x"}


@pytest.mark.parametrize("facts,want", [
    ({"vacuity": {**VAC, "status": "OK", "review": [Q]}, "analysis": {"ok": True, "review": []}}, ["vacuity_verified"]),
    ({"vacuity": {**VAC, "status": "OK", "review": [Q]}, "analysis": {"ok": True, "review": ["a"]}}, ["test_analysis_passes", "vacuity_verified"]),
    ({"vacuity": {**VAC, "status": "VACUOUS", "review": [Q]}, "analysis": {"ok": True, "review": []}}, []),
    ({"vacuity": {**VAC, "status": "UNAVAILABLE", "review": [Q]}}, []),
    ({"vacuity": {**VAC, "version": "old", "status": "OK", "review": [Q]}}, []),
    ({"vacuity": {**VAC, "status": "OK", "review": None, "capacities": [{"limit": 20}]}}, []),
    ({"analysis": {"ok": False, "review": ["a"], "checks": {}}}, []),
    ({"analysis": {"ok": True, "review": "a"}}, []),
    (None, []), ({}, [])])
def test_a_yes_answers_questions_and_never_a_failed_check(facts, want):
    assert sorted(O.open_test_questions(facts)) == want


# ------------------------------------------------------------------------------------------------------ DEC28-01: the owner's signature
class _Service:
    """The store as the verification controller's service answers for it: it demands a person's own signature (asmh/verify/controller_reviews.py,
    tests/dev/test_controller_authority.py); here only what it is given is kept."""

    def __init__(self, store, handle):
        self.store, self.handle, self.given = store, handle, []

    def __getattr__(self, name):
        return getattr(self.store, name)

    def owner_questions(self, *, asked, keep):
        return {h: f"/review/{h}" for h in asked}

    def review_facts(self, principal, handle, *, purpose):
        f = self.store.review_facts(principal, handle, purpose=purpose)
        return f if handle != self.handle else {**f, "vacuity": {"version": ANALYSIS_VERSION, "status": "OK", "body_digest": f["body_digest"], "review": [Q]}}

    def record_review(self, principal, handle, approval, *, signed=None):
        self.given.append(signed)
        self.store.record_review(principal, handle, approval)


def test_the_owner_answers_with_a_signature_that_reaches_the_service(tmp_path):
    import json
    from datetime import timedelta

    from asmh.sched.owner_operations import OwnerOperations
    from asmh.core.api import PolicyDenied, new_id
    from tests.dev.owner_signing import owner_register, signed_operation
    w, h, _, ask = _asked(folder=tmp_path / "review")
    cp, prj = w.p.cp, w.p.prj
    remote = _Service(w.s, h)
    cp.protected_store_of = lambda pid: remote
    cp.directory.principals["olivia-owner"] = {"kind": "human", "roles": ["owner"]}
    cp.owner_operations = OwnerOperations(cp, tmp_path / "ops", trust_of=owner_register)
    inbox = tmp_path / "ops" / prj
    inbox.mkdir(parents=True)
    cp.owner_operations.step(prj)
    (row,) = json.loads((inbox / "questions.json").read_text())["tests"]
    assert row["test"] == h and row["approval"] == ask.entity_id and f"--target digest={row['digest']}" in row["sign"] and "--project " + prj in row["sign"]

    opened = cp.owner_operations.cp.test_reviews.store_of

    def refused(pid):
        raise PolicyDenied(f"not to this process: {pid}")
    cp.test_reviews.store_of = refused                                       # the daily job, which may not open the tests
    (told,) = cp.test_reviews.needs(prj)
    assert told["test"] == h and "the trial itself writes the command" in told["sign"] and cp.test_reviews.needs(new_id("prj")) == []
    cp.test_reviews.store_of = opened

    def answer(**target):
        now = cp.clock.dt()
        (inbox / "op.json").write_text(json.dumps(signed_operation({
            "capability": "PROTECTED_TEST", "operation": "accept", "projects": [prj], "decision_ref": "CR-0093", "nonce": new_id("evt"),
            "target": {"test": h, "digest": row["digest"], "reason": "I read it", **target}, "granted_at": now.isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat()})))
        return cp.owner_operations.step(prj)[0]
    assert "sign the digest " + row["digest"] in answer(digest="sha256:" + "0" * 64) and _asks(w.p, "REQUESTED")
    assert "refused" in answer(test="t_other") and "refused" in answer(reason=" ")
    assert "applied" in answer()
    assert w.p.approvals.record(ask.entity_id)["approver"]["id"] == "olivia-owner"
    assert not (inbox / "questions.json").exists() or "tests" not in json.loads((inbox / "questions.json").read_text())
    assert [a["action"] for a in _step(w) if a["handle"] == h] == ["TEST_QUESTION_ACCEPTED"]
    _step(w)
    new = [r for r in _reviews(w) if w.p.approvals.record(r)["state"] == "REQUESTED"][-1]
    w.p.approvals.grant(new, IF.REVIEWER, w.p.approvals.record(new)["binds_digest"])
    _step(w)
    assert remote.given[-1]["body"]["target"]["digest"] == row["digest"] and w.s.semantic_review(h)
