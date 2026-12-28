"""What the verification controller's service takes from nobody but itself (external review of 2026-12-28, DEC28-01 and DEC28-02; CR-0093): who
decided, under which signed scope, and which protected tests are mandatory. The services are the real ones, under the test's own user."""
from __future__ import annotations

import base64
import json
import time
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, NotFound, PolicyDenied, new_id, record_digest
from asmh.verify import journeys as J
from asmh.verify.api import CONTROLLER, RemoteVerifier
from asmh.verify.controller_reviews import review_digest
from asmh.evals.protocol import project_of
from asmh.verify.protected_store import EVAL_OPERATOR
from asmh.verify.test_analysis import ANALYSIS_VERSION
from tests.dev import protected_composition as PC
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.owner_signing import owner_key, signed_operation, signed_source_review
from tests.dev.test_controller_service import NOW, PRJ, _publish, product, verified, zone  # noqa: F401 (fixtures)

QUESTION = "is the answer of the empty list meant?"


def _session(zone):  # noqa: F811
    return zone.controller.sessions(PRJ)[0]


def opened(zone, project, **kw):  # noqa: F811
    """The next session of the project: `kw` as ControllerZone takes them. The service notices the end of the last one a moment later."""
    for _ in range(100):
        try:
            return PC.ControllerZone(project=project, signer=zone.sz, harness_version="0.1.0", **kw)
        except PolicyDenied as e:
            if "another session" not in str(e):
                raise
            time.sleep(0.05)
    raise AssertionError("the last session never ended")


def revoked(zone, *reservations):  # noqa: F811
    """The owner revoked these reservations on this computer, or else their key (tools/setup_zones.py revoke)."""
    why = {"at": NOW, "reason": "test"}
    Z.installed(zone.path, revocations={"reservations": {r: why for r in reservations}} if reservations else {"keys": {e["key_id"]: why for e in Z.owners()}})


def reopened(zone, **kw):  # noqa: F811
    zone.cz.close()
    zone.cz = opened(zone, PRJ, **kw)
    zone.service = zone.cz.service
    return zone.service.store()


BOTH = {"TO-ADD": [TVS.C1, TVS.C2], "TO-MUL": [TVS.C2]}


def admit(store, *, criterion=TVS.C1, body=TVS.PROT1, oid="TO-ADD", saw=False):
    """One protected test, against a design in which TO-ADD serves both criteria. A service that was shown nothing yet gets a critical requirement."""
    service = store._service
    if service.ask("approved_now")["requirements"] is None:
        SA.show(service, SA.requirement(TVS.REQ, critical=True))
    service.ask("approve_design", compilation=SA.design(PRJ, BOTH, {TVS.REQ: 1}))
    return store.admit(CONTROLLER, {**TVS.ptest(criterion, body, oid), "project_id": PRJ}, body, authored_by={"saw_candidate": saw})


def checked(zone, handle, *, ok=True, questions=()):  # noqa: F811
    """The controller's own results for the test, as analyse_test and record_vacuity leave them in its store."""
    e = _session(zone).store._entry(handle)
    digest = _session(zone).store.review_facts(CONTROLLER, handle, purpose="t")["body_digest"]
    e.notes["analysis"] = {"ok": ok, "body_digest": digest, "review": list(questions), "checks": {"assertions": {"ok": ok, "detail": "none"}}}
    e.notes["vacuity"] = {"status": "OK", "version": ANALYSIS_VERSION, "body_digest": digest, "review": []}


def approval(store, handle, who, **over):
    from asmh.policy.api import binds_digest
    binds = store.review_facts(CONTROLLER, handle, purpose="t")["binds"]
    return {"id": new_id("apr"), "kind": "TEST_REVIEW", "state": "GRANTED", "approver": who, "binds": binds, "binds_digest": binds_digest(binds), **over}


def signature(store, handle, *, key=None, project=PRJ, **target):
    facts = store.review_facts(CONTROLLER, handle, purpose="t")
    return signed_operation({"capability": "PROTECTED_TEST", "operation": "accept", "projects": [project], "decision_ref": "CR-0093",
                             "target": {"test": handle, "digest": review_digest(facts), "reason": "I read it", **target},
                             "granted_at": "2026-12-01T00:00:00Z", "expires_at": "2026-12-01T12:00:00Z", "nonce": "0123456789abcdef0123"}, key=key)


OLIVIA = {"kind": "human", "id": "olivia-owner"}


# ------------------------------------------------------------------------------------------------------ DEC28-01: a person's review
def test_a_persons_review_counts_with_their_own_signature_only(zone):  # noqa: F811
    store = zone.service.store()
    h, other = admit(store), admit(store, criterion=TVS.C2, body=TVS.PROT2)
    good = signature(store, h)
    stranger = signature(store, h, key=owner_key("mallory-owner"))
    changed = {**good, "body": {**good["body"], "target": {**good["body"]["target"], "test": other}}}
    for who, signed, why in ((OLIVIA, None, "own signature only"), (OLIVIA, stranger, "does not count"), (OLIVIA, changed, "another protected test"),
                             (OLIVIA, signature(store, other), "another protected test"), (OLIVIA, signature(store, h, digest="sha256:" + "0" * 64), "as it was"),
                             (OLIVIA, signature(store, h, project=new_id("prj")), "does not count"), (OLIVIA, {"body": {"format": "x"}}, "no signed review"),
                             (OLIVIA, "yes", "does not count"), ({"kind": "human", "id": "someone-else"}, good, "signed by olivia-owner"),
                             ({"kind": "service", "id": "asmh-control-plane"}, good, "by a person who signs")):
        with pytest.raises(PolicyDenied, match=why):
            store.record_review(CONTROLLER, h, approval(store, h, who), signed=signed)
    assert store.semantic_review(h) is None
    store.record_review(CONTROLLER, h, approval(store, h, OLIVIA), signed=good)
    assert store.semantic_review(h) == "HUMAN"
    line = [e for e in zone.controller.entries(PRJ) if e.get("method") == "record_review"][-1]
    assert line["review"]["person"] == "olivia-owner" and line["review"]["signature"].startswith("sha256:") and "operator" not in line


def test_a_revoked_owners_signature_does_not_count(zone):  # noqa: F811
    store = zone.service.store()
    h = admit(store)
    signed = signature(store, h)
    revoked(zone)
    with pytest.raises(PolicyDenied, match="does not count"):
        store.record_review(CONTROLLER, h, approval(store, h, OLIVIA), signed=signed)
    Z.installed(zone.path, reviewers=[], owners=[])
    with pytest.raises(PolicyDenied, match="names no controller.reviewers"):
        store.record_review(CONTROLLER, h, approval(store, h, OLIVIA), signed=signed)


def test_the_operators_rule_is_checked_again_and_its_open_questions_need_the_owner(zone):  # noqa: F811
    store = zone.service.store()
    h = admit(store)
    with pytest.raises(PolicyDenied, match="test_analysis_passes.*no controller analysis"):
        store.record_review(CONTROLLER, h, approval(store, h, EVAL_OPERATOR))
    checked(zone, h, ok=False)
    with pytest.raises(PolicyDenied, match="does not accept"):
        store.record_review(CONTROLLER, h, approval(store, h, EVAL_OPERATOR))
    with pytest.raises(PolicyDenied, match="does not accept"):                   # no yes of a person covers a check that failed
        store.record_review(CONTROLLER, h, approval(store, h, EVAL_OPERATOR), signed=signature(store, h))
    before = signature(store, h)
    checked(zone, h, questions=[QUESTION])
    for signed, why in ((None, "own signature only"), (before, "with other questions")):
        with pytest.raises(PolicyDenied, match=why):
            store.record_review(CONTROLLER, h, approval(store, h, EVAL_OPERATOR), signed=signed)
    store.record_review(CONTROLLER, h, approval(store, h, EVAL_OPERATOR), signed=signature(store, h))
    assert store.semantic_review(h) == "AUTOMATED_RULE"
    saw = admit(store, criterion=TVS.C2, body=TVS.PROT2, saw=True)
    checked(zone, saw)
    with pytest.raises(PolicyDenied, match="saw the candidate"):
        store.record_review(CONTROLLER, saw, approval(store, saw, EVAL_OPERATOR))


# ------------------------------------------------------------------------------------------------------ DEC28-01: the scope
def test_the_operator_accepts_only_the_tiers_that_the_signed_protocol_gives_it(zone):  # noqa: F811
    """Phase 2: the tests of the design compiler's tier 1 obligations are a person's under the packaged protocol, whatever the control plane says."""
    SA.show(zone.service, SA.requirement(TVS.REQ, critical=True), obligations={"TO-ADD": [TVS.C1]}, cli={"TO-CLI": [TVS.C2]})
    store = zone.service.store()
    of = {oid: store.admit(CONTROLLER, {**TVS.ptest(crit, body, oid), "project_id": PRJ}, body, authored_by={"saw_candidate": False}) for oid, crit, body in (
        ("TO-ADD", TVS.C1, TVS.PROT1), ("TO-CLI", TVS.C2, TVS.PROT2))}
    for h in of.values():
        checked(zone, h)
    store.record_review(CONTROLLER, of["TO-ADD"], approval(store, of["TO-ADD"], EVAL_OPERATOR))
    h = of["TO-CLI"]
    with pytest.raises(PolicyDenied, match="of a tier 1 obligation, is a person's, who signs"):
        store.record_review(CONTROLLER, h, approval(store, h, EVAL_OPERATOR))
    assert not store.review_facts(CONTROLLER, h, purpose="t")["reviewed"]
    store.record_review(CONTROLLER, h, approval(store, h, OLIVIA), signed=signature(store, h))
    assert store.review_facts(CONTROLLER, h, purpose="t")["reviewed"]


def test_without_a_signed_scope_the_operator_decides_nothing_and_nothing_is_signed(zone):  # noqa: F811
    store = reopened(zone)
    assert zone.cz.session.answer["reservation"] is None
    with pytest.raises(PolicyDenied, match="under an owner's signed protocol only"):          # so no design, and no test
        admit(store)
    with pytest.raises(PolicyDenied, match="evaluation operator only|operator"):
        store.inventory(EVAL_OPERATOR, purpose="t")
    with pytest.raises(AsmhError, match="unexpected keyword argument 'operator'"):  # the flag that said so is no argument any more
        zone.service.ask("store", method="inventory", args=[EVAL_OPERATOR], kwargs={"purpose": "t"}, operator=True)
    other = project_of("reservation:zone-tests-2")
    session = PC.ControllerZone(project=other, signer=zone.sz, harness_version="0.1.0")
    SA.show(session.service, SA.requirement(TVS.REQ))
    session.close()
    with pytest.raises(PolicyDenied, match="begun without an evaluation protocol"):          # nor later, over what an unsigned session stored
        opened(zone, other, **Z.under_protocol("reservation:zone-tests-2"))


def test_a_signed_reservation_opens_its_own_project_only(zone):  # noqa: F811
    """DEC28-18, the reviewer's case: the signature is good, and the control plane names another project for it."""
    for other in (new_id("prj"), project_of("reservation:zone-tests-2")):
        with pytest.raises(PolicyDenied, match="for another project"):
            opened(zone, other, **Z.under_protocol())
        assert zone.controller.entries(other) == []


def test_an_older_signature_for_the_same_reservation_is_a_replay(zone):  # noqa: F811
    first = zone.cz.protocol["review"]
    time.sleep(1.1)                                                              # the owner's signature names the second
    newer = Z.under_protocol(policy="sha256:" + "f" * 64)                        # they approved it again, under another policy bundle
    reopened(zone, **newer)
    assert [e["policy_digest"][-1] for e in zone.controller.entries(PRJ) if e["kind"] == "SCOPE"] == ["e", "f"]
    with pytest.raises(PolicyDenied, match="was superseded by the one of"):
        reopened(zone, reservation=Z.RESERVATION, protocol_review=first)
    zone.cz = opened(zone, PRJ, **newer)                                         # the one in force goes on


def test_a_project_that_was_begun_under_another_reservation_is_not_entered(zone):  # noqa: F811
    """No signature can say this today, since the project follows from the reservation; the ledger holds it whatever that rule becomes."""
    last = next(e for e in zone.controller.entries(PRJ) if e["kind"] == "SCOPE")
    zone.controller.ledger(PRJ, {**last, "reservation": "reservation:zone-tests-2"})
    with pytest.raises(PolicyDenied, match=f"{PRJ} is the project of reservation:zone-tests-2, not of {Z.RESERVATION}"):
        reopened(zone, **Z.under_protocol())


@pytest.mark.parametrize("what, why", [((Z.RESERVATION,), "was revoked: begin a new trial"), ((), "refused|register|ACTIVE|revoked")], ids=["the reservation", "the key"])
def test_a_revocation_ends_the_session_that_is_open(zone, verified, what, why):  # noqa: F811
    run = verified.verify()
    revoked(zone, "reservation:some-other")
    assert _session(zone).scope is not None
    revoked(zone, *what)
    with pytest.raises(PolicyDenied, match=why):
        _publish(verified, run)
    with pytest.raises(PolicyDenied, match="evaluation operator only|operator"):
        verified.store.inventory(EVAL_OPERATOR, purpose="t")
    with pytest.raises(PolicyDenied, match=why):
        reopened(zone, **Z.under_protocol())
    assert not [e for e in zone.controller.entries(PRJ) if e["kind"] == "EVIDENCE"]


@pytest.mark.parametrize("given, why", [
    ({**Z.under_protocol(), "reservation": "reservation:other"}, "is not for reservation:other"),
    (Z.under_protocol(commit="d" * 40), "for candidate dddddddddddd"), (Z.under_protocol(decision="CHANGES_REQUESTED"), "CHANGES_REQUESTED|not owner-approved"),
    (Z.under_protocol(protocol={"version": 99}), "another version"), (Z.under_protocol(key=owner_key("mallory-owner")), "refused"),
    ({"reservation": Z.RESERVATION, "protocol_review": {}}, "refused")])
def test_a_scope_that_the_owner_did_not_sign_opens_no_session(zone, given, why):  # noqa: F811
    with pytest.raises(PolicyDenied, match=why):
        reopened(zone, **given)


def test_the_deployment_says_which_commit_is_installed(zone):  # noqa: F811
    zone.controller.commit = ""
    with pytest.raises(PolicyDenied, match="run the setup again"):
        reopened(zone, **Z.under_protocol())


def test_evidence_only_under_the_policy_of_the_signed_scope(zone, verified):  # noqa: F811
    run = verified.verify()
    said = {"requirement_versions": {TVS.REQ: 1}, "suite": verified.suite, "created_at": NOW}
    for bundle in ({**Z.BUNDLE, "digest": "sha256:" + "0" * 64}, {}, None):
        with pytest.raises(PolicyDenied, match="under the policy bundle"):
            zone.service.ask("publish", number=run.number, attempt_id=new_id("art"), policy_bundle=bundle, **said)
    _session(zone).protocol = None
    with pytest.raises(PolicyDenied, match="no execution scope that an owner signed"):
        _publish(verified, run)
    assert not [e for e in zone.controller.entries(PRJ) if e["kind"] == "EVIDENCE"]


# ------------------------------------------------------------------------------------------------------ DEC28-01: a person's verdict on the source
def signed_verdict(candidate, check, *, items=None, project=PRJ, key=None, **record):
    from asmh.verify.judged_review import checklist_digest
    oracle = check["oracle"]
    items = items or {i["item"]: "PASS" for i in oracle["checklist"]}
    shown = {"check": check["id"], "family": oracle["family"], "checklist": oracle["checklist"], "criteria": check["criteria"], "commit": candidate.commit,
             "tree": candidate.tree, "snapshot_digest": candidate.digest, "checklist_digest": checklist_digest(oracle), **record}
    return {"qualified": True, "items": items, "review": "art_1", "approval": "apr_1",
            "signed": signed_source_review(project, "art_1", shown, "apr_1", items, key=key)}


def test_a_semantic_pass_counts_with_the_persons_signature_only(zone, verified, tmp_path):  # noqa: F811
    said = {}

    class Person:
        def bind(self, project, candidate):
            return lambda check, _seen: said["answer"](candidate, check)
    verified.verifier.semantic_review = Person()

    def level4(answer, n):
        said["answer"] = answer
        (r,) = [r for r in verified.verify(name=f"s{n}", risk_class="HIGH").results if r.level == 4]
        return r.outcome
    everything = lambda check: {i["item"]: "PASS" for i in check["oracle"]["checklist"]}  # noqa: E731
    lies = [lambda c, k: {"qualified": True, "items": everything(k), "review": "r"},
            lambda c, k: signed_verdict(c, k, key=owner_key("mallory-owner")), lambda c, k: signed_verdict(c, k, project=new_id("prj")),
            lambda c, k: signed_verdict(c, k, snapshot_digest="sha256:" + "0" * 64),
            lambda c, k: {**signed_verdict(c, k, items={i: "FAIL" for i in everything(k)}), "items": everything(k)}]
    assert [level4(a, n) for n, a in enumerate(lies)] == ["UNVERIFIABLE"] * len(lies)
    assert level4(signed_verdict, "ok") == "PASS"
    assert level4(lambda c, k: {"qualified": True, "items": {i: "FAIL" for i in everything(k)}}, "no") == "FAIL"       # it lets nothing pass
    assert [e["person"] for e in zone.controller.entries(PRJ) if e["kind"] == "PERSON"] == ["olivia-owner"]


def test_a_persons_yes_to_a_check_of_the_product_counts_with_their_signature_only(product):  # noqa: F811
    """The control plane says what the person answered; without the signature the check stays undecided."""
    said = product.said
    said.check = {"id": "j", "criteria": [TVS.C1], "oracle": {"type": "JUDGED", "family": "reqs", "checklist": [{"item": "plain", "critical": True}]}}
    product.run(product.alone, judge=lambda _c, _s: {"qualified": True, "items": {"plain": "PASS"}, "review": "r"})
    assert said.judged["qualified"] is False and "signed source review is not there" in said.judged["reason"]
    answer = signed_verdict(said.candidate, said.check)
    product.run(product.alone, judge=lambda _c, _s: answer)
    assert said.judged == answer
    product.run(product.merge, judge=lambda _c, _s: answer)                          # the yes to another candidate
    assert said.judged["qualified"] is False and "another candidate" in said.judged["reason"]


TEXTS = {TVS.C1: {"id": TVS.C1, "given": "g", "when": "w", "then": "each note is shown once"}, "r.AC2": {"id": "r.AC2", "given": "g", "when": "w", "then": "the page is blue"}}


@pytest.fixture
def doubled(product, monkeypatch):  # noqa: F811
    """A page that shows a record twice, judged through the service: `asks(answer)` gives the questions left when the control plane says `answer`,
    with `texts` and `mandatory` as the approved requirements that the service authenticated (None: it was shown none)."""
    from asmh.verify import controller_approved
    w = SimpleNamespace(product=product, texts=TEXTS, mandatory=[TVS.C1, "r.AC2"], page="home", sees=[])
    w.check = product.said.check = {"id": f"{J.UNIQUENESS}:home", "criteria": [], "oracle": {"type": "JUDGED", "family": J.UNIQUENESS, "checklist": [
        {"item": "home", "critical": True}]}}
    w.item = f"home{J.SHOWS_TWICE}Is {TVS.C1} kept? given g when w then each note is shown once"
    w.asked = {"id": w.check["id"], "criteria": [TVS.C1], "oracle": {"type": "JUDGED", "family": J.UNIQUENESS, "checklist": [{"item": w.item, "critical": True}]}}

    def approved(session, **kw):
        if w.texts is None:
            raise PolicyDenied("no signed requirement review was shown")
        shown = w.real(session, **kw)
        return type("Shown", (type(shown),), {"texts": w.texts, "mandatory_criteria": w.mandatory})(**vars(shown))
    w.real = controller_approved.approved
    monkeypatch.setattr(controller_approved, "approved", approved)

    def asks(answer, commit=None):
        product.run(commit or product.alone, judge=lambda _c, _s: answer() if callable(answer) else answer)
        w.finding = {"mandatory": False}
        return J.uniqueness_questions([{"page": "home", "finding": w.finding}], {"home"}, lambda *_: product.said.judged)
    w.asks = asks
    return w


def test_a_persons_yes_to_a_doubled_record_counts_with_their_signature_only(doubled):
    said, asked = doubled.product.said, doubled.asked
    for of in (lambda: {"qualified": True, "items": {doubled.item: "PASS"}, "review": "r"}, lambda: signed_verdict(said.candidate, said.check)):
        left = doubled.asks(lambda of=of: {"criteria": [TVS.C1], "check": asked, "answer": of()})
        assert [q["criteria"] for q in left] == [[TVS.C1]], "a word without a signature, and a signature under another question"
    good = signed_verdict(said.candidate, asked)
    assert doubled.asks({"criteria": [TVS.C1], "check": asked, "answer": good}) == [] and said.judged["answer"] == good
    assert [q["criteria"] for q in doubled.asks({"criteria": [TVS.C1], "check": asked, "answer": good}, doubled.product.merge)] == [[TVS.C1]]
    broken = {"qualified": True, "items": {doubled.item: "FAIL"}, "review": "r"}
    assert doubled.asks({"criteria": [TVS.C1], "check": asked, "answer": broken}) == [] and doubled.finding["mandatory"] is True, "a no needs no signature"


@pytest.mark.parametrize("lie", [{"criteria": []}, None, "PASS", {"criteria": [TVS.C1], "verdict": "PASS"}, {"verdict": "PASS"},
                                 {"criteria": [], "check": {"id": "x", "criteria": [], "oracle": {"type": "JUDGED", "checklist": []}}, "answer": {"qualified": True, "items": {}}}],
                         ids=["none applies", "nothing", "a word", "no check", "a verdict", "a yes to nothing"])
def test_the_caller_cannot_say_that_no_criterion_is_about_uniqueness(doubled, lie):
    """DEC28-19: which criteria those are the service reads from the approved requirements that it authenticated."""
    (left,) = doubled.asks(lie)
    assert left["criteria"] == [TVS.C1] and left["reason"]


def test_a_signed_yes_to_fewer_or_other_criteria_is_none_to_the_approved_ones(doubled):
    said = doubled.product.said
    doubled.asks(None)
    easy = {**doubled.asked, "oracle": {**doubled.asked["oracle"], "checklist": [{"item": f"home{J.SHOWS_TWICE}Is r.AC2 kept?", "critical": True}]}}
    (left,) = doubled.asks({"criteria": ["r.AC2"], "check": easy, "answer": signed_verdict(said.candidate, easy)})
    assert left["criteria"] == [TVS.C1]
    good = signed_verdict(said.candidate, doubled.asked)
    doubled.texts = {**TEXTS, "r.AC2": {**TEXTS["r.AC2"], "then": "ids are unique"}}               # approved since: another question
    assert doubled.asks({"criteria": [TVS.C1], "check": doubled.asked, "answer": good})


def test_without_authenticated_requirements_a_doubling_stays_undecided(doubled):
    doubled.texts = None
    doubled.product.remote.service.before = lambda _name: None                               # the control plane shows it nothing either
    (left,) = doubled.asks({"criteria": []})
    assert "was not shown the approved requirements" in left["reason"]


def test_the_question_comes_from_the_requirements_that_were_signed(zone, doubled, monkeypatch):  # noqa: F811
    from asmh.verify import controller_approved
    monkeypatch.setattr(controller_approved, "approved", doubled.real)
    for n, (thens, asked) in enumerate(((["each note is shown once"], [[TVS.C1]]), (["the page is blue"], []))):
        said = json.loads(json.dumps(SA.requirement(TVS.REQ, (1, 2, 9), version=2 + n, thens=thens, statement="The page has notes.")).replace("two whole ", ""))
        SA.show(zone.service, said, day=1 + n)
        assert [q["criteria"] for q in doubled.asks({"criteria": []})] == asked


def test_where_no_approved_mandatory_criterion_is_about_uniqueness_nobody_is_needed(doubled):
    doubled.mandatory = ["r.AC2"]
    assert doubled.asks({"criteria": [TVS.C1]}) == []
    doubled.mandatory = ["r.AC2", "r.AC3"]                                                   # its text is not on record: it cannot be read
    assert [q["criteria"] for q in doubled.asks({"criteria": []})] == [["r.AC3"]]


def test_the_control_plane_and_the_service_ask_the_same_question():
    from asmh.verify.judged_review import uniqueness_question
    check = {"id": "u", "oracle": {"checklist": [{"item": "home", "critical": True}]}}
    assert uniqueness_question(check, reversed([TVS.C1, "r.AC2"]), TEXTS) == uniqueness_question(check, [TVS.C1, "r.AC2"], dict(reversed(TEXTS.items())))


# ------------------------------------------------------------------------------------------------------ DEC28-02: the mandatory tests
FAILS = b"from calc import mul\n\n\ndef test_mul_zero():\n    assert mul(3, 0) == 1\n"


def _records(verified, ids):  # noqa: F811
    return {k: verified.kept.get(v).record for k, v in ids.items()}


def test_the_service_chooses_the_tests_whatever_the_plan_names(zone, verified):  # noqa: F811
    """The plan names one criterion of an obligation whose test under another criterion fails: the obligation is not shown."""
    failing = admit(verified.store, criterion=TVS.C2, body=FAILS)
    verified.suite["digest"] = verified.store.suite_digest()
    run = verified.verify(obligation_criteria=(("TO-ADD", (TVS.C1,)),))
    assert {r.check: r.outcome for r in run.results if r.obligation_id == "TO-ADD"}[failing] == "FAIL"
    envelopes = zone.service.ask("publish", number=run.number, requirement_versions={}, suite=verified.suite, attempt_id=new_id("art"),
                                 policy_bundle=Z.BUNDLE, created_at=NOW)
    records = [json.loads(base64.b64decode(e["payload"]))["predicate"] for _, e in envelopes]
    adds = [r["result"] for r in records if r["obligation_id"] == "TO-ADD"]
    assert len(adds) == 2 and "FAIL" in {r["outcome"] for r in adds}                           # one record for each criterion, both approved ones
    for said in (r["details"] for r in adds):
        assert said.startswith("2 tests ran for TO-ADD, all that decide it, set sha256:") and "reviews NONE 2" in said
        assert "3 of the 3 usable tests of the suite ran" in said and run.number in said


# ---------------------------------------------------------------------------------------------- DEC28-02: what was approved, and what a run must show
def test_a_mandatory_obligation_that_a_run_leaves_out_gives_no_evidence(zone, verified):  # noqa: F811
    """The reviewer's own example: the whole obligation is removed, so nothing of it is in the run's results."""
    run = verified.verify(obligations=("TO-ADD",), obligation_criteria=(("TO-ADD", (TVS.C1,)),))
    assert {r.obligation_id: r.outcome for r in run.results if r.level == 2 and r.obligation_id} == {"TO-ADD": "PASS"}
    with pytest.raises(PolicyDenied, match="obligation TO-MUL was left out"):
        _publish(verified, run)
    whole = SimpleNamespace(tasks=verified.verifier.tasks_of("p"))
    ((task, spec),) = whole.tasks.items()
    lies = {"without its second criterion": ({task: {**spec, "acceptance_criteria_refs": [TVS.C1]}}, "no build task verifies.*TO-MUL"),
            "no tasks": ({}, "none of the build tasks"), "nothing said": (None, "none of the build tasks")}
    for n, (tasks, why) in enumerate(lies.values()):
        verified.verifier.tasks_of = lambda _p, tasks=tasks: tasks
        with pytest.raises(PolicyDenied, match=why):
            _publish(verified, verified.verify(name=f"l{n}", obligations=("TO-ADD",)))
    assert not [e for e in zone.controller.entries(PRJ) if e["kind"] == "EVIDENCE"]
    verified.verifier.tasks_of = lambda _p: whole.tasks
    assert _publish(verified, verified.verify(name="b"))


def test_each_obligation_needs_its_own_test_of_every_criterion():
    """DEC28B-01, the reviewer's cases on the rule itself: the criteria of all obligations were looked at together."""
    from asmh.verify.controller_approved import Mandatory, omissions
    X, Y = TVS.C1, TVS.C2

    def left(ran, need):
        return omissions(Mandatory(obligations=need, left={}, known=frozenset(need)), ran, {}, [X, Y])
    shared = {"A": (X, Y), "B": (Y,)}
    assert left({"A": {"t1": X}, "B": {"t2": Y}}, shared) == [f"no test of obligation A ran for criterion {Y}"]
    assert left({"A": {"t1": Y}, "B": {"t2": Y}}, shared) == [f"no test of obligation A ran for criterion {X}"]
    assert left({"A": {"t1": X, "t3": Y}, "B": {"t2": Y}}, shared) == []
    assert left({"A": {"t1": X, "t3": Y}}, shared) == ["obligation B was left out"]                       # A showed Y, B showed nothing
    same = {"A": (X, Y), "B": (X, Y)}
    assert left({"A": {"t1": X}, "B": {"t2": Y}}, same) == [f"no test of obligation A ran for criterion {Y}", f"no test of obligation B ran for criterion {X}"]


def _evidence(zone):  # noqa: F811
    return [e for e in zone.controller.entries(PRJ) if e["kind"] == "EVIDENCE"]


@pytest.mark.parametrize("plan_says", [(TVS.C1, TVS.C2), (TVS.C1,)], ids=["the plan names both", "the plan hides the second"])
def test_no_evidence_is_published_while_an_obligation_lacks_its_own_test_of_a_shared_criterion(zone, verified, plan_says):  # noqa: F811
    """DEC28B-01, the reviewer's scenario on the publishing path: TO-ADD requires C1 and C2, TO-MUL requires C2; TO-ADD has a test of C1 only and
    TO-MUL's test of C2 passes. Nothing is signed for either; with a test of its own for C2 both are."""
    covers = (("TO-ADD", plan_says), ("TO-MUL", (TVS.C2,)))
    zone.service.ask("approve_design", compilation=SA.design(PRJ, BOTH, {TVS.REQ: 1}))
    run = verified.verify(obligation_criteria=covers)
    ran = {(r.obligation_id, r.criterion): r.outcome for r in run.results if r.level == 2 and r.obligation_id and "#" not in r.check}
    assert ran == {("TO-ADD", TVS.C1): "PASS", ("TO-MUL", TVS.C2): "PASS"}
    assert run.outcome == "UNVERIFIABLE"                                                  # the run itself says it too, whatever the plan names
    with pytest.raises(PolicyDenied, match=f"no test of obligation TO-ADD ran for criterion {TVS.C2}"):
        _publish(verified, run)
    assert _evidence(zone) == []
    admit(verified.store, criterion=TVS.C2, body=TVS.PROT2)
    verified.suite["digest"] = verified.store.suite_digest()
    whole = verified.verify(name="b", obligation_criteria=covers)
    assert whole.outcome == "PASS" and set(_publish(verified, whole)) == {"TO-ADD", f"TO-ADD#{TVS.C2}", "TO-MUL"}
    assert len(_evidence(zone)) == 3


@pytest.mark.parametrize("answer, levels", [({TVS.REQ: {"relevant": True, "why": "it guards the vault"}}, "levels [1, 2, 3]"), ({}, "levels [1, 2, 3]"), (None, "levels [1, 2]")],
                         ids=["yes", "no answer", "no"])
def test_the_signed_answers_choose_the_checks_for_security(zone, verified, answer, levels):  # noqa: F811
    """The plan says that nothing is security-relevant; the person's signed answer decides, and silence is a yes (CR-0084)."""
    packet = SA.packet(PRJ, SA.requirement(TVS.REQ))
    _asked(zone.service, packet, SA.decision(packet, day=1, security=answer))
    zone.service.ask("approve_design", compilation=SA.design(PRJ, {"TO-ADD": [TVS.C1], "TO-MUL": [TVS.C2]}, {TVS.REQ: 1}))
    run = verified.verify(security_relevant=False)
    assert (3 in run.levels) == ("3" in levels)
    envelopes = zone.service.ask("publish", number=run.number, requirement_versions={}, suite=verified.suite, attempt_id=new_id("art"),
                                 policy_bundle=Z.BUNDLE, created_at=NOW)
    assert all(levels in json.loads(base64.b64decode(e["payload"]))["predicate"]["result"]["details"] for _, e in envelopes)


def test_an_obligation_left_to_another_task_is_named_and_the_whole_product_needs_it(zone, verified):  # noqa: F811
    ((task, spec),) = verified.verifier.tasks_of("p").items()
    two = {task: {**spec, "acceptance_criteria_refs": [TVS.C1]}, new_id("tsk"): {**spec, "acceptance_criteria_refs": [TVS.C2]}}
    verified.verifier.tasks_of = lambda _p: two
    first = verified.verify(criteria=(TVS.C1,), obligations=("TO-ADD",))
    assert _publish(verified, first)
    with pytest.raises(PolicyDenied, match="obligation TO-MUL was left out"):
        _publish(verified, verified.verify(name="s", task_kind="SYSTEM", criteria=(TVS.C1,), obligations=("TO-ADD",)))
    verified.verifier.tasks_of = lambda _p: {task: spec}                       # evidence was signed for its one criterion
    with pytest.raises(PolicyDenied, match="was signed for the criteria"):
        _publish(verified, verified.verify(name="t"))


def _asked(service, packet, signed, derived=()):
    return service.ask("approve_requirements", packet=packet, signed=signed, derived=list(derived))


def test_a_requirement_changes_by_a_signed_review_only(zone, verified):  # noqa: F811
    """Neither a new version nor the end of a requirement is the control plane's to say (the calls that said it are gone)."""
    service, reviewed = zone.service, SA.requirement(TVS.REQ)
    changed, v2 = SA.requirement(TVS.REQ, thens=["anything is returned"]), SA.requirement(TVS.REQ, version=2)
    good = SA.packet(PRJ, v2)
    for method, kw in (("requirement_changed", {"requirement_id": TVS.REQ, "new_version": 2}), ("requirement_superseded", {"requirement_id": TVS.REQ}),
                       ("design_replaced", {"obligations": [], "configuration": None})):
        with pytest.raises(PolicyDenied, match="does not answer"):
            service.ask("store", method=method, args=[CONTROLLER], kwargs=kw)
    other = SA.packet(new_id("prj"), v2)
    lies = [(good, None), (good, {}), (good, SA.decision(good, day=1, key=owner_key("mallory-owner"))), (good, SA.decision(SA.packet(PRJ, reviewed), day=1)),
            (good, SA.decision(good, day=1, failed=[SA.packet(PRJ, v2)["items"][0]])), (other, SA.decision(other, day=1)),
            ({**good, "requirements": [{**good["requirements"][0], "criteria": [TVS.C1]}]}, SA.decision(good, day=1)),
            (SA.packet(PRJ, changed), SA.decision(SA.packet(PRJ, changed), day=1)),                              # another content under the same version
            (SA.packet(PRJ, SA.requirement("req_other")), SA.decision(SA.packet(PRJ, SA.requirement("req_other")), day=1))]     # the first one is just gone
    for n, (packet, signed) in enumerate(lies):
        with pytest.raises(AsmhError):
            _asked(service, packet, signed)
        assert _session(zone).store.current_requirement_version(TVS.REQ, 0) == 1, n
    before = SA.decision(SA.packet(PRJ, reviewed))
    _asked(service, good, SA.decision(good, day=1))
    assert _session(zone).store.current_requirement_version(TVS.REQ, 0) == 2
    with pytest.raises(PolicyDenied, match="older than the one in force"):       # the older copy, signed as it is
        _asked(service, SA.packet(PRJ, reviewed), before)
    revoked(zone)
    v3 = SA.packet(PRJ, SA.requirement(TVS.REQ, version=3))
    with pytest.raises(PolicyDenied):
        _asked(service, v3, SA.decision(v3, day=2))


def test_a_signed_change_makes_the_old_approval_worthless(zone, verified):  # noqa: F811
    run = verified.verify()
    v2 = SA.packet(PRJ, SA.requirement(TVS.REQ, version=2))
    _asked(zone.service, v2, SA.decision(v2, day=1))
    with pytest.raises(PolicyDenied, match="no design of this project"):          # the design of version 1 went with it
        _publish(verified, run)
    zone.service.ask("approve_design", compilation=SA.design(PRJ, {"TO-ADD": [TVS.C1], "TO-MUL": [TVS.C2]}, {TVS.REQ: 2}))
    with pytest.raises(PolicyDenied, match="is not approved at version 1"):
        _publish(verified, run)


@pytest.mark.parametrize("lie, why", [
    (lambda d: d["test_obligations"].pop(), "TO-MUL|criteri|obligation"), (lambda d: d.update(project_id=new_id("prj")), "another project"),
    (lambda d: d["requirement_versions"][0].update(version=2), "another version"), (lambda d: d["test_obligations"].clear(), "obligation|criteri")],
    ids=["an obligation less", "another project", "another version", "no obligation"])
def test_a_design_that_does_not_keep_the_signed_rule_is_none(zone, verified, lie, why):  # noqa: F811
    design = SA.design(PRJ, {"TO-ADD": [TVS.C1], "TO-MUL": [TVS.C2]}, {TVS.REQ: 1})
    lie(design)
    with pytest.raises(PolicyDenied, match=why):
        zone.service.ask("approve_design", compilation=design)
    assert _publish(verified, verified.verify()), "the approved one stays in force"


def test_a_test_whose_criterion_stands_leaves_by_the_owners_signature_only(zone, verified):  # noqa: F811
    """A later design has the obligation of one test no more: it keeps the rule, and still the test blocks until the owner signs."""
    one = admit(verified.store, criterion=TVS.C2, body=TVS.PROT2 + b"\n")          # TO-ADD serves both criteria, with a test for each
    zone.service.ask("approve_design", compilation=SA.design(PRJ, {"TO-ALL": [TVS.C1, TVS.C2], "TO-ADD": [TVS.C1, TVS.C2]}, {TVS.REQ: 1}))
    (left,) = verified.store.tests_set_aside()
    assert left["obligation"] == "TO-MUL" and left["test"] != one
    zone.service.ask("approve_design", compilation=SA.design(PRJ, {"TO-ADD": [TVS.C1, TVS.C2]}, {TVS.REQ: 1}))
    verified.suite["digest"] = verified.store.suite_digest()
    run = verified.verify(obligations=("TO-ADD",))
    with pytest.raises(PolicyDenied, match=f"test {left['test']} of obligation TO-MUL did not run"):
        _publish(verified, run)
    good = SA.signed_retirement(PRJ, left["test"], left["digest"])
    for signed in (None, {}, SA.signed_retirement(PRJ, left["test"], left["digest"], key=owner_key("mallory-owner")),
                   SA.signed_retirement(new_id("prj"), left["test"], left["digest"]), SA.signed_retirement(PRJ, left["test"], "sha256:" + "0" * 64),
                   SA.signed_retirement(PRJ, left["test"], left["digest"], operation="accept"), SA.signed_retirement(PRJ, one, left["digest"])):
        with pytest.raises(AsmhError):
            zone.service.ask("retire_test", signed=signed)
        assert verified.store.tests_set_aside() == [left]
    assert zone.service.ask("retire_test", signed=good) == left["test"] and verified.store.tests_set_aside() == []
    assert _publish(verified, verified.verify(name="b", obligations=("TO-ADD",)))


def test_no_caller_names_the_tests(zone, verified):  # noqa: F811
    assert "protected_handles" not in RemoteVerifier.verify.__annotations__
    repo = zone.service.candidate(PC_pack(verified))
    with pytest.raises(AsmhError, match="unexpected keyword argument 'protected_handles'"):
        zone.service.job("verify", {"repository": repo, "commit": verified.commit, "plan": TVS.plan(project_id=PRJ), "builder": TVS.BUILDER,
                                    "candidate_run": "a", "verifying_run": "v", "impact_report": None, "test_components": None,
                                    "protected_handles": ["t"], "release_scope": False, "refused": None, "deployed": {"phase": 1}})


def PC_pack(verified):  # noqa: F811
    import tempfile
    from pathlib import Path

    from asmh.verify.controller_client import commit_pack
    repo, verified.commit = TVS.make_repo(Path(tempfile.mkdtemp()))
    return commit_pack(repo, verified.commit, None)


def test_a_run_that_left_a_mandatory_test_out_gets_no_evidence(zone, verified, monkeypatch):  # noqa: F811
    from asmh.verify.service import VerifierService
    whole = VerifierService._level2
    monkeypatch.setattr(VerifierService, "_level2", lambda self, *a: [r for r in whole(self, *a) if not dropped or r.check not in dropped])
    dropped = {admit(verified.store, criterion=TVS.C2, body=TVS.PROT2 + b"\n")}
    verified.suite["digest"] = verified.store.suite_digest()
    run = verified.verify()
    assert [e["omitted"] for e in zone.controller.entries(PRJ) if e["kind"] == "RUN"] == [sorted(dropped)]
    with pytest.raises(PolicyDenied, match="left mandatory tests out"):
        _publish(verified, run)
    dropped = set()
    assert _publish(verified, verified.verify(name="b"))


def test_tests_that_never_failed_here_stay_in_the_suite(zone, verified):  # noqa: F811
    store, bad = verified.store, "def add(a, b):\n    return 0\n\n\ndef mul(a, b):\n    return a * b\n"
    reason = {"type": "FAILED_ON_DISTINCT_CANDIDATES", "candidates": ["a" * 40, "b" * 40]}
    for n in range(2):
        with pytest.raises(PolicyDenied, match="did not fail here on 2 distinct candidates"):
            store.dispute(CONTROLLER, "TO-ADD", reason=reason)
        verified.verify(bad + "\n" * n, name=f"d{n}")
    with pytest.raises(PolicyDenied, match="did not fail"):
        store.dispute(CONTROLLER, "TO-MUL", reason=reason, criteria=[TVS.C2])
    (h,) = store.dispute(CONTROLLER, "TO-ADD", reason=reason, criteria=[TVS.C1])
    assert store.usable_tests(CONTROLLER, "TO-ADD", purpose="t") == [] and store.status(h)
    verified.suite["digest"] = store.suite_digest()
    with pytest.raises(PolicyDenied, match=f"test {h} of obligation TO-ADD was set aside, and no owner signed"):       # set aside is not gone
        _publish(verified, verified.verify(name="good"))
