"""CR-0024 condition 7 (owner card 2026-12-17 02:37 UTC): the consolidated human-review packet of protected tests at
qualification (asmh.evals.test_review_packet). Synthetic keys only, made in the test's temporary directory."""
import copy

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, RELEVANCE_REVIEWER, ReviewerRegister, ReviewerTrust,
                                  _provision_ssh, load_credential)
from asmh.evals.test_review_packet import (DECISION_FORMAT, PACKET_FORMAT, approval_binds, build_packet,
                                           confirmation_phrase, decision_body, evidence_check, packet_digest,
                                           sign_decision, verify_decision)
from asmh.verify.protected_store import CONTROLLER, EVAL_OPERATOR
from tests.dev import test_verify_protected_store as T

CRITERIA = {T.CRIT: {"given": "an empty ledger", "when": "POST /expenses amount 5", "then": "HTTP 201"},
            T.CRIT2: {"given": "an empty ledger", "when": "POST /expenses amount -1", "then": "HTTP 400"}}
NEG = b"def test_submit(client):\n    assert client.post('/expenses', json={'amount': -1}).status_code == 400\n"


def _signer(tmp, identity="owner-test-verifier", role=INDEPENDENT_VERIFIER):
    cred = tmp / f"{identity}.json"
    entry = _provision_ssh(cred, identity, role, now=None, passphrase="")
    return load_credential(cred), entry


@pytest.fixture
def owner(tmp_path):
    cred, entry = _signer(tmp_path)
    return cred, ReviewerTrust(ReviewerRegister([entry]))


def _no_problem(ob):
    return lambda ids, candidate: []


def _verified(s, *handles):
    """The controller's null-candidate run for each test (their bodies import no candidate module: a valid
    INAPPLICABLE, i.e. vacuity verified; CP19-02)."""
    for h in handles:
        s.vacuity_check(CONTROLLER, h, object())


def _store(review_second=None, verified=True):
    """Two admitted critical tests; with `review_second` the second gets a GRANTED TEST_REVIEW by that approver."""
    s = T.store()
    h1 = T.admit(s, critical=True)
    h2 = T.admit(s, T.ptest(criterion=T.CRIT2, body=NEG), body=NEG, critical=True)
    if verified:
        _verified(s, h1, h2)
    if review_second is not None:
        f = s.review_facts(CONTROLLER, h2, purpose="t")
        from asmh.core.api import record_digest
        s.operator_allowed = lambda pid: True
        s.record_review(CONTROLLER, h2, {"id": "apr_1", "kind": "TEST_REVIEW", "state": "GRANTED", "subject": h2,
                                         "approver": review_second, "binds": f["binds"],
                                         "binds_digest": record_digest(f["binds"])})
    return s, h1, h2


def _packet(s, evidence=None, problems=_no_problem, **kw):
    return build_packet(s, CONTROLLER, project_id=T.PROJECT, candidate="c" * 40, criterion_of=CRITERIA.get,
                        evidence_ids_of=evidence or (lambda h: [f"evd_{h}"]), evidence_problems_of=problems, **kw)


def _signed(cred, packet, items=None):
    body = decision_body(packet, items or {t["handle"]: "APPROVE" for t in packet["tests"]}, identity=cred.identity,
                         role=cred.role, key_id=cred.key_id)
    return sign_decision(body, cred, lambda summary: confirmation_phrase(body))


def test_the_packet_holds_every_test_without_a_human_review_with_what_the_person_needs():
    s, h1, h2 = _store()
    p = _packet(s)
    assert p["format"] == PACKET_FORMAT and p["candidate"] == "c" * 40 and p["suite_digest"] == s.suite_digest()
    assert [t["handle"] for t in p["tests"]] == sorted([h1, h2]) == [i["item"] for i in p["checklist"]]
    t = next(x for x in p["tests"] if x["handle"] == h2)
    assert t["body"] == NEG.decode() and t["criterion"] == {"id": T.CRIT2, **CRITERIA[T.CRIT2]}
    assert t["semantic_review"] == "NOT_REVIEWED" and t["evidence_ids"] == [f"evd_{h2}"]
    assert approval_binds(p, h2) == {**t["binds"], "evidence_ids": [f"evd_{h2}"]}


def test_a_test_the_operator_reviewed_by_rule_is_in_the_packet_and_a_human_reviewed_one_is_not():
    s, h1, h2 = _store(review_second=EVAL_OPERATOR)
    assert next(t for t in _packet(s)["tests"] if t["handle"] == h2)["semantic_review"] == "AUTOMATED_RULE"
    s, h1, h2 = _store(review_second=T.ALICE)
    assert [t["handle"] for t in _packet(s)["tests"]] == [h1]


def test_a_test_without_candidate_evidence_or_an_approved_criterion_is_refused():
    s, h1, h2 = _store()
    with pytest.raises(ValidationError, match="no candidate evidence"):
        _packet(s, evidence=lambda h: [] if h == h2 else ["evd_1"])
    with pytest.raises(ValidationError, match="not APPROVED"):
        build_packet(s, CONTROLLER, project_id=T.PROJECT, candidate="c" * 40, criterion_of=lambda c: None,
                     evidence_ids_of=lambda h: ["evd_1"], evidence_problems_of=_no_problem)
    with pytest.raises(ValidationError, match="names the candidate"):
        build_packet(s, CONTROLLER, project_id=T.PROJECT, candidate="", criterion_of=CRITERIA.get,
                     evidence_ids_of=lambda h: ["evd_1"], evidence_problems_of=_no_problem)


def test_only_the_controller_or_a_reviewer_reads_the_store_for_a_packet():
    s, _, _ = _store()
    for who in T.AGENTS + [T.MALLORY, EVAL_OPERATOR]:
        with pytest.raises(PolicyDenied):
            build_packet(s, who, project_id=T.PROJECT, candidate="c" * 40, criterion_of=CRITERIA.get,
                         evidence_ids_of=lambda h: ["evd_1"], evidence_problems_of=_no_problem)


def test_a_signed_decision_verifies_against_its_packet_and_the_register(owner):
    cred, trust = owner
    s, h1, h2 = _store()
    p = _packet(s)
    body = verify_decision(_signed(cred, p, {h1: "APPROVE", h2: "DENY"}), p, trust)
    assert body["format"] == DECISION_FORMAT and body["packet_digest"] == packet_digest(p)
    assert body["items"] == {h1: "APPROVE", h2: "DENY"} and body["reviewer"]["identity"] == "owner-test-verifier"


def test_every_test_needs_exactly_one_verdict_and_the_exact_confirmation(owner):
    cred, _ = owner
    s, h1, h2 = _store()
    p = _packet(s)
    for items in ({h1: "APPROVE"}, {h1: "APPROVE", h2: "PASS"}, {h1: "APPROVE", h2: "DENY", "other": "DENY"}):
        with pytest.raises(ValidationError):
            decision_body(p, items, identity=cred.identity, role=cred.role, key_id=cred.key_id)
    body = decision_body(p, {h1: "APPROVE", h2: "APPROVE"}, identity=cred.identity, role=cred.role,
                         key_id=cred.key_id)
    with pytest.raises(PolicyDenied, match="did not confirm"):
        sign_decision(body, cred, lambda summary: "yes")


def test_a_decision_for_another_packet_candidate_or_signer_is_refused(owner, tmp_path):
    cred, trust = owner
    s, h1, h2 = _store()
    p = _packet(s)
    d = _signed(cred, p)
    other = copy.deepcopy(p)
    other["candidate"] = "d" * 40
    with pytest.raises(PolicyDenied, match="another packet"):
        verify_decision(d, other, trust)
    shown = copy.deepcopy(p)
    shown["tests"][0]["evidence_ids"] = ["evd_other"]       # the person was shown other evidence
    with pytest.raises(PolicyDenied, match="another packet"):
        verify_decision(d, shown, trust)
    tampered = copy.deepcopy(d)
    tampered["body"]["items"][h1] = "DENY"
    with pytest.raises(PolicyDenied):
        verify_decision(tampered, p, trust)
    stranger, _ = _signer(tmp_path, "someone-else")          # a key the register does not hold
    with pytest.raises(PolicyDenied):
        verify_decision(_signed(stranger, p), p, trust)
    relevance, entry = _signer(tmp_path, "relevance", RELEVANCE_REVIEWER)
    with pytest.raises(PolicyDenied, match="owner key"):
        decision_body(p, {h1: "APPROVE", h2: "APPROVE"}, identity=relevance.identity, role=relevance.role,
                      key_id=relevance.key_id)


def test_the_cli_signs_a_packet_with_given_verdicts_and_verifies_it(owner, tmp_path):
    import json
    import sys
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2] / "tools"))
    import reviewer_cli
    cred, trust = owner
    s, h1, h2 = _store()
    p = _packet(s)
    signed = reviewer_cli.test_review(cred, p, verdicts=[f"{h1}=approve", f"{h2}=DENY"], notes="read both",
                                      confirm=lambda summary: summary.rsplit("Type exactly: ", 1)[1].strip())
    assert verify_decision(signed, p, trust)["items"] == {h1: "APPROVE", h2: "DENY"}
    with pytest.raises(ValidationError, match="not in the packet"):
        reviewer_cli.test_review(cred, p, verdicts=[f"{h1}=APPROVE", f"{h2}=DENY", "t_x=DENY"], notes="",
                                 confirm=lambda s_: "")
    asked = []
    reviewer_cli.test_review(cred, p, verdicts=[f"{h1}=APPROVE"], notes="",
                             confirm=lambda summary: summary.rsplit("Type exactly: ", 1)[1].strip(),
                             ask=lambda t: asked.append(t["handle"]) or "APPROVE")
    assert asked == [h2]


def test_a_non_critical_test_has_no_review_path_and_is_listed_not_reviewable():
    s = T.store()
    h1 = T.admit(s, critical=True)
    h2 = T.admit(s, T.ptest(criterion=T.CRIT2, body=NEG), body=NEG, critical=False)
    _verified(s, h1)
    p = _packet(s)
    assert [t["handle"] for t in p["tests"]] == [h1] and p["not_reviewable"] == [h2]


def test_the_packet_records_the_evidence_shown_and_the_qualification_binds_match_it():
    """Condition 8 end to end through D's provider: the human TEST_REVIEW of ("protected_test_qualification", h) must
    bind exactly the packet's binds for h, and the development ("protected_test") binds stay unchanged."""
    from asmh.verify.api import QUALIFICATION_SUBJECT, protected_test_binds, qualification_test_binds
    s, h1, h2 = _store()
    dev_before = s.review_binds_now(CONTROLLER, h1, purpose="t")
    assert s.qualification_evidence(h1) is None
    p = _packet(s, evidence=lambda h: [f"evd_{h}_b", f"evd_{h}_a"])
    assert s.qualification_evidence(h1) == sorted([f"evd_{h1}_b", f"evd_{h1}_a"])

    class _P:
        def __init__(self, subject):
            self.data = {"subject": subject, "project_id": T.PROJECT}

    class _V:
        def __init__(self, subject):
            self.rows = [_P(subject)]

        def projections(self, kind):
            return self.rows if kind == "approval" else []
    view = _V({"type": QUALIFICATION_SUBJECT, "id": h1})
    assert qualification_test_binds(lambda pid: s)(view, h1) == approval_binds(p, h1)
    assert s.review_binds_now(CONTROLLER, h1, purpose="t") == dev_before
    assert protected_test_binds(lambda pid: s)(_V({"type": "protected_test", "id": h1}), h1) == dev_before


# ---------------------------------------------------------------- checkpoint 19 review CP19-02 / CP19-05 negatives
def test_no_packet_while_any_test_lacks_verified_vacuity_and_nothing_is_recorded():
    """Before/after CP19-02: the packet was built (and its evidence recorded) whatever the vacuity result."""
    s, h1, h2 = _store(verified=False)
    _verified(s, h1)
    with pytest.raises(PolicyDenied, match=f"vacuity is not verified.*{h2}: NOT_RUN"):
        _packet(s)
    assert s.qualification_evidence(h1) is None and s.qualification_evidence(h2) is None


def test_the_controller_runs_the_missing_null_candidate_runs_before_the_packet():
    s, h1, h2 = _store(verified=False)
    p = _packet(s, vacuity_executor=object())
    assert {t["handle"]: t["vacuity"]["status"] for t in p["tests"]} == {h1: "INAPPLICABLE", h2: "INAPPLICABLE"}


def test_foreign_stale_or_revoked_evidence_refuses_the_packet():
    s, h1, h2 = _store()
    with pytest.raises(PolicyDenied, match="not current evidence of this test"):
        _packet(s, problems=lambda ob: (lambda ids, c: [f"{ids[0]}: REVOKED"]))
    with pytest.raises(PolicyDenied, match="no evidence check"):
        build_packet(s, CONTROLLER, project_id=T.PROJECT, candidate="c" * 40, criterion_of=CRITERIA.get,
                     evidence_ids_of=lambda h: ["evd_1"], evidence_problems_of=None)


class _Evidence:
    def __init__(self, records, revoked=()):
        self.records, self.revoked = records, set(revoked)

    def revoked_ids(self):
        return set(self.revoked)

    def get(self, i):
        if i not in self.records:
            raise KeyError(i)
        return self.records[i]


def _status(rec, cur, revoked):
    return "REVOKED" if rec["id"] in revoked else "STALE" if rec.get("stale") else "CURRENT"


def test_the_evidence_check_accepts_only_current_evidence_of_this_candidate_and_obligation():
    c = "c" * 40
    recs = {"evd_ok": {"id": "evd_ok", "subject": {"source_commit": c}, "obligation_id": "TO-A"},
            "evd_sib": {"id": "evd_sib", "subject": {"source_commit": c}, "obligation_id": "TO-A#REQ-1.AC2"},
            "evd_cand": {"id": "evd_cand", "subject": {"source_commit": "d" * 40}, "obligation_id": "TO-A"},
            "evd_ob": {"id": "evd_ob", "subject": {"source_commit": c}, "obligation_id": "TO-B"},
            "evd_old": {"id": "evd_old", "subject": {"source_commit": c}, "obligation_id": "TO-A", "stale": True},
            "evd_rev": {"id": "evd_rev", "subject": {"source_commit": c}, "obligation_id": "TO-A"}}
    check = evidence_check(_Evidence(recs, revoked={"evd_rev"}), None, _status, "TO-A")
    assert check(["evd_ok", "evd_sib"], c) == []
    bad = check(["evd_cand", "evd_ob", "evd_old", "evd_rev", "evd_missing"], c)
    assert [b.split(":")[0] for b in bad] == ["evd_cand", "evd_ob", "evd_old", "evd_rev", "evd_missing"]
    assert "another candidate" in bad[0] and "another obligation" in bad[1] and "STALE" in bad[2]
    assert "REVOKED" in bad[3] and "not signed evidence" in bad[4]
    assert evidence_check(None, None, _status, "TO-A")(["evd_ok"], c) == [
        "no evidence store composed for the project (fail closed)"]
