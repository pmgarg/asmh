"""Owner decision 1 of 2026-12-24: from phase 2 the evaluation operator may grant the TEST_REVIEW of a tier 1 test of a compiled design
under the same checks as a tier 2 test. Real store, plane and decision path; the design record is what the design stage committed.

It trusts the owner-approved protocol, which names the rule by digest, the design record (``compiled`` is written by the design
compiler only) and the controller's facts of the test. Probed: no approval of the protocol that names version 7, a protocol that names
version 6 or no rule, a design the compiler did not write, and every other check of the rule failing on its own."""
from __future__ import annotations

import pytest

from asmh.core.api import ReadView, new_id, thaw
from asmh.evals import operator as O
from asmh.evals.protocol import protocol_digest
from asmh.verify.api import ANALYSIS_VERSION
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import store  # noqa: F401

GOOD = {"status": "PROPOSED", "binding_problems": [], "saw_candidate": False, "mode": "BLACK_BOX", "analysis": {"ok": True, "checks": {}, "review": []},
        "vacuity": {"version": ANALYSIS_VERSION, "status": "OK", "body_digest": "sha256:x"}}


def _check(digest):
    proto = {"id": "P", "author": "asmh", "human_steps": {"operator_rule_digest": digest}}
    return O.RuleCheck(proto, None), proto


def test_only_a_protocol_that_names_version_7_gets_it_and_only_when_approved():
    v6, v7 = O.load_rule(), O.load_rule(2)
    assert (v6["version"], v7["version"]) == (6, 7) and O.rule_digest() == O.rule_digest(v6) != O.rule_digest(v7)
    for digest, version in ((O.rule_digest(v7), 7), (O.rule_digest(v6), 6), (None, 6), ("sha256:" + "0" * 64, 6)):
        check, proto = _check(digest)
        assert check.rule["version"] == version and check.rule_digest == O.rule_digest(check.rule)
        ok, why = check({"evaluation": {"protocol_digest": protocol_digest(proto), "trial_id": "t", "arm": "F"}})
        assert not ok and why                                                    # nobody approved this protocol


def test_version_7_changes_the_tier_rule_and_nothing_else():
    v6, v7 = O.load_rule(), O.load_rule(2)
    pick = lambda r: next(d for d in r["decides"] if d["kind"] == "TEST_REVIEW")      # noqa: E731
    a, b = pick(v6), pick(v7)
    assert b.pop("obligation_tiers") == {"compiled_design": [1, 2], "other_design": [2]}
    assert [O.PHASE2_TIER_CHECK if x == O.TIER_CHECK else x for x in a["grant_when"]] == b["grant_when"]
    a.pop("grant_when"), b.pop("grant_when"), v6.pop("version"), v7.pop("version")
    assert v6 == v7
    assert O.obligation_tiers(O.load_rule(), True) == O.obligation_tiers(O.load_rule(), False) == O.obligation_tiers(O.load_rule(2), False) == (2,)


@pytest.fixture
def design(store):  # noqa: F811
    p = IF.Platform(store)
    IF.to_planning(p)

    def put(compiled, tier):
        from asmh.arch.api import current_design_record
        with p.store.read() as u:
            rec = current_design_record(ReadView(u), p.prj)
        data = {k: v for k, v in thaw(rec.data).items() if k not in ("compiled",)}
        for o in data["content"]["test_obligations"]:
            o["tier"] = tier
        if compiled:
            data["compiled"] = True
        p.eng.put_record("design_compilation", rec.entity_id, data, project_id=p.prj, actor=IF.DESIGNER, idempotency_key=new_id("evt"),
                         expected_version=rec.version)
        return data["content"]["test_obligations"][0]
    return p, put


def _failed(p, rule, ob, **over):
    op = O.EvaluationOperator(p.store, O.RuleCheck({}, None, rule=rule))
    with p.store.read() as u:
        checks = op._test_review(u, {}, {"project_id": p.prj}, facts={**GOOD, "obligation_id": ob["id"], "criterion": ob["criteria"][0], **over})
    grant = next(d["grant_when"] for d in rule["decides"] if d["kind"] == "TEST_REVIEW")
    assert sorted(checks) == sorted(grant)                                       # exactly the checks the rule text names
    return {k for k, v in checks.items() if v}


def test_a_tier_1_test_of_a_compiled_design_passes_version_7_under_the_same_checks(design, monkeypatch):
    p, put = design
    monkeypatch.setattr("asmh.arch.api.manual_design_reviewed", lambda view, pid: True)
    v6, v7 = O.load_rule(), O.load_rule(2)
    ob = put(True, 1)
    assert _failed(p, v7, ob) == set() and _failed(p, v6, ob) == {O.TIER_CHECK}
    for over, check in (({"status": "REJECTED"}, "test_admitted"), ({"binding_problems": ["old body"]}, "test_binds_exact_body_and_current_requirement"),
                        ({"criterion": "other.AC9"}, "criterion_within_obligation"), ({"saw_candidate": True}, "authored_without_candidate"),
                        ({"saw_candidate": None}, "authored_without_candidate"), ({"analysis": None}, "test_analysis_passes"),
                        ({"vacuity": None}, "vacuity_verified"), ({"obligation_id": "TO-GONE"}, None)):
        got = _failed(p, v7, ob, **over)
        assert (got == {check} if check else O.PHASE2_TIER_CHECK in got), (over, got)
    ob = put(False, 1)                                                              # not the compiler's design: tier 2 only
    assert _failed(p, v7, ob) == {O.PHASE2_TIER_CHECK}
    ob = put(True, 2)
    assert _failed(p, v7, ob) == _failed(p, v6, ob) == set()
    monkeypatch.setattr("asmh.arch.api.manual_design_reviewed", lambda view, pid: False)
    assert _failed(p, v7, put(True, 1)) == {O.PHASE2_TIER_CHECK}


@pytest.mark.parametrize("version", [7, 6])
def test_the_running_trial_grants_a_tier_1_test_review_under_version_7_and_leaves_it_to_a_person_under_6(
        producer, verifier, base_registry, tmp_path, monkeypatch, version):  # noqa: F811
    """One whole phase 2 trial per version, the same in all but the digest the owner-approved protocol names (synthetic owner key).
    Every review of a test goes to the operator first; the synthetic person decides only what the operator leaves open."""
    from asmh.evals.conductor import HumanDecision
    from tests.dev.test_vertical_slice_protocol import approved
    plain, asked, packaged = IF._Phase2Reviewer.decide, [], IF._eval_protocol

    def protocol(qa=None):
        proto = packaged(qa)[0]
        proto["human_steps"]["operator_rule_digest"] = O.rule_digest(O.load_rule(2 if version == 7 else 1))
        return proto, approved(proto)

    def decide(self, a):
        subj = a.get("subject") or {}
        if a.get("kind") != "TEST_REVIEW" or subj.get("type") != "protected_test":
            return plain(self, a)
        got = self.op.decide(a)
        ob = self.p.protected_store(a["project_id"]).review_facts(IF.PROTECTED_CONTROLLER, subj["id"], purpose="tier of the test")["obligation_id"]
        tier = next(o["tier"] for o in self.p.cp._compilation(a["project_id"])["test_obligations"] if o["id"] == ob)
        asked.append((a["id"], tier, got, self.op.log[-1]))
        return got if got is not None else HumanDecision(grant=True, principal=dict(IF.REVIEWER))
    monkeypatch.setattr(IF, "_eval_protocol", protocol)
    monkeypatch.setattr(IF._Phase2Reviewer, "decide", decide)
    from asmh.core.api import InMemoryStateStore
    st = InMemoryStateStore()
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p, rec, _op, _agents = IF.trial(st, evidence=ev, rounds=60, work=tmp_path / "w", merges=True, policy_registry=base_registry)
        assert not rec.errors and rec.outcome == "DONE", (rec.errors, rec.outcome, rec.blockers)
        assert {t for _i, t, _g, _d in asked} == {1, 2}
        decided = {r.entity_id: thaw(r.data) for r in p.listing(f"record:{O.DECISION_RECORD}")}
        for aid, tier, got, said in asked:
            a = p.proj("approval", aid)
            by = O.OPERATOR if version == 7 or tier == 2 else IF.REVIEWER
            assert a.state == "GRANTED" and thaw(a.data)["approver"] == by, (tier, thaw(a.data))
            assert said.approval_id == aid and said.outcome == ("GRANT" if by == O.OPERATOR else "LEFT_OPEN"), said
            assert (got is None) == (by != O.OPERATOR) == (aid not in decided)            # what it leaves open it does not decide
            if got is not None:
                assert decided[aid]["outcome"] == "GRANT" and decided[aid]["rule_digest"] == O.rule_digest(O.load_rule(2 if version == 7 else 1))
            else:
                assert "tier 1 obligation is a person's" in said.reason, said
    finally:
        ev.close()
        st.close()
