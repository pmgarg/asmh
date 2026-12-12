"""S1.9.8 (FR-VR-17, AT-FR-VR-17): evidence-grounded rubric scores and the mandatory-item gate rule. Schema refusal of an
evidence-less positive score; a mandatory failure fails whatever the weighted score; CR-0007 option 1 (only PASS items count);
controller-held evidence only (rule 1, reviewer AT3-04, rounds 5-6); SR-07 recomputation; HUMAN_REVIEW before phase 4 with a
human decision bound to separation of duties; persistence; a differential check against the reference ``derive_rubric``."""
from __future__ import annotations

import copy
import random
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, TransitionEngine, ValidationError
from asmh.gates.catalogue import core_catalogue
from asmh.gates.evaluator import GateRecords, ItemEvidence, evaluate_gate
from asmh.verify import rubrics as RB

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_judges as TJ  # noqa: E402
from asmh_ref import semantic as RS  # noqa: E402  (path set by test_judges)

PID = TJ.PID
REQ = "req_01J00000000000000000000001"
CRIT = f"{REQ}.AC1"
D = lambda c: "sha256:" + c * 64  # noqa: E731
QA, OWNER, AUTHOR = TJ.QA, TJ.OWNER, {"kind": "human", "id": "author-1"}
ROLES = dict(TJ.ROLES, **{"author-1": {"qa"}})
FAMILY = "semantic_ui"
CAND = "cand-1"


def bands(fail_max, pass_min, partial=True):
    b = [{"min": 0, "max": fail_max, "meaning": "FAIL"}]
    if partial:
        b.append({"min": fail_max + 1, "max": max(pass_min, fail_max + 1), "meaning": "PARTIAL"})
    b.append({"min": pass_min, "max": 10, "meaning": "PASS"})
    return b


def rubric(**kw):
    r = {"artifact_type": "VerificationRubric", "schema_version": "1.0.0-draft.3", "project_id": PID, "version": 1,
         "created_at": "2026-12-12T10:00:00Z", "produced_by": {"principal": dict(QA)}, "rubric_id": "rub-ui-1",
         "family": FAMILY, "requirement_versions": [{"id": REQ, "version": 1}],
         "items": [
             {"id": "RB-SAFE", "criterion": CRIT, "text": "no data loss", "mandatory": True, "weight": 1,
              "evidence_required": ["TEST_RESULT"], "bands": bands(3, 6)},            # 6 is PARTIAL and PASS: tie -> lower
             {"id": "RB-UX", "text": "usable flow", "mandatory": False, "weight": 3,
              "evidence_required": ["SCREENSHOT", "HTTP_TRACE"], "bands": bands(4, 7)},
             {"id": "RB-DOC", "text": "documented", "mandatory": False, "weight": 1,
              "evidence_required": ["CODE_REF"], "bands": bands(3, 7)}],
         "pass_threshold": 0.5,
         "judge": {"model": dict(TJ.JUDGE["model"]), "prompt_digest": TJ.JUDGE["prompt_digest"],
                   "calibration_report": {"artifact_id": "art_01J00000000000000000000001", "digest": D("c")}}}
    r.update(kw)
    return r


RUBRIC_ART = "art_01J00000000000000000000002"
E_TEST, E_SHOT, E_CODE = ("evd_test", D("1")), ("evd_shot", D("2")), ("src/app.py@abc", D("3"))


def held(test_outcome="PASS", signed=True, current=True, candidate=CAND):
    h = RB.HeldEvidence()
    h.add(RB.EvidenceFact(E_TEST[0], "OBSERVED", E_TEST[1], current, signed, test_outcome, "tsk_v", candidate, (CRIT,),
                          etype="TEST_RESULT"))
    h.add(RB.EvidenceFact(E_SHOT[0], "OBSERVED", E_SHOT[1], True, True, "PASS", "tsk_v", CAND, (), etype="SCREENSHOT"))
    return h


def job(**kw):
    base = dict(id="tsk_judge", family=FAMILY, candidate=CAND, risk_class="MEDIUM", rubric=RUBRIC_ART, criteria=(CRIT,),
                inputs={E_CODE[0]: E_CODE[1]}, involved=frozenset({"author-1"}))
    base.update(kw)
    return RB.JudgeJob(**base)


def ev(kind, ref_d):
    return {"kind": kind, "ref": ref_d[0], "digest": ref_d[1]}


def item(iid, score, evidence, verdict=None, r=None):
    it = {"item": iid, "score": score, "evidence": evidence, "rationale": "r"}
    if verdict is None:
        items = {i["id"]: i for i in (r or rubric())["items"]}
        verdict = RB.item_verdict(items[iid], score, evidence)
    it["verdict"] = verdict
    return it


def score(items, r=None, **kw):
    r = r or rubric()
    s = {"artifact_type": "RubricScore", "schema_version": "1.0.0-draft.3", "project_id": PID, "version": 1,
         "created_at": "2026-12-12T10:00:00Z", "produced_by": {"principal": {"kind": "agent_role", "id": "judge"}},
         "rubric": {"artifact_id": RUBRIC_ART, "digest": RB.rubric_digest(r)},
         "candidate": {"source_commit": "a" * 40, "artifact_digests": [D("9")]}, "items": items}
    s.update(kw)
    return s


GOOD_ITEMS = lambda: [item("RB-SAFE", 8, [ev("TEST_RESULT", E_TEST)]), item("RB-UX", 8, [ev("SCREENSHOT", E_SHOT)]),  # noqa: E731
                      item("RB-DOC", 2, [ev("CODE_REF", E_CODE)])]


class Clock(TJ.Clock):
    pass


def qualified_registry():
    R = TJ.registry()
    assert R.calibrate is not None
    TJ.calibrate(R, family=FAMILY)
    assert R.calibrated(FAMILY, TJ.JUDGE, "MEDIUM")
    return R


def scorer(judges=None, evidence=None, engine=None):
    return RB.RubricScorer(PID, Clock(), judges if judges is not None else qualified_registry(),
                           evidence if evidence is not None else held(), human_roles=lambda i: ROLES.get(i, set()),
                           engine=engine)


def submit(S, items=None, r=None, j=None, **kw):
    r = r or rubric()
    return S.submit(j or job(), r, score(items if items is not None else GOOD_ITEMS(), r, **kw), rubric_family=FAMILY,
                    judge=TJ.JUDGE)


# ------------------------------------------------------------------ AT-FR-VR-17
def test_positive_score_without_evidence_is_refused_by_schema():
    S = scorer()
    with pytest.raises(ValidationError):
        submit(S, [item("RB-SAFE", 8, [], verdict="FAIL"), *GOOD_ITEMS()[1:]])
    assert [r.status for r in S._scores.values()] == ["REJECTED"]


def test_one_failing_mandatory_item_fails_whatever_the_weighted_score():
    S = scorer()
    ok = submit(S)
    assert ok.status == "DERIVED" and ok.record["verdict"] == "PASS" and ok.record["weighted_score"] == 0.75
    bad = submit(S, [item("RB-SAFE", 3, [ev("TEST_RESULT", E_TEST)]), item("RB-UX", 10, [ev("SCREENSHOT", E_SHOT)]),
                     item("RB-DOC", 10, [ev("CODE_REF", E_CODE)])])
    assert bad.record["weighted_score"] == 1.0 and bad.record["mandatory_all_pass"] is False
    assert bad.record["verdict"] == "FAIL" and S.outcome(bad.id) == "FAIL"
    # and the gate built on it fails: the rubric outcome is one mandatory gate item among PASSing ones
    cat = core_catalogue()
    gate = cat.items[0].gate
    evs = lambda o: tuple(ItemEvidence(f"e{n}", gate, i.id, o if n == 0 else "PASS", "CURRENT", True,  # noqa: E731
                                       "asmh-verification-controller") for n, i in enumerate(cat.items_of(gate)))
    from test_gate_evaluator import CTX, NOW
    assert evaluate_gate(cat, GateRecords(gate, "PRE_STAGING_CHECKS", CTX, evs(S.outcome(ok.id))), NOW).state == "PASS"
    assert evaluate_gate(cat, GateRecords(gate, "PRE_STAGING_CHECKS", CTX, evs(S.outcome(bad.id))), NOW).state == "FAIL"


def test_unverifiable_mandatory_item_is_a_failure():
    S = scorer()
    r = submit(S, [item("RB-SAFE", 0, []), *GOOD_ITEMS()[1:]])
    assert r.record["items"][0]["verdict"] == "UNVERIFIABLE" and r.record["verdict"] == "FAIL"


# ------------------------------------------------------------------ CR-0007 option 1 and bands
def test_weighted_score_counts_only_pass_items():
    S = scorer()
    r = submit(S, [item("RB-SAFE", 8, [ev("TEST_RESULT", E_TEST)]), item("RB-UX", 6, [ev("SCREENSHOT", E_SHOT)]),
                   item("RB-DOC", 8, [ev("CODE_REF", E_CODE)])])
    # RB-UX 6 is PARTIAL: contributes 0 (a normalised score would have added 3 * 0.6); RB-DOC PASS: 1 of 4
    assert r.record["weighted_score"] == 0.25 and r.record["verdict"] == "FAIL"


def test_ties_take_the_lower_band_and_pass_needs_required_evidence_kind():
    it = rubric()["items"][0]
    assert RB.item_verdict(it, 6, [ev("TEST_RESULT", E_TEST)]) == "FAIL"        # in PARTIAL and PASS -> lower
    assert RB.item_verdict(it, 7, [ev("TEST_RESULT", E_TEST)]) == "PASS"
    assert RB.item_verdict(it, 9, [ev("LOG", E_TEST)]) == "FAIL"                # no required kind
    assert RB.item_verdict(it, 0, []) == "UNVERIFIABLE"


@pytest.mark.parametrize("change,why", [
    (lambda r: r.update(items=[dict(i, mandatory=False) for i in r["items"]]), "no mandatory item"),
    (lambda r: r["items"][0].update(bands=[{"min": 0, "max": 4, "meaning": "LOW"}, {"min": 5, "max": 7, "meaning": "MID"},
                                           {"min": 8, "max": 10, "meaning": "HIGH"}]), "no band marked PASS"),
    (lambda r: r["items"][1].update(id="RB-SAFE"), "duplicate"),
    (lambda r: r["items"][0]["bands"][0].update(min=5, max=2), "min > max"),
    (lambda r: r.update(items=[]), "K5"),
    (lambda r: r.update(pass_threshold=1.5), "K5"),
])
def test_unusable_rubrics_are_refused(change, why):
    r = rubric()
    change(r)
    assert any(why in p for p in RB.rubric_problems(r)), RB.rubric_problems(r)
    S = scorer()
    with pytest.raises(ValidationError):
        submit(S, GOOD_ITEMS(), r=r)


# ------------------------------------------------------------------ SR-07 recomputation and structure
@pytest.mark.parametrize("mut", [
    lambda s: s["items"][0].update(verdict="FAIL"),                      # item verdict differs from its score
    lambda s: s["items"][1].update(score=5),                             # claims PASS on a PARTIAL score
    lambda s: s.update(weighted_score=1.0),                              # total disagrees with its items
    lambda s: s.update(mandatory_all_pass=True, items=[item("RB-SAFE", 2, [ev("TEST_RESULT", E_TEST)], "PASS")]),
])
def test_claims_that_disagree_with_the_scores_are_refused(mut):
    S = scorer()
    r = rubric()
    s = score(GOOD_ITEMS(), r)
    mut(s)
    with pytest.raises(ValidationError):
        S.submit(job(), r, s, rubric_family=FAMILY, judge=TJ.JUDGE)


@pytest.mark.parametrize("items", [
    lambda: GOOD_ITEMS()[1:],                                                       # mandatory missing
    lambda: GOOD_ITEMS() + [item("RB-SAFE", 8, [ev("TEST_RESULT", E_TEST)])],      # mandatory twice
    lambda: GOOD_ITEMS() + [dict(item("RB-UX", 1, [ev("SCREENSHOT", E_SHOT)]), item="RB-EXTRA", verdict="FAIL")],
])
def test_item_structure_is_enforced(items):
    with pytest.raises(ValidationError):
        submit(scorer(), items())


def test_score_must_cite_the_jobs_rubric_and_family():
    S = scorer()
    with pytest.raises(ValidationError):
        submit(S, j=job(rubric="art_01J00000000000000000000009"))
    r2 = rubric(pass_threshold=0.0)
    with pytest.raises(ValidationError):                                 # digest of another rubric version
        S.submit(job(), r2, score(GOOD_ITEMS(), rubric()), rubric_family=FAMILY, judge=TJ.JUDGE)
    with pytest.raises(PolicyDenied):                                    # RV20-J04-a: family fixed by the job
        submit(S, j=job(family="derivation_scope"))
    with pytest.raises(PolicyDenied):
        S.submit(job(), rubric(), score(GOOD_ITEMS()), rubric_family="derivation_scope", judge=TJ.JUDGE)


# ------------------------------------------------------------------ rule 1: controller-held evidence only
@pytest.mark.parametrize("name,items,evidence", [
    ("fabricated ref", lambda: [item("RB-SAFE", 8, [ev("TEST_RESULT", ("evd_forged", D("1")))])], held),
    ("wrong digest", lambda: [item("RB-SAFE", 8, [ev("TEST_RESULT", (E_TEST[0], D("f")))])], held),
    ("unsigned", lambda: [item("RB-SAFE", 8, [ev("TEST_RESULT", E_TEST)])], lambda: held(signed=False)),
    ("stale", lambda: [item("RB-SAFE", 8, [ev("TEST_RESULT", E_TEST)])], lambda: held(current=False)),
    ("other subject", lambda: [item("RB-SAFE", 8, [ev("TEST_RESULT", E_TEST)])],
     lambda: _other_subject()),
    ("failing evidence scored passing", lambda: [item("RB-SAFE", 8, [ev("TEST_RESULT", E_TEST)])],
     lambda: held(test_outcome="FAIL")),
    ("kind not bound to the record (AT3-04)", lambda: [item("RB-SAFE", 8, [ev("TEST_RESULT", E_CODE)])], held),
    ("job input used as observed", lambda: [item("RB-SAFE", 8, [ev("TEST_RESULT", E_SHOT)]),
                                            ], lambda: _shot_as_input()),
])
def test_unsupported_citations_reset_the_item(name, items, evidence):
    S = scorer(evidence=evidence())
    r = submit(S, items() + GOOD_ITEMS()[1:])
    safe = r.record["items"][0]
    assert (safe["score"], safe["verdict"], safe["evidence"]) == (0, "UNVERIFIABLE", []), name
    assert r.record["verdict"] == "FAIL" and r.resets and r.resets[0].startswith("RB-SAFE")


def _other_subject():
    h = RB.HeldEvidence()
    h.add(RB.EvidenceFact(E_TEST[0], "OBSERVED", E_TEST[1], True, True, "PASS", "tsk_other", "cand-2", (),
                          etype="TEST_RESULT"))
    h.add(RB.EvidenceFact(E_SHOT[0], "OBSERVED", E_SHOT[1], True, True, "PASS", "tsk_v", CAND, (), etype="SCREENSHOT"))
    return h


def _shot_as_input():
    h = held()
    h._facts.pop(E_SHOT[0])
    return h


def test_mandatory_pass_with_current_failing_evidence_on_the_candidate_is_reset():
    h = held()
    h.add(RB.EvidenceFact("evd_other_fail", "OBSERVED", D("7"), True, True, "FAIL", "tsk_v", CAND, ()))
    r = submit(scorer(evidence=h))
    assert r.record["items"][0]["verdict"] == "UNVERIFIABLE" and r.record["verdict"] == "FAIL"
    h.retire("evd_other_fail")                                         # superseded by a newer passing run
    assert submit(scorer(evidence=h)).record["verdict"] == "PASS"


def test_trace_link_and_code_ref_rules():
    r0 = rubric()
    r0["items"][2]["evidence_required"] = ["CODE_REF", "TRACE_LINK"]
    h = held()
    h.add(RB.EvidenceFact("lnk_1", "TRACE_LINK", D("4"), validated=False))
    S = scorer(evidence=h)
    it = [*GOOD_ITEMS()[:2], item("RB-DOC", 8, [ev("TRACE_LINK", ("lnk_1", D("4")))], r=r0)]
    assert S.submit(job(), r0, score(it, r0), rubric_family=FAMILY, judge=TJ.JUDGE).record["items"][2]["verdict"] == \
        "UNVERIFIABLE"
    h.add(RB.EvidenceFact("lnk_1", "TRACE_LINK", D("4"), validated=True))
    assert S.submit(job(), r0, score(it, r0), rubric_family=FAMILY, judge=TJ.JUDGE).record["items"][2]["verdict"] == "PASS"
    it2 = [*GOOD_ITEMS()[:2], item("RB-DOC", 8, [ev("CODE_REF", (E_CODE[0], D("e")))], r=r0)]   # input digest changed
    assert S.submit(job(), r0, score(it2, r0), rubric_family=FAMILY, judge=TJ.JUDGE).record["items"][2]["verdict"] == \
        "UNVERIFIABLE"


# ------------------------------------------------------------------ judge authority and human review
def test_before_phase_4_every_score_waits_for_a_human():
    S = scorer(judges=TJ.registry(phase=1))
    r = submit(S)
    assert r.status == "AWAITING_HUMAN" and r.record["verdict"] == "HUMAN_REVIEW" and S.outcome(r.id) == "UNVERIFIABLE"
    with pytest.raises(PolicyDenied):
        S.human_decide(r.id, "PASS", {"kind": "human", "id": "nobody"}, job())          # no QA role
    with pytest.raises(PolicyDenied):
        S.human_decide(r.id, "PASS", {"kind": "agent_role", "id": "qa-1"}, job())       # not a human
    with pytest.raises(PolicyDenied):
        S.human_decide(r.id, "PASS", AUTHOR, job())                                      # authored the subject
    with pytest.raises(ValidationError):
        S.human_decide(r.id, "PASS", QA, job(id="tsk_other"))
    d = S.human_decide(r.id, "PASS", QA, job())
    assert d.status == "HUMAN_DECIDED" and d.decided_by == "human:qa-1" and S.outcome(r.id) == "PASS"
    with pytest.raises(ValidationError):
        S.human_decide(r.id, "FAIL", OWNER, job())                                      # decided once


def test_a_human_cannot_pass_what_the_evidence_fails():
    S = scorer(judges=TJ.registry(phase=1))
    r = submit(S, [item("RB-SAFE", 0, []), *GOOD_ITEMS()[1:]])
    with pytest.raises(PolicyDenied):
        S.human_decide(r.id, "PASS", QA, job())
    assert S.human_decide(r.id, "FAIL", QA, job()).record["verdict"] == "FAIL"


def test_unqualified_or_revoked_judge_never_derives_pass():
    R = qualified_registry()
    S = scorer(judges=R)
    assert submit(S).record["verdict"] == "PASS"
    assert submit(S, j=job(risk_class="HIGH")).record["verdict"] == "HUMAN_REVIEW"     # no HIGH breakdown
    R.revoke(R.latest(FAMILY, TJ.JUDGE).id, "drift", QA)
    assert submit(S).record["verdict"] == "HUMAN_REVIEW"


def test_records_persist_with_status(tmp_path):
    eng = TransitionEngine(SqliteStateStore(tmp_path / "s.db"), guards={}, effects={})
    S = scorer(judges=TJ.registry(phase=1), engine=eng)
    r = submit(S)
    S.human_decide(r.id, "FAIL", QA, job())
    with pytest.raises(ValidationError):
        submit(S, GOOD_ITEMS()[1:])
    eng2 = TransitionEngine(SqliteStateStore(tmp_path / "s.db"), guards={}, effects={})
    S2 = scorer(judges=TJ.registry(phase=1), engine=eng2)
    assert S2.get(r.id).status == "HUMAN_DECIDED" and S2.outcome(r.id) == "FAIL"
    assert sorted(x.status for x in S2._scores.values()) == ["HUMAN_DECIDED", "REJECTED"]
    with pytest.raises(ValidationError):
        S2.human_decide(r.id, "PASS", OWNER, job())


# ------------------------------------------------------------------ differential: reference derive_rubric
def test_derivation_equals_the_reference_on_random_rubrics():
    rnd = random.Random(7)
    for _ in range(400):
        items = []
        for n in range(rnd.randint(1, 5)):
            lo = rnd.randint(1, 8)
            items.append({"id": f"RB-{n}", "mandatory": rnd.random() < 0.4 or n == 0, "weight": rnd.choice([0, 1, 2, 3.5]),
                          "evidence_required": ["TEST_RESULT"],
                          "bands": [{"min": 0, "max": lo - 1, "meaning": "FAIL"}, {"min": lo, "max": 10, "meaning": "PASS"}]})
        thr = rnd.choice([0.0, 0.3, 0.5, 0.8, 1.0])
        sc = []
        for i in items:
            if rnd.random() < 0.15:
                continue
            s = rnd.randint(0, 10)
            e = [{"kind": rnd.choice(["TEST_RESULT", "LOG"]), "ref": "x", "digest": D("1")}] if s and rnd.random() < 0.9 else []
            if s and not e:
                s = 0
            sc.append({"item": i["id"], "score": s, "evidence": e})
        for cal in (True, False):
            ours = RB.derive({i["id"]: i for i in items}, sc, thr, cal)
            ref, _ = RS.derive_rubric({"items": copy.deepcopy(sc)}, {"items": items, "pass_threshold": thr,
                                                                     "_judge_calibrated": cal})
            assert ours == ref, (items, sc, thr, cal)


def test_fail_unverifiable_and_unscored_optional_items_stay_in_the_denominator():
    S = scorer()
    full = submit(S)                                                    # UX PASS (3), DOC FAIL (1): 3 / 4
    assert full.record["weighted_score"] == 0.75
    unv = submit(S, [*GOOD_ITEMS()[:2], item("RB-DOC", 0, [])])         # DOC UNVERIFIABLE: still 3 / 4
    assert unv.record["items"][2]["verdict"] == "UNVERIFIABLE" and unv.record["weighted_score"] == 0.75
    missing = submit(S, GOOD_ITEMS()[:2])                               # DOC not scored at all: still 3 / 4
    assert missing.record["weighted_score"] == 0.75
    reset = submit(S, [GOOD_ITEMS()[0], item("RB-UX", 8, [ev("SCREENSHOT", ("evd_forged", D("2")))]), GOOD_ITEMS()[2]])
    assert reset.record["weighted_score"] == 0.0 and reset.record["verdict"] == "FAIL"   # unsupported PASS counts 0 of 4


# ------------------------------------------------------------------ review A09 / A05 negative tests
def test_wrong_candidate_evidence_sharing_the_criterion_is_not_citable():
    """Evidence about the same criterion but another candidate never supports this job's item (review A09)."""
    h = held(candidate="cand-2")                                    # same CRIT, other candidate
    r = submit(scorer(evidence=h))
    assert r.record["items"][0]["verdict"] == "UNVERIFIABLE" and "candidate" in r.resets[0]
    assert r.record["verdict"] == "FAIL"


def test_evidence_of_another_criterion_or_outside_the_item_criterion_is_not_citable():
    h = held()
    h.add(RB.EvidenceFact(E_TEST[0], "OBSERVED", E_TEST[1], True, True, "PASS", "tsk_v", CAND, (f"{REQ}.AC2",),
                          etype="TEST_RESULT"))
    r = submit(scorer(evidence=h), j=job(criteria=(CRIT, f"{REQ}.AC2")))
    assert r.record["items"][0]["verdict"] == "UNVERIFIABLE" and "criterion" in r.resets[0]


@pytest.mark.parametrize("etype", ["METRIC", "LOG", "SCREENSHOT", None])
def test_evidence_type_substitution_is_refused(etype):
    """A record of another type (or of no recorded type) cited as TEST_RESULT is unsupported (review A09)."""
    h = held()
    f = h.lookup(E_TEST[0])
    h.add(RB.EvidenceFact(**{**f.__dict__, "etype": etype}))
    r = submit(scorer(evidence=h))
    assert r.record["items"][0]["verdict"] == "UNVERIFIABLE" and "cited as TEST_RESULT" in r.resets[0]


def test_failing_evidence_check_uses_the_rubric_pass_band_not_a_constant():
    """RB-UX passes above 7 (7 ties PARTIAL); a 5 on failing evidence is not a passing claim, an 8 is (the band decides, review A09)."""
    h = held()
    h.add(RB.EvidenceFact(E_SHOT[0], "OBSERVED", E_SHOT[1], True, True, "FAIL", "tsk_v", CAND, (), etype="SCREENSHOT"))
    S = scorer(evidence=h)
    low = submit(S, [GOOD_ITEMS()[0], item("RB-UX", 5, [ev("SCREENSHOT", E_SHOT)]), GOOD_ITEMS()[2]])
    assert not [x for x in low.resets if x.startswith("RB-UX")] and low.record["items"][1]["verdict"] == "FAIL"
    high = submit(S, [GOOD_ITEMS()[0], item("RB-UX", 8, [ev("SCREENSHOT", E_SHOT)]), GOOD_ITEMS()[2]])
    assert [x for x in high.resets if x.startswith("RB-UX: passing score")]


def test_revocation_between_scoring_and_approval_refuses_the_human_pass_and_the_use():
    """Evidence revoked after scoring: the human PASS is refused (revalidated, not the cached derivation) and a stored PASS
    no longer yields PASS at use (review A09)."""
    h = held()
    S = scorer(judges=TJ.registry(phase=1), evidence=h)
    r = submit(S)
    assert r.would_pass
    h.retire(E_TEST[0])                                            # revoked / superseded after scoring
    with pytest.raises(PolicyDenied, match="no longer supports PASS"):
        S.human_decide(r.id, "PASS", QA, job(), rubric())
    h2 = held()
    S2 = scorer(judges=TJ.registry(phase=1), evidence=h2)
    r2 = submit(S2)
    assert S2.human_decide(r2.id, "PASS", QA, job(), rubric()).status == "HUMAN_DECIDED" and S2.outcome(r2.id) == "PASS"
    h2.retire(E_TEST[0])                                           # revoked after the human decision
    assert S2.outcome(r2.id) == "UNVERIFIABLE"


def test_human_decision_binds_the_job_and_rubric_the_score_was_derived_under():
    S = scorer(judges=TJ.registry(phase=1))
    r = submit(S)
    with pytest.raises(ValidationError):
        S.human_decide(r.id, "PASS", QA, job(candidate="cand-2"))
    with pytest.raises(ValidationError):
        S.human_decide(r.id, "PASS", QA, job(), rubric(pass_threshold=0.9))


def test_judge_revocation_invalidates_stored_judge_derived_scores():
    """A revoked calibration invalidates later uses of scores it derived (review A05)."""
    R = qualified_registry()
    S = scorer(judges=R)
    r = submit(S)
    assert r.status == "DERIVED" and S.outcome(r.id) == "PASS"
    R.revoke(R.latest(FAMILY, TJ.JUDGE).id, "regression found by sampling", QA)
    assert S.outcome(r.id) == "UNVERIFIABLE"


def test_threshold_is_compared_with_the_unrounded_weighted_score():
    """2 of 3 equal optional weights PASS: 0.6666666...; reported 0.666667; a threshold of 0.6666668 must FAIL even though the
    rounded value is above it (review A09)."""
    r0 = rubric(pass_threshold=0.6666668)
    r0["items"] = [r0["items"][0]] + [
        {"id": f"RB-O{i}", "text": "opt", "mandatory": False, "weight": 1, "evidence_required": ["SCREENSHOT"],
         "bands": bands(4, 7)} for i in range(3)]
    its = [item("RB-SAFE", 8, [ev("TEST_RESULT", E_TEST)], r=r0), item("RB-O0", 8, [ev("SCREENSHOT", E_SHOT)], r=r0),
           item("RB-O1", 8, [ev("SCREENSHOT", E_SHOT)], r=r0), item("RB-O2", 2, [ev("SCREENSHOT", E_SHOT)], r=r0)]
    out = scorer().submit(job(), r0, score(its, r0), rubric_family=FAMILY, judge=TJ.JUDGE)
    assert out.record["weighted_score"] == 0.666667 and out.record["weighted_score"] >= 0.6666668
    assert out.record["verdict"] == "FAIL"
    r1 = rubric(pass_threshold=2 / 3)
    r1["items"] = r0["items"]
    its1 = [dict(i) for i in its]
    out1 = scorer().submit(job(), r1, score(its1, r1), rubric_family=FAMILY, judge=TJ.JUDGE)
    assert out1.record["verdict"] == "PASS"                         # exactly at the threshold passes
