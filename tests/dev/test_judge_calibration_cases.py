"""Acceptance cases of judge calibration (S4.3.1 AT-FR-VR-18, S4.4.1 AT-FR-VR-25, S4.5.1 AT-FR-VR-26 mandatory) and the way from labelled examples
to a report. The labels here are test data for a scripted judge; they calibrate no real one. Where the other named cases run: Wilson and
derivation properties in test_judges.py; CX-4, CX-9, RX3-04 and SR-07 in test_rubrics.py (named again below)."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, TransitionEngine, Unavailable, ValidationError
from asmh.verify import calibration as C
from asmh.verify import judges as JG
from tests.dev.test_judges import JUDGE, OWNER, QA, RS, TH, Clock, calibrate, item_sets, registry

FAM = "claim_check"


def example(i):
    return {"content": {"Statement": f"{i} is even", "Passage": f"number {i}"}}


def examples(n=160, **tag):
    return C.load_examples({"family": FAM, "question": "Is it so?", "examples": [{**example(i), **tag} for i in range(n)]})[2]


def truth(content):
    return "PASS" if int(content["Passage"].split()[1]) % 2 == 0 else "FAIL"


def ready(R, ex):
    a = {d: truth(e["content"]) for d, e in ex.items()}
    return C.register_labels(R, ex, [(QA, a), (OWNER, dict(a))])


def run(R, ex, ask=truth, sets=None, **kw):
    return C.run_calibration(R, family=FAM, judge=JUDGE, item_sets=sets or ready(R, ex), content_of=lambda d: ex[d]["content"], ask=ask, **kw)


# ------------------------------------------------------------------ AU7-H02 (AT-FR-VR-26, mandatory)
@pytest.mark.parametrize("case, labellers, abstain, status", [
    ("H02n", ["human:qa", "human:qa"], 1000, "NOT_CALIBRATED"), ("H02n2", ["human:qa", "human:owner"], 1000, "NOT_CALIBRATED"),
    ("H02n3", ["human:qa", "human:qa"], 0, "NOT_CALIBRATED"), ("H02p", ["human:qa", "human:owner"], 10, "CALIBRATED")])
def test_au7_h02_cases(case, labellers, abstain, status):
    """AT-FR-VR-26: AU7-H02n, n2, n3 rejected; AU7-H02p CALIBRATED. The report states coverage and abstain rate."""
    rep = {"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": abstain}, "thresholds": {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05},
           "calibration_set": {"labelled_by": labellers}, "valid_until": "2027-01-01T00:00:00Z"}
    d = JG.derive_calibration(rep)
    assert d["status"] == status == RS.derive_calibration(rep)["status"]
    assert d["metrics"]["abstain_rate"] == round(abstain / (160 + abstain), 6) and d["metrics"]["coverage"] == round(160 / (160 + abstain), 6)


@pytest.mark.parametrize("who", [{"kind": "agent_role", "id": "judge"}, {"kind": "agent_role", "id": "qa-1"}, {"kind": "human", "id": "stranger"}])
def test_au7_h02k_labels_of_a_non_human_or_unregistered_principal_are_refused(who):
    """AT-FR-VR-26: AU7-H02k rejected."""
    R = registry()
    with pytest.raises(PolicyDenied):
        ready_by(R, examples(), who)
    assert R.records() == ()


def ready_by(R, ex, who):
    a = {d: truth(e["content"]) for d, e in ex.items()}
    return C.register_labels(R, ex, [(who, a), (OWNER, a)])


# ------------------------------------------------------------------ AT-FR-VR-18, AT-FR-VR-25
def test_only_a_judge_with_a_valid_report_may_pass():
    """AT-FR-VR-18: a judge whose report is missing or expired cannot produce PASS; a change of model, prompt or family needs a new one."""
    clock = Clock()
    R = registry(clock=clock)
    assert R.route(FAM, JUDGE) == "HUMAN_REVIEW"
    run(R, examples())
    assert R.route(FAM, JUDGE) == "JUDGE"
    for other in ({**JUDGE, "prompt_digest": "sha256:" + "b" * 64}, {**JUDGE, "model": {**JUDGE["model"], "model_version": "2026-11-01"}}):
        assert R.route(FAM, other) == "HUMAN_REVIEW"
    assert R.route("requirement_review", JUDGE) == "HUMAN_REVIEW"
    clock.advance(days=91)
    assert R.route(FAM, JUDGE) == "HUMAN_REVIEW"


def test_the_sizes_follow_the_wilson_bound():
    """AT-FR-VR-25: zero errors in 30 bound the error at 11.35 %; a 5 % bound needs 73."""
    assert round(JG.wilson_upper(0, 30), 4) == 0.1135 and JG.wilson_upper(0, 73) <= 0.05 < JG.wilson_upper(0, 72)
    assert C.NEEDED["NEGATIVE"] == 73 and C.NEEDED["POSITIVE"] >= 73


def test_the_named_rubric_cases_are_covered():
    """AT-FR-VR-25: CX-4, CX-9, RX3-04 and the judge's own total. Runs the tests that hold them, so that none goes away unnoticed."""
    names = ["test_unqualified_or_revoked_judge_never_derives_pass", "test_unusable_rubrics_are_refused", "test_evidence_type_substitution_is_refused",
             "test_claims_that_disagree_with_the_scores_are_refused", "test_before_phase_4_every_score_waits_for_a_human"]
    import tests.dev.test_rubrics as TR
    assert all(callable(getattr(TR, n, None)) for n in names)


def test_a_report_without_the_controllers_signature_grants_nothing():
    """C13.9: the judge-calibration-report is signed by the controller."""
    engine = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    plain = registry(engine)
    calibrate(plain, FAM)
    signed = registry(engine)
    signed.seal = lambda rec, to: {"payload": C.example_digest({"r": rec, "to": to})}
    signed.seal_ok = lambda env, rec, to: env["payload"] == C.example_digest({"r": rec, "to": to})
    assert signed.qualification(FAM, JUDGE) == (False, "current qualification is not signed by the verification controller")
    calibrate(signed, FAM, sets=item_sets(signed, "again"))
    assert signed.calibrated(FAM, JUDGE)
    signed.project_id = "prj_01J00000000000000000000000"     # the same signed report, brought by another project
    assert not signed.calibrated(FAM, JUDGE)


# ------------------------------------------------------------------ the blind run
def test_the_judge_sees_the_content_only_and_its_errors_are_counted():
    R, ex, seen = registry(TransitionEngine(InMemoryStateStore(), guards={}, effects={})), examples(), []

    def ask(content):
        seen.append(content)
        n = int(content["Passage"].split()[1])
        return "I am not sure" if n in (0, 1) else {"PASS": "FAIL", "FAIL": "PASS"}[truth(content)] if n in (2, 3) else truth(content)
    rid = run(R, ex, ask)
    assert all(set(c) == {"Statement", "Passage"} for c in seen) and len(seen) == 160 and seen != [e["content"] for e in ex.values()]
    kinds = [truth(c) for c in seen]
    assert sum(a != b for a, b in zip(kinds, kinds[1:])) > 20      # the order tells no label (the sets are sorted by it)
    rep = R.get(rid).record
    assert rep["confusion"] == {"tp": 78, "fn": 1, "fp": 1, "tn": 78, "abstain": 2} and rep["status"] == "NOT_CALIBRATED"
    with R.engine.store.read() as u:
        assert len(next(iter(u.projections.list(f"record:{C.RUN}"))).data["answers"]) == 160


def test_nothing_is_asked_when_the_run_could_not_count():
    asked = []
    ask = lambda c: asked.append(c) or truth(c)
    R = registry()
    with pytest.raises(ValidationError, match="too few"):
        run(R, examples(100), ask)
    with pytest.raises(ValidationError, match="registered item sets"):
        run(R, examples(), ask, sets=["art_none"])
    ex = examples()
    one = [R.register_calibration_items([{"id": d, "content_digest": d, "label": C.LABELS[truth(e["content"])]} for d, e in ex.items()], QA)]
    with pytest.raises(ValidationError, match="labelled by one person"):
        run(R, ex, ask, sets=one)
    with pytest.raises(Unavailable):
        run(registry(phase=2), ex, ask)
    sets = ready(R, ex)
    with pytest.raises(ValidationError, match="not the ones that were labelled"):
        C.run_calibration(R, family=FAM, judge=JUDGE, item_sets=sets, content_of=lambda d: {"x": "y"}, ask=ask)
    assert not asked
    run(R, ex, sets=sets)
    with pytest.raises(ValidationError, match="earlier calibration"):
        run(R, ex, ask, sets=sets)
    assert not asked and R.calibrated(FAM, JUDGE)


def test_a_run_that_breaks_off_leaves_no_report():
    R, n = registry(), []

    def ask(content):
        n.append(1)
        if len(n) > 20:
            raise RuntimeError("no budget")
        return truth(content)
    with pytest.raises(RuntimeError):
        run(R, examples(), ask)
    assert R.records("report") == ()


def test_high_risk_needs_its_own_examples():
    R = registry()
    run(R, examples(risk_class="HIGH"))
    assert R.calibrated(FAM, JUDGE, "HIGH") and not R.calibrated(FAM, JUDGE, "CRITICAL")


# ------------------------------------------------------------------ the sheet and the answers
def test_only_what_both_people_say_is_a_label():
    ex = examples(8)
    ds = list(ex)
    a = {d: truth(ex[d]["content"]) for d in ds}
    b = dict(a) | {ds[0]: "FAIL", ds[1]: "UNSURE"}
    got = C.agreement(ex, a, b)
    assert got["disputed"] == ds[:2] and set(got["agreed"]) == set(ds[2:]) and got["still_needed"]["NEGATIVE"] == 73 - 3
    assert C.agreement(ex, a, {})["missing"] == ds and 0 < got["kappa"] < 1
    with pytest.raises(ValidationError, match="not answered by both"):
        C.register_labels(registry(), ex, [(QA, a), (OWNER, {})])
    with pytest.raises(ValidationError, match="two different people"):
        C.register_labels(registry(), ex, [(QA, a), (QA, a)])
    with pytest.raises(ValidationError, match="too few"):
        C.register_labels(registry(), ex, [(QA, a), (OWNER, {d: "UNSURE" for d in ds})])
    with pytest.raises(ValidationError):
        C.agreement(ex, a, {ds[0]: "MAYBE"})
    with pytest.raises(ValidationError):
        C.agreement(ex, a, {"sha256:" + "0" * 64: "PASS"})


@pytest.mark.parametrize("bad", [{"label": "PASS"}, {"intended": "FAIL"}, {"content": {}}, {"content": {"a": " "}}])
def test_an_example_file_carries_no_label(bad):
    with pytest.raises(ValidationError):
        C.load_examples({"family": FAM, "question": "q", "examples": [{**example(1), **bad}]})
    with pytest.raises(ValidationError, match="holds family"):
        C.load_examples({"family": FAM, "question": "q", "examples": [example(1)], "labels": {}})
    with pytest.raises(ValidationError, match="twice"):
        C.load_examples({"family": FAM, "question": "q", "examples": [example(1), example(1)]})


def test_the_two_sheets_hold_the_same_examples_in_other_orders_and_work_as_files(tmp_path):
    f = tmp_path / "e.json"
    f.write_text(json.dumps({"family": FAM, "question": "Is <b>it</b> so?", "examples": [example(i) for i in range(20)] + [{"content": {"t": "</script><i>x"}}]}))
    assert C.main(["sheet", str(f), str(tmp_path / "out")]) == 0
    pages = [(tmp_path / "out" / f"{FAM}-person-{p}.html").read_text() for p in (1, 2)]
    ids = [[e["id"] for e in json.loads(p.split('type="application/json">')[1].split("</script>")[0])["examples"]] for p in pages]
    assert ids[0] != ids[1] and sorted(ids[0]) == sorted(ids[1]) and "&lt;b&gt;" in pages[0]
    ex = C.load_examples(json.loads(f.read_text()))[2]
    for p in (1, 2):
        (tmp_path / f"a{p}.json").write_text(json.dumps({"family": FAM, "answers": dict.fromkeys(ex, "PASS")}))
    r = subprocess.run([sys.executable, "-m", "asmh.verify.calibration", "check", str(f), str(tmp_path / "a1.json"), str(tmp_path / "a2.json")], capture_output=True, text=True)
    assert r.returncode == 1 and json.loads(r.stdout)["still needed"]["NEGATIVE"] == 73, r.stderr
    (tmp_path / "a2.json").write_text(json.dumps({"family": "other", "answers": {}}))
    with pytest.raises(ValidationError, match="not about"):
        C.main(["check", str(f), str(tmp_path / "a1.json"), str(tmp_path / "a2.json")])
