"""CR-0024 (owner 2026-12-17 02:37 UTC, "Label dev runs as weaker" + 8 conditions): the CR-0012 evaluation operator's
rule version 5, and version 6 (checkpoint 19 review CP19-02). A development-run TEST_REVIEW is granted by rule only
when the verification controller's deterministic analysis of exactly the reviewed body passed (C3/C5) and its vacuity
is VERIFIED by the controller's null-candidate runs (C4, D's vacuity_verdict: nothing recorded, UNAVAILABLE and
VACUOUS refuse, with or without a disk expectation); the decision record says AUTOMATED_RULE (C1/C2). The composed path (ControlPlane.protected_test_facts runs D's analysis with C's
criterion facets before the operator reads the facts) is exercised by every operator trial in test_integration_flow
and test_trial_runtime."""
from __future__ import annotations

import yaml

from asmh.evals import operator as O
from asmh.verify.api import ANALYSIS_VERSION

PASSED = {"version": 1, "ok": True, "body_digest": "sha256:x", "review": [],
          "checks": {"assertion": {"ok": True, "detail": ""}, "values": {"ok": None, "detail": "n/a"}}}


def test_rule_version_6_lists_the_cr0024_checks_and_the_automated_label():
    rule = O.load_rule()
    assert rule["version"] == 6
    tr = next(d for d in rule["decides"] if d["kind"] == "TEST_REVIEW")
    assert {"test_analysis_passes", "vacuity_verified"} <= set(tr["grant_when"])
    assert "not_vacuous_on_null_candidates" not in tr["grant_when"]
    assert tr["semantic_review"] == "AUTOMATED_RULE"
    assert O.rule_digest() == O.rule_digest(yaml.safe_load(yaml.safe_dump(rule)))


def test_missing_or_failed_analysis_never_passes():
    assert O._analysis_problem(PASSED) == ""
    assert "no controller analysis" in O._analysis_problem(None)
    assert "no controller analysis" in O._analysis_problem("ok")
    failed = {"ok": False, "checks": {"assertion": {"ok": False, "detail": "test functions without an assertion"},
                                      "values": {"ok": False, "detail": "criterion values not in the test: ['8080']"},
                                      "negative_case": {"ok": None, "detail": "not applicable"}}}
    why = O._analysis_problem(failed)
    assert "assertion: test functions without an assertion" in why and "8080" in why and "negative_case" not in why
    assert O._analysis_problem({"ok": False, "checks": {}}) == "the controller analysis did not pass"
    assert O._analysis_problem({"ok": "yes", "checks": {}})           # only True passes
    assert "Checks.verify()" in O._analysis_problem({**PASSED, "review": ["values: not read, for the review of the test: Checks.verify() in line 9"]})


def test_the_advice_fits_the_question():
    """V-YA-01: an amount that cannot be read is repaired where it is written, not in the assertion."""
    amount = "capacity: not read, for the review of the test: it is not certain (line 4: range(n)). Certain is only: one loop in the test function; does it exceed the bound?"
    value = "values: not read, for the review of the test: Checks.verify() in line 9: does the test fail there when the answer lacks ['212.0']?"
    one, other = (O._analysis_problem({**PASSED, "review": [q]}) for q in (amount, value))
    assert "range(n)" in one and "in the form that the question about the bound names" in one and "assert each value" not in one
    assert "assert each value" in other and "in the form" not in other
    both = O._analysis_problem({**PASSED, "review": [amount, value]})
    assert "in the form that" in both and "assert each value" in both


def _vac(status, **kw):
    return {"version": ANALYSIS_VERSION, "status": status, "body_digest": "sha256:x", **kw}


def test_only_a_verified_vacuity_result_passes():
    assert O._vacuity_problem({"vacuity": _vac("OK")}) == ""


def test_a_test_that_passes_a_null_candidate_is_refused_even_with_a_disk_expectation():
    """CP19-02 before/after: rule version 5 let a VACUOUS test through when it declared a disk expectation."""
    vac = _vac("VACUOUS", passed_on=["empty-200"], detail="the test PASSES against null candidates")
    assert "VACUOUS" in O._vacuity_problem({"vacuity": vac})
    assert "VACUOUS" in O._vacuity_problem({"vacuity": vac, "disk": {"scope": "working_directory"}})
    assert "VACUOUS" in O._vacuity_problem({"vacuity": vac, "disk_expectation_digest": "sha256:d"})


def test_missing_unavailable_or_stale_vacuity_results_refuse():
    """CP19-02 before/after: rule version 5 granted on UNAVAILABLE and on no result at all."""
    assert "NOT_RUN" in O._vacuity_problem({})
    assert "NOT_RUN" in O._vacuity_problem({"vacuity": None})
    assert "UNAVAILABLE" in O._vacuity_problem({"vacuity": _vac("UNAVAILABLE", detail="executor down")})
    assert "NOT_RUN" in O._vacuity_problem({"vacuity": {**_vac("OK"), "version": "cr0024-test-analysis/1"}})
    assert "NOT_RUN" in O._vacuity_problem({"vacuity": _vac("SKIPPED")})


def test_inapplicable_never_passes_a_black_box_test_or_a_test_of_unstated_mode():
    vac = _vac("INAPPLICABLE", detail="no candidate module imported")
    assert "INAPPLICABLE" in O._vacuity_problem({"vacuity": vac})
    assert "INAPPLICABLE" in O._vacuity_problem({"vacuity": vac, "mode": "BLACK_BOX"})
    ok = _vac("INAPPLICABLE", detail="the test imports no candidate module")
    assert O._vacuity_problem({"vacuity": ok, "mode": "IN_PROCESS"}) == ""
    assert "INAPPLICABLE" in O._vacuity_problem({"vacuity": ok})                         # mode unstated: BLACK_BOX
