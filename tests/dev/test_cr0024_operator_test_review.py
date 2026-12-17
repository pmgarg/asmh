"""CR-0024 (owner 2026-12-17 02:37 UTC, "Label dev runs as weaker" + 8 conditions): the CR-0012 evaluation operator's
rule version 5. A development-run TEST_REVIEW is granted by rule only when the verification controller's deterministic
analysis of exactly the reviewed body passed (C3/C5) and the test does not pass a null candidate (C4); the decision
record says AUTOMATED_RULE (C1/C2). The composed path (ControlPlane.protected_test_facts runs D's analysis with C's
criterion facets before the operator reads the facts) is exercised by every operator trial in test_integration_flow
and test_trial_runtime."""
from __future__ import annotations

import yaml

from asmh.evals import operator as O

PASSED = {"version": 1, "ok": True, "body_digest": "sha256:x",
          "checks": {"assertion": {"ok": True, "detail": ""}, "values": {"ok": None, "detail": "n/a"}}}


def test_rule_version_5_lists_the_cr0024_checks_and_the_automated_label():
    rule = O.load_rule()
    assert rule["version"] == 5
    tr = next(d for d in rule["decides"] if d["kind"] == "TEST_REVIEW")
    assert {"test_analysis_passes", "not_vacuous_on_null_candidates"} <= set(tr["grant_when"])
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


def test_a_test_that_passes_a_null_candidate_is_refused_unless_it_checks_the_disk():
    vac = {"status": "VACUOUS", "passed_on": ["empty-200"], "detail": "the test PASSES against null candidates"}
    assert "null candidates" in O._vacuity_problem({"vacuity": vac})
    assert O._vacuity_problem({"vacuity": vac, "disk": {"scope": "working_directory"}}) == ""      # packet flag only
    assert O._vacuity_problem({"vacuity": vac, "disk_expectation_digest": "sha256:d"}) == ""
    assert O._vacuity_problem({"vacuity": {"status": "OK"}}) == ""
    assert O._vacuity_problem({"vacuity": {"status": "UNAVAILABLE"}}) == ""                       # reported, not judged
    assert O._vacuity_problem({}) == ""
