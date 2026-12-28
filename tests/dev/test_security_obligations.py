"""SEC-1, SEC-2 and QLT-2 as CR-0132 (proposed) words them: the mandatory mutation threshold is computed again and enforced through SEC-2, QLT-2 refers to that
answer, and no blocker list of a scanner stands for an obligation of the profile or of the threat model. AT-FR-GT-01, AT-FR-RL-03, AT-FR-VR-28.

Trusts: the counts that the controller's own run wrote down, its policy. Probed: counts absent, of nothing, with mutants without an answer, below
the threshold under the word PASS, a run held to a higher threshold; an item missing, failed or of no answer beside clean SEC-1 and SEC-2."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.gates.api import apply_profiles, builtin_bundle_path, core_catalogue, evaluate_gate, read_bundle
from asmh.verify import mutation as MU
from asmh.verify.attempts import level_selection
from asmh.verify.gate_checks import adversarial
from asmh.verify.policy import policy_threshold
from asmh.verify.service import CheckResult
from asmh.verify.threat_model import with_threat_model_items
from tests.dev.test_gate_evaluator import NOW, all_pass, ev, rec
from tests.dev.test_threat_model import model

MINIMUM = policy_threshold("verifier_min_mutation_score", None, "higher")


def run(killed, survived, open_=0, threshold=MINIMUM, levels=(1, 2, 3), tail="; 1 in-process criteria and 0 black-box tests run separately)", **over):
    """A run whose level 3 says what `MutationResult` makes of such counts."""
    m = SimpleNamespace(id="m", path="a.py", line=1, operator="o", description="d")
    r = MU.mutation_outcome([(m, "KILLED")] * killed + [(m, "SURVIVED")] * survived + [(m, "UNVERIFIABLE")] * open_, threshold)
    said = CheckResult(3, "mutation", r.outcome, r.failure_class,
                       f"{r.detail} (killed {r.killed}, survived {r.survived}, unverifiable {r.unverifiable} of {r.mutants}{tail}")
    return SimpleNamespace(**{"levels": levels, "security_relevant": True, "security_reason": "a password", "results": (said,), **over})


@pytest.mark.parametrize("tail", ["; 1 in-process criteria and 0 black-box tests run separately)", " built C++ mutants; 0 did not build; 2 test host tests)"])
def test_the_threshold_is_met_by_the_counts_and_sec_2_says_so(tail):
    """AT-FR-GT-01, the honest case, for both kinds of product."""
    outcome, why = adversarial(level_selection(run(9, 1, tail=tail)), [])
    assert outcome == "PASS" and f"mutation score 0.9 reaches the threshold {MINIMUM} (9 of 10 mutants noticed)" in why


@pytest.mark.parametrize("level3, outcome", [
    (None, "UNVERIFIABLE"), ([], "UNVERIFIABLE"), ([{"check": "mutation", "outcome": "PASS"}], "UNVERIFIABLE"), ([{"check": "mutation", "outcome": "UNVERIFIABLE"}], "UNVERIFIABLE"),
    ([{"check": "mutation", "outcome": "FAIL"}], "FAIL"), ({"killed": 1, "survived": 9}, "FAIL"), ({"killed": 0, "survived": 0, "mutants": 0}, "UNVERIFIABLE"),
    ({"unverifiable": 1}, "UNVERIFIABLE"), ({"mutants": 11}, "UNVERIFIABLE"), ({"threshold": 0.95}, "FAIL"), ({"threshold": 0.1, "killed": 5, "survived": 5}, "FAIL")],
    ids=["no record", "no result", "PASS without counts", "no answer", "failed", "below", "no mutants", "a mutant without an answer", "one that is not counted",
         "held to a higher one", "the run was held to a lower one"])
def test_the_word_pass_of_the_run_does_not_carry_the_threshold(level3, outcome):
    """AT-FR-GT-01: a missing mandatory check is no PASS, and the configured threshold is enforced from the counts."""
    good = level_selection(run(9, 1))
    levels = {**good, "level3": level3 if level3 is None or isinstance(level3, list) else [{**good["level3"][0], **level3}]}
    assert adversarial(levels, [])[0] == outcome


def test_the_record_says_whether_level_3_was_applicable():
    """CR-0132 point 4: the applicability decision is written down either way."""
    quiet = level_selection(run(0, 0, levels=(1, 2), security_relevant=False, security_reason="none"))
    assert "level3" not in quiet
    outcome, why = adversarial(quiet, [])
    assert outcome == "PASS" and "level 3 mutation testing is NOT applicable: no merged task of high risk" in why
    for levels, risky in ((quiet, ["tsk_1"]), ({**quiet, "security_relevant": True}, []), ({**quiet, "security_relevant": None}, []), ({}, [])):
        outcome, why = adversarial(levels, risky)
        assert outcome == "UNVERIFIABLE" and "level 3 mutation testing is applicable and did NOT run" in why


def _web():
    from tests.dev.test_test_plan import _base_config
    return apply_profiles(_base_config(), [read_bundle(builtin_bundle_path("web-saas"))]).catalogue


@pytest.mark.parametrize("catalogue, prefix", [(lambda: with_threat_model_items(core_catalogue(), model()), "SEC-TM-"), (_web, "WEB-SEC-")], ids=["threat model", "domain profile"])
def test_clean_scans_do_not_stand_for_another_security_obligation(catalogue, prefix):
    """AT-FR-VR-28, CR-0132 point 5: with SEC-1 and SEC-2 passed, each obligation of the threat model and of the profile still decides for itself."""
    cat = catalogue()
    whole = all_pass("SECURITY", cat)
    others = [e.item for e in whole if e.item.startswith(prefix)]
    assert others and {"SEC-1", "SEC-2"} < {e.item for e in whole}
    assert evaluate_gate(cat, rec("SECURITY", whole), NOW).state == "PASS"
    for item in others:
        rest = [e for e in whole if e.item != item]
        assert evaluate_gate(cat, rec("SECURITY", rest), NOW).state == "PENDING"
        for bad in ("FAIL", "UNVERIFIABLE"):
            assert evaluate_gate(cat, rec("SECURITY", [*rest, ev(item, bad, gate="SECURITY")]), NOW).state != "PASS"
