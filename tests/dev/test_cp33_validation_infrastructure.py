"""Independent review CP33-IR06 (FR-VR-19, SR-18): a verifier that fails to run is never VALID. An ERROR, an UNVERIFIABLE
outcome or a missing level is not a detected defect, and a known-good candidate without results is not a clean one."""
from __future__ import annotations

import pytest

from asmh.verify.service import CheckResult
from asmh.verify.validation import SuiteCandidate, VerifierValidation, derive_verifier_validation, tally

PASS, FAIL = ((1, "PASS"), (2, "PASS")), ((1, "PASS"), (2, "FAIL"))


class Run:
    def __init__(self, *outs):
        self.results = [CheckResult(lv, f"c{lv}", o, None) for lv, o in outs]


def suite(**override):
    """A sound verifier: catches a level 1 and a level 2 defect, passes twenty known-good candidates."""
    runs = {"s1": ((1, "FAIL"), (2, "FAIL")), "s2": FAIL, **{f"g{n}": PASS for n in range(20)}, **override}
    return [SuiteCandidate(k, *(("SEEDED", "MUTATION", int(k[1])) if k[0] == "s" else ("KNOWN_GOOD", None, None)),
                           lambda v=v: Run(*v)) for k, v in runs.items()]


def judge(cands):
    rep, detail = VerifierValidation("prj_01J00000000000000000000Q01", lambda: "2026-12-26T00:00:00Z").validate("v", cands)
    return rep["status"], {c for d in detail.values() for c in d["incomplete"]}, rep["per_level"]


def test_a_verifier_that_works_is_valid():
    status, incomplete, rows = judge(suite())
    assert (status, incomplete) == ("VALID", set())
    assert [(r["detected"], r["missed"], r["false_alarms"]) for r in rows] == [(1, 0, 0), (1, 0, 0)]


def test_the_reviewers_probe_a_verifier_whose_infrastructure_failed_everywhere():
    cands = [SuiteCandidate("s1", "SEEDED", "MUTATION", 1, None), SuiteCandidate("s2", "SEEDED", "MUTATION", 2, None),
             SuiteCandidate("g", "KNOWN_GOOD", None, None, None)]
    per, _ = tally(zip(cands, (Run((1, "ERROR")), Run((1, "ERROR"), (2, "ERROR")), Run())))
    rows, _th, status = derive_verifier_validation(per, 1)
    assert status == "INVALID" and [(r["fnr"], r["fpr"]) for r in rows] == [(1.0, 1.0), (1.0, 1.0)]


@pytest.mark.parametrize("broken", [
    {"s2": ((1, "PASS"), (2, "ERROR"))}, {"s2": ((1, "PASS"),)}, {"s2": ((2, "FAIL"),)}, {"s2": ()},
    {"s2": ((1, "ERROR"), (2, "FAIL"))}, {"g0": ()}, {"g0": ((1, "PASS"),)}, {"g0": ((2, "PASS"),)},
    {"g0": ((1, "PASS"), (2, "ERROR"))}])
def test_one_incomplete_candidate_is_enough_whatever_the_rates(broken):
    status, incomplete, rows = judge(suite(**broken))
    assert status == "INVALID" and incomplete == set(broken)
    # the single known-good candidate alone is inside the false positive bound: the incomplete run decides
    if "g0" in broken:
        assert all(r["fpr"] <= 0.1 and r["fnr"] == 0 for r in rows)


def test_an_unverifiable_outcome_is_a_missed_defect_and_a_false_alarm():
    status, incomplete, rows = judge(suite(s2=((1, "PASS"), (2, "UNVERIFIABLE")), g0=((1, "PASS"), (2, "UNVERIFIABLE"))))
    assert (status, incomplete) == ("INVALID", set())
    assert (rows[1]["detected"], rows[1]["missed"], rows[1]["false_alarms"]) == (0, 1, 1)


def test_a_seeded_level_needs_results_on_the_known_good_candidates_too():
    level3 = {"s3": (*PASS, (3, "FAIL")), **{f"g{n}": (*PASS, (3, "PASS")) for n in range(20)}}
    assert judge(suite(**level3))[0] == "VALID"
    assert judge(suite(**{**level3, "g7": PASS}))[:2] == ("INVALID", {"g7"})


@pytest.mark.parametrize("bad", [-1, True, 0.0, None])
def test_a_malformed_incomplete_count_is_refused(bad):
    from asmh.core.api import ValidationError
    with pytest.raises(ValidationError):
        derive_verifier_validation([{"level": 1, "detected": 1, "missed": 0, "false_alarms": 0, "incomplete": bad}], 3)
