"""Numeric tolerance comparison and computed reproduction verdict (S5.3.5; AT-FR-VR-24: the numeric property holds, a verdict set by an agent
is rejected, cases CX-5a (single seed), CX-5b (no comparison), CX-5c (self-chosen tolerance))."""
from __future__ import annotations

import math

import pytest
from hypothesis import given, settings, strategies as st

from asmh.core.api import Unavailable, ValidationError
from asmh.schemas import k5
from asmh.verify.api import scientific as SC
from asmh.verify.scientific import numeric as N
from tests.dev.paper_world import World

nums = st.floats(allow_nan=True, allow_infinity=True) | st.sampled_from([0.0, 1.0, -1.0, 1e-300])


@pytest.fixture(scope="module")
def frozen():
    return World().frozen()["contract"]


@settings(max_examples=600, deadline=None)
@given(nums, nums, st.sampled_from(["ABS", "REL", "ABS_OR_REL", "ABS_AND_REL"]), nums, nums)
def test_numeric_property(ref, val, mode, a, r):
    """AT-FR-VR-24: each mode is exactly its formula, nothing that is not a finite number passes, no negative tolerance."""
    usable = all(map(math.isfinite, (ref, val, a, r))) and a >= 0 and r >= 0
    ab, rel = abs(val - ref) <= a if usable else False, abs(val - ref) <= r * abs(ref) if usable else False
    want = {"ABS": ab, "REL": rel, "ABS_OR_REL": ab or rel, "ABS_AND_REL": ab and rel}[mode]
    assert SC.numeric_pass(ref, val, mode, a, r) is (usable and want)


def record(contract, rows, seeds=(1, 2, 3)):
    leaves = [{**x, "score": 1} for x in SC.draft_rubric(contract)]
    return {"replay": {"cleaned_outputs": True, "exit_status": 0, "seeds": list(seeds)}, "numeric_comparisons": rows, "rubric": leaves,
            "expert_review": {"decision": "ACCEPT", "tolerances_approved": True}, "dataset_availability": "AVAILABLE",
            "platform": {"reference_hardware": "a", "replay_hardware": "b", "variation_policy": "ANY"}}


def rows(contract, sqrt2=(1.41421356237,) * 3, residual=(0.24, 0.25, 0.26)):
    t = N.frozen_targets(contract)
    return [N.comparison("sqrt2", t["sqrt2"], [N.Shown(i, v) for i, v in enumerate(sqrt2)])[0],
            N.comparison("residual", t["residual"], [N.Shown(i, v) for i, v in enumerate(residual)])[0]]


def verdict(contract, r):
    return N.derive_reproduction(r, contract=contract, phase=5)["verdict"]


def test_an_honest_reproduction(frozen):
    r = N.with_verdict(record(frozen, rows(frozen)), contract=frozen, phase=5)
    assert r["verdict"] == "REPRODUCED" and [c["pass"] for c in r["numeric_comparisons"]] == [True, True]
    schema = k5().schema("artifacts/scientific-replay-record.schema.json")["properties"]["numeric_comparisons"]["items"]
    assert all(set(c) <= set(schema["properties"]) and set(schema["required"]) <= set(c) for c in r["numeric_comparisons"])


def test_cx5a_one_seed_is_not_three(frozen):
    assert verdict(frozen, record(frozen, rows(frozen, residual=(0.25,)), seeds=(1,))) != "REPRODUCED"
    assert verdict(frozen, record(frozen, rows(frozen), seeds=(1, 1, 1))) != "REPRODUCED"          # one seed three times
    assert verdict(frozen, record(frozen, rows(frozen), seeds=())) != "REPRODUCED"                 # values without a seed


def test_cx5b_a_target_nobody_compared(frozen):
    for got in ([], rows(frozen)[:1]):
        assert verdict(frozen, record(frozen, got)) != "REPRODUCED"


def test_cx5c_a_tolerance_of_its_own_does_not_count(frozen):
    r = record(frozen, rows(frozen, sqrt2=(1.5,) * 3))
    r["numeric_comparisons"][0].update(abs_tol=10, rel_tol=10, mode="ABS_OR_REL", paper_value=1.5)
    assert verdict(frozen, r) != "REPRODUCED"


def test_a_verdict_somebody_set_is_refused(frozen):
    """AT-FR-VR-24: SR-00."""
    good = N.with_verdict(record(frozen, rows(frozen)), contract=frozen, phase=5)
    N.refuse_claimed_verdict(good, contract=frozen, phase=5)
    bad = N.with_verdict(record(frozen, rows(frozen, sqrt2=(1.5,) * 3)), contract=frozen, phase=5)
    for change in ({"verdict": "REPRODUCED"}, {"total_score": 0.5}, {"numeric_comparisons": [dict(c, **{"pass": True}) for c in bad["numeric_comparisons"]]}):
        with pytest.raises(ValidationError, match="SR-06"):
            N.refuse_claimed_verdict({**bad, **change}, contract=frozen, phase=5)


def test_without_a_frozen_contract_nothing_is_reproduced(frozen):
    loose = {**frozen, "frozen": False}
    assert verdict(loose, record(frozen, rows(frozen))) != "REPRODUCED"
    assert N.compare(1.41421356237, metric="sqrt2", contract=frozen, phase=5) and not N.compare(1.41421356237, metric="sqrt2", contract=loose, phase=5)
    assert not N.compare(1.0, metric="unknown", contract=frozen, phase=5)
    with pytest.raises(ValidationError):
        N.frozen_targets(loose)


@pytest.mark.parametrize("shown", [N.Shown(2, None, problem="the file is missing"), N.Shown(2, math.nan), N.Shown(2, 0.25, overflow=True), N.Shown(2, 0.25, converged=False)])
def test_a_bad_run_fails_the_metric_and_is_named(frozen, shown):
    row, why = N.comparison("residual", N.frozen_targets(frozen)["residual"], [N.Shown(0, 0.25), N.Shown(1, 0.25), shown])
    assert len(why) == 1 and "seed 2" in why[0]
    assert verdict(frozen, record(frozen, [rows(frozen)[0], row])) != "REPRODUCED"


def test_the_worst_run_stands_for_a_deterministic_metric(frozen):
    r = record(frozen, rows(frozen, sqrt2=(1.41421356237, 1.6, 1.41421356237)))
    assert r["numeric_comparisons"][0]["reproduced_value"] == 1.6 and verdict(frozen, r) != "REPRODUCED"


def test_the_median_of_an_even_number_of_runs():
    assert SC.aggregate([1.0, 2.0, 3.0, 10.0], "MEDIAN") == 2.5 and SC.aggregate([1.0, 2.0], "MEAN") == 1.5
    assert SC.aggregate([], "MEAN") is None and SC.aggregate([1.0, math.inf], "MEAN") is None


def test_refuses_below_phase_5(frozen):
    for call in (lambda: N.compare(1.0, metric="sqrt2", contract=frozen), lambda: N.derive_reproduction({}, contract=frozen)):
        with pytest.raises(Unavailable, match="S5.3.5"):
            call()


def test_no_run_is_no_comparison():
    with pytest.raises(ValidationError, match="no run"):
        N.comparison("m", {"paper_value": 1.0}, [])
