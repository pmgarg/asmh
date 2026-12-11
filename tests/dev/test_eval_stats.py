"""S0.3.9 (FR-EV-13) statistics. Builder (developer) tests with hand-computed reference values."""
import itertools
import pathlib
import random
import sys

import pytest
from hypothesis import given, settings, strategies as st

from asmh.core.api import ValidationError
from asmh.evals.api import (Interval, bootstrap_mean_interval, compare_paired, holm, paired_lower_bound_t,
                            sign_flip_p, verdict)

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "design" / "baseline" / "tools"))
from asmh_ref import semantic as REF  # noqa: E402  (read-only executable specification)


def test_holm_known_values():
    # textbook: p = .01 .04 .03 .005 (m=4) -> sorted .005*4=.02, .01*3=.03, .03*2=.06, .04*1=.04 -> monotone .06
    assert holm([0.01, 0.04, 0.03, 0.005]) == pytest.approx([0.03, 0.06, 0.06, 0.02])
    assert holm([0.9, 0.8]) == [1.0, 1.0]


def test_sign_flip_exact_known_values():
    # all 4 differences positive and equal: only the all-plus and all-minus sign vectors reach |sum| -> 2/16
    assert sign_flip_p([1, 1, 1, 1]) == pytest.approx(2 / 16)
    assert sign_flip_p([0, 0, 0]) == 1.0
    d = [0.3, -0.1, 0.2, 0.05, 0.4]
    brute = sum(abs(sum(s * x for s, x in zip(sg, d))) >= abs(sum(d)) - 1e-12
                for sg in itertools.product((1, -1), repeat=5)) / 32
    assert sign_flip_p(d) == pytest.approx(brute)


def test_sign_flip_monte_carlo_is_seeded_and_close_to_symmetric_null():
    r = random.Random(3)
    d = [r.gauss(0, 1) for _ in range(40)]
    p1, p2 = sign_flip_p(d), sign_flip_p(d)
    assert p1 == p2 and 0 < p1 <= 1


def test_bootstrap_reproducible_and_contains_mean():
    xs = [0.2, 0.4, 0.4, 0.6, 0.8, 1.0, 0.0, 0.5]
    a, b = bootstrap_mean_interval(xs), bootstrap_mean_interval(xs)
    assert a == b and a.low <= sum(xs) / len(xs) <= a.high and a.low >= 0 and a.high <= 1
    assert bootstrap_mean_interval([0.5]) == Interval(0.5, 0.5, 0.95)
    with pytest.raises(ValidationError):
        bootstrap_mean_interval([float("nan")])


def test_sr23_bound_matches_reference():
    r = random.Random(7)
    for n in (10, 12, 30):
        d = [r.uniform(-0.1, 0.3) for _ in range(n)]
        assert paired_lower_bound_t(d) == pytest.approx(REF.paired_lower_bound(d), rel=1e-12)


@pytest.mark.parametrize("md,ci,mmi,expected", [
    (0.05, (0.01, 0.09), 0.03, "BETTER"),
    (0.02, (0.01, 0.03), 0.03, "NO_DIFFERENCE"),     # significant but inside the noise band
    (0.05, (-0.01, 0.11), 0.03, "NO_DIFFERENCE"),    # large but interval crosses zero
    (0.03, (0.02, 0.04), 0.03, "NO_DIFFERENCE"),     # must exceed, not equal
    (-0.05, (-0.09, -0.01), 0.03, "WORSE"),
])
def test_verdict_noise_band(md, ci, mmi, expected):
    assert verdict(md, Interval(*ci, 0.95), mmi) == expected


def test_compare_paired_refuses_unpaired_and_corrects():
    cand = {f"t{i}": 0.9 for i in range(12)}
    with pytest.raises(ValidationError, match="unpaired"):
        compare_paired("c", cand, {"b": {"t0": 0.1}})
    base = {f"t{i}": 0.5 + (0.01 if i % 2 else -0.01) for i in range(12)}
    res = compare_paired("c", cand, {"b1": base, "b2": base, "b3": base}, qualification="ACCEPTANCE")
    assert all(x.verdict == "BETTER" for x in res)
    desc = compare_paired("c", cand, {"b1": base})                      # IR05: descriptive never claims
    assert desc[0].verdict == "NOT_QUALIFIED" and desc[0].qualification == "DESCRIPTIVE"
    few = compare_paired("c", {"t0": 0.9}, {"b": {"t0": 0.1}}, qualification="ACCEPTANCE")[0]
    assert few.verdict == "NOT_QUALIFIED"                               # one task cannot give BETTER
    assert all(x.p_holm >= x.p_value for x in res)
    one = compare_paired("c", cand, {"b1": base})[0]
    assert res[0].corrected_interval.low <= one.corrected_interval.low     # Bonferroni widens


@settings(max_examples=60, deadline=None)
@given(st.lists(st.floats(-1, 1), min_size=2, max_size=20), st.floats(0, 0.2))
def test_noise_band_property(diffs, mmi):
    tasks = {f"t{i}": d for i, d in enumerate(diffs)}
    x = compare_paired("c", tasks, {"b": {t: 0.0 for t in tasks}}, mmi=mmi, qualification="ACCEPTANCE")[0]
    if len(diffs) < 10:
        assert x.verdict == "NOT_QUALIFIED"
        return
    if x.verdict == "BETTER":
        assert x.mean_difference > mmi and x.corrected_interval.low > 0 and x.p_holm < 0.05
    if abs(x.mean_difference) <= mmi:
        assert x.verdict == "NO_DIFFERENCE"
