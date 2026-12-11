import pytest

import tenacity



class _State:
    def __init__(self, n):
        self.attempt_number = n


@pytest.mark.parametrize("kw", [dict(multiplier=0.5, max=60), dict(multiplier=1, max=60, exp_base=2.0),
                                dict(multiplier=3, max=10, exp_base=3), dict(multiplier=0.1, max=5, min=1)],
                         ids=["float-mult", "float-base", "base3", "with-min"])
def test_huge_attempts_capped(kw):
    w = tenacity.wait_exponential(**kw)
    for n in (1031, 5000, 40000):
        assert w(_State(n)) == kw["max"]


@pytest.mark.parametrize("kw,expected", [
    (dict(multiplier=0, max=60), 0),                         # zero multiplier: the wait is min (0)
    (dict(multiplier=0, min=2, max=60, exp_base=2.0), 2),
    (dict(multiplier=1, min=30, max=10), 30),                 # min > max: min wins, as before
    (dict(multiplier=0.5, max=60, exp_base=1), 0.5),          # base 1 never grows
    (dict(multiplier=4, max=60, exp_base=0.5), 0),            # base below 1 shrinks towards 0 (clamped at min 0)
], ids=["zero-mult", "zero-mult-min", "min-above-max", "base-one", "base-half"])
def test_documented_domain_edges_huge_attempts(kw, expected):
    w = tenacity.wait_exponential(**kw)
    assert w(_State(40000)) == pytest.approx(expected)


@pytest.mark.parametrize("kw", [dict(multiplier=0.5), dict(multiplier=1, exp_base=2.0), dict(multiplier=2, exp_base=3)],
                         ids=["inf-float-mult", "inf-float-base", "inf-int"])
def test_infinite_max_never_raises(kw):
    import math
    w = tenacity.wait_exponential(max=math.inf, **kw)
    for n in (1, 10, 1031, 40000):
        v = w(_State(n))
        assert v >= 0
    assert w(_State(3)) == pytest.approx(kw["multiplier"] * kw.get("exp_base", 2) ** 2)
