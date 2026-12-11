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
