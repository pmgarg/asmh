import math

import pytest

from ratelimit import KeyedLimiter


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_independent_keys():
    k = KeyedLimiter(2, 0, 10, Clock())
    assert k.allow("a") and k.allow("a") and not k.allow("a")
    assert k.allow("b", 2)
    with pytest.raises(ValueError):
        KeyedLimiter(2, 0, 0, Clock())


def test_lru_eviction():
    k = KeyedLimiter(1, 0, 2, Clock())
    assert k.allow("a") and k.allow("b")
    assert not k.allow("a")            # a is now most recent
    assert k.allow("c")                # evicts b
    assert len(k) == 2
    assert k.allow("b")                # b forgotten: full again; evicts a
    assert k.allow("a")


def test_retry_after():
    c = Clock()
    k = KeyedLimiter(4, 2, 5, c)
    assert k.retry_after("x") == 0.0
    k.allow("x", 4)
    assert k.retry_after("x", 3) == pytest.approx(1.5)
    assert k.retry_after("x", 3) == pytest.approx(1.5)      # did not take tokens
    c.t += 1.5
    assert k.retry_after("x", 3) == 0.0 and k.allow("x", 3)
    z = KeyedLimiter(1, 0, 5, c)
    z.allow("q")
    assert z.retry_after("q") == math.inf
