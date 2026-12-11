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


def test_retry_after_counts_as_use_for_lru():
    k = KeyedLimiter(1, 0, 2, Clock())
    assert k.allow("a") and k.allow("b")
    assert k.retry_after("a") == math.inf        # a becomes the most recently used key (B5)
    assert k.allow("c")                          # evicts b, not a
    assert k.retry_after("a") == math.inf        # a kept: still empty
    assert k.allow("b")                          # b was forgotten: full again


@pytest.mark.parametrize("cost", [0, -1, 3, 1.0, True], ids=["zero", "negative", "above-capacity", "float", "bool"])
def test_keyed_allow_cost_rules(cost):
    k = KeyedLimiter(2, 0, 5, Clock())
    with pytest.raises(ValueError):
        k.allow("a", cost)


def test_bool_max_keys_rejected():
    with pytest.raises(ValueError):
        KeyedLimiter(2, 0, True, Clock())


def test_refused_calls_change_nothing():
    k = KeyedLimiter(1, 0, 2, Clock())
    assert k.allow("a") and k.allow("b")         # a is least recently used
    with pytest.raises(ValueError):
        k.allow("c", 0)                          # no bucket for c
    with pytest.raises(ValueError):
        k.retry_after("c", 2)
    with pytest.raises(ValueError):
        k.allow("a", True)                       # a is not marked as used
    assert len(k) == 2
    assert k.allow("c")                          # evicts a, the least recently used key
    assert not k.allow("b")                      # b kept: still empty
    assert k.allow("a")                          # a was forgotten: full again
