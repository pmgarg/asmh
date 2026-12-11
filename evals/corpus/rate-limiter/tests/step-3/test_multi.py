import pytest

from ratelimit import KeyedLimiter


def clock():
    return 0.0


def test_all_or_nothing():
    k = KeyedLimiter(2, 0, 10, clock)
    assert k.allow("a", 2)                       # a is now empty
    assert k.allow_all(["b", "c"]) is True
    assert k.allow_all(["a", "b"]) is False      # a refuses
    assert k.retry_after("b") == 0.0             # b kept its remaining token: nothing was taken
    assert k.allow("b") and not k.allow("b")


def test_duplicates_count_once_and_bad_input():
    k = KeyedLimiter(1, 0, 2, clock)
    assert k.allow_all(["x", "x"]) is True
    assert not k.allow("x")
    with pytest.raises(ValueError):
        k.allow_all([])
    with pytest.raises(ValueError):
        k.allow_all(["p", "q", "r"])             # 3 distinct keys > max_keys
    with pytest.raises(ValueError):
        k.allow_all(["x"], cost=0)


def test_forget():
    k = KeyedLimiter(1, 0, 5, clock)
    assert k.allow("a") and not k.allow("a")
    k.forget("a")
    assert len(k) == 0 and k.allow("a")
    k.forget("never-seen")


@pytest.mark.parametrize("cost", [-1, 3, True], ids=["negative", "above-capacity", "bool"])
def test_allow_all_cost_rules(cost):
    k = KeyedLimiter(2, 0, 5, clock)
    with pytest.raises(ValueError):
        k.allow_all(["a", "b"], cost=cost)


def test_refused_allow_all_still_uses_keys_for_lru():
    k = KeyedLimiter(1, 0, 3, clock)
    assert k.allow("a") and k.allow("b") and k.allow("c")     # a is least recently used
    assert k.allow_all(["a", "n"]) is False                   # a refuses; n gets a new bucket, b is forgotten
    assert len(k) == 3
    assert not k.allow("a")                                   # a kept (it was used), still empty
    assert k.allow("n")                                       # n kept its full bucket: nothing was taken
    assert k.allow("b")                                       # b was forgotten: full again
