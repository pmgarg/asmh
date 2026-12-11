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
