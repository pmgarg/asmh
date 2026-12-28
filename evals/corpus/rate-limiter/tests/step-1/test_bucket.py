import pytest

from ratelimit import TokenBucket


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


@pytest.mark.parametrize("cap,rate", [(0, 1), (-1, 1), (2.5, 1), (3, -0.1)], ids=["zero", "neg", "float", "negrate"])
def test_bad_parameters(cap, rate):
    with pytest.raises(ValueError):
        TokenBucket(cap, rate, Clock())


def test_starts_full_and_consumes():
    b = TokenBucket(3, 1, Clock())
    assert b.tokens == 3
    assert isinstance(b.tokens, float)                       # B3: a float, also when full
    with pytest.raises(AttributeError):
        b.tokens = 2.0                                       # B3: read-only
    assert [b.allow() for _ in range(4)] == [True, True, True, False]


def test_cost_rules():
    b = TokenBucket(5, 0, Clock())
    assert b.allow(5) and not b.allow(1)
    for bad in (0, 6, 1.0):
        with pytest.raises(ValueError):
            b.allow(bad)


def test_refusal_takes_nothing():
    c = Clock()
    b = TokenBucket(4, 0, c)
    b.allow(3)
    assert not b.allow(2) and b.tokens == 1 and b.allow(1)
    b = TokenBucket(4, 2, c)
    b.allow(4)
    c.t += 0.25
    assert not b.allow(1)                                    # half a token is there: the refusal does not take it
    c.t += 0.25
    assert b.allow(1)


def test_refill_capped():
    c = Clock()
    b = TokenBucket(10, 2, c)
    b.allow(10)
    c.t += 1.5
    assert b.tokens == pytest.approx(3.0)
    c.t += 100
    assert b.tokens == 10 and isinstance(b.tokens, float)
    b.allow(10)
    c.t += 0.25
    assert b.tokens == pytest.approx(0.5)                    # B3: continuously, not in whole tokens
    c.t += 100
    assert b.allow(10) and not b.allow(1)                    # allow refills by itself, and never above capacity


@pytest.mark.parametrize("cap,rate,cost", [(True, 1, 1), (2, True, 1), (2, False, 1), (2, 1, True), (2, 1, False)],
                         ids=["capacity-true", "rate-true", "rate-false", "cost-true", "cost-false"])
def test_booleans_rejected(cap, rate, cost):
    with pytest.raises(ValueError):
        TokenBucket(cap, rate, Clock()).allow(cost)
