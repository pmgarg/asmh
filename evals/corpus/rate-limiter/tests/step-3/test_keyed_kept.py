from ratelimit import KeyedLimiter


def test_step2_keyed_behaviour_kept():
    k = KeyedLimiter(1, 0, 2, lambda: 0.0)
    assert k.allow("a") and not k.allow("a") and k.allow("b")
    assert k.allow("c") and len(k) == 2          # LRU eviction still applies
