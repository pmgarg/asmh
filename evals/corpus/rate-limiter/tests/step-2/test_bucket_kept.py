from ratelimit import TokenBucket


def test_bucket_unchanged():
    b = TokenBucket(2, 0, lambda: 0.0)
    assert b.allow() and b.allow() and not b.allow()
