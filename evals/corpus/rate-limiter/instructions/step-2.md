# Step 2: per-key limits

Keep `TokenBucket` unchanged. Add `ratelimit.KeyedLimiter(capacity: int, refill_per_second: float, max_keys: int, clock=time.monotonic)`.

- [B4] `allow(key: str, cost: int = 1) -> bool` behaves like `TokenBucket.allow` with an independent bucket per key; a key seen for the first time gets a full bucket. `max_keys` must be an int > 0 and not a bool (`ValueError`). A call that raises `ValueError` changes nothing: no key gets a bucket, is marked as used or is forgotten.
- [B5] At most `max_keys` buckets are kept: when a new key would exceed the limit, the least recently used key (by `allow` or `retry_after` calls) is forgotten, so it starts full again next time. `len(limiter)` returns the number of keys currently kept.
- [B6] `retry_after(key: str, cost: int = 1) -> float` returns 0.0 if `allow(key, cost)` would succeed now, otherwise the seconds until it would (without taking tokens); `math.inf` if the refill rate is 0.
