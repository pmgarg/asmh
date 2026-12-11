# Step 3: all-or-nothing checks across keys

Keep `TokenBucket` and the step 2 behaviour of `KeyedLimiter` unchanged. Add two methods to `KeyedLimiter`.

- [B7] `allow_all(keys: list[str], cost: int = 1) -> bool` takes `cost` tokens from the bucket of every distinct key in `keys` only if every one of those buckets allows it; otherwise it takes nothing from any of them and returns `False`. Duplicate keys count once. An empty list, or more distinct keys than `max_keys`, raises `ValueError`; `cost` follows the rules of `allow`.
- [B8] `forget(key: str) -> None` drops a kept key, so it starts with a full bucket next time and no longer counts towards `len(limiter)`; forgetting an unknown key does nothing.
