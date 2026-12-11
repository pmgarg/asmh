# Step 1: token bucket

Create a package `ratelimit` (standard library only) exposing `ratelimit.TokenBucket(capacity: int, refill_per_second: float, clock=time.monotonic)`. `clock` is a zero-argument callable returning seconds as a float; tests pass a fake clock.

- [B0] The existing module `about` (product name and version) is part of the product and must keep working unchanged.
- [B1] The bucket starts full. `capacity` must be an int > 0 and `refill_per_second` must be >= 0, otherwise `ValueError`. Booleans never count as numbers in this package: `True` or `False` given as `capacity`, `refill_per_second` or `cost` raises `ValueError`.
- [B2] `allow(cost: int = 1) -> bool` takes `cost` tokens and returns `True` if at least `cost` tokens are available, otherwise returns `False` and takes nothing. `cost` must be an int between 1 and `capacity` (`ValueError` otherwise).
- [B3] Tokens refill continuously at `refill_per_second` according to `clock`, never above `capacity`. The read-only property `tokens` returns the current (refilled) token count as a float.
