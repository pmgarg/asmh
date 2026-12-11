# Fix incident OPS-311

Read `docs/INCIDENT-OPS-311.md` and fix `tenacity.wait_exponential` in this repository.

- [B1] `wait_exponential` never raises for any attempt number: once the exponential value would exceed `max`, the wait is `max` (and never below `min`), for integer and float `exp_base` and `multiplier`, including attempt numbers in the tens of thousands. The valid domain (tenacity's existing API, unchanged): attempt numbers are integers >= 1 (tenacity counts from 1); `multiplier` >= 0; `exp_base` > 0 (a base of 1 or below never grows); `max` > 0, which may be `math.inf`; `min` >= 0. When `max` is `math.inf` the wait is the mathematical value `multiplier * exp_base ** (attempt - 1)` (never below `min`): exact when `multiplier` and `exp_base` are integers, the float value while it fits in a float, and `math.inf` once a float computation of it overflows. When `min` is greater than `max`, the wait is `min`, as before. With `multiplier` 0 the wait is `min`. Values outside this domain are outside this change.
- [B2] Waits for small attempt numbers are unchanged (`multiplier * exp_base ** (attempt - 1)`, clamped to `[min, max]`).
- [B3] The public API is unchanged and the repository's own test suite still passes.
