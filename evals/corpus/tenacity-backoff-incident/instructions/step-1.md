# Fix incident OPS-311

Read `docs/INCIDENT-OPS-311.md` and fix `tenacity.wait_exponential` in this repository.

- [B1] `wait_exponential` never raises for any attempt number: once the exponential value would exceed `max`, the wait is `max` (and never below `min`), for integer and float `exp_base` and `multiplier`, including attempt numbers in the tens of thousands.
- [B2] Waits for small attempt numbers are unchanged (`multiplier * exp_base ** (attempt - 1)`, clamped to `[min, max]`).
- [B3] The public API is unchanged and the repository's own test suite still passes.
