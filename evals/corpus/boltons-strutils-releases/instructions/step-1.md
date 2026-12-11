# Release 1: stepped ranges in `parse_int_list`

In `boltons.strutils`, extend `parse_int_list` with a keyword argument `step_delim=':'`.

- [B1] A range may end with the step delimiter and a step: `'1-9:2'` gives `1, 3, 5, 7, 9` (every step-th integer from the lower limit up to the upper limit, also for reversed limits such as `'9-1:2'`). A step that is not a positive integer raises `ValueError`. `step_delim` follows the same style as `delim` and `range_delim`.
- [B2] Every input that was valid before parses exactly as before (including the order and repetition of results), and the existing tests keep passing.
