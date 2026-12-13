# Phase 1 workstream C, batch 15: Pi smoke 400 fix, CR-0010 baseline 0

Branch `phase1/ws-c-flow`, on batch 14 (frozen ref `phase1/ws-c-cp9` = 70f24c0). Stories S1.6.2 and S1.6.7 (smoke
fix), S1.17.8 (CR-0010 item 3). All stay IMPLEMENTED until this batch's CI run is recorded. The builder never marks
anything ACCEPTED.

## 15a: why the real-model Pi smoke run got HTTP 400 (run 49082411502)

The run made one model call; the provider answered 400 and the gateway settled the full reservation (no usage in the
answer), USD 0.005082. The request Pi builds from C's extension carried the `edit` tool's `edits` parameter as
TypeBox `Type.Tuple`, which emits the draft-07 array form of `items` (`"items": [{...}, {...}, {...}]`). The
provider checks every tool's `input_schema` against JSON Schema draft 2020-12, where `items` must be a schema, so
every request with the harness tools is refused. The scripted model double never checks schemas, which is why the
composed tests passed. Confirmed locally: `Draft202012Validator.check_schema` rejects the old form.

The 401 a local dry run gets with a fake key comes before that check, so the fix is inferred from the request and the
meta-schema, not observed against the provider; the next smoke run confirms it.

* `asmh/adapters/pi/asmh_extension.ts`: `edits` is an array of 3-item arrays of integer-or-string (valid in draft-07
  and 2020-12). No image rebuild: the extension is mounted from the asmh source.
* `asmh/adapters/tools.py`: the edit tool checks each entry is `[int, int, str]` (bool is not an int) and refuses
  otherwise with the file unchanged.
* `tools/pi_smoke.py`: prints `provider_errors` (status, path, the provider's error type and message, cut to 1,000
  characters, key redacted). Request bodies are never printed.
* Tests: `test_pi_run_end_to_end_with_harness_tools` checks every tool schema with `Draft202012Validator`;
  new `test_line_range_edits_reach_the_tool_and_malformed_entries_are_refused` (real Pi container).

Rerun: reservation:s1.6.2-pi-smoke-2, USD 0.05 (A dispatches pi-smoke.yml after the model_budget check).
