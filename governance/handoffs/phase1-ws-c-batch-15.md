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

## 15b: CR-0010 item 3, baseline 0 in the warm start (S1.17.8)

CR-0010 (APPROVED by the owner, 2026-12-13 07:34 UTC; governance/phase1-controls 8d48f93): a project's first
increment starts from the owner-accepted intake commit.

* `asmh/context/warmstart.py`:
  * `VerifiedBaseline` gains `sequence: int | None` and `basis: Mapping | None` (both in `digest()` only when set)
    and the `owner_intake` property. `INTAKE_BASIS = "OWNER_ACCEPTED_INTAKE"` is exported through
    `asmh.context.api`.
  * `start_increment(..., approval_current=None)`. For basis `{"kind": "OWNER_ACCEPTED_INTAKE", "approval_id"}`:
    sequence must be 0, evidence empty, `verified_commit` absent or equal to `commit`, and
    `approval_current(approval_id, commit)` must return exactly True (the composition answers True only for a
    GRANTED, current DISCOVERY approval of this project whose binds name that commit). No port or any other answer:
    refused, nothing checked out.
  * Refused: an intake basis at any other sequence, with any evidence, without an approval id, or as a merge; any
    other basis kind; a non-integer or negative sequence. Without the intake basis the evidence rule is unchanged
    (signed, current PASS evidence; an evidence-free baseline is refused even if an approval is current).
  * `verify_baseline_evidence` now reports "baseline has no signed evidence" for an empty list instead of an empty
    problem list, so no caller can read baseline 0 as evidence-verified.
* "No sequence-0 record after a sequence >= 1 record" stays with D (writer) and A (`latest_verified_baseline`).
* A composes: `ControlPlane.increment_workspace` passes `sequence=rec["sequence"]`, `basis=rec.get("basis")` into
  `VerifiedBaseline` and `approval_current=` into `start_increment`.
* Tests (`tests/dev/test_context_manager.py`): baseline 0 starts while the approval is current and is refused with
  no port, a non-current approval, an approval binding another commit or a non-True answer; every malformed intake
  baseline is refused before the port is asked; an evidence-free baseline without the intake basis stays refused,
  and later baselines keep the evidence rule.
