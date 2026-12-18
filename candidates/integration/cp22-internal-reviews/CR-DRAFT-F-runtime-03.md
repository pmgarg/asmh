# CR draft F-runtime-03: FR-RT-08 versus "a refused call shall have no effect" (FR-SM-15, STR-02/03)

Status: APPROVED (owner, 2026-12-18 10:24 UTC): Option A, with the condition that structural conformance testing is not weakened globally. The production fix is commit cfc439a (branch cp22-f-runtime). The test-suite change of that commit (a global ignore of `request.rejected` in the structural state digest) is replaced on branch cp22d-ro; see below.

## Tension

Two requirements apply to the same call:

* **FR-RT-08:** a malformed run result is rejected with a recorded schema error, and the run is marked FAILED with failure class OUTPUT_INVALID.
* **FR-SM-15 / LLD C02.23:** a refused call shall have no effect. The structural suite measures "effect" as the state digest: event count, projections and outbox.

The design also requires that refusals are logged (LLD C03.3, and LLD section 0: "every rejected request that came from an agent is logged as an event"). A logged refusal adds an event, which is the very thing the structural suite counts as an effect.

## Interpretation implemented

1. **A `request.rejected` event is a diagnostic record, not an effect.** This is how the reference kernel's oracle treats rejections (`asmh_ref/surface.py`: `DIAGNOSTIC = {"rejections", ...}`, which `state_digest` excludes). `tests/dev/test_structural_conformance.py::state_digest` now leaves out `request.rejected` events.
2. **The FR-RT-08 rule is the specific rule for the result endpoint.** It applies only to a call that passed the runtime gate: the current lease and fencing token of that run. Such a malformed result marks that run FAILED (R13 OUTPUT_INVALID, with the coupled T09/T10) and changes nothing else.
   * The current holder could cause the same effect legitimately, by sending status FAILED. So no refused call gains authority beyond what its caller already has.
   * STR-02 now asserts exactly this effect for the result endpoint, and then continues on a fresh run.
   * Calls that fail the gate (STR-03) still have no effect beyond the diagnostic record.

## Options

* **A.** Confirm the interpretation above. Recommended.
* **B.** Keep a strict "no effect" rule. A malformed result then only logs the rejection, and the run ends at lease expiry as EXPIRED, not as OUTPUT_INVALID. FR-RT-08's "marked failed" would then need amending.

## Decision record (owner 2026-12-18)

Owner decision, verbatim:

> Approve Option A. The proposed interpretation of FR-RT-08 and FR-SM-15 is correct. A malformed result from the currently authorized run shall be rejected, logged and terminalized as FAILED / OUTPUT_INVALID. Invalid, expired, foreign or stale fencing tokens must not change run or task state. No malformed agent output may be committed to the project. The legitimate failure transition, diagnostic record and required coupled task transitions are the only permitted effects. Repeated malformed submissions must not duplicate state transitions or other side effects. Do not weaken structural conformance testing globally. Explicitly test this narrowly defined exception through STR-02, STR-03 and the durable production engine.

Consequence for item 1 of "Interpretation implemented": the structural suite no longer treats `request.rejected` as "not an effect" in general. A refusal is measured by its exact effect instead.

## What changed (branch cp22d-ro)

Production code: unchanged. The behaviour of cfc439a already meets the decision (verified by the new tests below):
`RunEndpoints._handle` fails the run (`EngineRunSink.fail_output`, R13 OUTPUT_INVALID keyed `output_invalid:<idempotency key>`) only when the header is the current lease and token before expiry; a run that is no longer in an R13 source state is left alone; a malformed result behind a bad token or lease is refused before any write.

`tests/dev/test_structural_conformance.py`:

* `state_digest` counts EVERY event again (the global `request.rejected` filter is removed). It now also measures the outbox items (the old code read a non-existent `outbox.pending()` and so always compared `None`).
* Narrow exception 1, `refused_with_only_its_log`: a B2 call refused for its lease (409 STALE_FENCING_TOKEN, LEASE_EXPIRED or LEASE_REVOKED, LLD C03.3) must add exactly ONE `request.rejected` event, subject this run, naming this endpoint, 409 and the reply's reason; no projection or outbox item changes. Any other refusal must leave the state digest unchanged.
* Narrow exception 2, `only_output_invalid`: a malformed result from the run's current lease holder must add exactly three events: R13 of this run with failure class OUTPUT_INVALID and the schema issues, the coupled transition of its task, and one `request.rejected` (result, 400, OUTPUT_INVALID). Only the run and task projections change (no new record, so nothing of the output is committed); new outbox items must come from those two transition events (the sandbox teardown); no existing outbox item changes.
* STR-02 applies exception 2 only when the variant's header passes the runtime gate before the call; every other variant must satisfy exception 1 (in practice: no effect at all).
* STR-03 uses exception 1 for the token matrix, other lease, expiry and task-no-longer-running cases, and adds `test_str03_a_malformed_result_behind_a_bad_token_or_lease_changes_nothing` (bool, float, string, None, stale, future, other lease, expired) and `test_str03_the_one_exception_a_malformed_result_from_the_current_holder_fails_only_its_run` (with repeats).
* STR-10 checks each refusal with exception 1.

New tests: `tests/dev/test_cp22d_malformed_result.py` on SqliteStateStore and the composed plane's B2 endpoints (`ControlPlane.run_endpoints`, B's lease-bound run tokens): current-run malformed result -> FAILED/OUTPUT_INVALID once, nothing committed, durable across reopen; bad token or lease (9 kinds) x malformed or valid body -> no run or task change; forged or missing run token -> no effect; sequential and concurrent repeats -> one R13, one task transition, no other side effect; two meta-tests that fail against the pre-change suite (the digest ignored an appended `request.rejected`; a doubly logged refusal passed STR-03).

No K-contract or schema change. Story status unchanged (not marked ACCEPTED or CANDIDATE_READY).

Residual (not in this decision's scope): LLD section 0 says every rejected agent request is logged; B2 refusals answered 400 (schema) other than the current holder's malformed result, and 401/403 refusals, are not logged. That is the existing behaviour and the structural suite pins it (no effect).
