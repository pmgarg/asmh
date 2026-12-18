# CR draft F-runtime-03: FR-RT-08 versus "a refused call shall have no effect" (FR-SM-15, STR-02/03)

Status: DRAFT. This asks the owner to confirm an interpretation. The fix in commit cfc439a on branch cp22-f-runtime already implements that interpretation.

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
