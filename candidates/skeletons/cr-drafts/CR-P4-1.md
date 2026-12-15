# CR-P4-1 - SUP-2 covers the per-release NOTICE and copyleft obligations (DRAFT; mandatory control)

* Story S4.5.4; FR-AD-05 (MC): "A release without a current NOTICE file or with an unresolved copyleft obligation is
  refused". LLD C04.8: "the release gate refuses a release without a current NOTICE or with an unresolved copyleft
  obligation".

## Gap
gates.yaml SUP-2: "SBOM present; every dependency admitted by policy; licence and vulnerability policy met"
(mandatory, non-waivable) names neither the NOTICE nor copyleft obligations. Without a recorded reading, the evaluator
can pass SUP-2 on admitted licences alone.

## Proposed change (recommended)
Clarify, no schema change: SUP-2's "licence policy met" includes (a) a NOTICE generated for this release from the
admission records, bound to the release digests and CURRENT, and (b) no OPEN copyleft obligation. Record the
interpretation in the gate catalogue overlay text. The verbatim-match scan of generated code blocks the MERGE (C04.8)
and is not a release gate item.

## Alternative
A separate item SUP-3 (non-waivable). Clearer in reports; needs a catalogue overlay and evaluator change.
