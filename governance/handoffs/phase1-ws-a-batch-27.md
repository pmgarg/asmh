# Workstream A batch 27: reference kernel as conformance oracle of the durable engine (S1.16.5)

Branch phase1/ws-a-core, on batch 26 (cb43233, main 3f78622). Requirement FR-SM-13 (AT-FR-SM-13); LLD C02.14.

## What changed

* `tests/dev/test_kernel_conformance.py` (new): differential of the reference kernel (frozen
  design/baseline/tools/asmh_ref with the approved overlays CR-0009 and CR-0011) against `TransitionEngine`.
  Seeded random walks over all 106 K2 transitions; every guard predicate of a step is decided by one shared fact
  table, effects are inert on both sides; after every step the outcome class (committed / not enabled / failed guard
  names / coupling refused) and every entity state (including suspended_from) must match. 8 seeds x 4,000 steps in
  memory, one SQLite walk, every transition committed on both sides, plus a mutation check (an engine that drops
  the P13 -> L14 coupling is detected).
* `tools/asmh_ref_cr0011.py` (new): kernel overlay for CR-0011 (approved by owner card 2026-12-13 08:19 UTC).
  Orders each transition's coupled partners so partners whose K2 trigger names that transition come first. The only
  effective change: T10 on a NEGOTIATING run couples R16 (CANCELLED), not R14 (EXPIRED). `diff` mode re-runs every
  reference suite with and without it: 703 cases, 0 changed verdicts (governance/change-requests/
  CR-0011.reference-diff.json).
* `asmh/core/transitions.py`: engine fix found by the differential. P13 (project PROMOTING -> OPERATIONS) had no
  partner resolver for the release machine, so the coupled L14 never ran. Default resolver `(project, release)` =
  the project's sole PROMOTING release (Conflict if more than one), as the kernel does.

## Results

* tests/dev/test_kernel_conformance.py: 12 passed (~57 s).
* Every test file using TransitionEngine (47 files): 1,595 passed.

## Who must adapt

Nobody. The partner resolver only adds the coupling the K2 table already requires; callers passing their own
`partner_resolvers` keep them (theirs override the default).

## Limitations

* The baseline backlog text says 105 transitions; K2 in draft.6 has 106, and all 106 are covered.
* Proposal kinds (27/27) stay covered by the phase 0 kernel simulation (S0.4.2), not by this differential.
