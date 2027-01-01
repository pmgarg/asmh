# Phase 2 lane A: repository understanding (C08) and design compiler (C10)

Branch p2-a. Active only with `ControlPlane(deployed_phase>=2)`; RUNTIME_PHASE is unchanged, so phase 1 is as before.

* C08: `asmh/sched/phase2_repo.py`. Index of the verified baseline, discovery through the MICROVM runner, impact report
  into the verification job. Composed by `verification_plane`; proof `tests/dev/test_phase2_repo.py`.
* C10: `asmh/sched/phase2_design.py`. Committer of design_compilation.submit, `step` (first thing the design stage does),
  P07 `problem`, SR-25 operations. Proof `tests/dev/test_phase2_design.py`, including the whole loop at phase 2.
* Open: SR-25 has no K5 proposal kind, so `freeze_basis`, `record_feasibility` and `compare` are controller operations a
  person or runner calls. IMAGE, PDF and DIAGRAM have no extractor: always the owner's question. The in-run SR-01 check
  still asks the planner for obligations and order the compiler does not read.
* Owner decisions: CR drafts "joint coverage test levels" (R9) and "tier 1 obligations of compiled designs".
