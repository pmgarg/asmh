# Candidate handoff - Phase 0 batch 7a (S0.5.1, S0.5.4 CANDIDATE_READY; nothing accepted)

* Baseline 1.0.0-draft.6 unchanged. Branch `phase0/batch-07` from `main` `9842d4f`. CI evidence: ledger entries and
  `candidates/batch-07a/`.
* Stories: S0.5.1 (FR-AD-04), S0.5.4 (FR-AD-06). No research card links these requirements. Risk R08 stays OPEN.

## Requirement -> code -> test
| Item | Code | Evidence (builder tests) |
|---|---|---|
| FR-AD-04 control records per system (standard and edition, practice, applicability, owner, enforcement point, evidence, acceptance test, exception policy) | `tools/gen_standards_controls.py` derives `asmh/gates/contracts/standards-controls.json` from baseline document 16 (31 rows: 16 platform, 15 product; source sha256 recorded); `asmh/gates/standards.py::check_records` | `test_standards_controls.py`: in sync with document 16; every M/C row complete; missing owner/test, missing class, status IMPLEMENTED, a compliance claim or a clause number refused |
| FR-AD-04 "no formal compliance claimed" | every record `compliance_claim: NONE`, `clause: null` | same |
| FR-AD-06 exception classes; NON-WAIVABLE has no approval route | `standards.exception_decision` (NON_WAIVABLE / WAIVABLE / LEGAL / LEGAL_ELSE_WAIVABLE) | every NON-WAIVABLE row refuses a perfect waiver and a legal record |
| FR-AD-06 WAIVABLE: scoped, expiring, bound to the release digest, not by the requester; HIGH needs a second approver | same | wrong release digest, changed scope, expired, self-granted, HIGH without or with non-distinct second approver, missing reason or compensating control refused; positive controls |
| FR-AD-06 LEGAL only where the named authority permits | same | waiver refused for LEGAL rows; legal record needs authority, basis and expiry; LEGAL_ELSE_WAIVABLE blocks while the authority fact is unrecorded |
| S0.5.4 editions re-checked | `governance/standards/edition-check-2026-12-11.md` | builder check of publisher pages; no edition out of date |

## Builder interpretations
1. The "LEGAL where an authority applies, else WAIVABLE" rows are a fourth class, LEGAL_ELSE_WAIVABLE, decided by a
   project fact recorded at discovery; the code never infers it and blocks while it is unknown.
2. Records are generated from the frozen document, so they cannot drift from it; changing a row needs a CR.
3. Closes the model-only gap "M5 waive_non_waivable" (R05) at production level: a NON-WAIVABLE row has no route.

## Limitations
* Clause-level mapping (the main part of R08) needs the licensed ISO/IEC/IEEE texts: owner or adopter.
* The gate engine that calls `exception_decision` for a release is a later story (C14 gate evaluation).
* "Document reviewed" style checks (applicability per adopter/product) are owner decisions at discovery.
