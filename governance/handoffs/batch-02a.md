# Candidate handoff - Phase 0 batch 2a (CANDIDATE_READY, not accepted)

* Baseline 1.0.0-draft.6 (unchanged). Approved CRs: none. Proposed: CR-0001 (affects S0.4.2 wording), CR-0002.
  Observation OBS-0001 (tool-version sensitivity) fixed in this batch.
* Branch `phase0/batch-02` (contains batch 1). CI evidence: run 48714671533 on `f2a7fbd`, 13/13 jobs green.
  The commit after it only makes the validator's report paths absolute (reports were written into the scratch copy and
  lost, so CI uploaded no artifacts; job logs are the evidence instead) and adds this evidence.
* Stories: S0.4.1 (FR-CP-13, **mandatory control**), S0.4.2 (FR-SM-13). Research cards: none linked. Risks: R11, R15,
  R16, R18, R20, R23 (all attack and structural suites run on every push through the sharded validator).

## Requirement -> code -> test
| Item | Code | Evidence |
|---|---|---|
| S0.4.1 "CHK-13 and CHK-14 pass in CI; each counterexample rejected, positive control accepted" | `tools/run_contract_validator.py` in jobs `contract-validator` (CHK-00..16 on every push and PR) and `contract-validator-full` | ci-contract-validator.log, ci-contract-validator-full-0.log (CHK-13, CHK-14 PASS) |
| FR-CP-13 SR-00 in production (proposal pipeline step 'authority', C02.9) | `asmh/core/authority.py`: derived-field discovery over every applicator keyword, JSON-equality membership, fail-closed on unresolvable refs, per-kind envelope check | `tests/dev/test_authority.py` (1,196 cases): reference fields subset of production fields for all 128 schemas; agreement with the reference on all examples; for each of the 116 derived fields a forbidden value is rejected (rule named) and each agent_may_set value passes; envelope checked per kind (27 kinds) |
| S0.4.2 "CI fails if a transition or proposal kind becomes unreachable, a variant fails, or the coupling mutant is not detected" | `contract-validator-full` (8-shard matrix; CHK-17 lifecycle and reachability, CHK-18 properties and coupling mutant, CHK-19 structural; every NT) | shard logs: 20/20 checks PASS; 157/157 negative tests detected (20+20+20+20+20+19+19+19) |
| OBS-0001 fix | validator refuses PyYAML/jsonschema/hypothesis versions that differ from the baseline release manifest; hypothesis pinned to 6.170.33 | shard 4 (NT-S09) now detected; local reproduction recorded in OBS-0001 |

## Limitations and open items
* SR-01..SR-25 are computed in production by their owning components in later phases (C10, C13, C09, C17...);
  in phase 0 they are verified only through the reference kernel (CHK-13), which is an executable specification,
  not production evidence (R01).
* FR-SM-13's literal "105/105" awaits CR-0001; CHK-17 checks reached == total from the contract (106).
* Python 3.12.13 versus 3.13.18 in the baseline run; module versions match.
* Still unverified on GitHub: branch protection and CODEOWNERS enforcement (the session cannot push to main).
* Token/cost principle SI-01: everything in this batch is deterministic code; no LLM involved.
