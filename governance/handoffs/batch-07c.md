# Candidate handoff - Phase 0 batch 7c (S0.1.4, S0.5.2 CANDIDATE_READY; both need owner review; nothing accepted)

* Baseline 1.0.0-draft.6 unchanged. Branch `phase0/batch-07`. Both stories' acceptance criteria *are* an owner review
  ("Document reviewed by Prateek"; "pre-registered endpoints and paired analysis plan reviewed before any run"), so
  they cannot move past CANDIDATE_READY until that review happens.

## S0.1.4 security architecture (NFR-SE-07)
* `governance/security/security-architecture.md` (record for review; does not restate frozen document 08) and
  `governance/security/compliance-map.yaml`: all 42 SSDF 1.1 tasks (Table 1), OWASP Agentic Top 10 2026 ASI01-ASI10,
  trust zones Z0-Z6. Every row has an owner, requirement ids, the ASMH mechanism and a status (SPEC / PHASE0 with a
  code pointer / ADOPTER). No compliance claim.
* `tests/dev/test_security_architecture.py`: every row has owner and requirement links, every requirement id exists in
  the baseline inventory, PHASE0 rows point to files that exist, no row claims compliance.
* New since the repo became public (2026-12-11): SEALED-1 hidden tests and reference solutions are publicly readable;
  a fresh sealed set kept outside the public repository is needed before any final evaluation. Fork PR workflows
  need the "require approval for outside collaborators" setting; no workflow uses `pull_request_target` or secrets
  (checked).

## S0.5.2 vertical-slice evaluation protocol (FR-EV-17)
* `asmh/evals/contracts/vertical-slice-protocol.yaml`: the pre-registration from document 24 and LLD C17.3/C17.14:
  arms A-F plus one F- ablation per slice, budget matched to F within 5% including human review time and optimisation
  spend, >= 5 trials, infrastructure failures score 0, paired over tasks, bootstrap interval Bonferroni-corrected,
  sign-flip test with Holm, MMI 3 pp, primary endpoint complete product success, all ten document-24 endpoints,
  hidden seeded-defect variants and a false-alarm control for every slice, losses reported.
* `asmh/evals/protocol.py`: `check_protocol` (every rule above; ablations must be optimisable capabilities, so a
  mandatory control can never be an F- arm), `protocol_digest`, `run_authorised` (refuses any run unless an APPROVED
  review by someone other than the author is bound to the exact digest, all open items are closed and the slice's
  subject is selected), `analyse` (executes the registered plan with the S0.3.9 statistics; refuses missing arms,
  unregistered or missing tasks, too few trials and out-of-range scores).
* `tests/dev/test_vertical_slice_protocol.py`: 40 tests (each rule rejects its violation; review binding; analysis).

## Builder interpretations and open items for the owner (all in the YAML `open_items`)
1. OI-1: the slices register 5 paired tasks in total (slice 1: one whole product; slice 2: three change requests;
   slice 3: one reproduction). With fewer than 10 the analysis is DESCRIPTIVE only (feasibility, as LLD C17.14 says).
   Accept, or add tasks.
2. OI-2: human review rate for matched budgets (left as OWNER_TO_SET).
3. OI-3: slice 2 repository and slice 3 paper not selected (document 24 leaves this to phase 0). Shortlisting needs
   network access to candidate repositories that this session does not have.
4. OI-4: F- ablations chosen from the optimisable registry (planning, context_strategy, research_depth_thresholds);
   document 24 names the ablations "per slice" without listing them.
5. Primary endpoint = complete product success (first in document 24's list); all others are secondary.

## Research cards touched
P08 (matched-budget scaling baselines, paired comparison), P02 (Holm), P11#04 (contamination: now worse, see above).
