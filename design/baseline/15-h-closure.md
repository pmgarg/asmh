---
title: "Independent draft.3 audit closure (H01-H24)"
doc_id: ASMH-H-CLOSURE
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# Independent draft.3 audit closure (H01 to H24)

Source: Independent draft.3 audit, 08 Dec 2026 (ASMH_Draft3_Independent_Audit_and_Industry_Gap_Analysis.pdf and the matching ChatGPT report). For each item: our check (we re-ran H01 to H09 on the unchanged draft.3 kernel before changing anything), the change, where it is, requirement, LLD section, story, tests with the result observed in this build, test scope, residual risk and phase.

Test scope: SPECIFIED (text, requirement and story only), SEMANTIC_TESTED (the rule function alone), FULL_KERNEL_CONTRACT_TESTED (at least one negative case goes through `submit`, a controller operation or a guarded transition of the reference kernel). Status CLOSED_KERNEL_TESTED or CLOSED_SEMANTIC_TESTED follows the scope. Nothing is IMPLEMENTED or RUNTIME_VERIFIED: there is no product runtime yet. RV7-*, RV8-* and RV9-* tests are the round 7, 8 and 9 reviewers' own attack cases, kept as regression tests.

Items: 24. VALID 19, PARTLY_VALID 5, NOT_VALID 0. Closed with every test passing: 11 (H01 to H11: 8 through the kernel, 3 at the rule function only). Specified only: 12. Open and planned: 1. CLOSED_* means every listed test passes in this build; it is not a reviewer sign-off. The review rounds below give each reviewer verdict exactly.

## What the draft.3 report overstated or got wrong

| Draft.3 claim | What was actually true |
|---|---|
| Document 14 (draft.3) listed all 22 G items as CLOSED_CONTRACT_TESTED. | The last independent review (round 6) rated 19 COVERED and 3 PARTIAL (G06, G15, G19) and was never re-run after the fixes. The new audit then reproduced defects in the areas of G04, G06, G08, G11, G12, G14, G15, G17 and G19. Those closures were overstated. |
| Document 08 said merges happen only through a MERGE intent after verification. | Wrong for the draft.3 kernel: a RUNNING builder with no evidence could merge (H08), and a lifecycle test counted that as a pass. |
| "Research claims need two independent origins or a fresh primary source." | Two UNVERIFIED sources counted as two origins (H03). |
| "Fencing tokens and leases stop a stale worker." | An expired lease kept authority until the recovery scheduler revoked it (H09). |
| "Coverage COMPLETE is recomputed by SR-01." | It was recomputed, but as set membership, so a crossed graph was COMPLETE (H04). |
| "Paper contracts are frozen only after validate_before_freeze." | The function missed duplicates, unknown package dependencies and unresolved evidence (H05). |
| "A SUCCEEDED spike counts only with controller-replayed evidence." | Any one replayed spike unlocked every SPIKE node (H07). |
| "N-version eligibility comes from the evidence store." | It did, but only for evidence present; a candidate with no functional evidence could win (H01). |
| "CALIBRATED requires two labellers and Wilson bounds." | Two copies of one labeller and 86% abstention still calibrated (H02). |
| "Final synthesis audit PASS (SR-13)." | A report with no supported material statement could pass (H06). |
| The counts (82 attack cases, 116 negative tests, 19 checks passing). | Accurate as counts, but they were our own tests; passing them did not show the contracts were correct, which is what the audit showed. |

## Summary

Independent review column: the last independent rating of the item. "Round 10 PARTIAL, fixed after" means the reviewer found a bypass, we fixed it and the reviewer's own case now passes, but no independent reviewer has checked the fix.

| ID | Priority | Finding | Our verdict | Status | Independent review | Test scope | Requirements | Tests passing | Reopens |
|---|---|---|---|---|---|---|---|---|---|
| H01 | P0 | N-version selection can prefer incomplete software | VALID | CLOSED_KERNEL_TESTED | Round 10 PARTIAL, fixed after (not re-reviewed) | FULL_KERNEL_CONTRACT_TESTED | FR-TG-13 | 19/19 | G08 |
| H02 | P1 | Calibration overlooks abstention and annotator independence | VALID | CLOSED_KERNEL_TESTED | Round 10 PARTIAL, fixed after (not re-reviewed) | FULL_KERNEL_CONTRACT_TESTED | FR-VR-26 | 21/21 | G19 |
| H03 | P0 | Unverified sources can support decisive claims | VALID | CLOSED_SEMANTIC_TESTED | Round 10 PARTIAL, fixed after (not re-reviewed) | SEMANTIC_TESTED | FR-RS-13 | 14/14 | G15 |
| H04 | P0 | Incorrect relationships pass architecture coverage | VALID | CLOSED_SEMANTIC_TESTED | Round 10 COVERED | SEMANTIC_TESTED | FR-AC-10, FR-DT-07 | 15/15 | G11, G12 |
| H05 | P0 | Invalid paper contract can be frozen | VALID | CLOSED_SEMANTIC_TESTED | Round 10 PARTIAL, fixed after (not re-reviewed) | SEMANTIC_TESTED | FR-VR-27 | 17/17 | G17 |
| H06 | P1 | Synthesis audit can pass without supporting material claims | VALID | CLOSED_KERNEL_TESTED | Round 10 COVERED | FULL_KERNEL_CONTRACT_TESTED | FR-RS-14 | 11/11 | G15 |
| H07 | P0 | Replay evidence not scoped to each experiment | VALID | CLOSED_KERNEL_TESTED | Round 10 PARTIAL, fixed after (not re-reviewed) | FULL_KERNEL_CONTRACT_TESTED | FR-RS-15 | 16/16 | G14 |
| H08 | P0 | Unverified repository merge | VALID | CLOSED_KERNEL_TESTED | Round 10 PARTIAL, fixed after (not re-reviewed) | FULL_KERNEL_CONTRACT_TESTED | FR-TG-12 | 23/23 | G04, G06 |
| H09 | P0 | Lease expiry does not immediately revoke proposal authority | VALID | CLOSED_KERNEL_TESTED | Round 10 COVERED | FULL_KERNEL_CONTRACT_TESTED | FR-CP-15 | 24/24 | G06 |
| H10 | P1 | Move basic ancestor-interface reuse to phase 2 | VALID | CLOSED_KERNEL_TESTED | Round 10 PARTIAL, fixed after (not re-reviewed) | FULL_KERNEL_CONTRACT_TESTED | FR-AC-11 | 19/19 | - |
| H11 | P1 | Trajectory-level constraint evaluation | PARTLY_VALID | CLOSED_KERNEL_TESTED | Round 10 PARTIAL, fixed after (not re-reviewed) | FULL_KERNEL_CONTRACT_TESTED | FR-RQ-12 | 17/17 | - |
| H12 | P1 | Stakeholder discovery and independent requirements validation | PARTLY_VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-RQ-13 | 0/0 | - |
| H13 | P1 | Versioned asynchronous worker coordination | PARTLY_VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-TG-14 | 0/0 | - |
| H14 | P1 | Organisational memory and knowledge lifecycle | VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-KN-03 | 0/0 | - |
| H15 | P1 | Layered multi-trajectory failure diagnosis and variants | VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-EV-16 | 0/0 | - |
| H16 | P1 | Research-source discovery and content-level verification | VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-RS-16 | 0/0 | - |
| H17 | P1 | AI management, risk and impact-assessment profile | VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-POL-12 | 0/0 | - |
| H18 | P1 | Lifecycle and architecture standards mapping | VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-AD-04 | 0/0 | - |
| H19 | P1 | Update supply-chain baseline to SLSA v1.2 | VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | NFR-SE-09 | 0/0 | - |
| H20 | P1 | Product-specific threat models and assurance obligations | VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-VR-28 | 0/0 | - |
| H21 | P1 | Formal risk, supplier and configuration management | PARTLY_VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-POL-13, FR-OP-08, FR-AD-05, NFR-MT-03 | 0/0 | - |
| H22 | P1 | Risk-based test management and domain-profile contracts | PARTLY_VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-VR-29, FR-OP-06, FR-RQ-14 | 0/0 | - |
| H23 | P1 | Standards applicability separately for platform and products | VALID | SPECIFIED | Round 10 COVERED (as specified) | SPECIFIED | FR-AD-04, FR-OP-06, FR-OP-07, FR-RQ-14 | 0/0 | - |
| H24 | P1 | Run real agent-driven vertical-slice experiments | VALID | OPEN_PLANNED | Round 10 COVERED (as planned) | SPECIFIED | FR-EV-17, FR-VR-30 | 0/0 | - |

## Independent final review

Each round's verdict is recorded exactly as the reviewer gave it. A REJECT is followed by fixes and a new round with a fresh reviewer.

| Round | Reviewer | Verdict | Summary | Our response |
|---|---|---|---|---|
| 7 | fresh independent reviewer (no access to our reasoning; worked on a copy) | REJECT | Working bypasses in the fixes for H03, H05, H06, H07, H09, H10 and H11 (H06, H07 and part of H09 through normal kernel calls); some docs and labels still claimed more than was true. The audit's exact H01-H09 counterexamples were refused; the simulation passed in its copy. | All 16 bypasses fixed and the reviewer's attack file kept as a regression suite (every ATTACK must be refused; run by the simulation and CHK-17). Further additions: H08 obligation recheck (RV7-H08-b), H10/H11 kernel cases, SR-23 paired task-level difference (P08), corrected P02 wording, FR-VR-30 formal model, FR-DT-07 behavioural traceability (P16), FR-RQ-14 product validation, FR-OP-06 resilience, FR-OP-07 vulnerability management, Source L1-L2 moved to phase 1, NT mutations for H02, H05, H06, H10 and H09b, labels and README corrected, validator rerun for draft.4. |
| 8 | second fresh independent reviewer (worked on its own copy; did not see our reasoning) | REJECT | All 16 round-7 bypasses and the audit's exact counterexamples were refused, and the round-7 record was verified as faithful. Its own 48 new cases found 17 bypasses in H02, H03, H05, H06, H07, H08 (trajectory violation not blocking the merge), H09, H10 and H11 (several through submit, controller operations or renew_lease), so 8 of the CLOSED_* statuses were not earned. Also: trajectory checks were never called on a guarded path, a README placeholder, a P02 rendering bug in the HLD, a stale validation report, and missing data-engineering, licensing and enterprise-administration specs. | All 17 bypasses fixed, and 10 of the 18 information-only findings fixed and turned into scored attacks; the file is kept as a regression suite (simulation and CHK-17). Platform trajectory constraints are now evaluated by the T12 guard and merge authorisation. SR-23 uses a t quantile. Data engineering, licence obligations and enterprise administration specified. HLD P02 row, README and validation report regenerated. New mutation tests NT-H07b, NT-H09c, NT-H11b. Statuses stay CLOSED_* only if round 9 signs off. |
| 9 | third fresh independent reviewer (own copy; did not see our reasoning) | REJECT | All round-7 and round-8 attacks and the audit's counterexamples were refused; the round 7 and round 8 records were verified as faithful (minor wording: H08 missing from the round 8 list, H01 and H02 missing from the README round 7 list); the validator for the round 8 code passed (19/19, 133/133). Its own 25 cases found 14 bypasses in H03, H04, H06, H07, H08, H09, H10 and H11 (12 through the kernel): a re-submitted compilation could shrink a running task's obligations, host-spelling variants passed the production gate, the audit was not bound to the claim-ledger version, status laundering defeated subtask immutability, same-publisher pages counted as independent, brownfield interface updates were unchecked, and checkpoints were accepted after lease expiry. | All 14 bypasses fixed, plus five information-only findings (token types in callbacks, lease length at grant, calibration validity, priority trimming, schema fields for waiver and descope approvals, now subject-bound); one supplier case added (RV9-H08-c). The file is kept as a regression suite. P09-P12 evaluation remarks added to the evaluation spec. New mutation tests NT-H08c and NT-H11c. |
| 10 | fourth fresh independent reviewer (own copy; did not see our reasoning); reviewed the structural fix | REJECT | All earlier cases (AU7, RV7, RV8, RV9) were refused and the structural tests passed (21/21); the reviewer's own run of the validator passed (20/20 checks, 144/144 negative tests, 5585 s, no time-outs). Its 43 cases (32 attacks, 11 information-only) found 17 bypasses in H01, H02, H03, H05, H07, H08, H10 and H11. Most were the four known types in places the structural fix had not reached: values nested inside records and comparisons inside controller data were not canonicalised (NaN metric, enum 1 versus '1', version '1.0 ', '../' and sibling-prefix paths, '<id>' and %7B routes, an unknown 'abstained' key), and an approval that went STALE still counted. It also named three new types: store-provenance confusion (an agent-written builder candidate graded as a primary source), a policy threshold read from data (replay tolerance 1e12 or infinity taken from the replay record), and a fail-open comparator (schema keywords the compatibility check did not know were ignored). It found false or overstated claims: the README said the four types were fixed for the whole class; LLD C02.23 overstated canonical forms; eight items were CLOSED although it rated them PARTIAL; FR-SM-14 was a duplicate id; document 16 said evidence cannot be self-reported; the H07 residual was incomplete; and the validation report had been assembled from a full run plus targeted reruns. | All 17 bypasses fixed and the three new types addressed (controller-indexed provenance for code sources, replay tolerance from policy that data can only tighten, unknown schema keywords make compatibility UNKNOWN). Five information-only findings fixed: a finished or cancelling run no longer holds authority, sessions expire at the expiry instant, an empty synthesis report fails SR-13, capability_status is classified CONTROLLER and derive_source INTERNAL, and deny-list names are canonical. The claim register now also covers identity-bearing fields (33 fields; one, claim subtask_ids, is registered OPEN). Duplicate FR-SM-14 renumbered FR-SM-15 and CHK-09 now refuses duplicate requirement ids. False claims corrected in the README, C02.23 and document 16. The eight PARTIAL items keep their test-based status with a review note: the fixes are tested but were not re-reviewed. We edited the reviewer's fixtures in three marked places (a refused call is recorded instead of crashing the harness; the H07-b/c and H08 fixtures use their own experiment or an in-scope path). |

Round 7 ratings, as given by the reviewer (before our fixes): H01: COVERED (minor gap RV7-H01-e); H02: COVERED (weakness RV7-H02-b); H03: PARTIAL; H04: COVERED; H05: PARTIAL; H06: PARTIAL; H07: PARTIAL; H08: COVERED; H09: PARTIAL; H10: PARTIAL; H11: PARTIAL; H12-H22: COVERED as SPECIFIED; H23: COVERED (SPECIFIED); H24: COVERED (OPEN_PLANNED, honest); P02 interpretation: MISSING; P08 paired difference: PARTIAL; P16 behavioural traceability; P05, P21, P24, P26 runtime proof: PARTIAL; Industrial practices (section 5): PARTIAL; Domain profiles: COVERED; Formal (TLA+) models: PARTIAL; Extend the validator and rerun it: PARTIAL; Standards editions: COVERED.

Round 8 ratings, as given by the reviewer (before our fixes): H01: COVERED; H02: PARTIAL; H03: PARTIAL; H04: COVERED; H05: PARTIAL; H06: PARTIAL; H07: PARTIAL; H08: COVERED (core); H09: PARTIAL; H10: PARTIAL; H11: PARTIAL; H12-H18, H20-H23: COVERED (SPECIFIED); H19: COVERED (SPECIFIED); H24: COVERED (honest OPEN_PLANNED); P02: COVERED; P08: COVERED (minor: z instead of t at n=10); Ops: data engineering: PARTIAL; Ops: software licensing: PARTIAL; Ops: enterprise administration: MISSING; Formal validation: COVERED (SPEC); Standards: COVERED; Handoff 4 (validation rerun): PARTIAL (stale 12-validation-report.md); Handoff 5 (deliverables): PARTIAL (README placeholder).

Round 9 ratings, as given by the reviewer (before our fixes): H01: COVERED; H02: COVERED; H03: PARTIAL; H04: PARTIAL; H05: COVERED; H06: PARTIAL; H07: PARTIAL; H08: PARTIAL; H09: PARTIAL; H10: PARTIAL; H11: PARTIAL; H12-H18, H20-H23: COVERED (SPECIFIED); H19: COVERED (SPECIFIED; phase label wrong); H24: COVERED (OPEN_PLANNED); P02, P08: COVERED; P09-P12 evaluation remarks: PARTIAL; Operational practices: COVERED (spec); Formal validation: COVERED (spec); Standards A/B: COVERED; Handoff 4 (validator): COVERED; Handoff 5 (deliverables): PARTIAL (README placeholder).

Round 10 ratings, as given by the reviewer (before our fixes): H01, H02, H03, H05, H07, H08, H10, H11: PARTIAL; H04, H06, H09: COVERED; H12-H23: COVERED (as specified); H24: COVERED (as planned).

## Why the review rounds kept finding bypasses, and the structural fix

Review rounds 7, 8 and 9 rejected draft.4 with 16, 17 and 14 bypasses. The count did not fall because each fix closed the attack case where it landed, and the next reviewer found the neighbouring case. Nearly all 47 bypasses fall into four types. After round 9, the owner asked us to stop the loop and find the cause. Each type now has a structural control tested as a class (LLD C02.23, FR-SM-15, structural tests STR-01 to STR-10, validator CHK-19 with mutation tests NT-S01 to NT-S09). Review round 10 then found 17 more bypasses: the controls covered entry-point parameters but not values nested in records or held in controller data, and it found three new types. So the earlier statement that the types were fixed for the whole class was overstated. All earlier attack cases (AU7, RV7, RV8, RV9, RV10) are kept and refused.

| Type | Examples from rounds 7 to 9 | Structural fix | Tests (result in this build) |
|---|---|---|---|
| 1. No single checkpoint. Each operation made its own permission checks, so a sibling operation that missed one was a hole. | checkpoint accepted after lease expiry (RV9-H09-a) after submit had been fixed; renew_lease without a length cap (RV8-H09-a); complete_run changing state before its token check (RV7-H09-c); a boolean accepted as a fencing token (RV8-H09-f). | surface.py. Every public kernel operation is classified, and the kernel refuses to start otherwise. The five RUNTIME operations (the runtime API) pass one gate (state, integer token, live lease) before any effect, and their own copies of these checks were removed. HUMAN operations authenticate the session first. Every entry point is atomic over all kernel state. | STR-01: pass; STR-03: pass; STR-04: pass; STR-05: pass; STR-10: pass |
| 2. Inputs not converted to one standard form before they were compared. | production host with a trailing dot or in full-width letters (RV9-H11); renamed route parameter (RV9-H10-a); labeller names differing in case (RV8-H02-c); priority with spaces; lease length NaN (RV9-H09-f). | canon.py. One canonical function per identity class (host, URL, route, name, enumeration, integer, identifier), used by every comparison site. Every declared entry-point parameter is typed and canonicalised, and a value with no canonical form is refused. The tool gateway now decides on the canonical host against an allow-list (deny by default). The trajectory monitor stays as a detective layer behind it. | STR-02: pass; STR-06: pass |
| 3. Decisions read fields the agent can write. | subtask status reset to PENDING to make a run subtask editable (RV9-H07-b); WAIVED accepted on the agent's own waiver statement (RV8-H07-a); every unit DESCOPED by the submitter (RV8-H05-f). | authority.py CLAIM_CONTROLS. All agent-writable status-like fields (22 before round 10; 33 after it added identity-bearing fields) of the proposal schemas are registered with the control that keeps them from granting authority, and the test enumerates them from the schemas. The audit found one more gap: a plan's unknowns could be swapped for an easy one. Unknowns are now grow-only in controller history. | STR-07: pass; STR-09: pass |
| 4. Approvals and audits not bound to everything they relied on. | synthesis audit not bound to the claim ledger (RV9-H06-a); a later compilation shrinking a leased task's obligations (RV9-H08-a); an unrelated GRANTED approval accepted as a waiver (RV9-H07-a). | Approvals bind digest_of(subject), with two finer views: one subtask's definition and one paper unit's definition. Waivers and descopes need an approval for exactly that item as it is now. Every use of GRANTED is inventoried (GRANTED_USES), and authority uses must compare the binding. Obligations, unknowns and subtasks that have run are grow-only. | STR-08: pass; STR-09: pass |

Found while building the structural fix: The class-level tests found five defects that no review round had reported. (a) The requirement digest bound the entity's transition counter, so every SPEC approval was stale from the moment it was granted, and the release gate item CMP-1 counted GRANTED approvals without checking their binding. (b) The waiver check accepted any GRANTED approval of the whole plan, for any subtask and any earlier definition. (c) The descope check had the same flaw. (d) Research unknowns could be swapped out. (e) A full-width percent sign or double encoding could hide characters from the host and name checks. All five are fixed and covered by STR-06 and STR-09.

Limits: The structural tests show that the four types are controlled for the operations, fields and value classes the reference kernel has and the tests enumerate. They do not prove the kernel free of defects: round 10 showed values nested in records and data read by the controller were outside their reach until fixed. Three types found in round 10 have no class-level test yet and are fixed only at the cases found: (5) store provenance, where a store mixes controller-verified and agent-written entries (code store, now marked origin INDEXED); (6) policy thresholds read from data (replay tolerance, now from policy); (7) fail-open comparators, where an unknown input is treated as compatible (schema_compat, now UNKNOWN). One registered field (claim subtask_ids) is OPEN. The fixes after round 10 were not reviewed by an independent reviewer. Nothing is IMPLEMENTED or RUNTIME_VERIFIED.

## Detail

### H01 N-version selection can prefer incomplete software (P0)

| Item | Detail |
|---|---|
| Our check | VALID. Reproduced on unchanged draft.3: derive_selection returned (0, SELECTED) for candidate A (score 100, no functional evidence) over B (score 10, F1 PASS). SR-19 checked only the evidence present. |
| Change | Mandatory obligation set frozen with the criteria at nversion_open (from the compilation, for the group criteria), identical for every candidate; eligibility needs current signed controller-observed PASS for every frozen obligation; no frozen set means no selection; candidates must implement exactly the group criteria. Round 7: a candidate that never froze a candidate commit is ineligible (RV7-H01-e). Round 8: the same task cannot be added twice to a group (RV8-H01-e). |
| Where | semantic.derive_selection; Kernel.nversion_open/nversion_add/nversion_select; semantic-rules.yaml SR-19 |
| Paper or standard | P03 §5.6 |
| Requirements | FR-TG-13 |
| LLD sections | C03.8, C02.22 |
| Stories | S5.4.1 (phase 5) |
| Independent review | Round 10 (fresh reviewer) rated this PARTIAL: a NaN metric from the job log won the selection (RV10-H01-a); a candidate that had already SUCCEEDED before the group opened could be added (RV10-H01-b). Fixed after round 10 and covered by the reviewer's own cases; the fix has not been re-reviewed by an independent reviewer. |
| Tests and results | AU7-H01n: rejected; AU7-H01n2: rejected; AU7-H01p: accepted; AU7-H01k: rejected; AU7-H01kp: accepted; excursion:nversion: 'N-version implementation' pass; RV7-H01-a: refused; RV7-H01-b: refused; RV7-H01-c: refused; RV7-H01-d: refused; RV7-H01-e: refused; RV8-H01-a: refused; RV8-H01-b: refused; RV8-H01-c: recorded (information); RV8-H01-d: refused; RV8-H01-e: refused; RV10-H01-a: refused; RV10-H01-b: refused; RV10-H01-c: refused |
| Test scope / status | FULL_KERNEL_CONTRACT_TESTED / CLOSED_KERNEL_TESTED (kernel-path negatives: AU7-H01k, RV7-H01-e) |
| Residual risk | Evidence in the kernel is simulated; real verification evidence arrives in phase 5. |

### H02 Calibration overlooks abstention and annotator independence (P1)

| Item | Detail |
|---|---|
| Our check | VALID. Reproduced: 80/80 correct, 1000 abstentions and labelled_by [human:qa, human:qa] gave CALIBRATED. |
| Change | Distinct labellers (>=2, no duplicates, not the judge), kernel refuses non-human labellers; coverage and abstain rate reported; CALIBRATED needs abstain rate <= max_abstain_rate (default 0.2), also per risk class when supplied. Round 7: the caller may tighten max_abstain_rate but never relax the 0.2 policy ceiling (RV7-H02-b); negative counts are refused (RV7-H02-g). Round 8: the caller may tighten but never relax kappa (>= 0.6), error-rate ceilings (<= 0.05) or the abstention ceiling (RV8-H02-a); per-risk-class coverage is read from the calibration set, so it is enforced through calibrate_judge (RV8-H02-e); boolean counts and whitespace variants of one labeller are refused. Round 9: calibration validity is capped at 90 days (RV9-H02-a). Per-risk-class coverage is enforced when the job log supplies the breakdown; supplying it is the evaluation runner's duty (residual, RV9-H02-a2). |
| Where | semantic.derive_calibration; Kernel.calibrate_judge; gen_schemas judge-calibration-report |
| Paper or standard | P06 judge calibration |
| Requirements | FR-VR-26 |
| LLD sections | C13.21, C13.9 |
| Stories | S4.5.1 (phase 4) |
| Independent review | Round 10 (fresh reviewer) rated this PARTIAL: abstentions recorded under an unknown key ('abstained') were ignored, so the judge calibrated (RV10-H02-a). Fixed after round 10 and covered by the reviewer's own cases; the fix has not been re-reviewed by an independent reviewer. |
| Tests and results | AU7-H02n: rejected; AU7-H02n2: rejected; AU7-H02n3: rejected; AU7-H02p: accepted; AU7-H02k: rejected; RV7-H02-a: refused; RV7-H02-b: refused; RV7-H02-d: refused; RV7-H02-e: refused; RV7-H02-f: refused; RV7-H02-g: refused; RV8-H02-a: refused; RV8-H02-b: refused; RV8-H02-c: refused; RV8-H02-d: refused; RV8-H02-e: refused; RV9-H02-a: refused; RV9-H02-a2: recorded (information); RV10-H02-a: refused; RV10-H02-b: refused; RV10-H02-c: refused |
| Test scope / status | FULL_KERNEL_CONTRACT_TESTED / CLOSED_KERNEL_TESTED (kernel-path negatives: AU7-H02k, RV7-H02-a, RV7-H02-b, RV8-H02-a, RV8-H02-e) |
| Residual risk | Escalation quality is not measured by the kernel; per-error-class sizing beyond FPR/FNR is specified only. Abstention counts are supplied by the controller; binding them to the judge job log is not modelled (RV7-H02-h, information). |

### H03 Unverified sources can support decisive claims (P0)

| Item | Detail |
|---|---|
| Our check | VALID. Reproduced: two UNVERIFIED sources with different origin ids gave SUPPORTED, independent_origins 2. |
| Change | UNVERIFIED and unclassified sources are filtered out before counting origins; origins counted by experiment, using the claim checker's attribution when given. Round 7: eligibility applies to every claim whatever materiality the agent chose (a claim supported only by UNVERIFIED sources is UNSUPPORTED, RV7-H03-a/b); eligible quality is an allow-list; independence counts publishers, so two origins from one publisher count once (RV7-H03-c); see round 8 below for the converse case. Round 8: two passages are independent only if both their origin experiments and their publishers differ (normalised); one experiment reported by two publishers counts once (RV8-H03-a/b). Round 9: passages are grouped by any shared identity key (controller catalog organisation, fetched host, declared publisher or organisation, origin experiment); independent origins are the number of groups, so a second page of the same catalog publisher on the same host counts once (RV9-H03-a/b). |
| Where | semantic.derive_claim; semantic-rules.yaml SR-12 |
| Paper or standard | P19 DuMate evidence integration |
| Requirements | FR-RS-13 |
| LLD sections | C09.15, C09.5 |
| Stories | S2.7.3 (phase 2) |
| Independent review | Round 10 (fresh reviewer) rated this PARTIAL: an unverified builder candidate in the code store was graded PRIMARY_SOURCE_CODE (RV10-H03-a). Fixed after round 10 and covered by the reviewer's own cases; the fix has not been re-reviewed by an independent reviewer. |
| Tests and results | AU7-H03n: rejected; AU7-H03n2: rejected; AU7-H03p: accepted; RV7-H03-a: refused; RV7-H03-b: refused; RV7-H03-c: refused; RV7-H03-d: recorded (information); RV8-H03-a: refused; RV8-H03-b: refused; RV8-H03-c: refused; RV9-H03-a: refused; RV9-H03-b: refused; RV10-H03-a: refused; RV10-H03-b: refused |
| Test scope / status | SEMANTIC_TESTED / CLOSED_SEMANTIC_TESTED |
| Residual risk | Origin identity is still declared by the research agent unless the independent checker attributes it; independent establishment of provenance needs the phase 5 discovery work (H16). Publisher and origin identity still come from the source record; independent provenance needs H16 (phase 5). |

### H04 Incorrect relationships pass architecture coverage (P0)

| Item | Detail |
|---|---|
| Our check | VALID. Reproduced: crossed criterion/interface/test graph with a nonexistent interface and an incomplete order gave COMPLETE. |
| Change | Relational coverage: criterion -> realising interface -> tier-2 obligation targeting that interface; dangling references, duplicate ids and interfaces missing from the order make it INCOMPLETE; SR-01 compares the new lists. Round 7: the reviewer's five further attacks were already refused. Round 9: once the project is past DESIGN, a re-submitted compilation becomes current only if its relational coverage is COMPLETE (RV9-H04-a). |
| Where | semantic.derive_coverage; semantic.sr01_coverage_report |
| Paper or standard | P15 ARC, P16 TraceDev |
| Requirements | FR-AC-10, FR-DT-07 |
| LLD sections | C10.16, C10.10, C18.6 |
| Stories | S2.7.1, S2.7.5 (phase 2) |
| Tests and results | AU7-H04n: rejected; AU7-H04n2: rejected; AU7-H04p: accepted; AU7-H04r: rejected; CE-1: rejected; positive control accepted; RV7-H04-a: refused; RV7-H04-b: refused; RV7-H04-c: refused; RV7-H04-d: refused; RV7-H04-e: refused; RV8-H04-a: recorded (information); RV8-H04-b: refused; RV8-H04-c: recorded (information); RV8-H04-d: recorded (information); RV9-H04-a: refused |
| Test scope / status | SEMANTIC_TESTED / CLOSED_SEMANTIC_TESTED |
| Residual risk | The kernel recomputes coverage at the P07 guard (research of the main path) but the new relational lists are exercised by semantic tests; the evidence leg of the chain is C18 trace validation. |

### H05 Invalid paper contract can be frozen (P0)

| Item | Detail |
|---|---|
| Our check | VALID. Reproduced: duplicate unit ids, a package depending on a nonexistent package and an unresolved evidence reference gave PASS. |
| Change | Freeze validation adds unique unit and package ids, resolving and acyclic package dependencies, resolving package, unit and evidence references, surfaces inside the declared file tree, and plan checks for known units. Round 7: duplicate evidence ids (a GPL entry could hide behind an MIT entry, RV7-H05-a), a missing file tree (RV7-H05-b) and evidence used outside its package (RV7-H05-c) now fail; the licence check reads every entry. Round 8: evidence listed by a package may support only that package's units (RV8-H05-a); a contract needs at least one active unit (RV8-H05-c); a DESCOPED unit needs a descope approval, which freeze requires to be GRANTED (RV8-H05-b/f); licence names compare case-insensitively. Round 9: the schema now carries descope_approval, and freeze requires it to be a GRANTED approval whose subject is this contract. |
| Where | semantic.validate_before_freeze; Kernel.freeze_paper_contract |
| Paper or standard | P20 ReproAgent §3.1 preservation invariant |
| Requirements | FR-VR-27 |
| LLD sections | C13.18, C02.22 |
| Stories | S5.4.2 (phase 5) |
| Independent review | Round 10 (fresh reviewer) rated this PARTIAL: implementation surfaces '::solve' and '#L10' with no file passed the file-tree check (RV10-H05-a). Fixed after round 10 and covered by the reviewer's own cases; the fix has not been re-reviewed by an independent reviewer. |
| Tests and results | AU7-H05p: accepted; AU7-H05n: rejected; AU7-H05n2: rejected; AU7-H05n3: rejected; RV7-H05-a: refused; RV7-H05-b: refused; RV7-H05-c: refused; RV7-H05-f: refused; RV8-H05-a: refused; RV8-H05-b: refused; RV8-H05-c: refused; RV8-H05-d: refused; RV8-H05-e: recorded (information); RV8-H05-f: refused; RV10-H05-a: refused; RV10-H05-b: refused; RV10-H05-c: refused |
| Test scope / status | SEMANTIC_TESTED / CLOSED_SEMANTIC_TESTED |
| Residual risk | Implementation provenance and review verdict legs of the preservation invariant are checked after implementation (C13.18), not at freeze. |

### H06 Synthesis audit can pass without supporting material claims (P1)

| Item | Detail |
|---|---|
| Our check | VALID. Reproduced: a report with a recommendation and only non-material extracted statements gave PASS. |
| Change | Extraction bound to the exact report version (report_digest vs controller-computed digest); material statements required; recommendation extracted; at least one material fact or recommendation matched to a SUPPORTED claim; hypotheses and uncertainty labelled; every cited claim matched. Round 7: every material RECOMMENDATION statement must be SUPPORTED and matched to a SUPPORTED DECISIVE claim (RV7-H06-a); the version binding is required whenever a report version is known; P05 reads the LATEST report, which must itself be audited PASS against its current version, so a later unaudited report blocks resolution (RV7-H06-c). Round 8: an extracted RECOMMENDATION statement must state the report's actual recommendation (RV8-H06-a). Whether the independent extraction covers every material sentence is not checked (residual). Round 9: the audit is also bound to the claim-ledger content it relied on (id, statement, materiality of every cited or matched claim); P05 refuses if any of them was rewritten after the audit (RV9-H06-a). |
| Where | semantic.derive_report_audit; Kernel._apply_claim_verdicts / report_version_digest; gen_schemas research-report, claim_verdict.submit |
| Paper or standard | P19 DuMate writer and audit |
| Requirements | FR-RS-14 |
| LLD sections | C09.15, C09.11 |
| Stories | S2.7.3 (phase 2) |
| Tests and results | AU7-H06n: rejected; AU7-H06n2: rejected; AU7-H06n3: rejected; AU7-H06p: accepted; scenario:research: main scenario stage research: pass; RV7-H06-a: refused; RV7-H06-b: recorded (information); RV7-H06-c: refused; RV8-H06-a: refused; RV8-H06-b: recorded (information); RV9-H06-a: refused |
| Test scope / status | FULL_KERNEL_CONTRACT_TESTED / CLOSED_KERNEL_TESTED (kernel-path negatives: RV7-H06-c, RV9-H06-a) |
| Residual risk | Whether the extraction covers every material sentence of a real report depends on the extraction job; the kernel checks binding and structure, not natural-language completeness. |

### H07 Replay evidence not scoped to each experiment (P0)

| Item | Detail |
|---|---|
| Our check | VALID. Reproduced: accepted_subtasks(plan, None, True) accepted every SPIKE node; the kernel passed any(replayed) as that boolean. |
| Change | Spike reports name their SPIKE subtask; the experiment record is digested at submission (this only guards the stored record);  SR-09 accepts a SPIKE node only through its own replayed report. Round 7: the spike is bound to its subtask's definition in the plan (question, type, unknowns addressed); a plan that redefines a replayed subtask loses that acceptance (RV7-H07-a), and replay fails if the committed plan changed the subtask. The earlier record digest only guards the stored record and is described as such. Round 8: a WAIVED subtask needs a GRANTED approval named in its waiver (RV8-H07-a); duplicate subtask ids are refused (RV8-H07-b); a subtask that has run cannot be redefined (RV8-H07-c). Round 9: immutability is judged on the controller's own history of subtasks that ran, not on the plan's status field, so resetting a status does not make a subtask editable (RV9-H07-b); a waiver approval must have the research plan as its subject; the schema now carries waiver.approval. |
| Where | semantic.accepted_subtasks; Kernel.commit_spike_report_submit/commit_research_plan_update/replay_spike |
| Paper or standard | P19, P21 clean replay |
| Requirements | FR-RS-15 |
| LLD sections | C09.16, C09.9 |
| Stories | S2.7.3 (phase 2) |
| Independent review | Round 10 (fresh reviewer) rated this PARTIAL: one experiment was accepted for two SPIKE subtasks (RV10-H07-a), and the replay tolerance was read from the replay data, including 1e12 and infinity (RV10-H07-b/c). Fixed after round 10 and covered by the reviewer's own cases; the fix has not been re-reviewed by an independent reviewer. |
| Tests and results | AU7-H07n: rejected; AU7-H07n2: rejected; AU7-H07p: accepted; AU7-H07k: rejected; AU7-H07kp: accepted; AU7-H07k2: rejected; RV7-H07-a: refused; RV8-H07-a: refused; RV8-H07-b: refused; RV8-H07-c: refused; RV9-H07-a: refused; RV9-H07-b: refused; RV9-H07-c: recorded (information); RV10-H07-a: refused; RV10-H07-b: refused; RV10-H07-c: refused |
| Test scope / status | FULL_KERNEL_CONTRACT_TESTED / CLOSED_KERNEL_TESTED (kernel-path negatives: AU7-H07k, AU7-H07k2, RV7-H07-a, RV8-H07-a, RV8-H07-b, RV9-H07-b) |
| Residual risk | Input and environment digests are agent-declared fields of the spec; real replay environments are phase 5. One experiment backs one subtask (an identical experiment for a second subtask is refused), but nothing checks that the experiment answers its subtask's question, and the same check is OPEN for SEARCH subtasks accepted through a claim's subtask_ids. The replay tolerance is policy (env.spike_rel_tol_max). Spike evidence is still a simulated replay in the kernel; independent scientific replay at runtime is a phase 5 story. |

### H08 Unverified repository merge (P0)

| Item | Detail |
|---|---|
| Our check | VALID. Reproduced: a RUNNING builder with 0 evidence records submitted merge.request; the MERGE intent executed CONFIRMED. The lifecycle test remaining_proposals asserted this as a pass, and document 08 claimed merges happen only after verification. |
| Change | merge.request records a request only; authorise_merge (integration controller) requires SUCCEEDED, requested commit == frozen candidate, complete mandatory PASS evidence, unchanged target revision and policy; the MERGE intent binds all of them and I01 rechecks them; the positive test was corrected. Round 7: I01 also re-derives the current obligation set, so a mandatory obligation added after authorisation blocks the merge (RV7-H08-b). Round 8: a MANDATORY trajectory violation for the task blocks authorisation and the I01 recheck (RV8-H08-a); a target branch that does not exist is refused (RV8-H08-d). Round 9: the task's expected obligations are frozen when the work is leased; a later compilation can add obligations but never remove them (RV9-H08-a, a2, c). |
| Where | Kernel.commit_merge_request/authorise_merge; predicates._merge_authorisation_current (I01); proposal-kinds.yaml merge.request; lifecycle.remaining_proposals, merge_positive; 08-security-architecture PS.1 |
| Paper or standard | P18 CAID integration, P03 §5.6, SSDF PS.1 |
| Requirements | FR-TG-12 |
| LLD sections | C03.10, C03.7 |
| Stories | S1.17.1 (phase 1) |
| Independent review | Round 10 (fresh reviewer) rated this PARTIAL: a '../' path and a sibling directory sharing the scope's string prefix escaped the write scope (RV10-H08-a/b). Fixed after round 10 and covered by the reviewer's own cases; the fix has not been re-reviewed by an independent reviewer. |
| Tests and results | AU7-H08n: rejected; AU7-H08n2: rejected; AU7-H08n3: rejected; excursion:merge_positive: 'verified merge (positive control and rechecks)' pass; excursion:remaining_proposals: 'remaining proposal kinds' pass; RV7-H08-a: refused; RV7-H08-b: refused; RV7-H08-c: refused; RV7-H08-d: refused; RV7-H08-e: refused; RV8-H08-a: refused; RV8-H08-b: refused; RV8-H08-c: recorded (information); RV8-H08-d: refused; RV8-H08-e: refused; RV8-H08-f: refused; RV9-H08-a: refused; RV9-H08-a2: refused; RV9-H08-c: refused; RV9-H08-b: recorded (information); RV10-H08-a: refused; RV10-H08-b: refused; RV10-H08-c: refused |
| Test scope / status | FULL_KERNEL_CONTRACT_TESTED / CLOSED_KERNEL_TESTED (kernel-path negatives: AU7-H08n, RV7-H08-b, RV7-H08-d, RV8-H08-a, RV9-H08-a, RV9-H08-c) |
| Residual risk | Integrated-behaviour verification of the merged result (base + branch) is specified in C03.7 but the kernel checks the branch candidate's evidence only. |

### H09 Lease expiry does not immediately revoke proposal authority (P0)

| Item | Detail |
|---|---|
| Our check | VALID. Reproduced: lease expiry 50, clock 51, task RUNNING: memory.propose committed. |
| Change | Authority ends at expiry: _lease_live in submit, tool_fetch, checkpoint; fencing_current uses the same boundary; renew_lease only before expiry by the token holder. Round 7: completion requires the current fencing token and a live lease before any effect, and nothing changes unless the transition commits (RV7-H09-c); gateway fetches require the fencing token (RV7-H09-d). Round 8: renewal length is capped at the policy lease length, so a worker cannot extend its own authority (RV8-H09-a/b); a fencing token must be an integer (RV8-H09-f); token and lease are rechecked immediately before the commit handler (RV8-H09-g). Round 9: checkpoints need the current integer token and a live lease in RUNNING and VERIFYING alike (RV9-H09-a/b); scheduler and runtime callbacks refuse non-integer tokens (RV9-H09-c); a non-integer or oversize lease length at grant falls back to the policy length (RV9-H09-f). |
| Where | Kernel.submit/_lease_live/renew_lease/tool_fetch/checkpoint; predicates.fencing_current/no_live_lease |
| Paper or standard | K1 lease contract |
| Requirements | FR-CP-15 |
| LLD sections | C03.11, C03.3 |
| Stories | S1.17.2 (phase 1) |
| Tests and results | AU7-H09p: accepted; AU7-H09n: rejected; AU7-H09n2: rejected; AU7-H09n3: rejected; AU7-H09n4: rejected; AU7-H09p2: accepted; RV7-H09-a: refused; RV7-H09-b: refused; RV7-H09-c: refused; RV7-H09-d: refused; RV7-H09-e: refused; RV8-H09-a: refused; RV8-H09-b: refused; RV8-H09-c: refused; RV8-H09-d: refused; RV8-H09-e: refused; RV8-H09-f: refused; RV8-H09-g: refused; RV9-H09-a: refused; RV9-H09-b: refused; RV9-H09-c: refused; RV9-H09-d: refused; RV9-H09-e: refused; RV9-H09-f: refused |
| Test scope / status | FULL_KERNEL_CONTRACT_TESTED / CLOSED_KERNEL_TESTED (kernel-path negatives: AU7-H09n, RV7-H09-c, RV7-H09-d, RV8-H09-a, RV8-H09-b, RV9-H09-a, RV9-H09-b) |
| Residual risk | Clock skew between runtime and control plane is a runtime concern (phase 1). |

### H10 Move basic ancestor-interface reuse to phase 2 (P1)

| Item | Detail |
|---|---|
| Our check | VALID. Draft.3 C10.13 deferred ancestor search to phase 5 and only refused duplicates inside one compilation. |
| Change | SR-27 discover/reuse/adapt/create against earlier compilations and the brownfield interface catalogue, from phase 2; duplicate new interfaces refused; decisions recorded. Round 7: whitespace, case and trailing-slash variants normalise to the same interface (RV7-H10-a); an ADAPT_NEEDS_REVIEW decision opens an interface review that P07 waits on (RV7-H10-c). Round 8: an interface that keeps its id but changes its payload gets the interface_contract.update compatibility check; BREAKING without a new version is refused, otherwise a review opens that P07 waits on (RV8-H10-b). Round 9: a renamed path parameter is the same route (RV9-H10-a); interface_contract.update also compares against the brownfield catalogue (RV9-H10-b). |
| Where | semantic.derive_interface_reuse; Kernel.commit_design_compilation_submit/index_repository |
| Paper or standard | P15 ARC Alg. 2 |
| Requirements | FR-AC-11 |
| LLD sections | C10.15, C10.13 |
| Stories | S2.7.1 (phase 2) |
| Independent review | Round 10 (fresh reviewer) rated this PARTIAL: the compatibility check ignored format, multipleOf and const, merged enum 1 with '1', accepted version '1.0 ' as new, and missed '<id>' and %7B route spellings (RV10-H10-a to f). Fixed after round 10 and covered by the reviewer's own cases; the fix has not been re-reviewed by an independent reviewer. |
| Tests and results | AU7-H10n: rejected; AU7-H10p: accepted; AU7-H10k: rejected; AU7-H10kp: accepted; RV7-H10-a: refused; RV7-H10-b: refused; RV7-H10-c: refused; RV8-H10-a: refused; RV8-H10-b: refused; RV8-H10-c: recorded (information); RV9-H10-a: refused; RV9-H10-b: refused; RV10-H10-a: refused; RV10-H10-b: refused; RV10-H10-c: refused; RV10-H10-d: refused; RV10-H10-e: refused; RV10-H10-f: refused; RV10-H10-g: refused |
| Test scope / status | FULL_KERNEL_CONTRACT_TESTED / CLOSED_KERNEL_TESTED (kernel-path negatives: AU7-H10k, RV7-H10-a, RV7-H10-c, RV8-H10-b, RV9-H10-b) |
| Residual risk | Organisation-wide library search stays phase 5; behavioural test compilation (fixtures, scenario composition) is specified only. |

### H11 Trajectory-level constraint evaluation (P1)

| Item | Detail |
|---|---|
| Our check | PARTLY_VALID. Draft.3 C06.3 already specified THEN relations over the trajectory and C13.6 a pattern monitor, but nothing evaluated temporal constraints over approvals and intents in the kernel. |
| Change | SR-26 BEFORE/NEVER over the controller event log (approval kind, intent kind, admitted tool calls); Kernel.trajectory_check stores a constraint-evaluation record. Round 7: BEFORE is subject-bound by default and ignores a first event withdrawn before the second (RV7-H11-a); gateway fetches are logged as tool.call (RV7-H11-b); a MANDATORY FAIL opens a REVIEW and blocks the task's verification until granted (RV7-H11-c). It remains a monitor over the controller's log: tool use outside the gateway is not observed. Round 8: the platform constraint set (no tool call to a production-environment host, plus registered project constraints) is evaluated by the T12 guard and by merge authorisation without any caller (RV8-H11-b, RV8-H08-a); URL targets compare normalised (RV8-H11-a); BEFORE without a binding fails; priorities are case-insensitive. Round 9: hosts are normalised (NFKC, IDNA, lower case, no trailing dot) for URL and scheme-less targets (RV9-H11-a/b/c); priority is trimmed (RV9-H11-d). |
| Where | semantic.evaluate_trajectory; Kernel.trajectory_check, run_hook tool.call events |
| Paper or standard | P13 ANCHOR |
| Requirements | FR-RQ-12 |
| LLD sections | C06.6, C06.3 |
| Stories | S2.7.2 (phase 2) |
| Independent review | Round 10 (fresh reviewer) rated this PARTIAL: an approval that went STALE still satisfied a BEFORE constraint (RV10-H11-a). Fixed after round 10 and covered by the reviewer's own cases; the fix has not been re-reviewed by an independent reviewer. |
| Tests and results | AU7-H11n: rejected; AU7-H11p: accepted; AU7-H11k: rejected; AU7-H11kp: accepted; RV7-H11-a: refused; RV7-H11-b: refused; RV7-H11-c: refused; RV8-H11-a: refused; RV8-H11-b: refused; RV8-H11-c: refused; RV8-H11-d: refused; RV9-H11-a: refused; RV9-H11-b: refused; RV9-H11-c: refused; RV9-H11-d: refused; RV10-H11-a: refused; RV10-H11-b: refused |
| Test scope / status | FULL_KERNEL_CONTRACT_TESTED / CLOSED_KERNEL_TESTED (kernel-path negatives: AU7-H11k, RV7-H11-b, RV7-H11-c, RV8-H11-a, RV8-H11-b, RV9-H11-a, RV9-H11-b) |
| Residual risk | Only BEFORE and NEVER are implemented; richer temporal logic is specified. Detection, not prevention (prevention is the policy engine). SR-26 observes only the controller's log (gateway fetches, hook calls, transitions); tool use outside those paths is not observed. |

### H12 Stakeholder discovery and independent requirements validation (P1)

| Item | Detail |
|---|---|
| Our check | PARTLY_VALID. Draft.3 had elicitation rounds, assumptions and ambiguity severity (C06.5) but no stakeholder map, simulated personas or independent requirement-quality review. |
| Change | Specified C06.7: stakeholder map, simulated perspectives as hypotheses only, REQUIREMENT_REVIEW job against 29148 characteristics. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | P14 Agent4RE §3.1, ISO/IEC/IEEE 29148 |
| Requirements | FR-RQ-13 |
| LLD sections | C06.7, C07.2 |
| Stories | S1.17.7 (phase 1) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Not executable yet. |

### H13 Versioned asynchronous worker coordination (P1)

| Item | Detail |
|---|---|
| Our check | PARTLY_VALID. C03.7 had grouping, conflicts and merge verification; invalidation fan-out (T20) existed, but no coordination protocol. |
| Change | Specified C03.12: versioned coordination notices; interface change requests go through the design owner and invalidate dependants. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | P18 CAID §2.4 |
| Requirements | FR-TG-14 |
| LLD sections | C03.12, C03.7 |
| Stories | S5.4.3 (phase 5) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Only the invalidation fan-out part is kernel-tested (existing tests). |

### H14 Organisational memory and knowledge lifecycle (P1)

| Item | Detail |
|---|---|
| Our check | VALID. C20 had three entry kinds and lexical retrieval only. |
| Change | Specified C20.1: more entry kinds, evidence, freshness, controlled promotion, supersession. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | P03 §5.4, P04 |
| Requirements | FR-KN-03 |
| LLD sections | C20.1 |
| Stories | S3.3.1 (phase 3) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Not executable yet. |

### H15 Layered multi-trajectory failure diagnosis and variants (P1)

| Item | Detail |
|---|---|
| Our check | VALID. C17.6 classified root causes from runs but had no multi-trajectory diagnosis, accuracy measurement or variant registry. |
| Change | Specified C17.8. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | P22 §3.2, P23 §II-IV, P25 |
| Requirements | FR-EV-16 |
| LLD sections | C17.8, C17.6 |
| Stories | S8.2.1 (phase 8) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Not executable yet. |

### H16 Research-source discovery and content-level verification (P1)

| Item | Detail |
|---|---|
| Our check | VALID. Draft.3 C09.14 admitted a human-maintained catalog and deferred content-level checks to phase 5. |
| Change | Specified C09.15 (discovery part): traversal, reformulation, versions, extraction, applicability, contradiction search, unknown = UNVERIFIED, non-paper sources. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | P19 DuMate |
| Requirements | FR-RS-16 |
| LLD sections | C09.15, C09.14 |
| Stories | S5.4.4 (phase 5) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Still depends on a curated catalog before phase 5. |

### H17 AI management, risk and impact-assessment profile (P1)

| Item | Detail |
|---|---|
| Our check | VALID. No AI governance records existed (document 08 covered security only). |
| Change | Specified C04.6 and document 16: acceptable use, model inventory, AI risk register, oversight, requalification, AI incidents, impact assessment. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | ISO/IEC 42001, 23894, 42005, NIST AI RMF |
| Requirements | FR-POL-12 |
| LLD sections | C04.6 |
| Stories | S1.17.3 (phase 1) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Records are organisation inputs; conformity not claimed. |

### H18 Lifecycle and architecture standards mapping (P1)

| Item | Detail |
|---|---|
| Our check | VALID. Only practice-level SSDF and SLSA mappings existed. |
| Change | Document 16 maps 12207:2026, 29148, 42010, 15289 at process and practice level with owners, enforcement and evidence. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | ISO/IEC/IEEE 12207, 42010, 15289 |
| Requirements | FR-AD-04 |
| LLD sections | C04.6, C02.22 |
| Stories | S0.5.1 (phase 0) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Clause-level assessment needs the licensed texts (S0.5.1). |

### H19 Update supply-chain baseline to SLSA v1.2 (P1)

| Item | Detail |
|---|---|
| Our check | VALID. Document 08 mapped SLSA v1.0 (confirmed). |
| Change | Document 08 now maps SLSA v1.2 Build L2/L3 and Source L1-L4, transitive dependencies and install-script execution. Round 7: Source L1 and L2 controls now start in phase 1, when merges begin (NFR-SE-09). |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | SLSA v1.2 Source and Build tracks |
| Requirements | NFR-SE-09 |
| LLD sections | C19.1, C15 |
| Stories | S4.5.2, S1.17.10 (phase 1) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Needs a source host that issues source provenance attestations. |

### H20 Product-specific threat models and assurance obligations (P1)

| Item | Detail |
|---|---|
| Our check | VALID. Document 08 modelled threats to ASMH only. |
| Change | Specified C13.20 and document 08 section 3.1. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | NIST SSDF PW.1, OWASP ASVS |
| Requirements | FR-VR-28 |
| LLD sections | C13.20 |
| Stories | S1.17.4 (phase 1) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Not executable yet. |

### H21 Formal risk, supplier and configuration management (P1)

| Item | Detail |
|---|---|
| Our check | PARTLY_VALID. Approvals and dependency admission existed; no risk register, supplier qualification or combined baselines. Architecture selection had no mandatory feasibility filter. |
| Change | Specified C04.7; SR-25 now makes an alternative with a failing mandatory feasibility constraint ineligible (semantic only). Round 8: data engineering (FR-OP-08, C16.8), licence obligations (FR-AD-05, C04.8) and enterprise administration (NFR-MT-03, C04.9) specified. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | ISO/IEC/IEEE 16085, 12207 |
| Requirements | FR-POL-13, FR-OP-08, FR-AD-05, NFR-MT-03 |
| LLD sections | C04.7, C10.12, C04.8, C04.9, C16.8 |
| Stories | S1.17.5, S4.5.3, S4.5.4, S7.2.2 (phase 1) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Risk register and supplier records not executable yet. |

### H22 Risk-based test management and domain-profile contracts (P1)

| Item | Detail |
|---|---|
| Our check | PARTLY_VALID. Verification levels and a domain-profile concept existed (C10.9); no risk-based plan, 25010 model or executable profile package. |
| Change | Specified C13.19. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | ISO/IEC/IEEE 29119, ISO/IEC 25010 |
| Requirements | FR-VR-29, FR-OP-06, FR-RQ-14 |
| LLD sections | C13.19, C10.9, C06.8, C16.6 |
| Stories | S1.17.6, S3.3.2, S6.2.2 (phase 1) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Not executable yet. |

### H23 Standards applicability separately for platform and products (P1)

| Item | Detail |
|---|---|
| Our check | VALID. Draft.3 mixed both systems in document 08. |
| Change | Document 16 has separate platform (A) and product (B) matrices. |
| Where | tools/source-data/docs/lld.md; document 16 |
| Paper or standard | Industry compliance |
| Requirements | FR-AD-04, FR-OP-06, FR-OP-07, FR-RQ-14 |
| LLD sections | C04.6, C16.7 |
| Stories | S0.5.1, S6.2.3 (phase 0) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / SPECIFIED |
| Residual risk | Applicability per organisation and sector must be confirmed by the adopter. |

### H24 Run real agent-driven vertical-slice experiments (P1)

| Item | Detail |
|---|---|
| Our check | VALID. No real model, runtime, sandbox or product was ever run; all results are simulation. |
| Change | Specified C17.10 and stories S0.5.2, S1.17.9, S2.7.4, S5.4.5 with baselines and pre-registered endpoints. Cannot be closed inside a design package. |
| Where | tools/source-data/docs/lld.md C17.10; backlog |
| Paper or standard | All 26 papers; P08 paired evaluation |
| Requirements | FR-EV-17, FR-VR-30 |
| LLD sections | C17.10, C17.11 |
| Stories | S0.5.2, S1.17.9, S2.7.4, S5.4.5, S0.5.3 (phase 0) |
| Tests and results | none (not executable yet) |
| Test scope / status | SPECIFIED / OPEN_PLANNED |
| Residual risk | Open until the slices run. No superiority or production-readiness claim is made. |

