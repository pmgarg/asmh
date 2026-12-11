---
title: ASMH draft.6 closure of review corrections K01 to K12
doc_id: ASMH-KCLOSE
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# Closure of the draft.5 review corrections K01 to K12 (draft.6)

Source: the independent review of draft.5 (`sdlc-harness/reviews/ASMH-draft5-independent-review.pdf`, correction register K01 to K12) and Prateek's brief of 10 December 2026. Status words used here:

* **FIXED, KERNEL-TESTED, NOT REVIEWED**: the design and the reference kernel were changed, the named tests pass on simulated inputs, and no independent reviewer has yet accepted the fix.
* **SPECIFIED**: designed in the SRS and LLD with tests where the kernel can express them; the real implementation belongs to the phase named.
* **PLANNED**: a plan exists; nothing has run.
* **FIXED IN ROUND 3, KERNEL-TESTED, NOT REVIEWED**: changed after independent review round 24; same meaning as below.
* **FIXED IN ROUND 2, KERNEL-TESTED, NOT REVIEWED**: changed after independent review round 23; the round-23 attacks and new cases pass on simulated inputs; the next fresh review decides.

No row is RUNTIME_VERIFIED. Passing tests are not an approval.

| ID | Correction asked | What draft.6 does | Evidence | Status |
|---|---|---|---|---|
| K01 (P0) | Replace universal CRUD validation with pluggable behavioural oracles; show correct non-CRUD behaviour is accepted | Product profile with category, adapters and oracles; oracle registry (`oracles.py`, 12 types); the shadow state model is now an optional oracle; obligations are journeys or checks | K-01-* (the four review counterexamples: UI-only control, declared transforms, list answering 500, read-only dependency; with negative controls), K-02-lib-* (a numerical library accepted when correct, refused outside tolerance), K-03-* (state-machine, protocol, temporal, performance and security oracles) | FIXED IN ROUND 3, KERNEL-TESTED, NOT REVIEWED (round 24 rated PARTIAL: a write design with empty state effects counted as stateless; now undecided interfaces count as stateful) |
| K02 (P0) | Separate runtime adapters, adaptive exploration, oracles, trusted observations and gate decisions | LLD C13.24 assigns one owner to each; only adapters touch the product, only the controller writes observations, exploration findings are hypotheses until an oracle confirms them | LLD C13.24, FR-VR-34 (amended), K-02-lib-*, APV-10 (exploration inputs are adapter actions and declared surfaces only) | FIXED IN ROUND 3, KERNEL-TESTED, NOT REVIEWED (round 24 rated PARTIAL, through K01 and K07; same fix) |
| K03 (P0) | Resolve all nine round-21 bypasses; retain attacks and add positive controls | Round-21 structural fix (every interface part has a rule, refused calibration attempts are recorded, every view kind is projected or UNVERIFIABLE, STR-18); `rev21_attacks.py` kept as a regression suite with its positive controls | RV21-J01-a to d, RV21-J04-a and b, RV21-APV-a to c (18 of 18 in the last full simulation), STR-18 | FIXED IN ROUND 3, KERNEL-TESTED, NOT REVIEWED (round 24 rated PARTIAL: APV-a to c re-opened through the design-state default; closed by the same fix) |
| K04 (P0) | Enforce runtime checks at runnable increments; manifest omission cannot bypass | Every increment is RUNNABLE unless an architect classifies it as foundation work with a reason, and only before the first manifest for the project default; a runnable increment cannot merge without an active manifest and a current PASS of the merge tree | K-04-no-manifest, K-04-foundation, K-04-no-reason, K-04-not-architect, K-04-default-locked; FR-VR-37 (amended) | FIXED IN ROUND 3, KERNEL-TESTED, NOT REVIEWED (round 24 rated PARTIAL: configuration counted as non-executable, the project default was not content-checked, and authoriser and executor disagreed on foundation merges; now inert-documentation-only foundation, content-checked default, one shared predicate) |
| K05 (P0) | Correct current-evidence resolution and failed requalification; newer failures suspend authorisation | Current-evidence resolver keyed on input digest; refused calibration attempts recorded as INVALID_RUN; a credible failed or invalid requalification suspends the judge | RV21-J04-a, RV21-J04-b, K-P06-judge-suspended, STR-16 | KERNEL-TESTED; review round 23 rated COVERED |
| K06 (P1) | Compare complete interface contracts; use domain analyzers and UNKNOWN when needed | Comparison is total over the interface record (round 21); interfaces carry a binding; kinds that depend on a language, encoding or numeric semantics need a registered analyzer report bound to both contract digests, otherwise UNKNOWN | LLD C10.17 (draft.6 part), K-06-* (9 cases including a 500-interface property test) | KERNEL-TESTED; review round 24 rated COVERED (analyzer reports are still not bound to analyzer binaries, INFO) |
| K07 (P1) | Replace the universal journey requirement with applicable independent verification obligations | FR-VR-33 rewritten: each mandatory criterion is covered by a journey or a check with a requirement-derived oracle, at least one QA-authored | K-01-*, K-P06-own-suite-only, K-P06-own-suite-plus-qa, APV-17 | FIXED IN ROUND 3, KERNEL-TESTED, NOT REVIEWED (round 24 rated PARTIAL through K01; QA attestation itself rated COVERED) |
| K08 (P1) | Version and replace journeys only with authorised coverage preservation and evidence invalidation | A mandatory obligation is replaced only through a listed replacement that keeps coverage, decided by a QA or owner human with a reason; evidence bound to the older manifest stops counting | K-08-replace, K-08-coverage-loss, K-08-no-human; FR-VR-36 (amended) | KERNEL-TESTED; review round 23 rated COVERED |
| K09 (P1) | Track defects across versions; independently replay reproduction and regression | Stable defect identity, affected builds, independent replay on each build, verified-fixed build recorded | K-09-same-defect, K-09-fixed; FR-VR-38 (amended) | KERNEL-TESTED; review round 23 rated COVERED |
| K10 (P1) | Connect production-health failures to incident and recovery | A failed production-health session opens an incident and applies the risk policy (rollback, suspension or repair) | K-10-canary; FR-VR-37 (amended) | PARTIAL (review round 23: after deployment record-only; no session required) |
| K11 (P1) | Reassess all 26 papers; resolve weakened mechanisms or obtain approved adaptations | All 26 papers re-read in sequence; 216 cards cover all 159 earlier mechanisms; the ten WEAKENED mechanisms are restored with kernel rules and tests; every ADAPTED card states its deviation; no change proposal was needed | Document 20, CHK-09 card checks, NT-FID1 to NT-FID6 | FIXED IN ROUND 3, KERNEL-TESTED, NOT REVIEWED (round 24 rated PARTIAL: P13, P23, P24 cards overstated; the mechanisms now have owned inputs and the cards say what is simulated) |
| K12 (P1) | Prioritise real agent-driven vertical slices over expanding the simulated product | No new simulated product in draft.6; new rules are pure functions with property tests; three vertical-slice plans with correct and defective variants and pre-registered endpoints | Document 24; verification spec section 5 | PLANNED (J11, J12 stay open) |

## Round 2 (after independent review round 23)

Prateek asked (10 December 2026) to keep fixing and reviewing until the design holds, and in every round to say whether each problem needs only a local fix or shows an architecture bug in how the parts work together. Round 2 classification of the 22 round-23 bypasses: all 22 trace to four design-level root causes (authority from untrusted manifest data; fixed tables that pass unlisted cases instead of answering UNKNOWN; rules written but not called on kernel paths; deny lists and a syntax-only guard instead of parsing). They were fixed per cause, not per attack (LLD C13.25). The end-to-end integration walk-through then found two architecture bugs that no single-component test showed: releases were composed from verified candidates rather than merged ones, and the merge authoriser accepted a regression failure that the executor always refuses. Both are fixed in the design. Results on the final tree: round-23 attacks 46 of 46 refused or accepted as intended, K cases 152 of 152, integration walk 29 of 29, simulation PASS; validator figures are in document 12. No reviewer has seen these fixes yet.

## Round 3 (after independent review round 24)

Verdict of round 24: **REJECT** (fresh reviewer, 10 December 2026; reported as given). It wrote 19 attacks: 13 got through, 6 were refused, and 8 cases were INFO. It classified the 13 as 6 LOCAL defects and 7 ARCHITECTURE bugs. Three of the 13 were wrong refusals of correct work: a docs-only merge that was always refused, a proposed constraint that blocked every merge, and admission that could not see imports.

| Finding | Class | Components | Round 3 rule |
|---|---|---|---|
| RV24-K07-a stateless by empty state effects | ARCH | C10, C13 | undecided interface counts as stateful |
| RV24-K04-e foundation merge authorised, then refused | ARCH | C11, C02 | one predicate for authoriser and executor |
| RV24-K04-c project default not content-checked | LOCAL | C13 | default checked like a task classification |
| RV24-P13-a constraint gate with no evidence producer | ARCH | C03, C10, C11, C13 | accepted constraints only; verifier produces the evidence |
| RV24-STR19-a conflict check never called | LOCAL | C06, C10 | checked on proposal and acceptance |
| RV24-P25-a diagnosis not bound to the failure | LOCAL | C13 | failure key |
| RV24-P25-b retry ignores the diagnosis | ARCH | C13, C02 | T14 guard recovery_allows_retry |
| RV24-P23-a changed files from the optimiser | ARCH | C17, C02 | observed diff |
| RV24-P17-a review not bound to scope | LOCAL | C19 | scope in the review digest |
| RV24-P17-b unproposed imports ship | ARCH | C11, C19, C15 | imports checked at merge |
| RV24-REL-a other-branch merges ship | ARCH | C11, C15 | release branch only |
| RV24-P26-a SIIT form | LOCAL | C19 | every RFC 6052 position decoded |
| RV24-P24-a .pyw, pypy shebang, BOM | LOCAL | C11 | wider language detection |

Its ratings were:
* COVERED: K05, K06, K08 and K09. K12 was covered as a plan only.
* PARTIAL: K01 to K04, K07, K10 and K11.
* Round-23 items: K06 a to e, K07-a and CE4 were covered. The rest were partial.

The documents it found false or overstated are now corrected:
* The README said the P24 edit guard is on a kernel path; it runs in the runtime adapter.
* P13 was presented as wired while its input had no producer.
* The P24 deviation text still said "syntax only".
* The NOT_WIRED reasons cited R20 instead of R21.

After round 3, the following pass on simulated inputs:
* 170 of 170 K cases, 18 of them new for round 24.
* All round-24 regression cases.
* 38 of 38 walk-through checks.
* The full simulation.

A fresh review decides next.

## Round 4 (after independent review round 25)

Verdict of round 25: **REJECT** (fresh reviewer, 10 December 2026; reported as given). 17 of its 19 attacks got through: 10 LOCAL defects and 7 ARCHITECTURE bugs. The trend over three rounds was 22 of 33, then 13 of 19, then 17 of 19, so the loop was not converging. The reviewer named the pattern: a rule added at one checkpoint was not carried to the components that act later. Round 4 fixes by class, with four rules (LLD C13.27).

| Finding | Class | Components | Round 4 rule |
|---|---|---|---|
| RV25-K07-a UI views always NEUTRAL | ARCH | C10, C13 | 3: a UI view is stateless only when declared pure |
| RV25-P17-f admitted set never revoked | ARCH | C19, C11, C15 | 1: admission re-decided at merge |
| RV25-P13-a constraint evidence bound to the candidate | ARCH | C13, C11 | 1: evidence bound to the merge tree |
| RV25-P13-b I01 lacks the constraint and dependency checks | ARCH | C11, C02 | 1: one merge decision, re-run at I01 |
| RV25-P25-a six recovery actions without a transition | ARCH | C13, C02, C03 | 2: a transition for every action |
| RV25-P23-a approval does not bind the candidate build | ARCH | C17, C02 | 1: candidate digest bound and checked at install |
| RV25-INT-a MISMATCH and incidents have no consumer | ARCH | C01, C11, C15, C16 | 1: release refuses MISMATCH merges |
| RV25-K04-a inert names matched by prefix | LOCAL | C13 | 3: whole-name match at the top level only |
| RV25-K04-b documentation extensions inside the app tree | LOCAL | C13 | 3: documentation roots only |
| RV25-P17-a to e scoped, sub-path, .js-named, JS-stdlib, module-map, vendored imports | LOCAL | C11, C19 | 1: language-aware import classification |
| RV25-P25-b repeated UNKNOWN | LOCAL | C13 | 2: second UNKNOWN escalates |
| RV25-P25-d uncalibrated classifier decides | LOCAL | C13 | 2: calibration required |
| RV25-P24-a uv run, graalpy, SConstruct, trampoline, notebooks | LOCAL | C11 | 3: language decided before the edit, by content too |

The INFO findings are recorded, not fixed: no owned path from a production incident to repair (risk R24); simulated constraint checkers, no deletions, a GET that writes (risk R25). The walk-through invariants X1, X5 and X11 that reused the predicate under test (INT-c) are now computed independently, and X1 reads the merge reconciliation records.

The documents the reviewer found false or overstated are corrected: fidelity cards P13.2, P25.3 and P25.4, and the README and LLD statements on what admission covers, on constraint checks of the merge tree, and on diagnosis before repair tickets and retries.

After round 4, the following pass on simulated inputs:
* 175 of 175 K cases, 5 of them new for round 25 (one fires every recovery action).
* The round-23 (46), round-24 (27) and round-25 (27) regression cases.
* 38 of 38 walk-through checks, with X1, X5 and X11 now independent.
* The full simulation.

A fresh review decides next.

## Round 5 (after independent review round 26)

Verdict of round 26: **REJECT** (fresh reviewer, 10 December 2026; reported as given). 17 of its 20 attacks got through: 9 LOCAL defects and 8 ARCHITECTURE bugs. The trend is 22 of 33, 13 of 19, 17 of 19, 17 of 20. The reviewer's judgement: round 4 applied "decide at the point of effect" to merges and to the harness install digest only, not to release, deploy, production health, requirement change or the harness baseline. Round 5 writes one effect table for the whole lifecycle (LLD C13.28) and implements one decision per row.

| Finding | Class | Components | Round 5 change |
|---|---|---|---|
| RV26-P17-g admission not re-decided after merge | ARCH | C19.5, C11, C15, C14 | release decision at composition and every deploy step |
| RV26-P13-a proposal stales SPEC approvals | ARCH | C10, C06, C14 | only ACCEPTED constraints are bound |
| RV26-P13-b scoped constraint dropped on requirement change | ARCH | C06, C02.7, C10, C13 | stale scope applies everywhere until re-scoped |
| RV26-P25-a T16 against the diagnosis | ARCH | C13.10, C02, C03 | the diagnosis alone chooses |
| RV26-INT-a MISMATCH without exit | ARCH | C02, C15, C16 | resolve_merge_mismatch on observed host tree |
| RV26-INT-b release composed during an UNKNOWN merge | ARCH | C02, C15 | unsettled merges block composition and deploy |
| RV26-INT-c DEPLOYED has no rollback, nothing suspends | ARCH | C16, C15, C03 | L17, incident repair task, production suspended until resolved |
| RV26-P23-a candidates installed on an unevaluated baseline | ARCH | C17 | baseline harness bound |
| RV26-P17-a to f basename shadowing, ecosystem, 'util/', src layout, .mts/.vue, vendored dirs | LOCAL | C11, C19.5 | imports resolved like the language; ecosystem keys; wider vendoring conventions (copied code without convention: risk R26) |
| RV26-P13-c QA overrides a RULE result | LOCAL | C13 | manual results only for MANUAL and LLM_JUDGE |
| RV26-P25-b expired runs restarted without bound | LOCAL | C02 | separate restart counter |
| RV26-K04-a imported documentation file | LOCAL | C13, C11 | imported files are runnable |

Cards corrected: P13.2 is now ADAPTED with its deviation (counts 126 PRESERVED, 41 IMPROVED, 42 ADAPTED, 7 EXTENSION); P23.4, P25.2 and P17.1 state what is not wired or not detected.

After round 5, the following pass on simulated inputs:
* 181 of 181 K cases, 6 of them new for round 26.
* The round-23 (46), round-24 (27), round-25 (27) and round-26 (27) regression cases.
* 39 of 39 walk-through checks, with X1 reading the host branch and X10, X11 and X15 computed independently.
* The full simulation.

A fresh review decides next.

## Round 6 (after independent review round 27): lifecycle explorer

Verdict of round 27: **REJECT** (fresh reviewer, 10 December 2026; reported as given). 14 of its 14 attacks got through: 7 LOCAL defects and 7 ARCHITECTURE bugs, six of them wrong refusals of correct work. The trend over five rounds is 22 of 33, 13 of 19, 17 of 19, 17 of 20, 14 of 14, so patching sampled findings was not converging. Prateek chose to model the lifecycle first. Round 6 adds a bounded, exhaustive lifecycle explorer on the real reference kernel (LLD C13.29): every sequence of up to four of 18 lifecycle steps from three starting worlds, with ground-truth safety properties S1 to S6 and a no-dead-end property P1.

Before any round-6 fix, the explorer found three of the round-27 architecture bugs by itself (680 states from world A, 362 violations): the parallel-merge dead end (RV27-INT-f), a correct release refused after an unrelated drifted merge (RV27-INT-b) and a stale build shipped with new contents (RV27-INT-d).

| Finding | Class | Components | Round 6 change |
|---|---|---|---|
| RV27-P13-a accepting a constraint stales SPEC approvals | ARCH | C10, C06, C14 | SPEC approval binds the requirement only |
| RV27-INT-a UNKNOWN then RECONCILED merge never tree-checked | ARCH | C02, C15 | reconciliation records the tree check |
| RV27-INT-b unrelated in-flight merge blocks a built release | ARCH | C02, C15, C14 | release decision scoped to the release's merges |
| RV27-INT-c identical rebuild resolves an incident | ARCH | C16, C15 | needs a newer release with a later merged change that passed staging |
| RV27-INT-d artifact not bound to the composed tree | ARCH | C15, C13, C14 | build reports its tree; artifact identity never reused for another tree |
| RV27-INT-e rollback re-deploys without a release decision | ARCH | C16, C15 | rollback target must pass the decision, else ESCALATE |
| RV27-INT-f merge refused at I01 stays INTENDED | ARCH | C02, C11, C15 | executor aborts it (I08) and returns the request for re-integration |
| RV27-P17-a unmerged candidates count as repository code | LOCAL | C11, C19.5 | candidate files plus merged or indexed code only |
| RV27-P17-b sibling rule inside packages | LOCAL | C11 | sibling rule only outside packages |
| RV27-P17-c '@/' path alias | LOCAL | C11 | '@/' and '~/' map to src/ |
| RV27-P17-d C++ and Go imports unresolved | LOCAL | C11, C19.5 | C/C++ and Go rules; other languages UNMODELLED (risk R26) |
| RV27-P13-b scope survives an invalidated task | LOCAL | C10, C02.7 | dead tasks make the scope stale |
| RV27-P13-c automated check kinds | LOCAL | C13 | RULE and TEST |
| RV27-P25-a T17 keeps the restart counter | LOCAL | C02 | T17 resets it |

Not fixed, recorded as risks: no operation to re-scope or retire a constraint (R27); a DEPLOYED release whose dependency later becomes DENY gets no incident (R28); the explorer's own bounds (R29).

Cards corrected: P22 attribution card (ATTRIBUTE then ROLLBACK) is now ADAPTED with its deviation (counts 126 PRESERVED, 40 IMPROVED, 43 ADAPTED, 7 EXTENSION); P13.2 and P17.1 no longer overstate the check kinds and the import resolver.

After round 6, the following pass on simulated inputs:
* The lifecycle explorer at depth 4 on the final round-6 kernel: world A 736 states, world B 1,727 states, world C 1,225 states, 0 violations of S1 to S6 and P1 in each (the simulation re-runs all three worlds at depth 3).
* 181 of 181 K cases; 30 of 30 structural tests; 39 of 39 walk-through checks.
* The round-23 (46), round-24 (27), round-25 (27), round-26 (27) and round-27 (19, of which 5 INFO) regression cases. Harness edits: RV27-INT-d accepts a refusal at composition; four older control cases also accept an aborted merge as a refusal.
* The full simulation.

A fresh review decides next.

## Round 7 (after independent review round 28)

Verdict of round 28: **REJECT** (fresh reviewer, 10 December 2026; reported as given). 6 of its 8 attacks got through: 5 ARCHITECTURE bugs and 1 LOCAL defect, plus one LOCAL defect filed as INFO. The trend is 22 of 33, 13 of 19, 17 of 19, 17 of 20, 14 of 14, 6 of 8. The reviewer's judgement: the merge path is now consistent, but round 6 put the release decision into the release transitions and not into the executor that performs the deploy or into the canary rollback; the explorer could not see this because it never let a step happen between a transition and the executor's claim. Prateek chose to fix, deepen the explorer and review once more.

| Finding | Class | Components | Round 7 change |
|---|---|---|---|
| RV28-DEP-a flagged between L10 and the canary deploy | ARCH | C02, C15, C19.5 | executor re-runs the release decision at I01; refused deploy aborts and rolls back (L12) |
| RV28-DEP-b incident between L11 and the full deploy | ARCH | C02, C16, C15 | same |
| RV28-K10-a escalated incident does not suspend | ARCH | C16, C15 | ESCALATE suspends; it owns a repair item |
| RV28-RB-a canary rollback restores a refused release | ARCH | C15, C16, C02 | running releases re-decided after rollback and registry change; incident owns a refused one |
| RV28-P13-a constraint accepted after merge never checked | ARCH | C10, C13, C15, C14 | accepted mandatory constraints checked on the release tree |
| RV28-P17-b namespace directory shadows an installed package | LOCAL | C11 | only directories with `__init__.py` are internal packages |
| RV28-P17-a (INFO) import equal to a repository path | LOCAL | C11 | shortcut removed |

The explorer gained a fourth world, interleaved deploys, canary failures, lasting defects, its own record of the incidents it caused, deploy effects judged when performed, and property S7. Run against the round-6 kernel it finds four of the five architecture bugs by itself on four-step paths (LLD C13.30); the escalated-incident case was not reached in the part of world D explored.

After round 7, the following pass on simulated inputs:
* 181 of 181 K cases; 39 of 39 walk-through checks; the round-23 to round-28 regression cases; the audit and product-validation cases.
* The lifecycle explorer at depth 3 in all four worlds on the round-7 kernel (296, 634, 419 and 621 states in worlds A to D, 0 violations). Depth-4 runs on the round-7 kernel were not completed before review (Prateek, 17:15 UTC: review first to save time).
* The full simulation. The validator runs after the review.

A fresh review decides next.

## Round 8 (after independent review round 29): operations model and the effect x event table

Verdict of round 29: **REJECT** (fresh reviewer, 10 December 2026; reported as given). 10 of its 10 attacks got through: 8 ARCHITECTURE bugs and 2 LOCAL defects, plus three wrong refusals and INFO notes on the explorer (it called the kernel's review itself, missed steps, and a signature that dropped the dependency version) and on walk check X15. It also found that round 7 overstated one claim: the deployed-release review did not run when the registry changed; only the explorer called it. The trend is 22 of 33, 13 of 19, 17 of 19, 17 of 20, 14 of 14, 6 of 8, 10 of 10. Prateek chose to model the missing operations concepts, fix, run one fresh review and publish with its verdict, and set two rules: fix every place a rule applies, not the reported point, and never run the validator on a tree the reviewer rejected.

Why it kept recurring (our analysis, given to Prateek): each side effect re-checked some events at some points, and no table said which events each effect must see; each round patched the reported point, and our tests shared our blind spots. Round 8 therefore writes the effect x event table first (7 effects, 7 events, 49 cells, expected outcomes from the safety rules) and runs every cell as a check (LLD C13.31).

| Finding | Class | Components | Round 8 change |
|---|---|---|---|
| RV29-P13-a, P13-b manual constraint at release has no producer | ARCH | C10, C13, C15 | QA records the manual result for the merged tree (`record_merged_constraint_check`) |
| RV29-OPS-a registry change has no consumer | ARCH | C16, C19.5 | `operations_review` on every controller tick |
| RV29-OPS-b constraint accepted after deploy not checked on the running release | ARCH | C10, C16 | review on constraint acceptance |
| RV29-DEP-c rollback confirmed by the reconciler skips the review | LOCAL, class fixed | C02, C16 | review hangs on the serving-release change itself, whatever confirmed the rollback |
| RV29-INC-a suspension blocks the repair; a staged fix resolves the incident | ARCH | C16, C15, C03 | repairs deploy during suspension through an owned incident-to-repair-task link; resolution reads what is serving |
| RV29-SRV-a no serving concept; superseded releases get incidents | ARCH | C15, C16 | serving release and history; rollback target is the previous serving release |
| RV29-P17-b one admitted version per module | ARCH | C19.5, C15 | each release decided against its own dependency lock |
| RV29-REL-a no release order | ARCH | C15 | a release older than the serving one cannot go to production |
| RV29-P17-a notebooks and shebang scripts unmodelled | LOCAL | C11 | Python rules apply |

Found by our own checks while fixing (same classes, other places): production health could not run after a requirement change (table); the review ran one step before the serving release changed; a fix merged before a late incident could not count as its repair; any later change counted as a repair (round-26 regression row); a later change to the same files hid the repair from the release; a stale build reusing the artifact got a production incident no repair could clear (explorer); the walk's independent repair check had the same weak rule. All fixed (LLD C13.31). Open: the repair link is declared by the incident's repair task, not proven to address the failure (R30).

After round 8, the following pass on simulated inputs:
* 181 of 181 K cases; 39 of 39 walk-through checks; 49 of 49 effect x event cells; the round-23 to round-29 regression cases (round 29: 17 of 17 rows); structural 30 of 30; the audit and product-validation cases.
* The lifecycle explorer at depth 3 in all four worlds on the round-8 kernel (353, 747, 495 and 734 states in worlds A to D, 0 violations). Run against the round-7 kernel, it finds "suspension blocks the repair" (P1) and "flagged release left serving with no owner" (S7) in one step. Depth 4 was not run.
* The full simulation (PASS, 1,860 s). The validator was not run on this tree: the round-30 reviewer rejected it (Prateek's rule, 18:26 UTC).

**Independent review round 30: REJECT** (fresh reviewer, 10 December 2026; reported as given). 6 of its 6 attacks got through: 4 ARCHITECTURE bugs (one a wrong refusal of correct work) and 2 LOCAL defects, plus 9 INFO cases. The trend is 22 of 33, 13 of 19, 17 of 19, 17 of 20, 14 of 14, 6 of 8, 10 of 10, 6 of 6. It rated K01 to K09 and K11 COVERED, K10 PARTIAL (honestly labelled) and K12 PLANNED (honestly labelled); P17 stays PARTIAL. All earlier suites (rev23 to rev29), the table, K cases and the walk passed in its own run; its simulation run passed. It did not run the validator, and neither did we: per Prateek's rule the validator does not run on a rejected tree, so the validator figures in document 12 are from the round-6 tree.

| Finding | Class | Components | Status |
|---|---|---|---|
| RV30-INC-b the incident's OPERATIONS task may not submit task_graph.update, so no repair task can be created in scope; a suspending health incident is never repaired or resolved | ARCH (wrong refusal) | C16, C03, proposal-kinds contract | OPEN (R31) |
| RV30-CAN-a only the serving release is re-decided; a confirmed canary keeps a newly flagged package; a refused L11 does not roll back | ARCH | C16, C15, C02 | OPEN (R31) |
| RV30-RB-a rollback restores a release whose health incident was resolved by a later repair | ARCH | C16, C15 | OPEN (R31) |
| RV30-P13-c task-scoped constraints read on the scoped task's tree, not the release tree | ARCH | C10, C11, C15 | OPEN (R31) |
| RV30-REL-b release order by controller clock; same-tick releases unordered | LOCAL | C15 | OPEN (R31) |
| RV30-P17-c .wsgi, .cgi, .sh with Python shebang, .pyx: Python to the edit guard, UNMODELLED to the resolver (RV29-P17-a fixed only at the reported point) | LOCAL | C11, aci | OPEN (R31) |

Claims the reviewer found false or overstated, corrected in this publication: the repair link "only that task can add REPAIR tasks" (no task can); "checked on the release tree" (not for scoped constraints); the release-order sentence (not for same-tick releases); the shebang wording (the code ignores the first line); the explorer's P1 and the walk's X15 are not evidence that repair works (P1 uses the internal `K.create` fixture; no walk flow opens an incident); the explorer has 24 steps, not 21, and runs at depth 3. Draft.6 is published with this verdict, as Prateek chose at 18:20 UTC; the round-30 findings are not fixed.

## Earlier corrections preserved

The F, G, H and J corrections are unchanged; the architecture regression check (document 23) shows no requirement, mandatory-control flag, schema, LLD section, guard predicate or state-machine transition of draft.4 or draft.5 was lost. J08 (formal model checking), J11 (real research-to-code slice) and J12 (controlled evaluations) remain open by definition and are not claimed complete.

## Independent review of draft.6

**Verdict: REJECT** (fresh reviewer, round 23, 10 December 2026; it had not seen our reasoning). Reported as given.

The reviewer wrote 33 attack cases (`tools/asmh_ref/rev23_attacks.py`, kept as an open attack file, not yet part of the simulation): 22 bypass draft.6 fixes through in-scope surfaces (one of them a false REJECT), plus 13 INFO cases. Its runs on its own copy: K cases 134/134 pass; simulation PASS; regression script 0 lost against draft.4 and draft.5. It did not run the validator (ours: 20/20 checks, 157/157 negative tests).

| Bypass | Item | What happens |
|---|---|---|
| RV23-K04-a | K04 | Foundation classification set after the manifest exists is not bound to the candidate's files; an app change merges with no product session |
| RV23-K06-a to e | K06 | gRPC/protobuf API change COMPATIBLE without a wire-format analyzer; missing or OTHER binding fails open; a Java or TypeScript tool's report accepted for C++ or Python; a later COMPATIBLE report overwrites a BREAKING one |
| RV23-K07-a | K07, P06 | Obligation source is a manifest field defaulting to QA_AUTHORED, so unlabelled candidate checks cover criteria alone |
| RV23-K07-b to d | K01, K07, round 21 | A stateful product that persists nothing reaches DEPLOYED when the manifest omits STATE_MODEL; round-21 APV-a to c re-open the same way |
| RV23-CE4-a | Counterexample 4 | False REJECT: a stateless conversion service is refused unless it adds a write-restart obligation |
| RV23-P22-a to c | P22 | Under-sampled or aborted regressions are not attributed; `evaluate_harness_candidate` never calls `attribute_manifest` |
| RV23-P23-a | P23 | An empty change-file list skips the executed-code check |
| RV23-P24-a, b | P24 | Edit guard is syntax-only (no F821, F831 and similar); non-.py Python files unguarded |
| RV23-P25-a to c | P25 | Confidence 1.5, True or inf accepted; a self-declared HUMAN label with confidence 0.05 wins |
| RV23-P26-a, b | P26 | IPv4-mapped and NAT64 IPv6 forms and documented metadata aliases are fetched when allow-listed |

Ratings: K05, K08, K09 COVERED; K12 COVERED as planned; K06 MISSING in substance; K01 to K04, K07, K10, K11 PARTIAL. Counterexamples: UI-only control and list 500 COVERED; transform and read-only dependency PARTIAL. Round-21 bypasses: J01-a to d and J04-a, b COVERED; APV-a to c PARTIAL.

Fidelity sample (P01, P06, P09, P10, P13, P18, P22, P24, P26): agreed with P01 (most), P13, P18, P06 granularity and context, P09 install, P10 weights. Judged overstated: P06 "evaluator writes its own checks", P22 attribution and regression enforcement, P23 stage-3 card, P24 edit guard, P26 metadata floor; minor mislabels in P09 static review and P10 code review (PRESERVED with adaptations). It judged 8 of the 10 draft.5 WEAKENED mechanisms plausibly restored, but not P06 role boundaries or P01 Runtime.check for stateful products, and the optional shadow model an unlabelled weakening against draft.5.

Document claims it found false, now corrected in this package: the README list of mechanisms "executed in the reference kernel" (only some are on kernel paths); LLD "the candidate's own suite never covers a criterion alone"; LLD "IPv6 spellings are refused"; K06 and K07 "FIXED"; the regression report's silence on the manifest deciding STATE_MODEL; stale C13.23 text on code-only merges and on PRODUCTION_HEALTH. The K statuses above now follow the reviewer's ratings. It found no production-readiness, state-of-the-art, compliance, superiority, IMPLEMENTED or RUNTIME_VERIFIED claim, and J08, J11 and J12 are stated as open.

What we did after the review: first corrected the documents (the K statuses above follow the reviewer). Then, in round 2, fixed the four root causes in the design and the reference kernel and added the integration walk-through (see the round 2 section above and LLD C13.25). Risk R20 stays OPEN until a fresh review.

Round 24 (fresh review of round 2): REJECT, 13 of 19 attacks through (6 LOCAL, 7 ARCH); see the round 3 section above.
