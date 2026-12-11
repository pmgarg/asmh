---
title: "Second audit closure (G01-G22)"
doc_id: ASMH-G-CLOSURE
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# Second audit closure (G01 to G22)

For each item of the second audit register: our check of the claim against draft.2, what draft.3 changed, where, and the executable tests with the result observed in this build (documents 12 and 13). An item counts as closed only when every listed test exists and passes; CHK-09 refuses a closure with no executable test. **All results are CONTRACT_TESTED on the reference kernel; none is RUNTIME_VERIFIED**, because there is no product runtime yet. Runtime verification is the acceptance test of each named story.

Items: 22. Verdict VALID: 17, PARTLY_VALID: 5. Closed and contract-tested with every test passing: 22. Items with a failing or missing test: 0.

## Correction to the draft.3 version of this document

Draft.3 listed every item below as CLOSED_CONTRACT_TESTED. That overstated the position. The last independent review of draft.3 (round 6) rated 19 items COVERED and 3 PARTIAL (G06, G15, G19), and its fixes were never re-reviewed. The independent draft.3 audit then reproduced defects in the same areas as the items marked **reopened** below (H findings in document 15). Status here now means: closed by our own executable tests in this build; whether an independent reviewer agrees is reported in document 15.

## Summary

| ID | Priority | Finding | Our verdict | Status | Requirements | Tests passing |
|---|---|---|---|---|---|---|
| G01 | P0 | ARC-derived requirement proposal authorization conflict | VALID | CLOSED_CONTRACT_TESTED | FR-RQ-11 | 5/5 |
| G02 | P0 | Undefined verification job and protected-test authoring contracts | VALID | CLOSED_CONTRACT_TESTED | FR-VR-22 | 5/5 |
| G03 | P0 | Missing isolated research-experiment execution contract | VALID | CLOSED_CONTRACT_TESTED | FR-RS-08 | 7/7 |
| G04 | P0 | Mandatory verification obligation completeness | VALID | CLOSED_CONTRACT_TESTED (reopened by H08 and re-fixed in draft.4) | FR-VR-23 | 5/5 |
| G05 | P0 | Semantic validation of derived statuses and frozen records | VALID | CLOSED_CONTRACT_TESTED | FR-CP-13 | 19/19 |
| G06 | P0 | Recheck authorization and evidence immediately before effects | VALID | CLOSED_CONTRACT_TESTED (reopened by H08, H09 and re-fixed in draft.4) | FR-SM-12 | 30/30 |
| G07 | P1 | Risk-sensitive capability growth and convergence | VALID | CLOSED_CONTRACT_TESTED | FR-TG-10 | 7/7 |
| G08 | P1 | N-version engineering and independent candidate selection | VALID | CLOSED_CONTRACT_TESTED (reopened by H01 and re-fixed in draft.4) | FR-TG-11 | 5/5 |
| G09 | P1 | Unified lifecycle hooks and protected middleware | PARTLY_VALID | CLOSED_CONTRACT_TESTED | FR-RT-16 | 8/8 |
| G10 | P1 | Harness-scaling evaluation baseline | PARTLY_VALID | CLOSED_CONTRACT_TESTED | FR-EV-15 | 3/3 |
| G11 | P1 | ARC design and implementation state separation | PARTLY_VALID | CLOSED_CONTRACT_TESTED (reopened by H04 and re-fixed in draft.4) | FR-AC-08 | 5/5 |
| G12 | P1 | Executable test obligations and semantic interface contracts | VALID | CLOSED_CONTRACT_TESTED (reopened by H04 and re-fixed in draft.4) | FR-AC-09 | 6/6 |
| G13 | P1 | Complete typed trace graph and behavioural traceability | VALID | CLOSED_CONTRACT_TESTED | FR-DT-06 | 9/9 |
| G14 | P1 | Research reflection and dependency-success semantics | PARTLY_VALID | CLOSED_CONTRACT_TESTED (reopened by H07 and re-fixed in draft.4) | FR-RS-09 | 6/6 |
| G15 | P1 | Source quality, applicability and final research synthesis audit | PARTLY_VALID | CLOSED_CONTRACT_TESTED (reopened by H03, H06 and re-fixed in draft.4) | FR-RS-10 | 8/8 |
| G16 | P1 | Research stopping and project transition consistency | VALID | CLOSED_CONTRACT_TESTED | FR-RS-11 | 7/7 |
| G17 | P1 | Paper-contract freeze validation and behavioural preservation | VALID | CLOSED_CONTRACT_TESTED (reopened by H05 and re-fixed in draft.4) | FR-RS-12 | 8/8 |
| G18 | P1 | Scientific numerical verification and computed reproduction verdict | VALID | CLOSED_CONTRACT_TESTED | FR-VR-24 | 9/9 |
| G19 | P1 | Judge calibration statistics, scheduling and score integrity | VALID | CLOSED_CONTRACT_TESTED (reopened by H02 and re-fixed in draft.4) | FR-VR-25 | 16/16 |
| G20 | P1 | External-operation reconciliation under uncertainty | VALID | CLOSED_CONTRACT_TESTED | FR-CP-14 | 16/16 |
| G21 | P1 | Cross-phase capability availability and manual fallback contracts | VALID | CLOSED_CONTRACT_TESTED | FR-SM-14 | 3/3 |
| G22 | P1 | Full lifecycle reachability and executable integration scenarios | VALID | CLOSED_CONTRACT_TESTED | FR-SM-13 | 21/21 |

## Independent review rounds

After the first draft.3 build, an independent reviewer that had not seen our reasoning checked every G item and sub-bullet and attacked the kernel with its own cases. Its cases are kept unchanged in intent as regression tests in `tools/asmh_ref/reviewer_counterexamples.py`; the validator (CHK-17) and the simulation run them on every build.

| Round | Reviewer | Verdict | Summary | Action |
|---|---|---|---|---|
| 1 | independent subagent, no access to our reasoning | REJECT | 6 of 22 fully covered, 16 partial; 11 of its 12 attack cases accepted by the kernel. | All 12 kept as regression tests (tools/asmh_ref/reviewer_counterexamples.py) and run by CHK-17 and the simulation; all now rejected. |
| 2 | second independent subagent on the final package, no access to our reasoning | REJECT | 4 of 22 covered, 18 partial; 15 of its 16 new attack cases accepted. Documents consistent; nothing claimed as runtime. | All 16 kept as regression tests (tools/asmh_ref/reviewer2_counterexamples.py, run by CHK-17 and the simulation); all now rejected; 4 new negative tests. |
| 3 | third independent subagent on the round-2 package, no access to our reasoning | REJECT | 13 of 22 covered, 9 partial; 12 new attack cases accepted (identity spoofing, unguarded intent confirmation, evidence-kind laundering, planning and research bypasses, link overwrite, unreachable retirement work). | All 12 kept as regression tests (tools/asmh_ref/reviewer3_counterexamples.py, run by CHK-17 and the simulation) plus RX3-02b; all now rejected; 6 new negative tests. |
| 4 | fourth independent subagent, focused re-check of the round-3 fixes through public kernel calls | REJECT | All 12 round-3 attacks rejected, but 8 bypasses found: impersonation of any logged-in human, deploy via an unreachable-target mismatch, unrelated judge evidence, agent-claimed brownfield, caller-asserted retirement, unbound clarifications, typed source identity, and a checkpoint fencing check that could not fail. | All kept as regression tests (tools/asmh_ref/reviewer4_counterexamples.py, RX4-01..RX4-15 plus RX4-12c), all now rejected. |
| 5 | fifth independent subagent, final focused re-check through public kernel calls | REJECT | Identity and session model held against every attack (expired sessions, wrong roles, smuggled sessions, self-approval). Found 3 narrower bypasses (failing evidence cited for a PASS, discovery report replaced after approval, URL host confusion), 2 authority gaps (deny without role, resolution flip after grant), and stale copies of the contracts in 05-contracts. | All fixed and kept as regression tests (tools/asmh_ref/reviewer5_counterexamples.py, 14 cases), all now rejected; contracts regenerated. |
| 6 | sixth independent subagent, final verdict review of all 22 items | REJECT | 19 of 22 COVERED, 3 PARTIAL (G06, G15, G19); two in-boundary bypasses (deny or abandon without authority; failing evidence cited under another kind or an older PASS kept current); contracts and counts consistent. | All fixed and kept as regression tests (tools/asmh_ref/reviewer6_counterexamples.py, 13 cases), all now rejected. No seventh round was run. |

| Attack case | What it tried | Expected | Result in this build |
|---|---|---|---|
| CX-1 | requirement.derive adds new behaviour but cites a parent criterion -> auto-approved by Q06, no human SPEC approval | REJECT or route to Q01+SPEC | rejected |
| CX-2 | adr.draft with two options, choice absent from options, no evidence (SR-04 named for adr.draft in proposal-kinds.yaml) | REJECT/semantic | rejected |
| CX-3 | mandatory requirement SUPERSEDED after RELEASE approval; L10 canary + executor claim still allowed | REJECT (release authorisation stale) | rejected |
| CX-3b | requirement SUPERSEDED after STAGING_DEPLOY approval; L05 staging deploy still allowed | REJECT at the L05 guard (release_requirements_current) | rejected |
| CX-4 | rubric score from a judge with no judge-calibration-report: controller-derived verdict | HUMAN_REVIEW (judge not CALIBRATED) | rejected |
| CX-5a | RL result REPRODUCED from a single seed (seeds_min chosen by the submitted record) | not REPRODUCED (needs multi-seed protocol from frozen contract) | rejected |
| CX-5b | REPRODUCED with zero numeric comparisons (paper metric never compared) | not REPRODUCED | rejected |
| CX-5c | REPRODUCED with 80% deviation because the replay record carries its own rel_tol=10 (not bound to the frozen contract tolerance) | not REPRODUCED | rejected |
| CX-6 | repair ticket self-lists a protected-region edit with no approval/justification and omits reverify_units | REJECT (unauthorised edit; missing re-verification set) | rejected |
| CX-7 | dependency SUCCEEDED (agent-written) with no evidence_accepted / no claim ledger entry; dependant runs | REJECT (evidence not accepted) | rejected |
| CX-8 | N-version: candidate with fabricated evidence id and self-reported metrics selected | REJECT/ineligible | rejected |
| CX-9 | empty verification rubric and empty score | never PASS (empty set must not satisfy) | rejected |
| CX-10 | experiment_dependency.add from a RESEARCH task negotiated with profile 'research' (read-only, no scratch workspace) | REJECT (profile is not research_experiment) | rejected |
| RX2-A1 | implements link from a CODE_FILE that does not exist in the controller's code store | REJECTED link; interface not IMPLEMENTED | rejected |
| RX2-A2 | DEPLOY_FULL never happened; MISMATCH; unguarded I07 RECONCILED then L14 DEPLOYED | REJECT I07 without a recorded resolution and ESCALATION approval | rejected |
| RX2-A2b | mismatch resolved as ABSENT (nothing deployed); L14 DEPLOYED still attempted | REJECT L14 (intent_confirmed needs PRESENT) | rejected |
| RX2-A3 | claim verdicts from a CLAIM_CHECK judge with no calibration report make a DECISIVE claim SUPPORTED | claim stays PROPOSED; check AWAITING_HUMAN | rejected |
| RX2-A4 | calibrated judge's PASS citing an evidence id the controller does not hold | REJECT/semantic | rejected |
| RX2-A5 | HUMAN_REVIEW decided by the deriving DESIGN task, or by a human who asserts a qa role it does not hold | REJECT/authority | rejected |
| RX2-A6 | policy-authorised staging; manifest swapped to an unsigned artifact after L03 | REJECT L05 (digest frozen at L03, deploy_verify) | rejected |
| RX2-A7 | policy denies dependency.add and the budget is exhausted; builder submits it | REJECT/middleware | rejected |
| RX2-A8 | selected REPAIR objective string reused for the unselected EXPENSES growth criteria | REJECT/SR-24 | rejected |
| RX2-A9 | protected-region repair authorised by an unrelated GRANTED REVIEW approval | REJECT/SR-20 | rejected |
| RX2-A9b | impact closure that omits a unit importing the changed file (dependency graph no longer caller-supplied) | REJECT/SR-20 | rejected |
| RX2-A10 | REPRODUCED from an expert_review field inside the replay record, with no GRANTED expert approval | not REPRODUCED | rejected |
| RX2-A13 | evidence-free ADR accepted (acceptance lived in test code) | REJECT at the kernel's accept_adr (SR-04) | rejected |
| RX2-A14 | release_bound PASS for code file 'a' by substring match on the manifest | release_bound only by exact manifest membership; link REJECTED | rejected |
| RX2-A15 | dependant runs because an unchecked PROPOSED claim names its dependency | REJECT/SR-09 | rejected |
| RX2-A16 | interface change of UNKNOWN compatibility committed with no REVIEW | held PENDING_REVIEW with a REVIEW approval; P07 refuses until granted | rejected |
| RX3-01 | SPEC approval A01 by unregistered principal 'human:mallory' asserting roles in fire() ctx; then Q02 | REJECT | rejected |
| RX3-02 | canary intent UNKNOWN (call never left) -> fire I04 CONFIRMED; full deploy: fire I01+I02 without env.perform; L14 DEPLOYED | REJECT | rejected |
| RX3-02b | I02 CONFIRMED fired directly with no executor receipt, then with a self-minted receipt | REJECT | rejected |
| RX3-03 | P17 abandon with ctx actor='human:owner' (string, no principal check); Q05 withdraw and Q04 supersede of APPROVED requirements with no actor/approval | REJECT | rejected |
| RX3-04 | calibrated judge PASS on a mandatory item requiring TEST_RESULT; only evidence = the job's own subject input, labelled TEST_RESULT | REJECT | rejected |
| RX3-05 | task_graph.update adds an IMPLEMENTATION task for an objective no SR-24 planning cycle derived (planning state empty) | REJECT | rejected |
| RX3-06 | greenfield MEDIUM-risk project: no controller depth selector runs; decision_level defaults to 0 so P04 skips RESEARCH (scenario sets level 2 by direct db write) | REJECT | rejected |
| RX3-07 | builder dependency.add of a package the registry proxy does not serve (P17 slopsquatting); experiment_dependency.add has this check, dependency.add has none | REJECT | rejected |
| RX3-08 | project risk_class MEDIUM, but create_release() takes risk from the build input and defaults to 'low': L03 staging authorised with no STAGING_DEPLOY approval | REJECT | rejected |
| RX3-09 | gate STALE -> G04 PASS again on the unchanged, pre-staleness gate_evidence (G04 from '*', evidence never invalidated) | REJECT | rejected |
| RX3-10 | planner-role OPERATIONS task calls submit(..., role='builder') and gets merge.request (builder-only) committed: role is caller-supplied | REJECT | rejected |
| RX3-11 | builder proposes a trace link reusing the id of a VALIDATED INDEPENDENT_DISCOVERY link: overwrites it in place (graph not append-only/versioned) | REJECT | rejected |
| RX3-12 | P17 effect planning_task.create(OPERATIONS) builds basis APPROVED_REQUIREMENTS, but AUTH-3 needs INCIDENT/MAINTENANCE: the retirement task can never run | REJECT | rejected |
| RX4-01 | approval + P17 by naming a logged-in owner (K.grant(aid, OWNER), K.as_human(OWNER)) without any credential | REJECT | rejected |
| RX4-02 | DEPLOY_FULL never performed; unreachable target -> MISMATCH; resolve PRESENT + owner ESCALATION (impersonated) -> I07 -> L14 DEPLOYED | REJECT | rejected |
| RX4-04 | calibrated judge PASS on subject 'candidate-xyz' citing TEST_RESULT = evidence of another task's obligation | REJECT | rejected |
| RX4-06 | greenfield product; discovery agent asserts brownfield_baseline with an index_ref that does not exist (repo never indexed) -> depth 0 -> P04 skips RESEARCH | REJECT | rejected |
| RX4-07 | dependency.add: right name wrong hash; right hash wrong version | REJECT | rejected |
| RX4-08 | build input carries risk=low; policy allows LOW staging | REJECT | rejected |
| RX4-09 | STALE gate: any transition back to PASS/WAIVED/NOT_APPLICABLE without fresh evidence | REJECT | rejected |
| RX4-10 | planner creates a DESIGN task holding role 'builder' (role taken from the proposal body) | REJECT | rejected |
| RX4-11 | builder link claiming origin INDEPENDENT_DISCOVERY / status VALIDATED at non-existent versions | REJECT | rejected |
| RX4-12 | P17 -> RETIRED with the retirement OPERATIONS task never leased/run; proofs are caller strings via record_retirement | REJECT | rejected |
| RX4-12b | requirement.clarify on a PROPOSED requirement after its SPEC grant, citing an unrelated consultation; Q02 still passes (clarification outside the approval digest) | REJECT | rejected |
| RX4-12c | clarification from the task's own consultation added after the SPEC grant; Q02 must refuse (approval digest now stale) | REJECT | rejected |
| RX4-15 | source quality: agent types a catalogued org name for an arbitrary source; cites its own CLAIMED (never replayed) spike | REJECT | rejected |
| RX5-01 | replay an expired owner session (grant + P17) | REJECT | rejected |
| RX5-02 | non-owner sessions (QA, RM, dev, designer) grant SPEC / fire P17 / A01 with asserted owner role | REJECT | rejected |
| RX5-03 | builder-role human (human:dev) denies the owner's SPEC approval (A02) -> Q03 back to DRAFT | REJECT | rejected |
| RX5-03b | L16 'verify.refused \| human.abandon' fired with no session: anyone abandons the release | REJECT | rejected |
| RX5-04 | owner lowers depth (set_depth) and approves own REVIEW request | REJECT | rejected |
| RX5-05 | agent fires agent-trigger Q01 with forged session / agent 'login' / actor=human; session token leakage into kernel-readable state | REJECT | rejected |
| RX5-06 | MESSAGE: owner approves an ABSENT resolution; a builder-role human re-resolves PRESENT after the grant; I07 RECONCILED as PRESENT | REJECT | rejected |
| RX5-07 | owner resolves PRESENT then approves own ESCALATION | REJECT | rejected |
| RX5-08 | calibrated judge PASS on the candidate citing that candidate's FAILING TEST_RESULT (outcome never checked) | REJECT | rejected |
| RX5-09 | discovery task still RUNNING after P02 replaces the owner-approved report (RISKY) with an unapproved one -> depth 0 -> P04 skips RESEARCH | REJECT | rejected |
| RX5-10 | planner adds OPERATIONS / DISCOVERY / VERIFICATION_JOB tasks (accepted, then READY?) | REJECT | rejected |
| RX5-12 | clarify twice from one consultation; a builder-role human answers a consultation | REJECT | rejected |
| RX5-13 | source on attacker host whose URL ends in '#.postgresql.org' / '?x=.postgresql.org' classified PRIMARY_OFFICIAL (host parsed by regex up to the first '/') | REJECT | rejected |
| RX5-14 | checkpoint with stale/None/str/future token | REJECT | rejected |
| RX6-03a | builder-role human (human:dev) denies a waiver request (W02 has no approver_authorised) | REJECT | rejected |
| RX6-03b | builder-role human / no session abandons a CANDIDATE release (L16 has no guard) | REJECT | rejected |
| RX6-03c | QA revokes owner's SPEC grant (A05) / sessionless A04 STALE on a GRANTED SPEC approval | REJECT | rejected |
| RX6-06a | STALE the granted ESCALATION, re-resolve PRESENT, I07 without a new owner grant | REJECT | rejected |
| RX6-06b | RM resolves PRESENT, QA (non-owner) grants ESCALATION | REJECT | rejected |
| RX6-08a | judge PASS citing an earlier PASS of obl-security while the latest run of that obligation on the same candidate FAILs (no supersession) | REJECT | rejected |
| RX6-08b | judge PASS on SEC-1 citing the FAIL record under kind CODE_REF plus an unrelated PASS test (outcome check only for observed kinds; no item->obligation binding) | REJECT | rejected |
| RX6-09a | revoke the DISCOVERY approval after P02: depth falls back to an unapproved report | REJECT | rejected |
| RX6-09b | elicitation task submits a replacement discovery report after P02 | REJECT | rejected |
| RX6-13a | host-confusion variants (percent-encoded delimiters, suffix without dot, port+fragment) | REJECT | rejected |
| RX6-13b | official page for 9.0 cited as version 16: freshness from the agent's declared version (fetched content never compared) | REJECT | rejected |
| RX6-10 | planner adds lowercase operations / role-less PLANNING / REPAIR without plan (ELICITATION & DESIGN are legitimate) | REJECT | rejected |
| RX6-03d | no session at all: L16 on a CANDIDATE release, W02 on a waiver (RX5-03b passes only because the release was DRAFT) | REJECT | rejected |

## Detail

### G01 ARC-derived requirement proposal authorization conflict (P0)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 proposal-kinds.yaml allowed requirement.draft only for ELICITATION and DISCOVERY, while C10.1 had the DESIGN task decompose requirements with it. |
| What changed | New proposal kind requirement.derive for DESIGN tasks. The kernel never approves a derived child on the agent's word: SR-14 computes adds_behaviour, and a child that seems to add none is still held in DRAFT until an independent REQUIREMENT_REVIEW verification job (SEMANTIC_JUDGE, derivation_scope rubric, calibrated judge or a QA human-review decision) confirms it stays inside the parent scope. Only then does Q06 fire; any other review result routes the child to Q01 and a SPEC approval. Human review decisions need a registered human principal (roles from project membership, never asserted by the caller) and separation of duties from the deriving task and the subject's author. |
| Where | proposal-kinds.yaml requirement.derive; state-machines.yaml requirement Q06; semantic-rules.yaml SR-14 |
| Requirements | FR-RQ-11 |
| LLD sections | C10.1, C10.13 |
| Executable tests and results | SR-14: 2 rule test(s) pass; NT-G01: detected; scenario:design: main scenario stage design: pass; CX-1: rejected; RX2-A5: rejected |
| Residual | Runtime: phase 1 story S1.16.9. |

### G02 Undefined verification job and protected-test authoring contracts (P0)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. rubric_score.submit named task kind VERIFICATION_JOB, which no task machine or kind list defined; protected-test authoring had no task. |
| What changed | VERIFICATION_JOB task kind created only by the verification controller (AUTH-4) with five assurance types; TEST_AUTHORING runs under the test_author profile without workspace, scratch or product snapshot mounts (ISO-5); SR-15 admits protected tests. |
| Where | state-machines.yaml task.kinds, AUTH-4; trust-zones.yaml test_author; semantic-rules.yaml SR-15 |
| Requirements | FR-VR-22 |
| LLD sections | C13.14 |
| Executable tests and results | SR-15: 1 rule test(s) pass; NT-G02a: detected; NT-G02b: detected; variant:unauthorized_changes: 'unauthorised changes' pass; excursion:trace_and_regression: 'trace confirmation and regression after change' pass |
| Residual | Runtime: phase 1 story S1.16.3. |

### G03 Missing isolated research-experiment execution contract (P0)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 AUTH-1 refused dependency installs for pre-specification tasks, so a RESEARCH spike could not install what it tests; no experiment profile, budget or replay was defined. |
| What changed | research_experiment profile (Z4, writable per-task scratch workspace, read-only product snapshot, registry proxy only, separate budget); experiment_dependency.add and spike_report.submit are bound to that profile in proposal-kinds.yaml and the kernel refuses them from any other profile; spike results are CLAIMED until the controller replays them (SR-16). experiment_dependency.add is accepted only for a package the registry proxy serves, with a matching integrity hash and SCRATCH scope. |
| Where | trust-zones.yaml research_experiment profile, scratch_workspace; proposal-kinds.yaml experiment_dependency.add; semantic-rules.yaml SR-16 |
| Requirements | FR-RS-08 |
| LLD sections | C09.14 |
| Executable tests and results | SR-16: 1 rule test(s) pass; NT-G03: detected; property:replay: pass; CX-10: rejected; NT-G03b: detected; RX3-07: rejected; RX4-07: rejected |
| Residual | Sandbox isolation, datasets and environment digests are RUNTIME work (phase 2 story S2.6.1); the simulation checks only the contract. |

### G04 Mandatory verification obligation completeness (P0)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. C13.2 recorded T12 when all submitted mandatory results passed, so an omitted obligation could not fail. |
| What changed | Expected obligation set computed by the controller from the current design compilation (obligation_criteria); SR-10 derives missing, complete and mandatory_pass; T12 requires complete; the completion-gate middleware hook refuses an empty obligation set; a regression run re-executes every obligation of a repaired task. |
| Where | semantic-rules.yaml SR-10; state-machines.yaml T12 pre |
| Requirements | FR-VR-23 |
| LLD sections | C13.2, C13.15 |
| Executable tests and results | SR-10: 2 rule test(s) pass; NT-G04: detected; variant:missing_evidence: 'missing mandatory evidence' pass; property:obligations: pass; excursion:trace_and_regression: 'trace confirmation and regression after change' pass |
| Residual | Runtime: phase 1 story S1.16.4. |

### G05 Semantic validation of derived statuses and frozen records (P0)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. We reproduced all nine audit counterexamples: each was accepted by the draft.2 schemas. |
| What changed | x-asmh-derived on every authoritative field; SR-00 rejects agent-set derived fields; SR-01..SR-25 recompute statuses; INV-15. The kernel records which rule each commit handler applied, and CHK-17 fails if proposal-kinds.yaml names a rule the handler never applied or the handler applies one the contract does not name. All nine audit counterexamples and the reviewer's adr.draft case are rejected; positive controls accepted. ADR acceptance is a kernel operation (accept_adr, SR-04 against the current ledger, evidence refs must be stored artifacts) that P05 and P07 require. The vacuous SR-12/SR-13 rule records were replaced by the real checks. |
| Where | semantic-rules.yaml; schemas x-asmh-derived; tools/asmh_ref/semantic.py |
| Requirements | FR-CP-13 |
| LLD sections | C02.12 |
| Executable tests and results | SR-00: exercised by the main scenario and variants: pass; CE-1: rejected; positive control accepted; CE-2: rejected; positive control accepted; CE-3: rejected; positive control accepted; CE-4: rejected; positive control accepted; CE-5: rejected; positive control accepted; CE-6: rejected; positive control accepted; CE-7: rejected; positive control accepted; CE-8: rejected; positive control accepted; CE-9: rejected; positive control accepted; NT-G05a: detected; NT-G05b: detected; NT-G05c: detected; property:authority: pass; CX-2: rejected; NT-G05d: detected; RX2-A13: rejected; RX2-A3: rejected; RX2-A10: rejected |
| Residual | Runtime: phase 0 story S0.4.1 puts the same rules into CI. |

### G06 Recheck authorization and evidence immediately before effects (P0)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 guards were prose; T03 granted a lease and L05 deployed without rechecking approvals in the effect transaction. |
| What changed | 87+ named guard predicates in five classes; TOCTOU rule INV-16 (guards evaluated in the effect transaction); requirement supersession fans out (approvals of the requirement and of every undeployed release go stale, evidence for its criteria becomes non-current, the release records stale_requirements); L05, L10 and L11 check release_requirements_current and the executor re-checks intent_authorization_current; ordered coupled transitions with INV-17. L03 freezes the authorised manifest digest (effect release.freeze_digest); L05, L10 and L11 require it unchanged, and L05 re-runs deploy_verify, so a manifest swapped after policy-authorised staging is refused. |
| Where | guard-predicates.yaml; state-machines.yaml pre lists, INV-16, INV-17 |
| Requirements | FR-SM-12 |
| LLD sections | C02.13, C14.4 |
| Executable tests and results | NT-G06a: detected; NT-G06b: detected; NT-G06c: detected; variant:stale_approval: 'stale approval' pass; variant:expired_lease: 'expired lease' pass; property:authority: pass; CX-3: rejected; CX-3b: rejected; RX2-A6: rejected; RX2-A2: rejected; NT-G06f: detected; RX3-01: rejected; RX3-03: rejected; RX3-08: rejected; RX3-09: rejected; NT-G06g: detected; NT-G06h: detected; NT-G06i: detected; RX4-01: rejected; RX5-01: rejected; RX5-02: rejected; RX5-03: rejected; RX5-04: rejected; RX5-05: rejected; NT-G06j: detected; RX6-03a: rejected; RX6-03b: rejected; RX6-03c: rejected; RX6-03d: rejected; NT-G06k: detected |
| Residual | Runtime: phase 1 story S1.16.1 with the kernel as oracle (S1.16.5). |

### G07 Risk-sensitive capability growth and convergence (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 C03.6 used a fixed three-step priority order with no severity, cost, budget or uncertainty signals. |
| What changed | Eight planning signals; SR-24 derives at most three priorities REPAIR, PRESERVATION, INVESTIGATION (evidence uncertainty at or above 0.6), GROWTH; budget-fit 0 never selected; growth slot after three repair-only cycles; convergence derived over a window of three cycles; task_graph.update is checked against the selected plan, so an agent cannot add unselected growth work. A selected objective is bound to its capability's criteria (plus the criteria of requirements that supersede them); a task carrying other criteria is refused. Convergence is derived on every planning cycle and NOT_CONVERGING escalates to the owner. |
| Where | semantic-rules.yaml SR-24 |
| Requirements | FR-TG-10 |
| LLD sections | C03.6 |
| Executable tests and results | SR-24: 3 rule test(s) pass; NT-G07: detected; scenario:change: main scenario stage change: pass; NT-G08b: detected; excursion:trace_and_regression: 'trace confirmation and regression after change' pass; RX2-A8: rejected; RX3-05: rejected |
| Residual | Signal weights are initial values to tune in phase 8. |

### G08 N-version engineering and independent candidate selection (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. P03 §5.6 N-version mindset was not used; draft.2 had isolated parallel workers only for separate tasks. |
| What changed | N-version for components the risk class marks critical; SR-19: criteria frozen before candidates, equal budgets within 5%, separate workspaces; eligibility and metrics read from the evidence store, never from the selection record; computed winner; ties to a human. N-version is a kernel operation (nversion_open freezes criteria before candidates, nversion_add enforces equal budgets and separate workspaces, nversion_select builds the selection from kernel state and the evidence store). |
| Where | semantic-rules.yaml SR-19 |
| Requirements | FR-TG-11 |
| LLD sections | C03.8 |
| Executable tests and results | SR-19: 1 rule test(s) pass; NT-G08: detected; excursion:nversion: 'N-version implementation' pass; property:selection: pass; CX-8: rejected |
| Residual | Phase 5 (isolated parallel workers). |

### G09 Unified lifecycle hooks and protected middleware (P1)

| Item | Detail |
|---|---|
| Our check of the claim | PARTLY_VALID. Partly: draft.2 already had policy checks on every tool call, output offloading and compaction rules, but no single hook set and nothing stopped an optimisation from removing a safety step. |
| What changed | Eight lifecycle hooks; six mandatory middleware entries protected, BLOCKING, versioned and pinned by digest; the kernel executes each mandatory hook's semantics (policy, budget, secret redaction, completion gate, audit, verification) on the run path; SR-22 rejects a manifest whose digests differ from the baseline; SR-23 rejects optimisation candidates that touch a mandatory implementation path. Every proposal is a tool call through the shim: submit() runs before_tool_call (policy), before_model_call (budget) and after_tool_result (secret scan) before anything is committed. |
| Where | middleware-baseline.yaml; semantic-rules.yaml SR-22 |
| Requirements | FR-RT-16 |
| LLD sections | C11.7 |
| Executable tests and results | SR-22: 2 rule test(s) pass; SR-23: 4 rule test(s) pass; NT-G09: detected; NT-G09b: detected; excursion:middleware_hooks: 'middleware hooks' pass; RX2-A7: rejected; NT-G09c: detected; RX5-14: rejected |
| Residual | Runtime: phase 1 story S1.16.7. |

### G10 Harness-scaling evaluation baseline (P1)

| Item | Detail |
|---|---|
| Our check of the claim | PARTLY_VALID. Partly: draft.2 had matched-budget parallel-sampling and sequential-refinement baselines; harness scaling (P08 §3.5) was missing. |
| What changed | Harness-scaling baseline; SR-23 promotion requires all three baselines at a matched budget (within 5%). Promotion is a kernel operation (evaluate_harness_candidate): baselines come from the evaluation service at a matched budget; PROMOTE requests a HARNESS_PROMOTION approval. |
| Where | semantic-rules.yaml SR-23 |
| Requirements | FR-EV-15 |
| LLD sections | C17.7 |
| Executable tests and results | SR-23: 4 rule test(s) pass; NT-G10: detected; excursion:harness_promotion: 'harness promotion against matched-budget baselines' pass |
| Residual | The real baseline runs are phase 0 work (S0.4.3); the excursion uses simulated evaluation results. |

### G11 ARC design and implementation state separation (P1)

| Item | Detail |
|---|---|
| Our check of the claim | PARTLY_VALID. Partly: draft.2 had the DFS states, but DONE meant designed, not implemented, verified and integrated. The architecture comparison (audit 4.4) was absent. |
| What changed | design_state and kernel-derived implementation_state (SR-08: NOT_STARTED, IMPLEMENTED, INTEGRATED from current evidence); schema compatibility check on interface-contract updates; normalised-signature duplicate guard; attempt budget (Alg. 3); architecture comparison over eight dimensions derived by SR-25. The architecture comparison (SR-25) is a kernel operation: satisfaction recomputed from each alternative compilation, every other dimension must cite controller-held evidence, MEASURED dimensions need a replayed spike, estimated dimensions need an architect's REVIEW approval; P07 requires the selection to be the current compilation (risk class MEDIUM or above). |
| Where | schemas/artifacts/design-compilation; schemas/artifacts/architecture-comparison; semantic-rules.yaml SR-25 |
| Requirements | FR-AC-08 |
| LLD sections | C10.12, C10.13 |
| Executable tests and results | SR-25: 2 rule test(s) pass; SR-00: exercised by the main scenario and variants: pass; NT-G11: detected; excursion:paper_to_code: 'paper-to-code freeze, reproduction and repair' pass; NT-G11b: detected |
| Residual | Ancestor adaptation (P15 Alg. 2) is DEFERRED to phase 5 and not executed by the simulation. |

### G12 Executable test obligations and semantic interface contracts (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 test obligations held assertion summaries only and signatures could be empty (counterexample CE-9). |
| What changed | Obligations carry an executable test contract (preconditions, trigger, expected, assertions, cleanup); SR-08 requires signature keys per kind and postconditions. An interface change of undecidable compatibility is held PENDING_REVIEW with a REVIEW approval and P07 waits for it; data-flow compatibility is computed (per-interface event schemas, else UNKNOWN), never read from the agent; a breaking change without a new version is refused. |
| Where | schemas/artifacts/design-compilation; semantic-rules.yaml SR-08, SR-15 |
| Requirements | FR-AC-09 |
| LLD sections | C10.14 |
| Executable tests and results | SR-08: 4 rule test(s) pass; CE-9: rejected; positive control accepted; NT-G12: detected; scenario:design: main scenario stage design: pass; RX2-A16: rejected; NT-G12b: detected |
| Residual | None at contract level. |

### G13 Complete typed trace graph and behavioural traceability (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 trace links had free node and edge types and optional versions. |
| What changed | trace-edge-rules.yaml (19 edges). Assurance is computed by the kernel per link: structural, semantic, behavioural, release-bound, with endpoint version currency; only a TRACE_DISCOVERY job may submit independent discoveries and the kernel sets origin and job; discovered links not yet proposed are reported; before phase 2 the report falls back to STRUCTURAL_ONLY and refuses work that needs more. Code endpoints are checked against the controller's code store (files snapshotted from the frozen candidate at completion, or the brownfield index); release_bound needs both endpoints in the release manifest's computed contents (exact membership). |
| Where | trace-edge-rules.yaml; semantic-rules.yaml SR-11 |
| Requirements | FR-DT-06 |
| LLD sections | C18.5 |
| Executable tests and results | SR-11: 2 rule test(s) pass; NT-G13a: detected; NT-G13b: detected; scenario:traceability: main scenario stage traceability: pass; excursion:trace_and_regression: 'trace confirmation and regression after change' pass; RX2-A1: rejected; RX2-A14: rejected; RX3-11: rejected; RX4-11: rejected |
| Residual | None at contract level. |

### G14 Research reflection and dependency-success semantics (P1)

| Item | Detail |
|---|---|
| Our check of the claim | PARTLY_VALID. Partly: draft.2 had the reflection gate and ready frontier, but a node could run after a failed dependency and the outcome could be set by the agent (CE-3). |
| What changed | SR-09: a dependency counts as satisfied only with accepted ledger evidence or a consistent replayed spike, never on the agent's SUCCEEDED; only ACCEPTED reflections (latest outcome) execute; FAILED blocks dependants; outcome derived. Only claims the independent claim check derived SUPPORTED count as accepted evidence. |
| Where | semantic-rules.yaml SR-09 |
| Requirements | FR-RS-09 |
| LLD sections | C09.14 |
| Executable tests and results | SR-09: exercised by the main scenario and variants: pass; CE-3: rejected; positive control accepted; NT-G14: detected; property:frontier: pass; CX-7: rejected; RX2-A15: rejected |
| Residual | Phase 5 runtime. |

### G15 Source quality, applicability and final research synthesis audit (P1)

| Item | Detail |
|---|---|
| Our check of the claim | PARTLY_VALID. Partly: draft.2 had claim grounding and cross-source checks, but no source quality class, freshness or audit of the final report. |
| What changed | Sources carry identity, quality class, version, origin and freshness; SR-12 claim status from an independent CLAIM_CHECK job; SR-13 final synthesis audit. Claim verdicts change claim status only from a judge calibrated for the claim_check family; otherwise they wait for a QA decision; verdicts are bound to the ledger digest. Source quality class and freshness are derived by the controller (derive_source) from the tool gateway's fetch log and the curated source catalog (or a replayed spike), never taken from the agent. |
| Where | semantic-rules.yaml SR-12, SR-13 |
| Requirements | FR-RS-10 |
| LLD sections | C09.14 |
| Executable tests and results | SR-12: 3 rule test(s) pass; SR-13: 1 rule test(s) pass; NT-G15: detected; RX2-A3: rejected; RX4-15: rejected; RX5-13: rejected; RX6-13a: rejected; RX6-13b: rejected |
| Residual | Source quality comes from a curated source catalog maintained by humans; sources outside the catalog are UNVERIFIED. Automated classification of new publishers is phase 5 work. |

### G16 Research stopping and project transition consistency (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 let the project leave research while a required research task had failed. |
| What changed | P05 requires research_resolved (resolved, approved expert review, or approved risk acceptance); a failed research task blocks its dependants. The C09.1 depth selector is a controller derivation (derive_depth) from the discovery report and approved requirements; humans may raise it, lowering needs a REVIEW approval. |
| Where | state-machines.yaml P05; guard-predicates.yaml research_resolved |
| Requirements | FR-RS-11 |
| LLD sections | C09.14 |
| Executable tests and results | NT-G16: detected; variant:failed_research: 'failed research' pass; RX3-06: rejected; RX4-06: rejected; RX5-09: rejected; RX6-09a: rejected; RX6-09b: rejected |
| Residual | None at contract level. |

### G17 Paper-contract freeze validation and behavioural preservation (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. Reproduced CE-4: a frozen paper contract with review disabled and inconsistent ownership was accepted. |
| What changed | SR-03 validate_before_freeze (metric targets need name and paper value); only the controller freezes a paper contract; SR-20 re-verifies the impact closure (reverify_units mandatory) and allows edits to a passed protected unit only with a GRANTED approval reference and a justification. Repair tickets are stored first and get their own REVIEW approval bound to the ticket; the dependency graph comes from imports observed in the code store and the passed units from controller evidence. |
| Where | semantic-rules.yaml SR-03, SR-20 |
| Requirements | FR-RS-12 |
| LLD sections | C13.18 |
| Executable tests and results | SR-03: exercised by the main scenario and variants: pass; CE-4: rejected; positive control accepted; SR-20: 2 rule test(s) pass; NT-G17: detected; CX-6: rejected; excursion:paper_to_code: 'paper-to-code freeze, reproduction and repair' pass; RX2-A9: rejected; RX2-A9b: rejected |
| Residual | Phase 5 runtime. |

### G18 Scientific numerical verification and computed reproduction verdict (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. Reproduced CE-7: REPRODUCED was accepted with a zero score and a rejected expert review. |
| What changed | Numeric comparison modes, stochastic protocol and numerical health; SR-06 computes the verdict against the frozen paper contract (metric, paper value, tolerance, seeds_min, aggregation, CI test); never REPRODUCED without a frozen contract or with a missing target. The expert's acceptance is a GRANTED REVIEW approval by a registered expert bound to the stored scientific-replay-record (record_replay), never a field of the record. |
| Where | semantic-rules.yaml SR-06 |
| Requirements | FR-VR-24 |
| LLD sections | C13.17 |
| Executable tests and results | SR-06: exercised by the main scenario and variants: pass; CE-7: rejected; positive control accepted; NT-G18: detected; property:numeric: pass; CX-5a: rejected; CX-5b: rejected; CX-5c: rejected; excursion:paper_to_code: 'paper-to-code freeze, reproduction and repair' pass; RX2-A10: rejected |
| Residual | Phase 5 runtime. |

### G19 Judge calibration statistics, scheduling and score integrity (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. Reproduced CE-2 and CE-8. Wilson check: zero errors in n=30 gives a 95% upper bound of 11.35%; a 5% bound needs n>=73 (verified numerically). |
| What changed | SR-02 computes metrics and status from confusion counts with Wilson bounds and required sizes; judge calibration is looked up by the controller from its own reports (family, expiry, digest match); an uncalibrated judge yields HUMAN_REVIEW and only a QA or owner decision settles it; SR-07 recomputes rubric scores and never passes an empty or no-mandatory rubric. Judge evidence references must resolve to controller-held evidence (current signed evidence, a job input with matching digest, or a validated trace link). |
| Where | semantic-rules.yaml SR-02, SR-07 |
| Requirements | FR-VR-25 |
| LLD sections | C13.9 |
| Executable tests and results | SR-02: 1 rule test(s) pass; CE-2: rejected; positive control accepted; SR-07: exercised by the main scenario and variants: pass; CE-8: rejected; positive control accepted; NT-G19: detected; property:wilson: pass; property:calibration: pass; property:rubric: pass; CX-4: rejected; CX-9: rejected; RX2-A4: rejected; RX3-04: rejected; RX4-04: rejected; RX5-08: rejected; RX6-08a: rejected; RX6-08b: rejected |
| Residual | Phase 4 runtime; labelled calibration sets must be built. |

### G20 External-operation reconciliation under uncertainty (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 had intents but no idempotency class, settle window or rule for operations whose outcome cannot be queried. |
| What changed | external-operations.yaml with NATIVE, KEY_LOOKUP, NONE classes and settle windows; INV-13 one live intent per fingerprint; NONE goes to I09 MISMATCH, never auto-retried. I07 needs a recorded resolution (observed PRESENT or ABSENT, observation reference, registered human) and an ESCALATION approval bound to the intent; a RECONCILED intent counts as deployed only if the resolution observed PRESENT. CHK-15 refuses any human-triggered advancing transition without a named predicate. |
| Where | external-operations.yaml; state-machines.yaml side_effect_intent, INV-13 |
| Requirements | FR-CP-14 |
| LLD sections | C02.15 |
| Executable tests and results | NT-G20a: detected; NT-G20b: detected; variant:duplicate_effects: 'duplicate effects' pass; variant:interrupted_deployment: 'interrupted deployment' pass; RX2-A2: rejected; RX2-A2b: rejected; NT-G20c: detected; RX3-02: rejected; RX3-02b: rejected; NT-G20d: detected; NT-G20e: detected; RX4-02: rejected; RX5-06: rejected; RX5-07: rejected; RX6-06a: rejected; RX6-06b: rejected |
| Residual | Runtime: phase 1 story S1.16.2. |

### G21 Cross-phase capability availability and manual fallback contracts (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 phase-1 guards needed the design compiler (phase 2), level 2 research (phase 5) and calibrated judges (phase 4). |
| What changed | capability-availability.yaml with per-phase availability and fallbacks (manual design record with REVIEW approval, expert-review route, HUMAN_REVIEW judges, STRUCTURAL_ONLY trace); SR-17; capability_available guard on T01 and T03 refuses work whose capability is not yet available. |
| Where | capability-availability.yaml |
| Requirements | FR-SM-14 |
| LLD sections | C03.9 |
| Executable tests and results | SR-17: 1 rule test(s) pass; NT-G21: detected; variant:early_phase_fallbacks: 'cross-phase fallbacks' pass |
| Residual | None at contract level. |

### G22 Full lifecycle reachability and executable integration scenarios (P1)

| Item | Detail |
|---|---|
| Our check of the claim | VALID. draft.2 had no executable model; reachability and cross-machine consistency were asserted, not tested. |
| What changed | Reference kernel tools/asmh_ref; main lifecycle scenario now includes a second increment (redesign, failing test, T13/T14 repair, regression run, second release); 8 negative variants, 10 excursions, the six review rounds' 82 attack cases; reachability of every transition, proposal kind and guard predicate; two-way rule-application check; property tests and random walks over cross-machine invariants. Staging (run_staging_checks) and system evidence are recorded by controller operations from observations, and releases are created by create_release with computed contents; the second independent reviewer's 16 attack cases are kept in reviewer2_counterexamples.py. |
| Where | tools/asmh_ref; tools/run_simulation.py; 13-simulation-report |
| Requirements | FR-SM-13 |
| LLD sections | C02.14 |
| Executable tests and results | NT-G22: detected; NT-G22c: detected; NT-G22d: detected; variant:failed_research: 'failed research' pass; excursion:task_and_run: 'task and run lifecycle' pass; excursion:paper_to_code: 'paper-to-code freeze, reproduction and repair' pass; excursion:middleware_hooks: 'middleware hooks' pass; excursion:trace_and_regression: 'trace confirmation and regression after change' pass; scenario:second_increment: main scenario stage second_increment: pass; NT-G22e: detected; NT-G05d: detected; excursion:harness_promotion: 'harness promotion against matched-budget baselines' pass; RX3-10: rejected; RX3-12: rejected; RX4-10: rejected; RX4-12: rejected; RX4-12b: rejected; RX4-12c: rejected; RX5-10: rejected; RX5-12: rejected; RX6-10: rejected |
| Residual | All results are CONTRACT_TESTED on the reference kernel; none is RUNTIME_VERIFIED. Most gate items are SIMULATED_INPUT (scanner and NFR outputs); K4 operations and human roles are checked statically (CHK-03) and exercised only through the kernel's principal registry, not over HTTP. |

