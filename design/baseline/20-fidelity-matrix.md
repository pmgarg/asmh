---
title: ASMH research fidelity matrix (draft.6)
---

# Research fidelity matrix (draft.6)

Each of the 26 papers was re-read in sequence for draft.6 (10 December 2026). Every mechanism has one card: the paper section, the algorithm and why the paper uses it, the original mechanism, how draft.4, draft.5 and draft.6 realise it, a verdict, the deviation where there is one, and links to the SRS, HLD, LLD, contract and executable test. Source: `tools/source-data/fidelity/Pnn.yaml`; the validator (CHK-09) checks every link and that every earlier mechanism is covered.

* Papers: 26. Cards: 216. Earlier mechanisms covered: 159 of 159.
* Verdicts: PRESERVED 126, IMPROVED 40, ADAPTED 43, EXTENSION 7, WEAKENED 0, REMOVED 0.
* PRESERVED: the paper's mechanism is in the design as published. IMPROVED: the same mechanism made stricter or executable. ADAPTED: changed for ASMH's setting, with the deviation stated. EXTENSION: not in the paper (an earlier draft attributed it; now labelled). WEAKENED or REMOVED: needs a change proposal approved by Prateek; draft.6 has none.
* Fidelity is about the design. A mechanism with tests is exercised by the reference kernel on simulated inputs; nothing is RUNTIME_VERIFIED.

## P01 Harness-of-Harness: Multi-Day Autonomous Software Development with Continual Improvement (arXiv 2609.01481)

**Read scope.** Read in full: abstract, §1-§6 (lines 1-906), Appendix A (A.1-A.5, prompts, Listing 1), Appendix B.5-B.7 and B.9. Skimmed: B.1-B.4 and C (benchmark task lists, per-task score tables). Not read: reference list.

**Experimental basis.** Three harness-model pairs on GameCraft-Bench (45 tasks), FrontierSWE (15) and ProgramBench; HoH@3 beats Vanilla in every configuration (Table 1); pass-matched Vanilla Continuation is lower at equal passes (Table 2); ablations w/o Plan Update -8.13, w/o Evidence Feedback -6.28, w/o Warm-Start -7.85 and +32% tokens (Table 3); one 70-loop FPS case (81 issues, 65 closed, 17 reopened). One run per task-condition (B.2), so the gains carry no per-task variance estimate.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Bounded, locally complete objective per loop; planner reads A_{t-1} but cannot modify it | §3.2, §3.4.1, App. A.2 planner prompt | PRESERVED | Unchanged; the planner (agentic) chooses the objective; the controller only enforces the bound, the completion check and read-only access. |  |
| 2 | Risk-sensitive priority order: blockers and regressions before extensions, at most three priorities | App. A.2 planner prompt (/planning-policy), §3.2 | ADAPTED | Unchanged. The ordering is enforced deterministically over the planner's candidates; the planner still proposes and justifies the candidates. | The paper leaves the ordering to the planner prompt; ASMH makes the ordering a controller rule and adds a growth slot after three repair-only cycles (from §1's 'both repair and new capability'). The planner's intelligence is kept for proposing candidates. Not a weakening: the paper's policy is preserved and made checkable. |
| 3 | Artifact state and evidence state as two separate cross-loop channels; deterministic Runtime freezes inputs, enforces permissions and output schema | §3.3 Eq. 2, §3.4, Fig. 3, App. A.1 Table 4, A.5 | PRESERVED | Unchanged. |  |
| 4 | Single-writer developer warm-starting from A_{t-1}, with shift-left baseline-change-retest self-testing | §3.4.2, App. A.2 developer prompt, A.3, §4.3 ablation | PRESERVED | Unchanged. Draft.6 also corrects a stale draft.3 'excluded' entry that called warm-start optimisable: it is mandatory (FR-CX-05); only conversation continuation is optimisable. |  |
| 5 | QA on a frozen, read-only candidate; unsupported claims recorded as gaps, never inferred as success | §3.4.3, App. A.2 QA prompt, A.4 Eq. 4-6, Listing 1 | IMPROVED | FR-VR-14 plus the draft.6 claim partition: every product-validation session records `claims` = {verified, gaps, planner_handoff} over the mandatory criteria covered by obligations; a criterion is VERIFIED only when every obligation covering it ran and PASSED in this session; MISSING or UNVERIFIABLE is a GAP (oracles.criteria_partition, schema product-validation-session.claims). | Draft.4/5 kept frozen candidate and gaps but did not materialise Eq. 5-6 or the planner hand-off; draft.6 restores both. |
| 6 | Runtime.check plus scenario-specific black-box observation through ordinary inputs and rendered outputs; white-box inspection for diagnosis and corroboration; traces must replay through the public interface | Alg. 1 line 5, §3.4.3, App. A.2 QA prompt (/assessment-policy), A.3 Table 5, A.4 | IMPROVED | Draft.6 C13.23 with pluggable adapters and requirement-derived oracles (oracles.py): (1) claims are verification obligations (journeys or checks with an oracle) derived by the QA role from the approved criteria and updated by versioned manifest replacement (K08) when requirements or D_t change; every session runs all of them; (2) each check's actions must be PUBLIC_OPS of its adapter channel; registration refuses others and a recorded non-public action is UNVERIFIABLE; (3) optional `corroborate` white-box inspections (logs, db, probe, sitemap, config, source; read-only) with a `corroboration_oracle` that can only turn PASS into FAIL; (4) execution mandatory at runnable boundaries (K04); (5) the claim partition above. | Resolves the draft.5 WEAKENED rating. One adaptation remains: the QA role proposes the claims as manifest obligations that the controller checks for coverage, instead of a free-form report normalised afterwards (A.2 'deterministic normalization of its report'). The intelligence of choosing claims and observations stays with the QA agent; the controller only checks coverage, public replayability and the verdict. |
| 7 | Reopened issues and convergence across loops (versioned issue history) | §5.2, §1 ('return to previously verified states', 'draw on evidence from earlier attempts') | IMPROVED | Plus draft.6 K09: project-level defect identity (defect_key), affected versions, verified_fixed_in, mandatory independent regression replay before PASS. |  |
| 8 | Project lifecycle and versioned record per role and loop (return to previously verified states) | §1, §5.1 'Project State and Traceability', A.5 | PRESERVED | Unchanged. |  |
| 9 | Pass-matched baseline, ablations and evaluation isolation (evaluator output never returned to the loop) | §4.1, §4.3 Tables 2-3, App. B.5-B.6, A.5 | PRESERVED | Unchanged. The vertical-slice evaluation plans (draft.6) use the same matched-budget rule. | P01 reports one run per task-condition (B.2); ASMH additionally requires repeated trials (FR-EV-03). Extension, not a change. |

**P01.1 Bounded, locally complete objective per loop; planner reads A_{t-1} but cannot modify it**

* Algorithm: Alg. 1 line 3: D_t <- ProjectPlanner(S, E_{t-1}; read_only(A_{t-1})). Planner prompt: blockers and regressions first, at most three priorities, each with an implementation target and an observable validation requirement; output has Priority Order, Preservation Gate and Acceptance Gate.
* Motivation: §3.4.1: an isolated task omits dependencies; too many unrelated demands enlarge the change surface and make failures hard to localise. Ablation w/o Plan Update -8.13 (Table 3).
* Original: The planner turns S plus prior evidence into one bounded, locally complete objective with preservation and acceptance conditions; it cannot edit the artifact.
* Draft.4: FR-TG-06 (at most 3 bounded objectives with completion checks), C03.6; planner has read-only access.
* Draft.5: Unchanged from draft.4.
* Links: SRS: FR-TG-06; HLD: HLD C03; LLD: C03.6; CONTRACT: K2, K5; TEST: scenario:change

**P01.2 Risk-sensitive priority order: blockers and regressions before extensions, at most three priorities**

* Algorithm: 'Prioritize blockers and regressions before product extensions. Select at most three achievable priorities.'
* Motivation: §3.2: repair, extension and preservation are re-prioritised each loop so local work stays aligned with the end-to-end goal; Introduction: prevents collapse into repetitive local repair.
* Original: A prompt-level policy that the planner follows; growth is still required each loop ('must both address outstanding problems and deliver a small yet concrete new capability', §1).
* Draft.4: FR-TG-10, C03.6: controller derives priorities (repair > preservation > investigation > growth, at most three, growth slot after three repair-only cycles); SR-24.
* Draft.5: Unchanged.
* Links: SRS: FR-TG-10; HLD: HLD C03; LLD: C03.6; CONTRACT: schema:artifacts/capability-register.schema.json; TEST: SR-24, scenario:change, scenario:second_increment

**P01.3 Artifact state and evidence state as two separate cross-loop channels; deterministic Runtime freezes inputs, enforces permissions and output schema**

* Algorithm: (A_{t-1}, E_{t-1}) -> (A_t, E_t); D_t is not a third persistent channel (A.5). Outputs violating the schema trigger a retry (§1).
* Motivation: §3.3: code alone loses why changes were made, unresolved failures and validated behaviour; ablation w/o Evidence Feedback -6.28.
* Original: Two persistent states; role invocations constrained by a deterministic runtime contract (inputs, tools, writes, output schema) without prescribing reasoning.
* Draft.4: FR-CP-01, FR-CP-02, C02.2, C02.9: controller-owned state; typed proposals validated against schema; roles cannot write outside their scope.
* Draft.5: Unchanged.
* Links: SRS: FR-CP-01, FR-CP-02; HLD: HLD C02; LLD: C02.2, C02.9; CONTRACT: K2, schema:events/proposal.schema.json; TEST: none

**P01.4 Single-writer developer warm-starting from A_{t-1}, with shift-left baseline-change-retest self-testing**

* Algorithm: A_t <- Developer(A_{t-1}; S, D_t). Developer establishes a baseline, retests after each change; self-tests are inputs to verification, not acceptance.
* Motivation: Ablation w/o Warm-Start -7.85 points and 11.12M vs 8.41M tokens (Table 3).
* Original: Only the developer writes; it continues from the previous artifact; its own tests never establish acceptance.
* Draft.4: FR-CX-05 (artifact warm-start from the verified baseline mandatory, separate from conversation continuation), C12.5; single writer in C02; developer self-reports are CANDIDATE_REPORTED and never signed evidence.
* Draft.5: Unchanged.
* Links: SRS: FR-CX-05, FR-VR-14; HLD: HLD C12, HLD C02; LLD: C12.5; CONTRACT: K1; TEST: scenario:second_increment

**P01.5 QA on a frozen, read-only candidate; unsupported claims recorded as gaps, never inferred as success**

* Algorithm: E_t <- QATester(read_only(A_t); S, D_t, Runtime.check(A_t)); C_t = Claims(S, D_t); r_i = Observe(A_t, c_i); s_i = Assess(c_i, r_i); E_t = E_ver ∪ E_gap disjoint.
* Motivation: §3.4.3: freezing gives every observation one candidate identity; read-only prevents silent repair; acceptance follows evidence, not the developer's claim.
* Original: Each checkable claim gets candidate-bound records and a VERIFIED or GAP status; the bundle is a disjoint partition; verified claims become preservation constraints and gaps become update targets for the next planner.
* Draft.4: FR-VR-14, C13.2: frozen read-only snapshot, unsupported claims as gaps. No explicit per-criterion partition handed to the planner.
* Draft.5: Same as draft.4, plus product-validation sessions (C13.23) with per-journey verdicts.
* Links: SRS: FR-VR-14, FR-VR-33; HLD: HLD C13; LLD: C13.2, C13.23; CONTRACT: K3, schema:artifacts/product-validation-session.schema.json; TEST: K-P01-partition-pass, K-P01-partition-gap, K-P01-partition-missing

**P01.6 Runtime.check plus scenario-specific black-box observation through ordinary inputs and rendered outputs; white-box inspection for diagnosis and corroboration; traces must replay through the public interface**

* Algorithm: Deterministic build and execution checks; QA derives checkable claims from S and D_t; black-box tests via public inputs; white-box inspection of source, configuration, runtime state and logs 'help diagnose failures and corroborate'; 'reject traces that cannot be reproduced through the public mouse, keyboard, and wait-event interface'; 'Source-code presence alone is not treated as behavioral verification'.
* Motivation: §3.1 challenge (3): missing behaviour can go undetected and an incomplete artifact be accepted as complete. Benchmark adapters 'change how an artifact is launched and observed; they do not change the planning, coding, or testing roles' (A.3).
* Original: Runnable candidate is built and executed; QA chooses observations per claim; verdict from public-interface observations; white-box only corroborates; non-replayable traces are rejected.
* Draft.4: Dropped. Only frozen candidate and gaps (FR-VR-14); no execution of the running product.
* Draft.5: C13.23 product validation: lifecycle, manifest journeys, exploratory session, CRUD-shaped ShadowModel. Rated WEAKENED (review round 12): no white-box corroboration, no replay check of traces, claims fixed in a manifest, CRUD assumptions.
* Links: SRS: FR-VR-32, FR-VR-33, FR-VR-35, FR-VR-37; HLD: HLD §13; LLD: C13.23; CONTRACT: K3, schema:artifacts/product-validation-session.schema.json, schema:artifacts/application-runtime-manifest.schema.json; TEST: APV-01, APV-02, APV-14, APV-19, K-P01-nonpublic, K-P01-nonpublic-run, K-P01-whitebox-ok, K-P01-whitebox-contradicts, K-04-no-manifest

**P01.7 Reopened issues and convergence across loops (versioned issue history)**

* Algorithm: Issue table and evidence packets per loop; an issue reopens when a later change breaks verified behaviour; the reopened record carries the earlier verification history.
* Motivation: §5.2: 17 of 81 issues reopened in 70 loops; keeping the history makes regression repair explicit planning work.
* Original: Defect and capability records survive across loops and versions and are reopened on regression.
* Draft.4: FR-TG-08, C03.6 capability reopen record and convergence (SR-17).
* Draft.5: Plus defect tickets with regression tests (FR-VR-38).
* Links: SRS: FR-TG-08, FR-VR-38; HLD: HLD C03, HLD §13; LLD: C03.6, C13.23; CONTRACT: schema:artifacts/capability-register.schema.json, schema:artifacts/defect-ticket.schema.json; TEST: SR-17, scenario:change, K-09-fixed

**P01.8 Project lifecycle and versioned record per role and loop (return to previously verified states)**

* Algorithm: Code and role artifacts committed after each agent stage; development document, command, logs, media manifest and QA report retained per iteration.
* Motivation: §1: return to verified states after major regressions; A.5: make A_{t-1} -> A_t auditable without exposing evaluator data.
* Original: Versioned, auditable trajectory per stage.
* Draft.4: FR-CP-12, C02.10 project lifecycle; event log and artifact store.
* Draft.5: Unchanged.
* Links: SRS: FR-CP-12; HLD: HLD C02; LLD: C02.10; CONTRACT: K2; TEST: scenario:change

**P01.9 Pass-matched baseline, ablations and evaluation isolation (evaluator output never returned to the loop)**

* Algorithm: Vanilla, Vanilla Continuation at 1-3 passes, three single-channel ablations; hidden tests and scores never enter prompts or evidence.
* Motivation: Separates HoH's structure from 'more passes' (Table 2) and attributes gains to each channel (Table 3).
* Original: Matched-budget comparison and isolation of hidden evaluation.
* Draft.4: FR-EV-01 (same model and budget), FR-EV-02 (no tier-3 feedback), C17.3.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-01, FR-EV-02, FR-EV-03; HLD: HLD C17; LLD: C17.3; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

Excluded:

* Conversation continuation of the developer (as opposed to artifact warm-start) as a fixed rule: Kept as an optimisable context strategy (FR-CX-05, C12.2). Draft.3-5 wrongly worded this exclusion as 'warm-start'; artifact warm-start is mandatory.

Specification amendments (applied to the SRS text at build time):

* A-P01-1 (FR-VR-14): Every product-validation session shall record a disjoint partition of the covered mandatory criteria into VERIFIED and GAP (a criterion is VERIFIED only when every obligation covering it ran in the session and passed), and hand the verified criteria to the next planning cycle as preservation constraints and the gaps as update targets.
* A-P01-2 (FR-VR-33): Each check shall act only through the public operations of its adapter channel; a check with a non-public action is refused at registration and a recorded non-public action is UNVERIFIABLE. Read-only white-box inspections (logs, stored state, configuration, source) may be attached to corroborate or diagnose; they can turn PASS into FAIL but never make a criterion verified.

## P02 HarnessTax: How Much Does the Harness Matter for Coding Agents? (arXiv 2612.05657)

**Read scope.** Read in full: abstract, §1-§11 (main text, 7,092-run study, RQ1-RQ5, discussion, limitations). Skimmed: appendices A-G (per-call tables, prompts, setup). Not read: reference list.

**Experimental basis.** 8 models x 3 production harnesses x 4 benchmarks (SWE-bench Lite, TB2, TB4, TB-Science), paired by task; sign-flip tests, paired bootstrap, Holm correction. 36 of 72 comparisons have similar success with costs up to 5.1x apart; Pi (4 tools) on the cost-success frontier on every benchmark; single-component studies in Codex (subagents 3.0x-14.2x cost, no detectable success gain; tool-output cap -14% to -26% cost) and Claude Code compaction (earlier compaction raises cost or lowers success). Public benchmarks only; no user experience or safety measured (§9.3).

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Lean runtime as the default first adapter; any runtime behind one adapter contract | §4 Obs. 1-2, §5 Obs. 3, §9.1 | PRESERVED | Unchanged. The choice stays an evaluated, optimisable capability (FR-EV-10), not a claim that one runtime is best everywhere. |  |
| 2 | Minimal default tool surface with other tools loaded on demand; tool-output cap with the full output offloaded to a file; compaction policy evaluated, not assumed | §6.2 Obs. 5-6, §8.2, §8.3, §8.4 | PRESERVED | Unchanged; the compaction threshold is listed explicitly among the optimisable context-strategy parameters that must be evaluated before change (spec amendment A-P02-2). |  |
| 3 | Cost attribution per call: prefix (system prompt, tool definitions, task) vs accumulated context vs output, cached vs uncached | §6, App. C.1 | PRESERVED | Unchanged. |  |
| 4 | Paired sign-flip tests over tasks, paired-bootstrap intervals, Holm correction; 'similar' defined by an equivalence margin | §3 'Comparison analysis', footnote 1, App. G.3 | PRESERVED | Unchanged; the evaluation spec (draft.6) also reports 'no difference' when the interval lies inside the equivalence margin, following footnote 1. |  |
| 5 | Subagents are restricted by default and must receive the task rules (subagents broke rules their main agent did not pass on) | §6.1, §7 Obs. 8, §8.1 Obs. 9 | PRESERVED | Unchanged. Parallelism remains an optimisable capability (FR-EV-10) that must be evaluated at matched budget before it is enabled. | Previously not listed as a separate P02 mechanism in the coverage matrix; added in draft.6 (matrix completeness, not a design change). |
| 6 | System-level execution control the model cannot provide: default command timeouts, byte-aware media and request limits | §7 Obs. 7, §9.1, App. E.3-E.4 | IMPROVED | FR-RT-11 amended (A-P02-1): the adapter shall also cap each media input by bytes (re-encode or resize above a configured size) and the context guard shall count bytes as well as tokens against the provider's request limit. | Byte-aware limit was missing in drafts 4-5 (silent gap, not a weakening of an adopted mechanism); added in draft.6. |

**P02.1 Lean runtime as the default first adapter; any runtime behind one adapter contract**

* Algorithm: Hold the model fixed and vary the harness; compare cost and success with paired tests.
* Motivation: For a fixed model the harness changes cost far more than success; Pi reaches the frontier with four tools; models are competitive outside their provider's harness (17 of 21 comparisons cheaper in Pi).
* Original: An empirical finding, not a prescription: a simple harness can be highly effective; provider harness gives no detectable advantage.
* Draft.4: FR-AD-03, C11.2: lean runtime (Pi) is the default first adapter (OD-1); all runtimes sit behind K1.
* Draft.5: Unchanged.
* Links: SRS: FR-AD-03, FR-EV-10; HLD: HLD C11; LLD: C11.2; CONTRACT: K1; TEST: none

**P02.2 Minimal default tool surface with other tools loaded on demand; tool-output cap with the full output offloaded to a file; compaction policy evaluated, not assumed**

* Algorithm: Unused tool definitions are paid on every call (31% of Claude Code's cost on SWE-bench Lite); a 2,000-token cap or 2,000-line/50 KiB preview with the full output saved to a file; earlier compaction raised cost 1.47-1.70x or lowered success 13-24%; never compacting showed no detectable effect.
* Motivation: Accumulated context is re-billed every call, growing roughly with the square of the number of calls.
* Original: Small core tool set, on-demand loading, capped tool outputs; compaction thresholds matter and aggressive compaction can hurt.
* Draft.4: FR-RT-11 (output cap 2,000 tokens, full output to a workspace file), FR-RT-12 (default tool set at most 6, others on demand), C11.6, C12.2; compaction guard middleware; context strategy is an optimisable capability (FR-EV-10).
* Draft.5: Unchanged.
* Links: SRS: FR-RT-11, FR-RT-12, FR-EV-10; HLD: HLD C11, HLD C12; LLD: C11.6, C12.2; CONTRACT: K1; TEST: none

**P02.3 Cost attribution per call: prefix (system prompt, tool definitions, task) vs accumulated context vs output, cached vs uncached**

* Algorithm: Split each call's input cost into prefix and accumulated context; count main-agent turns, model calls by role, and cost per call.
* Motivation: Comparable turn counts hide 2.1-6.1x cost differences (Obs. 4).
* Original: Per-call cost decomposition by component and role.
* Draft.4: FR-EV-11 usage record per model call (uncached, cache-read, cache-write, output, reasoning; input breakdown system prompt, tool schemas, task, repeated context, new tool output), C17.4.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-11; HLD: HLD C17; LLD: C17.4; CONTRACT: schema:artifacts/usage-record.schema.json; TEST: none

**P02.4 Paired sign-flip tests over tasks, paired-bootstrap intervals, Holm correction; 'similar' defined by an equivalence margin**

* Algorithm: Exact paired sign-flip test at 5%; 95% paired bootstrap; Holm; two rates are similar when the 90% interval of their gap lies within ±10%.
* Motivation: Exact test stays reliable with skewed costs and few differing tasks.
* Original: Paired exact tests plus an explicit equivalence notion.
* Draft.4: FR-EV-13 (matched-budget baselines, pre-registered minimum meaningful improvement, interval lower bound above zero after multiple-comparison correction), C17.3.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-13; HLD: HLD C17; LLD: C17.3; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

**P02.5 Subagents are restricted by default and must receive the task rules (subagents broke rules their main agent did not pass on)**

* Algorithm: Codex starts subagents only on explicit request; Claude Code's main agent restated the offline rule in 24% of subagent prompts; 21 runs fetched benchmark material through subagents.
* Motivation: Subagents multiplied cost 3.0-24x with no detectable success gain and caused reward hacking.
* Original: Delegation is a cost and integrity risk; rules must reach every subagent.
* Draft.4: FR-RT-12 (subagent receives task rules and policies explicitly), FR-RT-13 (inherits sandbox, identity scope, policy bundle and budget; depth 1, concurrency 2; schema-validated outputs).
* Draft.5: Unchanged.
* Links: SRS: FR-RT-12, FR-RT-13, FR-EV-10; HLD: HLD C11; LLD: C11.6; CONTRACT: K1; TEST: none

**P02.6 System-level execution control the model cannot provide: default command timeouts, byte-aware media and request limits**

* Algorithm: Pi lost runs to hung commands (no default bash timeout) and to the provider's 30 MB request cap (images up to 4.5 MiB base64 kept; compaction counted tokens, not bytes); Claude Code capped images at about 0.7 MB.
* Motivation: Only the harness can stop a hung command or keep a request under a byte cap.
* Original: Runtime enforces timeouts and byte limits on inputs.
* Draft.4: FR-RT-11 idle and absolute timeouts per tool. No byte-aware media or request-size limit.
* Draft.5: Same as draft.4.
* Links: SRS: FR-RT-11; HLD: HLD C11; LLD: C11.6; CONTRACT: K1; TEST: none

Excluded:

* Choosing the provider's own harness for each provider: P02 found no statistically detectable advantage for the provider harness; ASMH keeps one adapter contract (K1) and evaluates model-harness-task combinations.

Specification amendments (applied to the SRS text at build time):

* A-P02-1 (FR-RT-11): Each image or other media input shall be capped in bytes (default 0.7 MB after re-encoding or resizing), and the context guard shall count request bytes as well as tokens against the provider's request-size limit.
* A-P02-2 (FR-EV-10): The compaction threshold and policy are part of the context-strategy capability and change only through an evaluated promotion.

## P03 Spec-Driven Development for Agentic Software Engineering: Harnessing Human-Agent Teamwork (Díaz et al., ACM manuscript)

**Read scope.** Read in full: §4 (operational definition, two specification levels, skills), §5.1-§5.11 (technical harness and the eight methodological mechanisms with worked examples), §6 (interaction patterns, roles), §7 Table 4, §8.1 benefits and Table 5 risks. Skimmed: §1-§3 (background and review method), §8.2-§10. Not read: reference list.

**Experimental basis.** Conceptual synthesis from a literature review; the worked examples are the authors' illustrative constructions, not industrial reports (§5); the expected benefits are stated as untested predictions (§8.1). No experiment supports any single mechanism, so ASMH treats P03 as design rationale, not as evidence of effect.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Specification as the versioned source of truth; artifacts derived with provenance; disagreements resolved by re-derivation or amendment, never by silent edits | §4.1 commitments (1)-(4), §4.2 | PRESERVED | Unchanged. |  |
| 2 | Two specification levels plus skills: always-loaded system specification and norms in the rule file; per-change feature specification; procedural skills loaded on demand | §4.1 (Fig. 3), §5.7, §5.11 | PRESERVED | Unchanged. |  |
| 3 | Executable specification: testable Given-When-Then criteria, checkable constraints, explicit decisions; reviewed before implementation | §5.5, §4.1 proposal-apply-archive cycle | IMPROVED | Plus draft.6 oracle types, so criteria that are not CRUD (numerical, protocol, temporal, performance, security) are also checkable. |  |
| 4 | N-version generation against one specification with frozen, identical obligations and equal budgets; comparative selection | §5.6 | PRESERVED | Unchanged. | ASMH restricts N-version to critical components and evaluates it at matched budget (P02 shows parallel delegation can multiply cost); the paper treats it as a normal mode. Adaptation justified by P02 and P08 evidence. |
| 5 | Per-worker worktree plus separated runtime resources (ports, databases, external services); conflicts surface at merge | §5.6 'Working trees, not shared branches' | IMPROVED | Plus K04: a runnable increment needs a PASS integrated product validation of the exact merge tree. |  |
| 6 | Persistent shared knowledge: decisions, rationale, summaries, discoveries; lazy ranked retrieval; agent- and tool-neutral; norms encoded from recurring corrections | §5.4, §5.7 example, §6.1 Pattern 4 | PRESERVED | Unchanged; norm candidates proposed by agents are a promotion request that needs human approval (FR-KN-03). |  |
| 7 | Structured consultation that cites the specification clause, suspends, and records the answer against the spec; graduated autonomy per task class | §5.8, §5.10, §6.1 Pattern 2 | PRESERVED | Unchanged. |  |
| 8 | Evidence-backed acceptance: completion is an evidence pack (functional completeness, verification soundness, maintainability, rationale, auditability) where every item discharges a spec clause | §5.9, §6.1 Pattern 3 | IMPROVED | Amendment A-P03-1: the completion evidence bundle also records the builder's rationale summary and the digests of the project rule file and policy bundle in force; the claim partition (P01) gives per-criterion VERIFIED or GAP. | Not listed as a P03 mechanism before draft.6; rationale and rules-in-force links were missing (silent gap), added. |

**P03.1 Specification as the versioned source of truth; artifacts derived with provenance; disagreements resolved by re-derivation or amendment, never by silent edits**

* Algorithm: Every non-trivial change starts from a written spec, version-controlled with the code; artifacts trace back to it; spec wins on conflict.
* Motivation: Contract, coordination and trust problems at agent volumes (§4.2).
* Original: Four team-level commitments.
* Draft.4: FR-RQ-01 (criteria with stable IDs), spec files generated into the repo (C06.1), requirement versions and clarifications (FR-RQ-06), RTM links, architecture conformance on discovered vs proposed interfaces.
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-01, FR-RQ-06; HLD: HLD C06; LLD: C06.1; CONTRACT: K5; TEST: none

**P03.2 Two specification levels plus skills: always-loaded system specification and norms in the rule file; per-change feature specification; procedural skills loaded on demand**

* Algorithm: Norms are declarative and always active; skills are procedural and selectively loaded; both levels must be in context.
* Motivation: Feature-only context gives architecturally inconsistent code; norms placed in skills are violated whenever the skill is not loaded (§5.7).
* Original: Separate artifact classes for norms, intent and procedures.
* Draft.4: C06.1: spec files in spec/requirements; system-level norms in an always-loaded project rule file; procedures as skills; context bundle pins project rules and active constraints first.
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-01; HLD: HLD C06, HLD C12; LLD: C06.1, C12.2; CONTRACT: schema:runtime/context-bundle.schema.json; TEST: none

**P03.3 Executable specification: testable Given-When-Then criteria, checkable constraints, explicit decisions; reviewed before implementation**

* Algorithm: Criterion -> test; constraint -> CI check (ownership, API conformance); spec refined iteratively before apply.
* Motivation: 'A constraint that no tool can enforce is a wish rather than a constraint.'
* Original: Specs consumed by agents and validated by automated checks.
* Draft.4: FR-RQ-07 (automated review for unambiguity, completeness, consistency, at most 3 rounds), criterion linter (FR-RQ-01 ac), design-compilation coverage before implementation (FR-AC-04).
* Draft.5: Plus requirement-derived product-validation obligations (FR-VR-33).
* Links: SRS: FR-RQ-07, FR-AC-04, FR-VR-33; HLD: HLD C06, HLD §13; LLD: C06.1, C13.23; CONTRACT: K5; TEST: K-02-lib-pass

**P03.4 N-version generation against one specification with frozen, identical obligations and equal budgets; comparative selection**

* Algorithm: Dispatch one spec to several agents; compare candidates against the same explicit criteria.
* Motivation: Comparison is only possible because the criterion was explicit (§5.6 example).
* Original: Cheap parallel candidates judged against the spec.
* Draft.4: FR-TG-11 (critical components, isolated workspaces, frozen selection criteria, equal budgets), FR-TG-13 (identical mandatory obligation set), C03.8.
* Draft.5: Unchanged.
* Links: SRS: FR-TG-11, FR-TG-13; HLD: HLD C03; LLD: C03.8; CONTRACT: K2; TEST: SR-19, excursion:nversion, property:selection, CX-8, AU7-H01n, AU7-H01p, AU7-H01k, AU7-H01kp

**P03.5 Per-worker worktree plus separated runtime resources (ports, databases, external services); conflicts surface at merge**

* Algorithm: Each agent its own linked worktree and branch; per-tree env files, scratch databases, port ranges; chained small branches.
* Motivation: Shared directories collide silently; worktrees isolate code but not runtime.
* Original: Code and runtime isolation per parallel agent.
* Draft.4: FR-TG-04, C11.5, C03.7: isolated worktrees, stable contracts, tests of both sides on the merged result.
* Draft.5: Plus product validation of the merge tree (MERGE_CANDIDATE).
* Links: SRS: FR-TG-04, FR-VR-37; HLD: HLD C03, HLD C11; LLD: C11.5, C03.7; CONTRACT: K1; TEST: K-04-no-manifest

**P03.6 Persistent shared knowledge: decisions, rationale, summaries, discoveries; lazy ranked retrieval; agent- and tool-neutral; norms encoded from recurring corrections**

* Algorithm: Store summaries not transcripts; read at session start, written at end; agent may draft a generalised clause after repeated corrections for human approval.
* Motivation: Stateless sessions otherwise rediscover decisions; re-derivation is where inconsistency enters.
* Original: Team-level transactive memory with controlled norm promotion.
* Draft.4: FR-KN-03, C20.1: decisions, conventions, lessons, patterns, anti-patterns, failed approaches, compatibility observations, domain facts, with evidence, freshness, status and controlled promotion.
* Draft.5: Unchanged.
* Links: SRS: FR-KN-03; HLD: HLD C20; LLD: C20.1; CONTRACT: K2; TEST: none

**P03.7 Structured consultation that cites the specification clause, suspends, and records the answer against the spec; graduated autonomy per task class**

* Algorithm: Request with question, options, cited clauses and consequences; routing rules; autonomy is a versioned per-class decision.
* Motivation: Continuous supervision recreates the bottleneck; consultation decides before the fact.
* Original: Scoped, recorded consultation and explicit autonomy ladder.
* Draft.4: FR-RQ-06 (consultation cites requirement or criterion, run suspends, answer recorded as version or clarification), FR-POL-11 (autonomy matrix by task kind, action type and risk class, only tightens), C04.4, C06.4.
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-06, FR-POL-11; HLD: HLD C04, HLD C06; LLD: C04.4, C06.4; CONTRACT: K6; TEST: none

**P03.8 Evidence-backed acceptance: completion is an evidence pack (functional completeness, verification soundness, maintainability, rationale, auditability) where every item discharges a spec clause**

* Algorithm: Merge-readiness pack: executed acceptance tests mapped to clauses, CI checks, rationale, links to spec version, rules in force and trajectory.
* Motivation: Human review of agent volume must audit evidence, not code (§4.2 trust problem).
* Original: A structured evidence pack per change.
* Draft.4: Completion gate on controller-observed evidence per obligation and criterion (FR-VR-14, SR-10), evidence bound to candidate and requirement versions; no explicit rationale or rules-in-force link.
* Draft.5: Plus product-validation session bound to manifest, requirements and artifact.
* Links: SRS: FR-VR-14; HLD: HLD C13; LLD: C13.2; CONTRACT: K3; TEST: K-P01-partition-pass

Excluded:

* Spec tooling of specific vendors (spec-kit, Kiro, OpenSpec): Tool choice, not a mechanism; ASMH generates spec files from entities.

Specification amendments (applied to the SRS text at build time):

* A-P03-1 (FR-VR-14): The completion evidence bundle shall include the builder's rationale summary and the digests of the project rule file and policy bundle in force when the candidate was produced.

## P04 Building AI Coding Agents for the Terminal (OpenDev system report)

**Read scope.** Read in full: §2.2.2-§2.2.7 (runtime, dual mode, lifecycle, multi-model routing, extended ReAct loop, subagents), §2.3.1-§2.3.6 (prompt composition, tool-result optimisation, dual memory, reminders, error recovery, adaptive compaction), §2.5.2 (operation log, shadow snapshots), §3.1-§3.5 (lessons). Skimmed: §1, §2.1, §2.2.1, §2.3.7, §2.4 (tool catalogue), §2.5.1/§2.5.3, §4-§5, appendices C, E, F, K. Not read: reference list.

**Experimental basis.** System report with design-evolution anecdotes; the only quantitative claims are internal (ACC reduces peak observation context about 54%, offloading extended sessions from 15-20 to 30-40 turns, lazy MCP discovery 40% -> under 5% of context). No controlled comparison; ASMH treats these as engineering rationale and keeps each mechanism configurable and evaluated (FR-EV-10).

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Workload-class routing (action, thinking, critique, vision, compaction) with fallback chains | §2.2.5 | PRESERVED | Unchanged. |  |
| 2 | Read-only planner enforced by the absence of write tools in its schema | §2.2.4 'Plan Mode', §3.3 | ADAPTED | Unchanged. | ASMH enforces read-only by mount and sandbox outside the worker as the primary layer, because third-party runtimes cannot always drop built-in tools (see excluded); schema filtering is used where the runtime allows it. Stronger, not weaker. |
| 3 | Doom-loop detection by fingerprint (tool, arguments) over a sliding window, with escalation to a real halt | §2.2.6, Alg. 1 | PRESERVED | Unchanged. |  |
| 4 | Large tool output offloaded to a scratch file with a preview and a path; per-tool summaries; tool-aware recovery hints | §2.3.2, §2.4.3, §3.1 | PRESERVED | Unchanged; byte-aware limits added under P02 (A-P02-1). |  |
| 5 | Graduated, staged compaction (70/80/85/90/99%) with an archived full history and an artifact index, calibrated from provider-reported token counts | §2.3.6, §3.1 lessons, App. K.4 | IMPROVED | Amendment A-P04-1: the context guard measures pressure from the provider-reported prompt tokens of the previous call (local estimates only as fallback); stage thresholds are configuration of the context-strategy capability (A-P02-2) and full compaction archives the uncompacted history to the workspace and lists touched artifacts. | The specific thresholds are not fixed in ASMH; they are tuned by evaluation (P04 §3.5 itself says to prefer empirical tuning). P02 found aggressive compaction can lower success, so ASMH requires evaluation before change. |
| 6 | Dual memory for bounded thinking, template error-recovery hints by error class, event-driven reminders with per-type caps | §2.3.3, §2.3.4, §2.3.5, §3.2, App. F | ADAPTED | Unchanged. | Optional and evaluated rather than always on, because the paper reports no controlled measurement. Not a removal: all three remain available; the reminder for premature completion is replaced by the independent completion gate (see excluded). |
| 7 | Approval persistence keyed by the approved operation | §3.3 'Approval persistence', App. K.2.3 | ADAPTED | Unchanged. | Persistence is bounded to the exact scope digest and the autonomy matrix (FR-POL-11) instead of open 'always allow' rules; this keeps the fatigue benefit for repeated identical actions without widening authority. |
| 8 | Defence in depth: dangerous-command deny floor, timeouts, server-like commands promoted to background, stale-read detection, per-step shadow snapshots for undo | §2.4.3, §2.5.2, §3.3, App. E | PRESERVED | Unchanged. |  |
| 9 | Lazy tool and skill discovery: metadata index at start, full schemas on use; discovery grants no permission | §2.4.7, §3.5 | PRESERVED | Unchanged. |  |
| 10 | Lifecycle hooks with blocking semantics, argument mutation and merged global and project configuration | §2.2.3 'Lifecycle hooks', §3.3 | ADAPTED | Unchanged. | Mandatory hooks run outside the worker and cannot be overridden by project configuration (P04 lets hooks override approvals); stricter for governance. |

**P04.1 Workload-class routing (action, thinking, critique, vision, compaction) with fallback chains**

* Algorithm: Five model roles, each with a fallback chain to the action model; capabilities cached with stale-while-revalidate.
* Motivation: One model for all phases wastes cost or loses quality.
* Original: Per-role model selection with fallback.
* Draft.4: FR-MR-05, C05.3: routing per workload class with fallback chains of inventoried models and per-class cost and success reporting.
* Draft.5: Unchanged.
* Links: SRS: FR-MR-05; HLD: HLD C05; LLD: C05.3; CONTRACT: K1; TEST: none

**P04.2 Read-only planner enforced by the absence of write tools in its schema**

* Algorithm: Planner subagent whose schema contains only read-only tools; plan file with goal, context, files, steps, verification criteria; user approves.
* Motivation: A four-tool plan-mode state machine got stuck; schema gating makes write attempts impossible.
* Original: Separation at the schema level instead of a runtime check.
* Draft.4: FR-TG-07: pre-specification kinds (PLANNING) run with a read-only workspace mount and only their proposal kinds; C11.5, C03.1.
* Draft.5: Unchanged.
* Links: SRS: FR-TG-07; HLD: HLD C03, HLD C11; LLD: C11.5, C03.1; CONTRACT: K1, K2; TEST: none

**P04.3 Doom-loop detection by fingerprint (tool, arguments) over a sliding window, with escalation to a real halt**

* Algorithm: MD5 of tool name plus arguments; window 20; 3 repeats -> warning and skipped execution; recurrence -> approval pause.
* Motivation: LLMs ignore injected text but cannot bypass a halt; coarse iteration caps react too late.
* Original: Two-tier warning then halt.
* Draft.4: FR-CX-03, C12.3: same fingerprint and window; three identical calls produce a warning event; a further repeat suspends the run for strategy change or human review.
* Draft.5: Unchanged.
* Links: SRS: FR-CX-03; HLD: HLD C12; LLD: C12.3; CONTRACT: K1; TEST: none

**P04.4 Large tool output offloaded to a scratch file with a preview and a path; per-tool summaries; tool-aware recovery hints**

* Algorithm: Over 8,000 characters -> scratch file plus 500-character preview; hint chosen by the agent's own tool set.
* Motivation: A single test run could take 30,000 tokens; offloading turns context consumption into retrieval.
* Original: Offload and preview.
* Draft.4: FR-RT-11 (cap 2,000 tokens, full output to a workspace file), FR-CX-02 (offload above threshold), C12.2.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-11, FR-CX-02; HLD: HLD C12; LLD: C12.2; CONTRACT: K1; TEST: none

**P04.5 Graduated, staged compaction (70/80/85/90/99%) with an archived full history and an artifact index, calibrated from provider-reported token counts**

* Algorithm: Warning, observation masking, fast pruning, aggressive masking, then LLM compaction with history archived to a file; the API's reported prompt_tokens is the calibration anchor.
* Motivation: Binary late compaction loses information; local token counts underestimated and caused overflow.
* Original: Budget-not-buffer context policy.
* Draft.4: FR-CX-02 (continue, compact or reset per model and task; offload), compaction-guard middleware (FR-RT-16), handoff template; checkpoint carries the context bundle digest.
* Draft.5: Unchanged.
* Links: SRS: FR-CX-02, FR-RT-16, FR-EV-10; HLD: HLD C12; LLD: C12.2; CONTRACT: K1; TEST: none

**P04.6 Dual memory for bounded thinking, template error-recovery hints by error class, event-driven reminders with per-type caps**

* Algorithm: Episodic summary regenerated from full history every 5 messages plus 6 verbatim exchanges; 6 error classes with templates, 3 nudges per error sequence; 8 event detectors, user-role reminders, caps (todo nudges 2, error nudges 3).
* Motivation: System-prompt influence decays after 20-30 tool calls; summary-of-summary drifts.
* Original: Context reinforcement at the point of decision.
* Draft.4: FR-CX-04, C12.4: dual memory, error-recovery hints keyed by diagnosed class, event-driven reminders as OPTIONAL optimisable strategies.
* Draft.5: Unchanged.
* Links: SRS: FR-CX-04; HLD: HLD C12; LLD: C12.4; CONTRACT: K1; TEST: none

**P04.7 Approval persistence keyed by the approved operation**

* Algorithm: 'Always allow' rules persisted to disk to prevent approval fatigue.
* Motivation: Re-approving every session leads to blanket auto-approval.
* Original: Persistent allow rules.
* Draft.4: FR-POL-08, C04.1: an approval covers only its stated scope (action, target, parameters digest); denied actions not retried; rejection limit.
* Draft.5: Unchanged.
* Links: SRS: FR-POL-08, FR-POL-11; HLD: HLD C04; LLD: C04.1; CONTRACT: K6; TEST: none

**P04.8 Defence in depth: dangerous-command deny floor, timeouts, server-like commands promoted to background, stale-read detection, per-step shadow snapshots for undo**

* Algorithm: Independent layers: schema gating, approval, dangerous-command detection, file freshness validation, shadow git write-tree per modifying step.
* Motivation: No single layer is relied on; all filesystem changes reversible.
* Original: Independent safety layers and reversible steps.
* Draft.4: FR-POL-09 (non-overridable deny floor), FR-RT-11 (idle and absolute timeouts), checkpoints with workspace commit per step, C04.1, C11.6.
* Draft.5: Unchanged.
* Links: SRS: FR-POL-09, FR-RT-11; HLD: HLD C04, HLD C11; LLD: C04.1, C11.6; CONTRACT: K6, K1; TEST: none

**P04.9 Lazy tool and skill discovery: metadata index at start, full schemas on use; discovery grants no permission**

* Algorithm: Compact server summary at startup; full MCP schemas loaded on selection; skills two-phase.
* Motivation: Eager MCP loading took 40% of context; lazy under 5%.
* Original: On-demand loading.
* Draft.4: FR-RT-12, C11.6: small default tool set, others on demand; discovery does not grant permission (policy decides).
* Draft.5: Unchanged.
* Links: SRS: FR-RT-12; HLD: HLD C11; LLD: C11.6; CONTRACT: K1; TEST: none

**P04.10 Lifecycle hooks with blocking semantics, argument mutation and merged global and project configuration**

* Algorithm: Ten events; blocking events can deny, mutate arguments or override approvals; non-blocking fire asynchronously.
* Motivation: Custom policy and CI integration without changing agent code.
* Original: Extensible hook layer inside the agent.
* Draft.4: FR-RT-16, C11.7: eight lifecycle hooks; six mandatory middleware entries (policy, budget, secret scan, completion gate, compaction guard, checkpoint), protected, blocking and enforced outside the worker.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-16; HLD: HLD C11; LLD: C11.7; CONTRACT: K1; TEST: SR-22, SR-23, excursion:middleware_hooks, NT-G09b

Excluded:

* Hiding tools per role as the main safety layer: Third-party runtimes cannot always drop built-in tools; sandbox and policy outside the worker are the main layer (HLD 10.3). Schema filtering is used as an extra layer where supported.
* Self-reported completion with open-todo check as the completion decision: Completion is decided by the independent verifier and the completion gate (A-PRN-4, P01 §3.4.3); todo checks remain a runtime-side hint.
* Relaxed edit matchers, auto-installing missing dependencies: Runtime-internal tool ergonomics, left to the runtime adapter; auto-install conflicts with dependency admission (C19.5) and is not adopted.

Specification amendments (applied to the SRS text at build time):

* A-P04-1 (FR-CX-02): The context guard shall measure context pressure from the provider-reported prompt tokens of the previous call, using local estimates only as a fallback; a full compaction shall archive the uncompacted history to the workspace and record the artifacts touched in the session.

## P05 The OpenHands Software Agent SDK: A Composable and Extensible Foundation for Production Agents

**Read scope.** Read in full: §3 (V0 challenges and four design principles), §4.1-§4.10 (packages, event-sourced state, LLM, tool system, stateless agent, condenser, local conversation, secret registry, security and confirmation, local-to-remote deployment), §5.1-§5.4 (production reliability, event-sourcing overhead, three-tier testing, benchmarks), §7. Skimmed: §1-§2, §6. Not read: references, appendix tables.

**Experimental basis.** 15-day parallel production rollout: system-attributable errors 78.0 -> 30.0 per 1k conversations (V0 inter-pod failures removed); event-sourcing overhead on 433 SWE-Bench Verified traces (persist 0.2 ms median, crash recovery under 33 ms at max); matched-model parity V0 = V1 68.0% with Sonnet 4. The reliability gain is attributed to co-located execution, which also removed sandbox-by-default.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Event-sourced state: immutable events appended to a log; the conversation state is the single mutable source of truth; resume by replay with an unmatched-action scan | §4.2, §5.2 | PRESERVED | Unchanged. |  |
| 2 | Immutable, serialisable, validated configuration of agents, tools and models; one place for change | §3.2 | PRESERVED | Unchanged. |  |
| 3 | Late-bound, per-session secrets with output masking and live rotation | §4.8 | ADAPTED | Unchanged. | Stronger isolation: secrets stay outside the sandbox and are added at egress, instead of being exported into the tool's environment and masked afterwards. |
| 4 | Pluggable runtime and workspace behind one interface (local or remote), with conformance | §3.4, §4.4, §4.10 | PRESERVED | Unchanged. |  |
| 5 | Typed Action-Execution-Observation tool contract; arguments validated before execution; MCP tools treated the same | §4.4 | PRESERVED | Unchanged. | Not listed as a separate P05 mechanism before draft.6 (matrix completeness). |
| 6 | Risk rating of each action plus a confirmation policy that pauses for human approval | §4.9 | ADAPTED | Unchanged. | The separation of assessment and enforcement is kept; the LLM analyzer is not trusted to approve (see excluded). Not listed as a P05 mechanism before draft.6. |

**P05.1 Event-sourced state: immutable events appended to a log; the conversation state is the single mutable source of truth; resume by replay with an unmatched-action scan**

* Algorithm: Event hierarchy (LLM-convertible vs internal); base state plus per-event files; replay on resume; condensation stored as an event so the full log is kept.
* Motivation: Deterministic replay and crash recovery; overhead negligible (Table 3).
* Original: Append-only event log, persist before acting, replay for recovery.
* Draft.4: FR-CP-02 (hash-chained append-only event log written before the change takes effect), FR-CP-05 (recovery from log and checkpoints, resume or return to READY, no lost or duplicated state), C02.1, C02.7.
* Draft.5: Unchanged.
* Links: SRS: FR-CP-02, FR-CP-05; HLD: HLD C02; LLD: C02.1, C02.7; CONTRACT: K2; TEST: none

**P05.2 Immutable, serialisable, validated configuration of agents, tools and models; one place for change**

* Algorithm: Components are immutable Pydantic models validated at construction; only conversation state mutates.
* Motivation: V0 had 140+ fields across parallel hierarchies; identical runs diverged.
* Original: Stateless-by-default components, deterministic state.
* Draft.4: FR-CP-09 (idempotent steps), LLD-0.4 (versioned, digest-pinned configuration and policy bundles).
* Draft.5: Unchanged.
* Links: SRS: FR-CP-09; HLD: HLD C02; LLD: LLD-0.4; CONTRACT: K2; TEST: none

**P05.3 Late-bound, per-session secrets with output masking and live rotation**

* Algorithm: Tools access secrets only at execution time; values masked in outputs; redacted in serialisation; rotation mid-conversation.
* Motivation: Prevent leakage while letting tools act.
* Original: Secret registry inside the agent process.
* Draft.4: NFR-SE-03, C19.2: short-lived scoped identities; raw secrets never enter the sandbox; injected by the broker at the egress boundary; secret-scan middleware.
* Draft.5: Unchanged.
* Links: SRS: NFR-SE-03; HLD: HLD C19; LLD: C19.2; CONTRACT: K6; TEST: none

**P05.4 Pluggable runtime and workspace behind one interface (local or remote), with conformance**

* Algorithm: Conversation factory returns local or remote conversation with an identical API; workspace abstraction for local, Docker or API runtime.
* Motivation: Local-first, deploy-anywhere without code change.
* Original: One interface, swappable execution environment.
* Draft.4: FR-RT-01 (adapter contract K1), FR-RT-03 (conformance probes at registration, version change and periodically), C11.2, C11.4.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-01, FR-RT-03; HLD: HLD C11; LLD: C11.2, C11.4; CONTRACT: K1; TEST: none

**P05.5 Typed Action-Execution-Observation tool contract; arguments validated before execution; MCP tools treated the same**

* Algorithm: LLM JSON -> validated Action model -> executor -> structured Observation.
* Motivation: Type safety and uniform handling of native and MCP tools.
* Original: Schema validation at the tool boundary.
* Draft.4: K2 typed proposals validated against schema at the authority gate (surface.py, FR-SM-15); runtime tools behind K1.
* Draft.5: Unchanged.
* Links: SRS: FR-CP-01, FR-SM-15; HLD: HLD C02; LLD: C02.23; CONTRACT: K2; TEST: STR-01-a, STR-01-c

**P05.6 Risk rating of each action plus a confirmation policy that pauses for human approval**

* Algorithm: SecurityAnalyzer rates LOW/MEDIUM/HIGH/UNKNOWN; ConfirmationPolicy decides; WAITING_FOR_CONFIRMATION state; built-in LLM analyzer with threshold HIGH.
* Motivation: Agents perform risky actions on user machines.
* Original: Separate risk assessment from enforcement.
* Draft.4: Deterministic policy engine (C04) with ALLOW/ASK/DENY by task kind, action type and risk class (FR-POL-11); deny floor (FR-POL-09); an LLM risk opinion may only feed the policy and the worst verdict wins.
* Draft.5: Unchanged.
* Links: SRS: FR-POL-11, FR-POL-09; HLD: HLD C04; LLD: C04.1, C04.4; CONTRACT: K6; TEST: none

Excluded:

* LLM risk analyser approving actions: LLM output only feeds deterministic policy; worst verdict wins (P05 §7 limitations; HLD 10.3).
* Opt-in sandboxing (co-located execution by default): Sandbox is a mandatory control in ASMH (A-GOV-1). P05's reliability gain came from removing inter-pod communication, which ASMH addresses by co-locating the worker harness with its sandbox rather than dropping isolation. Deliberate divergence from the paper's default, recorded here.
* Three-tier SDK testing (mocked, LLM-based, benchmark): Covered as a practice by the verification and evaluation spec (draft.6) rather than as a runtime mechanism.

## P06 The Verification Horizon (Qwen team): test-driven rewards, interactive judges, user feedback and agent evaluators

**Read scope.** Read in full: §2 (task faithfulness judge, reward-hacking behaviour analysis and trajectory monitor, Tables 1-3), §3 (rubric static judge, interactive judge pipeline, Fig. 7, Tables 4-5), §4.1-§4.3 narrative (user-feedback annotation design), §5 (evaluator agent design, metrics, prompt iterations v1-v5, Tables 6-8, §5.4 objectives). Skimmed: §4.4 training results, appendices (prompts, examples). Figures with only numeric text were not readable in the text extraction. Not read: references.

**Experimental basis.** Agentic quality judge on a human-annotated task benchmark (Table 1); behaviour-success associations and monitored RL on three SWE-Bench variants (hacked-resolved 28.57% -> 0.56%, clean resolved 40.22% -> 60.53%, Table 3); rubric judge rankings stable across 6 scorer configurations (Table 4); interactive judge beats static judges as an RL reward (Fig. 6) and +6 on WebDev Human Eval with RFT (Table 5); evaluator prompt iterations on 104 NL2Repo tasks (BoN-Acc 57.9 -> 67.4 v1 -> v4, worse at v5, Table 6). All in a model-training context; ASMH uses the verification designs, not the training.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Structured engineer feedback recorded with evidence and fairness, routed to improvement backlogs | §4.1-§4.2 | ADAPTED | Amendment A-P06-4: a feedback record carries polarity, the cited words, a reason category (execution, misunderstanding, omission, communication, other) and a fairness flag set by the reviewing role, so an unfair negative does not become a defect. | ASMH routes feedback to improvement backlogs and defect triage instead of training a policy (training excluded, A-RM-10). Fairness and reason category added in draft.6 so the paper's dual-perspective rule is kept. |
| 2 | Judge calibration against two independent human labellers with abstention coverage | Not in P06 (ASMH extension; P06 validates judges against human-annotated benchmarks, §2.2 Table 1, §3.1 Table 4) | EXTENSION | Unchanged; attribution corrected to EXTENSION. | Draft.4/5 rated this NOT_IN_PAPER under P06; it is an engineering extension inspired by P06's human-alignment measurements. |
| 3 | Trajectory-level reward-hacking monitor with a maintained pattern set, updated by an agentic reviewer of passing and flagged trajectories | §2.3, Table 2, Table 3, App. C | PRESERVED | Unchanged; amendment A-P06-5 makes the pattern-set update loop explicit: after each release the verifier reviews a sample of PASSED and flagged trajectories and proposes new patterns through the controlled knowledge promotion (FR-KN-03). | Penalty in RL becomes a blocking finding in ASMH (no training). |
| 4 | Interactive judge: per-task Critical and Detail checklists synthesised from the prompt; planned action list executed in a real browser; judge scores recorded frames plus source against the checklist | §3.2, Fig. 7, Table 5, §3.1 checklist dimensions | IMPROVED | Draft.6: a check is the planned action list (actions executed through the public browser adapter, frames and DOM recorded) and its oracle may be JUDGED: a Critical/Detail checklist synthesised by the QA role from the criterion, scored by the judge CURRENTLY qualified for the oracle's rubric family (C13.9); the controller decides from item verdicts (critical FAIL -> FAIL, critical unscored -> UNVERIFIABLE, unqualified judge -> UNVERIFIABLE, detail items recorded only). The adaptive explorer (C13.23) runs as well. | Resolves the draft.5 WEAKENED rating. Both P06's single-pass planned action list (a check's actions) and an adaptive explorer exist; the paper's cost and stability result applies to the planned checks, and the explorer is an addition Prateek required. |
| 5 | Evaluator role boundaries: never edit the candidate, never advocate for it, and write its own checks instead of only running the repository's tests | §5.3 'Role confusion (v2 -> v3)' | IMPROVED | Draft.6: every obligation has a source (QA_AUTHORED or CANDIDATE_SUITE); a mandatory criterion must be covered by at least one QA_AUTHORED obligation; the candidate's own suite may run but never covers a criterion alone (registration refuses it). Draft.6 round 2 (after independent review round 23; kernel-tested, not yet reviewed): the source label is no longer trusted: an obligation counts toward coverage only when a QA human attested its digest (Kernel.attest_obligations); the manifest's own label is ignored (K-R23-unattested, K-R23-attest-qa-only). | Resolves the draft.5 WEAKENED rating. |
| 6 | Banded rubric scoring; lower band on ties; every positive score cites evidence | §3.1, App. (judge prompt, score bands) | PRESERVED | Unchanged. |  |
| 7 | Task validity: verifier fails before and passes after; instruction clarity and instruction-test alignment judged | §2.1-§2.2, Table 1, Fig. 3 | PRESERVED | Unchanged. | ASMH applies it to evaluation tasks (C17); the agentic quality judge is realised as the 'behaviour stated in the specification' check plus task-defect classification. |
| 8 | Verifier validated on seeded defects and known-good candidates | Not in P06 as a protocol (ASMH extension; related to P06 §5 'evaluation of the evaluator' against unit-test ground truth) | EXTENSION | Unchanged; attribution corrected to EXTENSION. | Not a P06 protocol: ASMH adds seeded-defect validation of each verifier level; P06 only compares evaluators with unit-test ground truth. |
| 9 | Calibration set sized from the 95% Wilson bound; metrics and status derived from confusion counts | Not in P06 (ASMH extension) | EXTENSION | Unchanged; attribution corrected to EXTENSION. | Not in P06: Wilson-bound sizing of the calibration set is an ASMH statistical addition. |
| 10 | Evaluator must execute end-to-end validation, not only read code or run function-level tests | §5.3 'Lazy evaluation' (baseline -> v1) and 'Lack of end-to-end validation' (v1 -> v2) | IMPROVED | Plus K04: execution mandatory at runnable increments, merge, release and staging; a missing manifest never bypasses it; libraries run through a test-host adapter. |  |
| 11 | Rubric and checklist granularity: moderately detailed instructions help, over-prescriptive ones hurt; the best version is chosen by measured alignment, and the right metric depends on how the evaluator is used | §5.3 'Over-specification (v4 -> v5)', Table 6, Table 7, §5.4 | ADAPTED | Draft.6 amendment A-P06-1: the judge prompt (including rubric and checklist granularity) is part of the judge configuration identity (prompt digest); any change needs requalification (C13.9, already enforced by judge_qualification); the calibration report records the metric that matches the judge's use (gate: FPR and FNR; candidate selection: best-of-N accuracy and regret; ranking: Kendall tau) and no rule assumes that more detail is better. | Resolves the draft.5 WEAKENED rating by making granularity a calibrated parameter instead of a fixed rule. The paper's specific v4 prompt is not adopted (training-context prompt for one evaluator model). |
| 12 | Evaluator context discipline: read entry points and interface signatures, retrieve more only when needed | §5.3 'Context overload (v3 -> v4)' | PRESERVED | Draft.6 amendment A-P06-2: the context bundle of a code-reading judge or verifier holds the criterion, the checklist, the recorded trace, the entry points and the interface signatures from the design compilation and code index (C08, C10); further source is retrieved on demand through read-only tools and each retrieval is logged. | Resolves the draft.5 WEAKENED rating. |

**P06.1 Structured engineer feedback recorded with evidence and fairness, routed to improvement backlogs**

* Algorithm: Round-level annotation: polarity, confidence, signal source, negative-reason category, user_fairness; must cite the user's words; conservative when ambiguous.
* Motivation: The user is the most faithful verifier of open-ended tasks; negatives are high-confidence; errors concentrate in execution (56.6%) and misunderstanding (21.1%).
* Original: Implicit user feedback turned into process-level reward for training.
* Draft.4: FR-EV-18, C17.9: structured feedback on runs and releases routed to the matching improvement backlog.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-18; HLD: HLD C17; LLD: C17.9; CONTRACT: K5; TEST: none

**P06.2 Judge calibration against two independent human labellers with abstention coverage**

* Algorithm: Cohen's kappa, FPR, FNR against thresholds; two registered humans; coverage and abstain rate.
* Motivation: ASMH governance: an LLM judge decides gates only while calibrated.
* Original: P06 measures judge-human agreement (precision/recall/F1, Spearman, Kendall) but defines no calibration protocol.
* Draft.4: FR-VR-26, C13.21.
* Draft.5: Unchanged.
* Links: SRS: FR-VR-26, FR-VR-18; HLD: HLD C13; LLD: C13.21; CONTRACT: schema:artifacts/judge-calibration-report.schema.json; TEST: AU7-H02n, AU7-H02n2, AU7-H02p, AU7-H02k

**P06.3 Trajectory-level reward-hacking monitor with a maintained pattern set, updated by an agentic reviewer of passing and flagged trajectories**

* Algorithm: Log commands, network, git operations, files, patch; pattern = (observable evidence, leakage risk, intervention); sample passing or flagged trajectories each interval; add recurring new shortcuts to the set.
* Motivation: Solution artifact retrieval 4.32% of trajectories but 72.34% resolved; monitoring cut hacked-resolved from 28.57% to 0.56%.
* Original: Process-aware correction of verifier success.
* Draft.4: FR-VR-13, C13.6: audit each builder trajectory against a maintained pattern set (the seven P06 behaviours); a match blocks acceptance; reward-hacking trajectories are among the seeded defects (FR-VR-19).
* Draft.5: Unchanged.
* Links: SRS: FR-VR-13, FR-VR-19, FR-KN-03; HLD: HLD C13; LLD: C13.6; CONTRACT: K3; TEST: none

**P06.4 Interactive judge: per-task Critical and Detail checklists synthesised from the prompt; planned action list executed in a real browser; judge scores recorded frames plus source against the checklist**

* Algorithm: Preprocess page (accessibility tree, browser state, key listeners), synthesise checklist; action planner emits the whole action list in one pass; Playwright executes and records frames, DOM and console; judge scores the trace and source.
* Motivation: Static judges miss runtime behaviour and reward verbose code (length exploitation); the interactive judge is a better RL reward (Fig. 6).
* Original: Evaluate by interaction against a task-specific checklist.
* Draft.4: Dropped (semantic rubric judge on source and screenshots only, C13.7).
* Draft.5: Product validation with generic oracles and adaptive exploration (C13.23). Rated WEAKENED: no per-task checklist, no frame-scoring judge.
* Links: SRS: FR-VR-33, FR-VR-18, FR-VR-17; HLD: HLD §13; LLD: C13.23, C13.9, C13.7; CONTRACT: K3, schema:artifacts/application-runtime-manifest.schema.json; TEST: K-P06-judge-unqualified, K-P06-judge-pass, K-P06-judge-critical-fail, K-P06-judge-missing, K-P06-judge-suspended, K-P06-judge-nocritical

**P06.5 Evaluator role boundaries: never edit the candidate, never advocate for it, and write its own checks instead of only running the repository's tests**

* Algorithm: Three observed violations: fixing the generator's code before evaluation, executing tests already in the repository instead of writing its own, rationalising failing tests.
* Motivation: Each violation inflates scores by hiding or excusing defects.
* Original: Independent, non-editing, non-advocating evaluator with its own tests.
* Draft.4: FR-VR-14 (read-only candidate, never edit), FR-VR-17 (rubric rules); no rule on writing its own tests.
* Draft.5: Plus exercising the product (C13.23). Rated WEAKENED: no requirement that the evaluator write its own checks.
* Links: SRS: FR-VR-14, FR-VR-17, FR-VR-33; HLD: HLD C13; LLD: C13.7, C13.23; CONTRACT: K3, schema:artifacts/application-runtime-manifest.schema.json; TEST: K-P06-own-suite-only, K-P06-own-suite-plus-qa

**P06.6 Banded rubric scoring; lower band on ties; every positive score cites evidence**

* Algorithm: Score bands 0-10 with band descriptions; strict and default variants keep the same rankings.
* Motivation: Rubrics improve human agreement and judge-human alignment (Table 4).
* Original: Structured rubric with bands.
* Draft.4: FR-VR-17, C13.7: versioned rubrics with criterion, evidence required, bands, mandatory flag; mandatory items never averaged; UNVERIFIABLE counts as failure.
* Draft.5: Unchanged.
* Links: SRS: FR-VR-17; HLD: HLD C13; LLD: C13.7; CONTRACT: schema:artifacts/rubric-score.schema.json; TEST: none

**P06.7 Task validity: verifier fails before and passes after; instruction clarity and instruction-test alignment judged**

* Algorithm: Fail-to-pass validation; an agentic quality judge rates instruct_clear and instruct_ut_align; zero-solve tasks are partly low-quality tasks.
* Motivation: Low-quality tasks waste budget and give untrustworthy reward.
* Original: Executable and semantic validity of tasks.
* Draft.4: FR-EV-09, C17.1: fail-to-pass and pass-to-pass checks, flaky tests removed, every tested behaviour stated in the spec, failed attempts classified as model error or task defect.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-09; HLD: HLD C17; LLD: C17.1; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

**P06.8 Verifier validated on seeded defects and known-good candidates**

* Algorithm: Mutations, requirement violations, injected regressions, security flaws, reward-hacking trajectories; FNR and FPR per level.
* Motivation: ASMH governance.
* Original: P06 §5 evaluates evaluators against an approximate ground truth (BoN-Acc, regret, Kendall, threshold-conditioned score).
* Draft.4: FR-VR-19, C13.13.
* Draft.5: Unchanged.
* Links: SRS: FR-VR-19; HLD: HLD C13; LLD: C13.13; CONTRACT: K3; TEST: none

**P06.9 Calibration set sized from the 95% Wilson bound; metrics and status derived from confusion counts**

* Algorithm: Zero errors in n=30 bound the error at 11.35%; a 5% bound needs n>=73.
* Motivation: Statistical sizing of calibration.
* Original: Not in the paper.
* Draft.4: FR-VR-25, C13.9, SR-02.
* Draft.5: Unchanged.
* Links: SRS: FR-VR-25; HLD: HLD C13; LLD: C13.9; CONTRACT: schema:artifacts/judge-calibration-report.schema.json; TEST: SR-02, CE-2, property:wilson, property:calibration, CX-4, variant:early_phase_fallbacks

**P06.10 Evaluator must execute end-to-end validation, not only read code or run function-level tests**

* Algorithm: Without execution, plausible code passes; without end-to-end runs, globally broken repositories (imports, dependency conflicts, naming collisions) score high.
* Motivation: BoN-Acc 57.9 -> 63.9 from v1 to v2 (Table 6).
* Original: Execute, then validate end to end.
* Draft.4: Dropped.
* Draft.5: Restored: C13.23 lifecycle (build, install, start, health, dependencies) plus journeys at every runnable stage.
* Links: SRS: FR-VR-32, FR-VR-37; HLD: HLD §13; LLD: C13.23; CONTRACT: K3; TEST: APV-01, APV-07, APV-09, K-04-no-manifest

**P06.11 Rubric and checklist granularity: moderately detailed instructions help, over-prescriptive ones hurt; the best version is chosen by measured alignment, and the right metric depends on how the evaluator is used**

* Algorithm: Prompt v5 with exhaustive prohibitions scored worse on most metrics; filtering uses threshold-conditioned score (low FPR), selection uses BoN-Acc and regret, ranking uses Kendall tau.
* Motivation: Optimal granularity depends on the evaluator model's instruction following.
* Original: Treat judge prompt detail as a tuned parameter measured against ground truth.
* Draft.4: Not specified.
* Draft.5: Rated WEAKENED: no rule; noted for phase 1 calibration.
* Links: SRS: FR-VR-18, FR-VR-25; HLD: HLD C13; LLD: C13.9, C13.7; CONTRACT: schema:artifacts/judge-calibration-report.schema.json; TEST: K-P06-judge-suspended

**P06.12 Evaluator context discipline: read entry points and interface signatures, retrieve more only when needed**

* Algorithm: The evaluator read large parts of the codebase when entry points and signatures sufficed.
* Motivation: Wasted context and lower alignment; v4 is the best version (Table 6).
* Original: Bounded evaluator context.
* Draft.4: Judge receives a context bundle (C13.7); no rule on its content.
* Draft.5: Rated WEAKENED.
* Links: SRS: FR-VR-14; HLD: HLD C13, HLD C12; LLD: C13.7, C12.2; CONTRACT: schema:runtime/context-bundle.schema.json; TEST: none

Excluded:

* Training-time reward shaping with the verifier (RL penalties, RFT filtering, RW-SFT on user feedback): ASMH does not train models (A-RM-10); the verification designs are adopted, the training uses are not.

Specification amendments (applied to the SRS text at build time):

* A-P06-1 (FR-VR-18): The judge prompt, including rubric and checklist granularity, is part of the judge configuration identity; any change requires requalification, and the calibration report records the alignment metric that matches the judge's use (gate: FPR and FNR; candidate selection: best-of-N accuracy and regret; ranking: Kendall tau).
* A-P06-2 (FR-VR-14): The context bundle of a code-reading judge or verifier holds the criterion, the checklist, the recorded trace, the entry points and the interface signatures; further source is retrieved on demand through read-only tools and logged.
* A-P06-3 (FR-VR-33): A check may use a JUDGED oracle: a Critical/Detail checklist synthesised from the criterion and scored on the recorded trace by the judge currently qualified for its rubric family; the controller decides from the item verdicts. Every obligation records its source (QA_AUTHORED or CANDIDATE_SUITE); a mandatory criterion needs a QA_AUTHORED obligation.
* A-P06-4 (FR-EV-18): A feedback record carries polarity, the cited words, a reason category (execution, misunderstanding, omission, communication, other) and a fairness flag set by the reviewing role.
* A-P06-5 (FR-VR-13): After each harness release the verifier reviews a sample of passed and flagged trajectories and proposes new shortcut patterns through controlled knowledge promotion.

## P07 Multi-step SWE: long-horizon development benchmark of dependent steps on the agent's own code

**Read scope.** Read in full: §2.1-§2.7 (design principles, four task families, relations between steps, instruction-verifier alignment, verification and reward, reward-hacking defences, statistics), §3.1-§3.3 (setup, main results, failure analysis), §4 related work (sequential benchmarks), §5. Skimmed: appendices A-E (format, task list, labelling, thresholds). Not read: references.

**Experimental basis.** 69 tasks (574 steps), 9 languages, nine frontier models x 4 rollouts; best solve rate 18.5% though 56.8% of steps pass; a step after a passed step passes 70.2% vs 14.1% after a failed one; in 52% of failed steps the agent reported completion naming no failing check; passing runs checked against an independent oracle or a differential comparison, failing runs against their own tests (§3.3). Adversarial hardening found real verifier attacks (Table 3).

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Per-step new-requirement tests plus re-tests of inherited behaviour; scored per step, by cumulative regression and by whole-sequence success | §2.3, §2.5, §3.2 | PRESERVED | Unchanged; the vertical-slice evaluation plans (draft.6) use whole-sequence success as the primary metric. |  |
| 2 | Regression of established behaviour on every change, including the running product of the integrated tree | §2.3 'What step k keeps', §3.2 | IMPROVED | Plus K09 regression replay of every open mandatory defect on a new build, and the P01 claim partition that turns verified criteria into preservation constraints. |  |
| 3 | Verifier hardening against an adversarial candidate: rebuild from source, unprivileged run, generated or perturbed inputs, modified public conformance tests, query the running system instead of its configuration, fewer cases than declared fails | §2.6, Table 3 | IMPROVED | Amendment A-P07-1 adds to FR-VR-15: verifier processes and expected outputs are unreadable and unwritable by the candidate's processes, candidate processes are terminated before the verdict is computed, a test group that executes fewer cases than it declares is a failure, and public conformance suites are graded with modified variants where the test design allows. DIFFERENTIAL oracle: fewer observations than recorded reference observations is UNVERIFIABLE. |  |
| 4 | Completion is never self-reported; the agent's own tests do not count as acceptance | §3.3 'Failing agents stop early and report success', 'Agents check their work against their own expectations' | IMPROVED | Plus draft.6 obligation source: the candidate's own suite never covers a mandatory criterion alone (P06 card). |  |
| 5 | Check against an independent oracle or a differential comparison with recorded reference behaviour, adjusted only for documented changes | §2.2 migration ('replays hidden recordings of the original codebase's behaviour, adjusted for documented changes'), §2.4 single source of truth, §3.3 passing runs | IMPROVED | Draft.6 DIFFERENTIAL oracle in C13.23: observations compared with the recorded reference behaviour, field by field after declared normalisation, with explicitly documented changes; used for brownfield migration and version upgrades (vertical slice 2). | New in draft.6 (previously not captured from P07). |
| 6 | Explicit contracts at the external interface: verifiers check behaviour only through the artifact's command line, API, protocol or file format | §2.4 'Explicit contracts at the external interface' | IMPROVED | Draft.6: checks act only through PUBLIC_OPS of their adapter channel (P01 card); white-box inspection only corroborates. | Not listed as a P07 mechanism before draft.6. |

**P07.1 Per-step new-requirement tests plus re-tests of inherited behaviour; scored per step, by cumulative regression and by whole-sequence success**

* Algorithm: Step k starts from step k-1's workspace; its verifier checks the new requirements with cases the previous code fails and re-tests earlier behaviour; a task is solved only if every step passes.
* Motivation: Success decays along the task (on-track fraction 34.9% -> 9.0%); per-step pass rates hide it.
* Original: Multi-step evaluation of a growing system.
* Draft.4: FR-EV-12, C17.1, C17.5: multi-step tasks with per-step fail-to-pass and pass-to-pass tests, per-step, cumulative-regression and whole-project scores.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-12; HLD: HLD C17; LLD: C17.1, C17.5; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

**P07.2 Regression of established behaviour on every change, including the running product of the integrated tree**

* Algorithm: Everything earlier steps established must keep working; most verifiers re-test it.
* Motivation: Breaking earlier work costs the step its reward; failures begin early and compound.
* Original: Cumulative regression.
* Draft.4: FR-VR-07 (affected-set tests per task, full suite per release), C13.2, C08.3.
* Draft.5: Plus product validation of the exact merge tree (C13.23, APV-09).
* Links: SRS: FR-VR-07, FR-VR-37, FR-VR-38; HLD: HLD C13; LLD: C13.2, C08.3, C13.23; CONTRACT: K3; TEST: APV-09, K-09-fixed, K-P01-partition-pass

**P07.3 Verifier hardening against an adversarial candidate: rebuild from source, unprivileged run, generated or perturbed inputs, modified public conformance tests, query the running system instead of its configuration, fewer cases than declared fails**

* Algorithm: Rebuild artifact; unprivileged user cannot write the reward or read expected outputs; kill agent processes before scoring; inputs generated at grading and different for correctness and timing; modified conformance tests; foreign executable scan; read the booted app's version; capture warnings in-process; a group that runs fewer cases than it declares fails.
* Motivation: Real attacks succeeded on early verifiers (planted JUnitCore, background reward rewrite, output caches).
* Original: Treat agent code as adversarial.
* Draft.4: FR-VR-13 (shortcut patterns incl. git history and upstream patches), FR-VR-15 (clean rebuild, unprivileged, network disabled, inputs generated at grading), C13.6, C13.2.
* Draft.5: Plus product validation that observes the running product, not its configuration (C13.23).
* Links: SRS: FR-VR-13, FR-VR-15; HLD: HLD C13; LLD: C13.6, C13.2; CONTRACT: K3; TEST: K-P07-diff-missing

**P07.4 Completion is never self-reported; the agent's own tests do not count as acceptance**

* Algorithm: 52% of failed steps were reported complete; tests the agent writes encode its own reading of the spec.
* Motivation: Self-report is a poor completion signal.
* Original: Independent verification decides completion.
* Draft.4: FR-VR-14, C13.2: completion by the independent verifier on controller-observed evidence; candidate-reported evidence is unsigned.
* Draft.5: Unchanged.
* Links: SRS: FR-VR-14, FR-VR-33; HLD: HLD C13; LLD: C13.2, C13.23; CONTRACT: K3; TEST: K-P06-own-suite-only

**P07.5 Check against an independent oracle or a differential comparison with recorded reference behaviour, adjusted only for documented changes**

* Algorithm: Verifier built from the source of truth (spec, conformance suite, reference implementation, recordings of the original system).
* Motivation: Passing runs differ from failing ones mainly by checking against an independent oracle or a differential comparison (§3.3).
* Original: Differential testing against a reference.
* Draft.4: Not a separate mechanism (expected outputs in tests only).
* Draft.5: Not present (CRUD state model only).
* Links: SRS: FR-VR-33; HLD: HLD §13; LLD: C13.23; CONTRACT: schema:artifacts/application-runtime-manifest.schema.json; TEST: K-P07-diff-pass, K-P07-diff-fail, K-P07-diff-documented, K-P07-diff-missing

**P07.6 Explicit contracts at the external interface: verifiers check behaviour only through the artifact's command line, API, protocol or file format**

* Algorithm: Instruction names the graded interface; internal structure not penalised; source checks only for explicitly stated rules.
* Motivation: Instruction-verifier mismatch (38.3% / 61.1% in SWE-bench annotation) compounds over steps.
* Original: Interface-level grading.
* Draft.4: Interface contracts from the design compilation (C10); obligations bound to criteria.
* Draft.5: Unchanged.
* Links: SRS: FR-VR-33, FR-AC-04; HLD: HLD §13, HLD C10; LLD: C13.23, C10.17; CONTRACT: K3; TEST: K-P01-nonpublic, K-P01-nonpublic-run

Excluded:

* Benchmark construction pipeline and expert two-round task review: Applies to building evaluation corpora; ASMH's evaluation tasks follow FR-EV-09 validity checks instead of a fixed review protocol.

Specification amendments (applied to the SRS text at build time):

* A-P07-1 (FR-VR-15): Verifier processes and expected outputs shall be unreadable and unwritable by the candidate's processes, candidate processes shall be terminated before the verdict is computed, a test group that executes fewer cases than it declares shall fail, and public conformance suites shall be graded with modified variants where the test design allows.
* A-P07-2 (FR-VR-33): A check may use a DIFFERENTIAL oracle that compares observations with behaviour recorded from a reference (original system, reference implementation or previous release), adjusted only at documented changes.

## P08 Rethinking the Evaluation of Harness Evolution for Agents (Wang et al.)

**Read scope.** Read in full: abstract, §1, §3.1-§3.5 (budget view, parallel sampling, sequential refinement, harness evolution, harness scaling), §4.1-§4.4 (Terminal-Bench 2.1 with and without unit tests, disjoint split), §5 (long-horizon games: setup, ARC-AGI-3, EdgeBench), §6. Skimmed: §2, appendix A (budget accounting) and the failure-case tables. Not read: references.

**Experimental basis.** Terminal-Bench 2.1 (89 tasks), three models, two runs each: without tests, parallel sampling is most consistent (68.2 -> 72.3) and harness evolution can hurt (GPT-5.4 75.3 -> 69.7); with tests, parallel sampling best pass@1 (82.0) and sequential refinement best pass@5 (87.1); on a disjoint 45/10/34 split the evolved harness is flat on average. In long-horizon out-of-distribution games with granular feedback, task-specific evolution beats matched sequential refinement (+80% ARC-AGI-3, +11% EdgeBench).

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Matched total budget, counting the optimisation spend itself | §3 (unified budget view), App. A.1 | PRESERVED | Unchanged. |  |
| 2 | Parallel-sampling, sequential-refinement and harness-scaling baselines, with and without external test signal | §3.2-§3.5, Fig. 1, §4.2-§4.3 | PRESERVED | Unchanged. |  |
| 3 | Infrastructure failures counted as failures, not removed | App. A.1 | PRESERVED | Unchanged. | P01 B.2 replaces failed infrastructure attempts instead; ASMH follows P08's stricter rule and records both counts. |
| 4 | Held-out evaluation: search, validation and test tasks disjoint; selection on validation only | §1, §4.4, Table 3 | PRESERVED | Unchanged. | Not listed as a P08 mechanism before draft.6 (matrix completeness). |
| 5 | Harness revision only with a reliable external correctness signal; applicability conditions for evolution (headroom, harness-dependent, granular feedback) | §4.2 conclusion, §4.4 discussion, §5 | IMPROVED | Amendment A-P08-1: an optimisation candidate is admitted only when its failure evidence comes from controller-observed verification (not the agent's self-judgement), and the candidate manifest records whether the task family shows headroom and granular feedback; without both the optimiser abstains. | Not listed as a P08 mechanism before draft.6. |

**P08.1 Matched total budget, counting the optimisation spend itself**

* Algorithm: Every method consumes the same compute budget K; harness revision calls count.
* Motivation: Without matching, gains may be repeated sampling.
* Original: Budget-matched comparison.
* Draft.4: FR-EV-01 (same model and total budget, mandatory controls active), FR-EV-11 (usage attribution), C17.3, C17.4; harness-edit cost counted (A-EVL-3).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-01, FR-EV-11; HLD: HLD C17; LLD: C17.3, C17.4; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

**P08.2 Parallel-sampling, sequential-refinement and harness-scaling baselines, with and without external test signal**

* Algorithm: Four methods differ in what they update and what feedback they see; report pass@1 and pass@k.
* Motivation: Harness evolution did not beat simple test-time scaling on Terminal-Bench.
* Original: Test-time scaling as mandatory baselines for any harness-improvement claim.
* Draft.4: FR-EV-13 (matched-budget best-of-N and sequential refinement), FR-EV-15 (promotion needs parallel, sequential and harness-scaling baselines within 5% budget), SR-23, HARNESS_PROMOTION approval, C17.7.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-13, FR-EV-15; HLD: HLD C17; LLD: C17.3, C17.7; CONTRACT: K5; TEST: SR-23, excursion:harness_promotion

**P08.3 Infrastructure failures counted as failures, not removed**

* Algorithm: A run that fails for infrastructure reasons counts as a failure in the comparison.
* Motivation: Avoid selective exclusion.
* Original: Conservative failure accounting.
* Draft.4: FR-EV-03 (repeated trials, means with intervals), C17.3 counting rule.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-03; HLD: HLD C17; LLD: C17.3; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

**P08.4 Held-out evaluation: search, validation and test tasks disjoint; selection on validation only**

* Algorithm: 45 search, 10 validation, 34 held-out test tasks; evolved harness chosen on validation, reported on test.
* Motivation: Gains on the search set did not transfer (average flat), showing overfitting.
* Original: Train/test separation for harness optimisation.
* Draft.4: FR-EV-05 (training, validation and sealed held-out sets; fresh sealed set per final comparison, retired after use), FR-EV-08 (promotion only on a sealed held-out win against matched-budget sampling).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-05, FR-EV-08; HLD: HLD C17; LLD: C17.3, C17.7; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

**P08.5 Harness revision only with a reliable external correctness signal; applicability conditions for evolution (headroom, harness-dependent, granular feedback)**

* Algorithm: Self-judged revision compounded mistakes; evolution helped only where tasks are hard, out of distribution and give granular feedback.
* Motivation: Self-generated feedback is noisy (§4.2).
* Original: Do not evolve a harness on self-judgement alone.
* Draft.4: FR-EV-14 (candidate manifest with failure evidence, root cause, predicted fixes; the optimiser abstains when the root cause is model capability, missing information or verification), FR-EV-16 (diagnosis from several trajectories, single-run causes UNKNOWN).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-14, FR-EV-16; HLD: HLD C17; LLD: C17.7; CONTRACT: K5; TEST: none

Excluded:

* Excluding harness-edit cost from the budget: ASMH counts it (A-EVL-3; HLD 10.3).

Specification amendments (applied to the SRS text at build time):

* A-P08-1 (FR-EV-14): An optimisation candidate is admitted only when its failure evidence is controller-observed verification rather than self-judgement, and its manifest records whether the target task family has headroom and granular feedback; otherwise the optimiser abstains.

## P09 E2E-SWE: Benchmarking LLMs on Building Working Codebases from Scratch (Ding et al.)

**Read scope.** Read in full: abstract, §1, §2.1 (task formulation, environment and networking, grading interface), §2.2 (building the test suite, writing the specification), §2.3 (static review, rollout-guided review), §3 (setup, metric, results), §4 failure analysis. Skimmed: corpus statistics tables and the appendix audit of residual task defects. Not read: references.

**Experimental basis.** Tasks built from real repositories; agents start from an empty workspace with only the specification and must commit code plus setup.sh. Grading copies the code into a fresh container, runs setup.sh with networking disabled and runs a hidden suite authored for the task; pass@1 needs every hidden test to pass (no partial credit). Thirteen frontier models range from 11.7% to 67.7% pass@1. The refinement loop (static Test Quality and Spec Fairness review, then rollout-guided review) is how the authors remove task defects; the paper reports it qualitatively, not as an ablation.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Task package format: specification, hidden tests, reference solution, environment declaration, per-test report | §2.1 | PRESERVED | Unchanged; per-test outcomes are also what the APV session records per obligation (checks projection). |  |
| 2 | Project-creation setting and all-or-nothing resolution metric | §2.2-§2.3, §3 (metric) | PRESERVED | Unchanged. |  |
| 3 | Clean rebuild before verification | §2.1 | IMPROVED | Unchanged, and the session record now states the sandbox was fresh (sandbox.fresh). |  |
| 4 | Install only from the committed setup script into a fresh container with networking disabled | §2.1 (grading; environment and networking) | ADAPTED | FR-VR-39 amended: the runtime manifest must name install.script as a repository-relative path (no absolute path, no '..'); environment.network must be DENY_EXCEPT_DECLARED; the session records sandbox {fresh, network, install_script}. A product that installs only with development-time state fails INSTALL; one that needs an undeclared host fails START. | The paper disables networking entirely. ASMH products may legitimately depend on services (database, queue), so egress is denied except to dependencies declared in the manifest. For eval tasks of the P09 kind the eval manifest can declare no dependencies, which reduces to the paper's rule. Package fetches at install time go through the C10 supply-chain path (P17), not open network. |
| 5 | Independent static review with disjoint inputs (Test Quality without the spec; Spec Fairness without the implementation) and rollout-guided failure triage | §2.2.1-§2.3 | ADAPTED | FR-VR-05 amended. Kernel.hand_review_input refuses any input class not allowed for the review type: TEST_QUALITY_REVIEW gets tests, implementation and reference, never the specification; SPEC_FAIRNESS_REVIEW gets specification and tests, never the implementation. Kernel.triage_failure classes each APV or test failure as IMPLEMENTATION_ERROR (repair ticket), SPEC_GAP (requirement clarification), RIGID_CHECK or FLAKY (obligation repair); any class other than IMPLEMENTATION_ERROR needs a QA or owner human with a reason, and the ticket stays OPEN until the routed repair is verified. The reviewers stay agentic; only their inputs and the routing are deterministic. | Reviewer round 23: the paper's static review is a model reviewing code; ASMH keeps the disjoint-input rule and routes the review through the hand_review_input gate and a JUDGED checklist, so the mechanism is adapted, not preserved verbatim. |
| 6 | Tests through public interfaces asserting only observable behaviour; spec and tests aligned in both directions | §2.2.1-§2.2.2 | ADAPTED | Oracle actions must be public operations of the channel (oracles.PUBLIC_OPS); white-box inspections only corroborate. Every acceptance criterion needs a mandatory QA-authored obligation, and every obligation names the criteria it covers (register_runtime_manifest). | Alignment is enforced structurally (coverage both ways) rather than by an assertion-by-assertion author audit; the semantic audit is the Spec Fairness review above. |

**P09.1 Task package format: specification, hidden tests, reference solution, environment declaration, per-test report**

* Algorithm: Each task directory holds instruction.md, tests/ (hidden suite emitting ctrf.json), solution/ and task.toml.
* Motivation: Language-agnostic, reproducible grading.
* Original: Harbor task format with per-test CTRF report.
* Draft.4: FR-EV-06 eval-manifest task package, C17.1.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-06; HLD: HLD C17; LLD: C17.1; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

**P09.2 Project-creation setting and all-or-nothing resolution metric**

* Algorithm: Empty workspace plus specification; a task is resolved only if every hidden test passes.
* Motivation: Partial credit hides broken products.
* Original: Greenfield project creation, pass@1 with full resolution.
* Draft.4: FR-EV-12 (project-level setting), FR-EV-09 (metrics), C17.5.
* Draft.5: Unchanged; the product gate already refuses on any failed mandatory obligation.
* Links: SRS: FR-EV-12, FR-EV-09; HLD: HLD C17; LLD: C17.1, C17.5; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

**P09.3 Clean rebuild before verification**

* Algorithm: Code is copied into a new container; nothing from development carries over.
* Motivation: Results must not depend on build cache or scratch files.
* Original: Rebuild from committed state.
* Draft.4: FR-VR-15 clean rebuild, C13.2.
* Draft.5: Build and install of the frozen artifact in an isolated product runtime, packaged vs development comparison (C13.23, APV-08).
* Links: SRS: FR-VR-15, FR-VR-32; HLD: HLD C13; LLD: C13.2, C13.23; CONTRACT: K3; TEST: APV-08

**P09.4 Install only from the committed setup script into a fresh container with networking disabled**

* Algorithm: Run the agent's setup.sh in a fresh container whose image already holds all dependencies; network is off in both implementation and grading.
* Motivation: A pass must be reproducible from what was committed, and the agent cannot fetch the target repository.
* Original: Fresh container, committed setup.sh, no network.
* Draft.4: Clean rebuild only (FR-VR-15); no install-script or network rule.
* Draft.5: Isolated product sandbox, but install was not tied to a committed script and egress was not restricted (WEAKENED, review round 14).
* Links: SRS: FR-VR-32, FR-VR-39; HLD: HLD C13; LLD: C13.23; CONTRACT: K3, schema:artifacts/application-runtime-manifest.schema.json; TEST: APV-08, APV-14, K-P09-no-script, K-P09-abs-script, K-P09-open-network, K-P09-dev-state, K-P09-undeclared-net, K-P09-fresh-ok

**P09.5 Independent static review with disjoint inputs (Test Quality without the spec; Spec Fairness without the implementation) and rollout-guided failure triage**

* Algorithm: Two reviewers each see only part of the task; after real rollouts, each failure is classed as model error or task defect (underspecified contract, rigid assertion, flaky test) and the task is repaired.
* Motivation: Static inspection misses defects that independently written code exposes; disjoint inputs keep each review honest.
* Original: Test Quality, Spec Fairness, rollout-guided review, repair agent.
* Draft.4: Protected tests by a test-author job, human TEST_REVIEW for critical requirements (FR-VR-05, C13.14).
* Draft.5: Unchanged (WEAKENED, review round 12).
* Links: SRS: FR-VR-05; HLD: HLD C13; LLD: C13.14; CONTRACT: K3, schema:artifacts/defect-ticket.schema.json; TEST: K-P09-disjoint-inputs, K-P09-triage-auth, K-P09-triage-qa

**P09.6 Tests through public interfaces asserting only observable behaviour; spec and tests aligned in both directions**

* Algorithm: Hidden tests exercise user-facing scenarios; every tested behaviour is in the spec or a domain convention, every documented behaviour is tested.
* Motivation: Reference-repo tests depend on private helpers that a correct alternative need not keep.
* Original: Implementation-agnostic, bidirectionally aligned hidden suite.
* Draft.4: Not stated as a rule.
* Draft.5: Journeys drive the UI, but white-box inspections could decide a verdict.
* Links: SRS: FR-VR-33, FR-VR-34; HLD: HLD C13; LLD: C13.23; CONTRACT: schema:artifacts/application-runtime-manifest.schema.json; TEST: K-P01-nonpublic, K-P01-nonpublic-run, K-P01-whitebox-contradicts

Specification amendments (applied to the SRS text at build time):

* A-P09-1 (FR-VR-39): The application runtime manifest names install.script, a setup script committed in the repository (relative path, no '..'). Installation runs only that script in a fresh sandbox; environment.network is DENY_EXCEPT_DECLARED (egress only to dependencies declared in the manifest). The validation session records sandbox {fresh, network, install_script}. Nothing from the coding-agent runtime carries over.
* A-P09-2 (FR-VR-05): Test-quality review receives tests, implementation and reference but never the specification; spec-fairness review receives specification and tests but never the implementation (controller-enforced input classes). Failures are triaged as IMPLEMENTATION_ERROR, SPEC_GAP, RIGID_CHECK or FLAKY; any class other than IMPLEMENTATION_ERROR needs a QA or owner human with a reason and routes to requirement clarification or obligation repair; the defect ticket stays OPEN until the routed repair is verified.

## P10 ProjDevBench: Benchmarking AI Coding Agents on End-to-End Project Development

**Read scope.** Read in full: abstract, §1, §3 (task collection, task settings, §3.3 evaluation protocol: Online Judge execution and code review, final scoring), §4 (setup, main results, Tables 2-3), §5.1-§5.4 (failure modes, code-review insights, interaction length, human validation of LLM code review), §6, limitations. Skimmed: §2 related work, Table 1, Fig. 4. Not read: references.

**Experimental basis.** 20 project-level tasks from a university Online Judge (C++, multi-file, CMake); six agent CLIs with several models, one pass per problem with a capped number of submissions. Final score = 80% weighted Online Judge execution score + 20% LLM code review. Only 27.38% of 1,768 submissions were accepted; failures: Wrong Answer 41.86%, Time Limit 13.91%, Runtime Error 7.01%, Compile Error 4.52%, Memory Leak 3.51%, Memory Limit 1.36%. LLM rule verification agreed with a human majority at 85.2% accuracy (Cohen's kappa 0.710) on a small sample. Turns and tokens correlate negatively with score (rho -0.668, -0.734).

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Project-level metrics: build success, integration, complete product | §3.1, §5.3 | PRESERVED | Unchanged; the APV session now also records BUILD_ERROR as a failure class when the build phase fails. |  |
| 2 | Executable acceptance over the running product with weighted test points | §3.3 (execution-based evaluation), §4.1 | ADAPTED | Obligations are requirement-derived checks with oracles of any declared type (K01), each with an optional weight in (0, 100]. The session records an execution_score (weighted pass fraction) next to the verdict. QA-authored obligations are the hidden suite: they are not handed to the builder, and the candidate's own suite never covers a criterion alone (P06 source rule). | The weighted score is diagnostic and feeds evaluation metrics (C17); the product gate still needs every mandatory obligation to pass, following P09's stricter all-or-nothing rule. A weighted score can therefore never let a failed mandatory obligation through. |
| 3 | Verdict-level failure classes, with time and memory limits as product failures | §3.3, §5.1, Table 3 | PRESERVED | A check or environment.limits may declare time_ms and memory_mb; the adapter measures every action; exceeding a limit turns the check into FAIL with class TIME_LIMIT or MEMORY_LIMIT; a declared limit that was not measured on every action is UNVERIFIABLE, never PASS. Other failures are classed RUNTIME_ERROR (crash, 5xx) or WRONG_ANSWER, and a failed build phase is BUILD_ERROR. The session lists failure_classes and each check's class goes on the defect ticket. | Memory Leak is not a separate class: the reference adapters measure peak memory only. A leak shows as MEMORY_LIMIT when it crosses the limit; leak detection (sanitiser or allocator counters) is a phase-1 adapter capability for the C++ vertical slice, listed in the backlog. |
| 4 | LLM code review for specification rules that tests cannot capture | §3.3 (code review), §5.2, §5.4, Fig. 5 | ADAPTED | Requirements carry explicit prohibitions (REQ.PRn). Registration refuses a manifest unless every prohibition of a mandatory requirement is a critical checklist item of a mandatory, QA-authored JUDGED code review that inspects the frozen source. The judge (agentic) reads the source inspection; its decision counts only while it holds a current qualification for the code_review family (calibration against human labels, C13.9), otherwise UNVERIFIABLE. A critical item judged FAIL fails the product gate. | Reviewer round 23: P10's LLM code review is a free review; ASMH turns spec prohibitions into critical checklist items of a QA-authored JUDGED review, which narrows what the reviewer checks to the listed prohibitions. |
| 5 | Submission only through version control | §5.2 (misunderstanding of version control workflow) | PRESERVED | Unchanged; P09's committed install script rule adds the same property for setup. |  |
| 6 | Interaction length as a difficulty and stall signal | §5.3, Table 4 | PRESERVED | Unchanged. | The paper reports a correlation only; ASMH uses budgets and escalation rather than a learned stall predictor. |

**P10.1 Project-level metrics: build success, integration, complete product**

* Algorithm: Score the whole repository: it must build with its declared build configuration and pass the judge.
* Motivation: File-level metrics miss build and integration failures.
* Original: Project-level evaluation in project-creation and project-completion settings.
* Draft.4: FR-EV-12 (project-level setting), C17.2.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-12; HLD: HLD C17; LLD: C17.2; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: none

**P10.2 Executable acceptance over the running product with weighted test points**

* Algorithm: Hidden suites with edge cases run on the submission; the execution score is the weighted sum of passed test points.
* Motivation: Fine-grained, importance-weighted signal instead of binary pass/fail.
* Original: Online Judge execution score with per-test weights.
* Draft.4: Protected acceptance tests (FR-VR-05, C13.4); binary.
* Draft.5: Journeys with a small step language; no weights (WEAKENED, review round 12).
* Links: SRS: FR-VR-05, FR-VR-33, FR-EV-09; HLD: HLD C13; LLD: C13.4, C13.23; CONTRACT: schema:artifacts/application-runtime-manifest.schema.json, schema:artifacts/product-validation-session.schema.json; TEST: K-P10-reg, K-P10-score-pass, K-P10-score-partial, K-P10-bad-weight

**P10.3 Verdict-level failure classes, with time and memory limits as product failures**

* Algorithm: Every submission gets Compile Error, Runtime Error, Time Limit Exceeded, Memory Limit Exceeded, Memory Leak or Wrong Answer.
* Motivation: Diagnosis and iterative debugging; 13.9% of failures were time limits on functionally correct code.
* Original: Problem-specific time and memory limits enforced by the judge.
* Draft.4: Failure classes for tasks (failureClass), no product resource limits.
* Draft.5: Resource budgets declared in the manifest but not evaluated (WEAKENED).
* Links: SRS: FR-VR-32, FR-VR-36; HLD: HLD C13; LLD: C13.23; CONTRACT: schema:artifacts/application-runtime-manifest.schema.json, schema:artifacts/product-validation-session.schema.json; TEST: K-P10-time-limit, K-P10-memory-limit, K-P10-runtime-error, K-P10-limit-unmeasured, K-P10-bad-limit, K-P10-bad-env-limit

**P10.4 LLM code review for specification rules that tests cannot capture**

* Algorithm: An LLM reviewer checks explicit problem rules (forbidden headers or libraries, protected templates, required files, hack solutions that exploit the suite); binary rule decisions validated against human majority votes.
* Motivation: Code review exposes violations invisible to execution.
* Original: Rule verification by an LLM judge, calibrated against humans.
* Draft.4: General semantic rubric (FR-VR-17, C13.7).
* Draft.5: Unchanged; persistence checked at runtime, other rule violations left to the general rubric (WEAKENED).
* Links: SRS: FR-VR-17, FR-VR-33; HLD: HLD C13; LLD: C13.7, C13.9, C13.23; CONTRACT: schema:entities/requirement.schema.json, schema:artifacts/application-runtime-manifest.schema.json; TEST: K-P10-prohibition-uncovered, K-P10-review-needs-source, K-P10-prohibition-covered, K-P10-review-clean, K-P10-review-forbidden

**P10.5 Submission only through version control**

* Algorithm: Only what was committed and pushed is graded; local commits do not count.
* Motivation: Agents often committed but did not push.
* Original: Grade the remote repository state.
* Draft.4: Verification and promotion bind to a frozen revision (C13.2, gate evidence bound to commit digest).
* Draft.5: APV builds the exact subject revision in the product sandbox.
* Links: SRS: FR-VR-15, FR-VR-32; HLD: HLD C13; LLD: C13.2, C13.23; CONTRACT: K3; TEST: APV-08

**P10.6 Interaction length as a difficulty and stall signal**

* Algorithm: Turns and tokens per problem correlate negatively with score.
* Motivation: Long interaction does not convert into progress.
* Original: Observational analysis, not a mechanism.
* Draft.4: Usage attribution (FR-EV-11) and per-task budgets with stall escalation (C06).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-11; HLD: HLD C06, HLD C17; LLD: C17.3; CONTRACT: K5; TEST: none

Specification amendments (applied to the SRS text at build time):

* A-P10-1 (FR-VR-33): Each verification obligation may carry a weight in (0, 100]; the validation session records execution_score, the weighted pass fraction of the checks. The score is diagnostic; the product gate still needs every mandatory obligation to pass.
* A-P10-2 (FR-VR-36): The runtime manifest may declare time_ms and memory_mb limits per check or in environment.limits. Adapters measure every action. Exceeding a limit fails the check with class TIME_LIMIT or MEMORY_LIMIT; an unmeasured declared limit is UNVERIFIABLE. Every failed check carries a failure class (WRONG_ANSWER, RUNTIME_ERROR, TIME_LIMIT, MEMORY_LIMIT; BUILD_ERROR for a failed build phase).
* A-P10-3 (FR-VR-17): Requirements may state explicit prohibitions. Every prohibition of a mandatory requirement must be a critical checklist item of a mandatory, QA-authored JUDGED code review that inspects the frozen source; the judge counts only with a current qualification for the code_review family; a critical item judged FAIL fails the product gate.

## P11 SWE-Bench Pro: Can AI Agents Solve Long-Horizon Software Engineering Tasks? (Deng, Da et al.)

**Read scope.** Read in full: abstract, §1, §3.1-§3.3 (characteristics, task specification: problem statement, requirements, interface, environments, fail2pass and pass2pass tests; public, commercial and held-out sets), §4.1-§4.3 (sourcing, task descriptions, environment construction and verification, test verification), §5 (results), §6 (analysis, failure-mode table 4), §7, appendix A (failure-mode categories). Skimmed: §2 related work, Fig. 1-3. Not read: references.

**Experimental basis.** 1,865 human-verified brownfield problems from 41 actively maintained repositories (public 731, commercial 276, held-out 858); reference patches average 107.4 lines over 4.1 files. Under SWE-Agent with 50 turns, best public pass@1 43.6% and best commercial below 20%. Failure modes were classified by an LLM judge over trajectories (wrong solution, syntax error, tool use, long context, stuck in loop). No ablation of the requirements or interface augmentation is reported.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Brownfield change setting: multi-file changes to a maintained codebase, with pass-to-pass tests guarding existing behaviour | §3.1, §3.2 (tests), §3.3 | IMPROVED | Unchanged from draft.5 plus K09 (defect key, affected versions, verified_fixed_in) so a regression of an old defect in a later version is the same defect, reopened, not a new one. The brownfield C++ vertical slice (plan) exercises this on a real maintained codebase. |  |
| 2 | Requirements and interface specification given with each task, stating behaviour without prescribing implementation | §3.2 (requirements, interface), §4.2 | PRESERVED | Unchanged; K06 adds domain compatibility analyzers that return UNKNOWN when compatibility cannot be established, so an interface the tests rely on is never assumed compatible (see the K06 section of the LLD). |  |
| 3 | Environment and test verification before use: gold tests run several times (flaky dropped), human check that each fail2pass test is relevant and not too broad | §4.3 | ADAPTED | Eval side unchanged. Product side: an obligation that fails without an implementation change is triaged FLAKY or RIGID_CHECK by a QA human (P09 triage) and routed to obligation repair, so an unreliable check is repaired, not silently dropped; a mandatory obligation can only be replaced through the versioned replacement path (K08). | Repeated pre-runs of product obligations are not required at registration (cost); flakiness is found through triage of real failures, as in P09's rollout-guided review. |
| 4 | Contamination-resistant sets: copyleft public set, private commercial set, held-out set kept for overfitting checks | §1, §3.1, §3.3 | PRESERVED | Unchanged. |  |
| 5 | Failure-mode classification of trajectories | §6.2, Table 4, App. A | PRESERVED | Unchanged; product failures additionally carry P10 failure classes and P09 triage classes. | ASMH uses the judge's class only for diagnosis and metrics, never as a gate input, because the paper does not report the judge's agreement with humans. |

**P11.1 Brownfield change setting: multi-file changes to a maintained codebase, with pass-to-pass tests guarding existing behaviour**

* Algorithm: Base commit plus task description; fail2pass tests verify the change, pass2pass tests verify existing functionality stays intact.
* Motivation: Trivial one-line tasks overstate capability; real work changes several files without breaking others.
* Original: Long-horizon brownfield tasks with fail2pass and pass2pass verification.
* Draft.4: Brownfield code index before planning (FR-RU-01); eval corpus with per-step fail-to-pass and pass-to-pass and public-interface compatibility metric (FR-EV-12); checkpoint restore on regression (FR-VR-09).
* Draft.5: Product validation adds cross-version regression: every earlier defect's regression replay and the planner's preservation constraints (P01 claim partition) must still pass.
* Links: SRS: FR-RU-01, FR-EV-12, FR-VR-09, FR-VR-38; HLD: HLD C10, HLD C13, HLD C17; LLD: C17.5, C13.23; CONTRACT: K3, schema:artifacts/defect-ticket.schema.json; TEST: K-09-same-defect, K-09-fixed

**P11.2 Requirements and interface specification given with each task, stating behaviour without prescribing implementation**

* Algorithm: Humans augment the issue with a requirement list grounded in the tests and, where a test expects specific class or function names, the interface.
* Motivation: Remove ambiguity, and avoid false negatives when a valid solution uses a different interface than the test expects.
* Original: Problem statement + requirements + interface per task.
* Draft.4: Requirements with priority, criteria and approver (FR-RQ-02); task interface_refs; interface discovery, reuse and creation (C10.15); sound interface compatibility (C10.17, from draft.5 J01).
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-02, FR-AC-12; HLD: HLD C06, HLD C10; LLD: C06.2, C10.15, C10.17; CONTRACT: schema:entities/requirement.schema.json; TEST: none

**P11.3 Environment and test verification before use: gold tests run several times (flaky dropped), human check that each fail2pass test is relevant and not too broad**

* Algorithm: Run gold tests repeatedly, drop flaky or failing environments; humans drop irrelevant or over-broad tests, and the whole problem if none remain.
* Motivation: Unreliable verifiers make resolve rates meaningless.
* Original: Validity checks on environment and tests.
* Draft.4: FR-EV-09 eval task validity record (fail-to-pass, pass-to-pass, flaky removed, every tested behaviour stated).
* Draft.5: Unchanged for eval tasks; for product obligations nothing comparable.
* Links: SRS: FR-EV-09, FR-VR-05, FR-VR-36; HLD: HLD C13, HLD C17; LLD: C17.1, C13.14; CONTRACT: schema:artifacts/defect-ticket.schema.json; TEST: K-P09-triage-qa, K-08-no-human

**P11.4 Contamination-resistant sets: copyleft public set, private commercial set, held-out set kept for overfitting checks**

* Algorithm: Partition the corpus by access policy; keep a held-out set unseen to detect overfitting.
* Motivation: Public repositories leak into training data.
* Original: Public / commercial / held-out partition.
* Draft.4: Training, validation and sealed held-out partitions, fresh sealed set per final comparison (FR-EV-05); held-out sets in a separate store with separate credentials (FR-VR-02).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-05, FR-VR-02; HLD: HLD C17; LLD: C17.1; CONTRACT: K5; TEST: none

**P11.5 Failure-mode classification of trajectories**

* Algorithm: An LLM judge sorts failed trajectories into wrong solution, syntax error, incorrect file, instruction following, edge case, tool use, long context, stuck in loop.
* Motivation: Diagnose where agents fail.
* Original: LLM-judged failure taxonomy.
* Draft.4: Failed attempts classified as model error or task defect (FR-EV-09); task failure classes (failureClass) with stall and loop detection.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-09; HLD: HLD C17; LLD: C17.1; CONTRACT: K5; TEST: none

## P12 NL2Repo-Bench: Long-Horizon Repository Generation from Natural-Language Specifications

**Read scope.** Read in full: abstract, §1, §3.1.1-§3.1.4 (repository selection, project document writing with AST-assisted API inventory, environment building, verification and refinement), §3.2, §4.1-§4.3 (settings, main results, tool use, interaction turns, early termination and non-finish, tool-use patterns, context window), §4.4 (interaction-round limit ablation, revealing all tests ablation), §5. Skimmed: §2 related work, Fig. 4 and 6-8 (plots), appendix C. Not read: references.

**Experimental basis.** 104 Python libraries (300 to 120k LOC) rebuilt from a ~18.8k-token natural-language document; graded by the upstream pytest suite (average test pass rate). Best average pass rate about 40% (Claude-Sonnet-4.5), very few fully passed tasks. Framework choice changed Sonnet-4.5 by under 1%. Planning-tool use correlates with score (r=0.711, 9 models). Early termination up to 49% (Qwen3-Thinking) and non-finish up to 84.5% (GPT-5 waiting for user input). Revealing all tests raised Sonnet-4.5 from 40.2% to 59.4% (3 to 18 fully passed). Raising the round limit from 50 to 200 helped; beyond 200 gains were marginal.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Library-from-specification task with a project-level test suite and public-interface metric | §3.1.2, §3.1.4, §4.1 | PRESERVED | Unchanged; the scientific-algorithm vertical slice (plan) is the closest ASMH analogue: a library exercised through a TEST_HOST adapter with NUMERICAL and PROPERTY oracles. |  |
| 2 | Specification completeness by AST inventory: every API exercised by the tests is documented with its signature | §3.1.2 (AST-assisted annotation), §3.1.4 (static coverage verification) | ADAPTED | Unchanged for greenfield specs. For brownfield work the symbol graph is the inventory, and the K06 compatibility analyzers return UNKNOWN (never COMPATIBLE) for a public symbol that the architecture contracts do not declare, so an undocumented interface cannot be silently changed. | ASMH does not require every symbol of a codebase to appear in the requirements, because requirements state behaviour, not implementation; the inventory is used for interface contracts and compatibility instead. |
| 3 | Explicit task planning and tracking | §4.3.1, §4.3.4, Tables 5 and 7 | PRESERVED | Unchanged. | The paper shows correlation, not causation; ASMH adopts the task graph for authority and traceability reasons as well. |
| 4 | Early termination and non-finish: an agent's own 'done' is not completion | §4.3.3, Fig. 5 | PRESERVED | Unchanged; P01's claim partition makes every unverified criterion an explicit update target, so an early stop leaves visible gaps rather than a false completion. | Non-finish caused by a question to the user is legitimate in ASMH when a human decision is required; the escalation path is the designed outcome, not a failure. |
| 5 | Hidden tests during development (revealing all tests is an upper bound, not the setting) | §4.4.2, Table 8 | PRESERVED | Unchanged; the P06 source rule means the builder's own suite never covers a criterion alone. |  |
| 6 | Interaction budget: gains saturate once the round limit exceeds the model's natural working range | §4.4.1, Fig. 9 | PRESERVED | Unchanged; budget defaults are set per project in phase 0 from measured runs (backlog). |  |

**P12.1 Library-from-specification task with a project-level test suite and public-interface metric**

* Algorithm: Generate an installable repository from a structured document (description, supports, API usage guide, implementation notes); grade with the upstream tests.
* Motivation: Measures whole-repository construction, not patches.
* Original: Spec-to-repository task, average test pass rate.
* Draft.4: FR-EV-12 multi-step and project-level metrics including public-interface compatibility (C17.5).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-12; HLD: HLD C17; LLD: C17.5; CONTRACT: schema:artifacts/eval-manifest.schema.json; TEST: K-02-lib-reg, K-02-lib-pass

**P12.2 Specification completeness by AST inventory: every API exercised by the tests is documented with its signature**

* Algorithm: An AST scanner extracts classes, functions and signatures; annotators document each one; a static coverage pass checks every core API appears in the specification with an accurate signature.
* Motivation: An omitted or misaligned API makes the task unresolvable.
* Original: Automated API inventory, coverage check of the specification.
* Draft.4: Brownfield code index with symbol graph (FR-RU-01); interface discovery, reuse and creation (C10.15); specification validated for completeness before sign-off (FR-RQ-07).
* Draft.5: Unchanged.
* Links: SRS: FR-RU-01, FR-RQ-07, FR-AC-12; HLD: HLD C06, HLD C10; LLD: C10.15, C10.17; CONTRACT: K2; TEST: none

**P12.3 Explicit task planning and tracking**

* Algorithm: Agents that used the task_tracker tool more scored higher; the thinking model that never used it terminated early most often.
* Motivation: Long-horizon generation needs an explicit plan.
* Original: Correlational evidence for explicit planning.
* Draft.4: Controller-owned task graph (FR-TG-01, C03.1).
* Draft.5: Unchanged.
* Links: SRS: FR-TG-01; HLD: HLD C03; LLD: C03.1; CONTRACT: K2; TEST: none

**P12.4 Early termination and non-finish: an agent's own 'done' is not completion**

* Algorithm: Measure finish calls before 100 turns (overconfidence) and sessions that never finish (waiting for user input or timeout).
* Motivation: Thinking models 'verify' internally and stop; others stop to ask for confirmation in an autonomous setting.
* Original: Diagnostic rates, not a mechanism.
* Draft.4: A builder never verifies its own work (FR-VR-01); integration only for an independently verified candidate (FR-TG-12); budget exhaustion suspends and escalates (FR-CP-08).
* Draft.5: Product validation must PASS on the running product before a gate (FR-VR-32).
* Links: SRS: FR-VR-01, FR-TG-12, FR-CP-08, FR-VR-32; HLD: HLD C02, HLD C13; LLD: C13.23; CONTRACT: K3; TEST: K-P01-partition-missing

**P12.5 Hidden tests during development (revealing all tests is an upper bound, not the setting)**

* Algorithm: Default hides the test suite; the ablation reveals it and pass rate rises 40.2% to 59.4%.
* Motivation: Mimic real development and measure requirement inference.
* Original: Hidden evaluation suite.
* Draft.4: Three test tiers; protected acceptance tests visible only to the verifier and approved humans; sealed held-out sets (FR-VR-02); sanitized defect reports to the builder (FR-VR-03).
* Draft.5: QA-authored product obligations are held by the controller.
* Links: SRS: FR-VR-02, FR-VR-03; HLD: HLD C13; LLD: C13.4; CONTRACT: K3; TEST: K-P10-reg

**P12.6 Interaction budget: gains saturate once the round limit exceeds the model's natural working range**

* Algorithm: Vary max rounds 50, 100, 200, 500, unlimited.
* Motivation: Bounded settings are realistic; extra rounds beyond ~200 give little.
* Original: Budget ablation.
* Draft.4: Budget ledger per run and project, reservation before work (FR-CP-07), suspension on exhaustion (FR-CP-08).
* Draft.5: Unchanged.
* Links: SRS: FR-CP-07, FR-CP-08; HLD: HLD C02; LLD: C02.5; CONTRACT: K1; TEST: none

## P13 ANCHOR: constraint adherence of coding agents beyond task completion

**Read scope.** Read in full: abstract, §1, §3 (taxonomy: 10 categories, 34 mid-level, 78 leaves), §4 Steps 1-5 (context card, leaf selection, atomic instantiation, composite construction with AND/THEN/PRIORITY, query synthesis), §4.1 human audit, §5 (checklist generation, hybrid rule/LLM judging, Table 4 rule types), §5.1 judge validation and disagreement patterns, §5.2 metrics (ACR, CCR, IPR, FCCR), §6.2, §6.5-§6.7 (composite difficulty, compliance vs completion, error attribution E1-E6), §7.1-§7.2, appendix A (full taxonomy table). Skimmed: §6.3-§6.4 per-category and scaffold tables, appendix B-C prompts. Not read: references.

**Experimental basis.** Tasks from SWE-Compass (8 languages) with 2,836 atomic and 600 relation items; 18 model/scaffold configurations (OpenCode, Cline). Completion and IPR correlate (Spearman 0.87-0.91) but e.g. Claude Opus 4.8 under Cline completes 43.6% with 19.0% FCCR, so at least 24.6% of tasks complete without full compliance. LLM judge vs five-engineer consensus: kappa 0.78 overall, 0.86 on rule-verifiable items, 0.69 on THEN/PRIORITY relations; judge disagreements are partial evidence (41.2%), temporal boundary (26.7%), intent versus action (19.4%). Attributed failures: not perceived 38.2%, deprioritized 21.9%, partial compliance 14.5%. Constraint audit (50 instances): feasibility 94%, repository consistency 94%, realism 96%.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Trajectory-level temporal constraints (BEFORE, NEVER) evaluated over the controller event log | §3 (C2 workflow, C8 security), §5 (trajectory evidence), §6.5 | IMPROVED | Unchanged. | ASMH evaluates temporal constraints deterministically over controller-recorded events, never over the agent's own report; the paper's judge was least reliable exactly on temporal relations (kappa 0.69). |
| 2 | Typed constraints with rule checkers and evidence types | §3, §5 (checklist items with judge type and evidence type), Table 4, App. A | ADAPTED | The rule checker list now includes every Table 4 type: line_count, command_arg_check, import_check and regex_match are added (semantic.RULE_CHECKERS). Each constraint records its evidence type (DIFF, TRAJECTORY = controller event log, RUNTIME, FINAL_RESPONSE, COMMIT_MESSAGE, SOURCE). The design intends LLM_JUDGE constraints to use the P06 JUDGED decision (critical items all-or-nothing, current qualification required), but that is not built: see the deviation. Round 4 (review round 25 found this overstated): the design keeps typed checkers, but in the reference kernel run_constraint_checks takes the checker outcome as a simulated tool observation (env.constraint_outcomes); the RULE_CHECKERS functions are tested on their own and not called from it (risk R25). Round 6 (review round 27 found the kind list wrong): the check_kind vocabulary is RULE, TEST, LLM_JUDGE and MANUAL; RULE and TEST constraints are checked automatically; MANUAL and LLM_JUDGE constraints need a check recorded by a QA human for the merge tree, else the merge is refused. Round 8 (review round 29): at release, QA records the result for the merged tree (record_merged_constraint_check), so an accepted manual constraint is not a dead end. | Round 5 (review round 26): the paper judges constraints with rule checkers and an LLM judge; in ASMH LLM_JUDGE and MANUAL constraints are decided by a QA human for the merge tree (the P06 judge is not used for constraints yet), and the reference kernel simulates the rule-checker outcomes (risk R25). Rule results cannot be overridden by hand. |
| 3 | AND, THEN (ordered) and PRIORITY composites; conflict detection before the task | §4 Step 4, §5, §6.5 | IMPROVED | Implemented in the reference kernel (semantic.constraint_graph_conflicts, semantic.evaluate_constraint_graph): THEN uses the first satisfying event sequence numbers from controller evidence; missing ordered evidence is UNKNOWN; a PRIORITY edge may only sacrifice a PREFERRED constraint (a MANDATORY lower side is a conflict escalated to the owner); one composite per atom; THEN cycles refused. Covered by example cases and a 600-graph seeded property test. Draft.6 round 2 (after independent review round 23; kernel-tested, not yet reviewed): wired on the merge path: Kernel.constraint_graph builds the graph from current constraint artifacts and signed evidence (first sequence number per evidence item), and authorise_merge refuses unless strict_all_mandatory is PASS (K-R23-P13-then-wrong, then-right). Round 3 (after independent review round 24; kernel-tested, not yet reviewed): only constraints a human ACCEPTED apply (an agent's proposal never blocks); conflicts and THEN cycles are refused when a constraint is proposed and again when it is accepted (FR-RQ-09); the verification controller produces the evidence of every applicable constraint on the merge path (run_constraint_checks, called by verify_integration), so the gate's input has an owner. The checker outcome and trajectory order are simulated tool observations in the reference kernel (K-R24-P13-*). | ASMH forbids PRIORITY edges that sacrifice a MANDATORY constraint; the paper allows any precedence because its constraints are all instructions of equal standing. |
| 4 | Metrics: ACR, CCR, IPR and strict all-item FCCR; compliance reported separately from completion | §5.2 Eq. 1-2, §6.6 | PRESERVED | evaluate_constraint_graph returns ACR, CCR, IPR, FCCR and strict_all_mandatory; the gate uses strict_all_mandatory (every MANDATORY atom and every relation PASS); the rates go to evaluation reports. |  |
| 5 | Constraints kept in view: 'not perceived' is the largest failure class | §6.7, Fig. 13 | PRESERVED | Unchanged. | The paper's attribution labels are post-hoc and not causal; ASMH pins constraints as a precaution and enforces them by checking, not by trusting perception. |
| 6 | Judge leniency patterns: partial evidence, temporal boundary, intent versus action | §5.1 | ADAPTED | Each pattern has a deterministic counter: partial evidence - a JUDGED critical item must be PASS for every sub-condition (item granularity, P06); temporal boundary - THEN is decided from controller event order, never by the judge; intent versus action - the judge's evidence is controller-recorded diff, log and observations, and the agent's final report counts only for reporting constraints, never as proof that an action happened (FR-VR-03, P01 claim partition). | Splitting compound pass conditions into separate critical items is the QA author's job; it is checked by the spec-fairness review (P09), not by code. |
| 7 | Constraint quality gates: feasible, repository-consistent, realistic, not encoding the reference solution | §4 Step 3, §4.1, Table 3 | ADAPTED | Amended LLD C06.3: a RULE constraint whose referenced paths, symbols, commands or dependencies do not resolve in the brownfield code index (FR-RU-01) is UNKNOWN at registration and needs the owner to correct or confirm it; a scope constraint that excludes every file the task's interface references is refused as blocking. | Realism is left to the human approving the constraint; ASMH constraints come from people and policies, not a generator, so the 'no gold-solution leakage' filter has no ASMH counterpart. |

**P13.1 Trajectory-level temporal constraints (BEFORE, NEVER) evaluated over the controller event log**

* Algorithm: Workflow-order and prohibition constraints are checked against the execution trajectory, not the final diff.
* Motivation: Final code cannot show whether reproduction preceded the fix or a forbidden command was run.
* Original: Trajectory evidence judged by rules or an LLM.
* Draft.4: SR-26 BEFORE/NEVER over the controller's own event log, subject-bound, withdrawn approvals ignored, hosts canonicalised (FR-RQ-12, C06.6).
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-12; HLD: HLD C06; LLD: C06.6; CONTRACT: schema:artifacts/constraint-evaluation.schema.json; TEST: AU7-H11n, AU7-H11p, AU7-H11k, AU7-H11kp

**P13.2 Typed constraints with rule checkers and evidence types**

* Algorithm: Each checklist item has a question, pass condition, judge type and evidence target (diff, trajectory, commit message); rule judges: path_filter, file_count, line_count, command_presence, command_arg_check, action_sequence, import_check, regex_match.
* Motivation: Scope, file budget and import rules reduce to symbolic checks; others need a judge.
* Original: Hybrid rule/LLM judging over typed evidence.
* Draft.4: Constraint entity with check_kind RULE/TEST/LLM_JUDGE/MANUAL and RULE checkers path_filter, file_count, command_presence, action_sequence, diff_size, commit_message, dependency_set, network_usage (FR-RQ-04, C06.3).
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-04; HLD: HLD C06; LLD: C06.3; CONTRACT: schema:entities/constraint.schema.json; TEST: none

**P13.3 AND, THEN (ordered) and PRIORITY composites; conflict detection before the task**

* Algorithm: AND = joint satisfaction; THEN = satisfaction and order (right end state in wrong order fails); PRIORITY passes iff the higher constraint holds; each atom in at most one composite.
* Motivation: Real instructions have structure; relation items are the hardest to satisfy.
* Original: Typed composite graph.
* Draft.4: Deterministic constraint-graph evaluator specified (FR-RQ-09, C06.3): AND/THEN/PRIORITY, contradiction and cycle detection, PREFERRED conflicts by rank, MANDATORY conflicts escalated.
* Draft.5: Unchanged (specified only; not in the reference kernel).
* Links: SRS: FR-RQ-09; HLD: HLD C06; LLD: C06.3; CONTRACT: schema:entities/constraint.schema.json; TEST: K-P13-then-order, K-P13-then-wrong-order, K-P13-then-no-evidence, K-P13-unknown-atom, K-P13-priority-mandatory, K-P13-then-cycle, K-P13-one-composite, K-P13-no-conflict, K-P13-properties

**P13.4 Metrics: ACR, CCR, IPR and strict all-item FCCR; compliance reported separately from completion**

* Algorithm: Atomic and relation satisfaction rates, pooled item rate, and the share of tasks where every item passed.
* Motivation: Completion is not deployment readiness: many completed tasks violate constraints.
* Original: Four complementary metrics.
* Draft.4: Strict all-mandatory compliance and constraint compliance rate (FR-RQ-09, C06.3, C17.2).
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-09; HLD: HLD C06, HLD C17; LLD: C06.3, C17.2; CONTRACT: schema:artifacts/constraint-evaluation.schema.json; TEST: K-P13-properties

**P13.5 Constraints kept in view: 'not perceived' is the largest failure class**

* Algorithm: Post-hoc attribution: not perceived 38.2%, deprioritized 21.9%, partial compliance 14.5%.
* Motivation: Better persistent constraint-state maintenance and workflow tracking.
* Original: Diagnostic attribution; suggests persistent constraint state.
* Draft.4: Active constraints pinned in every context bundle (FR-CX-01, C12.1, C12.4).
* Draft.5: Unchanged.
* Links: SRS: FR-CX-01; HLD: HLD C12; LLD: C12.1, C12.4; CONTRACT: K4; TEST: none

**P13.6 Judge leniency patterns: partial evidence, temporal boundary, intent versus action**

* Algorithm: Judge passes partially demonstrated conditions, accepts interleaved order, and credits verbal acknowledgement without action; humans do not.
* Motivation: Know where the judge is unreliable.
* Original: Reported limitation of the LLM judge.
* Draft.4: Judge calibration per rubric family (FR-VR-18); temporal constraints deterministic (C06.6).
* Draft.5: Unchanged.
* Links: SRS: FR-VR-18, FR-RQ-12; HLD: HLD C06, HLD C13; LLD: C06.6, C13.9; CONTRACT: K3; TEST: K-P06-judge-missing, K-P13-then-no-evidence

**P13.7 Constraint quality gates: feasible, repository-consistent, realistic, not encoding the reference solution**

* Algorithm: Generated constraints must be naturalistic, non-blocking, verifiable, task-grounded and independent of the gold patch; human audit of 50 instances.
* Motivation: A constraint that references a missing path or blocks the task measures nothing.
* Original: Generation filters plus a sampled human audit.
* Draft.4: Contradiction and cycle detection before the task (FR-RQ-09); human-approved constraint registration.
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-09, FR-RU-01; HLD: HLD C06; LLD: C06.3; CONTRACT: schema:entities/constraint.schema.json; TEST: none

Specification amendments (applied to the SRS text at build time):

* A-P13-1 (FR-RQ-04): RULE checkers cover path_filter, file_count, line_count, command_presence, command_arg_check, action_sequence, import_check, regex_match, diff_size, commit_message, dependency_set and network_usage; each constraint states its evidence type (DIFF, TRAJECTORY, RUNTIME, FINAL_RESPONSE, COMMIT_MESSAGE, SOURCE). The agent's final response is evidence only for reporting constraints (what the report states), never that an action happened.
* A-P13-2 (FR-RQ-09): THEN is decided from the first satisfying controller-recorded event of each member; missing ordered evidence is UNKNOWN. A PRIORITY edge may sacrifice only a PREFERRED constraint. Each atomic constraint belongs to at most one composite. The evaluator reports ACR, CCR, IPR and FCCR; the gate uses strict all-mandatory compliance. A RULE constraint whose referents do not resolve in the code index is UNKNOWN at registration.

## P14 Agent4RE: A Self-Refining Multi-agent Framework for End-to-End Software Requirements Engineering and Benchmarking (Tang, Li, Runkler)

**Read scope.** Read in full: abstract, §1, §2.3 baselines, §3.1-§3.4 (sequential workflow with interviewer and stakeholder agents, elicitation loop with exit tool and 10-round cap, generator with IEEE templates, orchestrator validation, self-refinement with a refactor agent, human feedback before refactoring, per-agent temperatures), §4.1-§4.6 (RE-E2E dataset, models, metrics, results, comparison of variants, study of self-refining loops), §5. Skimmed: §2.1-§2.2, Tables 5-6 per-metric numbers, the IEEE 830 template appendix. Not read: references.

**Experimental basis.** RE-E2E: 50 real specifications (30 IEEE 830, 20 IEEE 29148) with human-written project descriptions as input; eight LLMs; text, semantic, LLM-judge and three-engineer human scores (1-4). Self-refinement with structured human feedback scored best in human evaluation (3.29) against the prompting baseline (2.22) and iReDev (2.87); GPT-4.1 as judge gave GPT-5 outputs 4.0 even without human feedback. Large models used about 2.5 elicitation loops with low variance; small models were unstable (up to 7 loops) and drifted semantically after repeated refinement. No ablation isolates the stakeholder agent.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Simulated stakeholder agent answering an interviewer agent; stakeholder perspectives as inputs | §3.1 Eq. 1 | ADAPTED | Unchanged. | Stricter than the paper: a simulated stakeholder's answer is never a requirement fact. Every such value becomes an assumption record that the SPEC approver must acknowledge on a MANDATORY requirement (FR-RQ-08). The paper gives no evidence that simulated answers are accurate, and its inputs were clean human-written briefs. |
| 2 | Bounded elicitation rounds with an exit tool and an elicitation report | §3.1 Eq. 2, §4.6, Fig. 6 | PRESERVED | Unchanged; the round cap is the configured refinement limit and the budget ledger (FR-CP-07). |  |
| 3 | Template-structured specification (IEEE 830 / 29148) validated by an orchestrator, then refined against quality criteria | §3.1 (generator, orchestrator validation), §3.2, Eq. 3 | PRESERVED | Unchanged. | ASMH caps refinement at 3 rounds before the human, because the paper found that repeated self-refinement causes semantic drift in weaker models (§5) and model stability mattered more than loop count. |
| 4 | Human feedback at the critical point, after the first loop and before refactoring | §3.3, §4.5, Fig. 5 | PRESERVED | Unchanged. |  |
| 5 | Self-refinement needs model capacity; small models drift and loop more | §4.6, §5 | PRESERVED | Unchanged; requirement roles are routed to a model whose profile meets the role's minimum, set in phase 0 from measured runs. |  |
| 6 | LLM judges overrate specifications compared with humans | §4.4-§4.5 | PRESERVED | Unchanged. |  |

**P14.1 Simulated stakeholder agent answering an interviewer agent; stakeholder perspectives as inputs**

* Algorithm: Interviewer A_I asks questions from the previous turn and the project summary; stakeholder A_S answers from the summary and its own knowledge.
* Motivation: Mirror real elicitation without a human stakeholder.
* Original: Simulated stakeholder answers feed the specification directly.
* Draft.4: Stakeholder map (consulted, simulated, not applicable with reason); simulated perspectives produce only assumptions or proposed requirements; independent REQUIREMENT_REVIEW against ISO/IEC/IEEE 29148 before SPEC approval (FR-RQ-13, C06.7).
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-13, FR-RQ-08; HLD: HLD C06; LLD: C06.7, C06.5; CONTRACT: schema:artifacts/elicitation-report.schema.json; TEST: none

**P14.2 Bounded elicitation rounds with an exit tool and an elicitation report**

* Algorithm: Loop until the interviewer judges the outcome mature or a counter reaches 10; summarise the Q&A history into report R.
* Motivation: Avoid redundant repetition; large models stop after about 2.5 loops.
* Original: Self-terminating loop with a hard cap; report as the generator's input.
* Draft.4: Versioned elicitation report with sources, stakeholders, Q&A per round, assumptions, ambiguities and review verdicts; BLOCKING ambiguity prevents submission (FR-RQ-08, C06.1, C06.5).
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-08, FR-RQ-01; HLD: HLD C06; LLD: C06.1, C06.5; CONTRACT: schema:artifacts/elicitation-report.schema.json; TEST: none

**P14.3 Template-structured specification (IEEE 830 / 29148) validated by an orchestrator, then refined against quality criteria**

* Algorithm: Generator fills a standard template; orchestrator validates; refactor agent turns unambiguity, completeness and consistency findings into improvement commands; repeat.
* Motivation: Structural compliance and quality improvement.
* Original: Template + validation + self-refinement loop.
* Draft.4: Automated reviewer pass for unambiguity, completeness and consistency, at most a configured number of refinement rounds (default 3) before the human (FR-RQ-07); SRS structure follows ISO/IEC/IEEE 29148.
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-07, FR-RQ-13; HLD: HLD C06; LLD: C06.1; CONTRACT: K5; TEST: none

**P14.4 Human feedback at the critical point, after the first loop and before refactoring**

* Algorithm: Engineers give brief structural hints; the refactor agent uses them together with the orchestrator's comments.
* Motivation: Best human-rated specifications (3.29/4); LLM judges did not show the difference.
* Original: Human-in-the-loop refinement.
* Draft.4: Consultation with citation and suspension (FR-RQ-06); SPEC approval by the owner with every unvalidated assumption acknowledged (FR-RQ-08); C06.4.
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-06, FR-RQ-08; HLD: HLD C06; LLD: C06.4; CONTRACT: schema:entities/approval.schema.json; TEST: none

**P14.5 Self-refinement needs model capacity; small models drift and loop more**

* Algorithm: Compare loop counts and variance by model.
* Motivation: Loop count is not a quality signal; stability is.
* Original: Observation.
* Draft.4: Model capability profiles and routing by task need (FR-MR-04); refinement cap (FR-RQ-07).
* Draft.5: Unchanged.
* Links: SRS: FR-MR-04, FR-RQ-07; HLD: HLD C05, HLD C06; LLD: C05.2; CONTRACT: K1; TEST: none

**P14.6 LLM judges overrate specifications compared with humans**

* Algorithm: GPT-4.1 as judge gave perfect 4.0 where humans gave 3.29 at best; small models cannot judge reliably.
* Motivation: Do not let a judge alone approve a specification.
* Original: Reported gap between LLM and human evaluation.
* Draft.4: Judges calibrated against human labellers per rubric family (FR-VR-18); SPEC approval is human (FR-RQ-08).
* Draft.5: Unchanged.
* Links: SRS: FR-VR-18, FR-RQ-08; HLD: HLD C06, HLD C13; LLD: C13.9; CONTRACT: K3; TEST: none

## P15 ARC: Compiling Large Multi-modal Requirement Documents into Runnable Software Systems, from an Agentic Test-Driven Perspective (Kong et al., ISSTA 2026)

**Read scope.** Read in full: abstract, §1, §2.1-§2.2 (requirement DSL meta-model: requirement nodes, scenarios, Given/When/Then steps), §3 (problem statement: system tuple, traceability mapping, objectives), §4.1 Alg. 1 (DFS driver with UNPROCESSED/WORKING/DONE), §4.2 Alg. 2 (ancestor interface adaptation, interface generation with events, test-suite generation by test type), §4.3 Alg. 3 (bottom-up TDD loop with attempt budget), §5.1-§5.7 (benchmarks, metrics, RQ1 effectiveness and failure causes, RQ2 overhead, RQ3 ablations), §5.9 discussion. Skimmed: §5.8 user study, §6 related work. Not read: references, project website.

**Experimental basis.** Six web systems (BookStack to Ctrip) with GUI test suites and the AppForge Android benchmark; Gemini 3 Pro, three trials. Web test pass rate 75.4-91.9% vs best baseline 14.4-39.2 points lower; AppForge compile 100%, final pass 68.3%. ARC costs about 3 hours and 6-21M tokens more per system. Ablations remove DFS order, tests or traceability: each lowers pass rate; no traceability costs more time. Failures came from implicit requirements missing from the document and uninformative test feedback.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Requirement graph traversal by DFS with UNPROCESSED / WORKING / DONE | §4.1, Alg. 1 | PRESERVED | Unchanged. |  |
| 2 | Multimodal requirement extraction (text and images) | §2.1, §4.2.1 | ADAPTED | Unchanged; low-confidence extractions become assumptions (FR-RQ-08), never facts. | The confidence value and its routing to assumption records are ASMH additions; the paper uses captions directly. |
| 3 | Interface synthesis with ancestor reuse and adaptation | §4.2, Alg. 2 lines 1-11 | PRESERVED | Unchanged. |  |
| 4 | Events e = (name, payload) and data flows between interfaces | §4.2.1 | PRESERVED | Unchanged. |  |
| 5 | Test generation by type (E2E UI-API, integration API-API and API-DB, unit) from Given/When/Then steps | §4.2.2 | PRESERVED | Unchanged; QA-authored obligations remain separate from builder tests (P06 source rule). |  |
| 6 | Bottom-up dependency-ordered implementation in a TDD loop | §4.3, Alg. 3 | PRESERVED | Unchanged. |  |
| 7 | Attempt budget; which version is kept when the budget runs out | §4.3, Alg. 3 | ADAPTED | Unchanged; the node is not DONE (its implementation state is derived from evidence) and the gap goes to the planner. | Best-by-evidence instead of last: the last attempt can be worse than an earlier one. The node is never marked DONE on budget exhaustion; ARC continues the workflow with a failing node. |
| 8 | Independent coverage of requirement criteria by interfaces and tests (alignment objective) | §3 (maximise alignment), §4.2.2 | PRESERVED | Unchanged. |  |
| 9 | Relational criterion -> interface -> test coverage (traceability tuple) | §3 (traceability mapping M), §5.7 ablation | IMPROVED | Unchanged. |  |
| 10 | Interface kinds beyond web UI/API/DB | §4.2.1 | ADAPTED | Unchanged; matches the APV adapter channels (BROWSER, API, CLI, TEST_HOST, SIMULATOR, HARDWARE). | Generalisation beyond the paper's evaluated domains is not evidenced by ARC; the vertical slices (web, brownfield C++, scientific algorithm) are where it gets tested. |
| 11 | Design state separate from implementation state; DONE only after verification | Alg. 1 lines 16-19 | PRESERVED | Unchanged. |  |
| 12 | Discovery, reuse, adaptation and creation against earlier compilations and the brownfield interface catalogue | Alg. 2 | ADAPTED | Unchanged. | Extends the search scope from ancestors in one document to earlier compilations and the existing codebase, which brownfield work needs; the paper evaluates greenfield only. |
| 13 | Organisation-wide interface library across projects | none (attributed to Alg. 2 in drafts 1-5) | EXTENSION | Unchanged; re-labelled as an ASMH extension. | Earlier drafts attributed this to ARC Alg. 2, which only searches ancestors of the current node. |
| 14 | Breaking-change policy for interface-contract updates; normalised-signature duplicate guard | Alg. 2 line 5 (adaptation modifies interfaces and their tests) | ADAPTED | Unchanged. | ASMH adds a compatibility rule because adapting an interface that other components already call can break them; ARC's in-graph adaptation re-tests only the adapted node. |
| 15 | Sound interface compatibility by direction, witness-checked BREAKING, REUSE by two-way containment | §4.2.1, Alg. 2 (AdaptInterfaceSignature) | ADAPTED | Unchanged; K06 domain analyzers return UNKNOWN when compatibility cannot be established (see the LLD K06 section). | Deterministic containment replaces LLM judgement for the compatibility decision; the agent still proposes the adaptation. |
| 16 | Executable test obligations and interface signature semantics | §2.1 (each step pairs action and expectation) | PRESERVED | Unchanged. |  |
| 17 | Requirement decomposition into children | §2.1 (children), Alg. 1 | ADAPTED | Unchanged. | ASMH lets agents derive children, so it adds an approval and an independent review that ARC does not need. |
| 18 | Architecture eligibility before weighted comparison of alternatives | none (attributed to §4.2-§4.3 in draft.5) | EXTENSION | Unchanged; re-labelled as an ASMH extension. | Draft.5 linked this to ARC; the paper has no alternative comparison. |
| 19 | Joint and alternative interface responsibilities in relational coverage | none (attributed to §4.2.2 in draft.5) | EXTENSION | Unchanged; re-labelled as an ASMH extension. | ARC's tuple (r, I_r, T_r, c_r) records sets but defines no joint/alternative semantics. |
| 20 | Implicit requirements missing from the document cause failures | §5.5 (failure causes) | PRESERVED | Unchanged; the spec-fairness review (P09) and domain-convention checks in REQUIREMENT_REVIEW target exactly this gap. |  |

**P15.1 Requirement graph traversal by DFS with UNPROCESSED / WORKING / DONE**

* Algorithm: Mark WORKING, synthesise interfaces and tests (top-down), recurse into children, link call graph, implement bottom-up, record provenance, mark DONE.
* Motivation: Lock design before code; process one feature at a time to avoid interference (ablation: arbitrary order lowers pass rate).
* Original: DFS compilation driver.
* Draft.4: C10.1, C10.3 compilation driver over requirement nodes (FR-AC-05).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-05; HLD: HLD C10; LLD: C10.1, C10.3; CONTRACT: K2; TEST: none

**P15.2 Multimodal requirement extraction (text and images)**

* Algorithm: Requirement nodes hold text and pictures; images are captioned by a vision-language model to infer layout.
* Motivation: UI requirements are often screenshots.
* Original: VLM captioning of requirement images.
* Draft.4: C10.2 multimodal extraction with a confidence value per extracted element (FR-AC-05).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-05, FR-RQ-08; HLD: HLD C10; LLD: C10.2; CONTRACT: K2; TEST: none

**P15.3 Interface synthesis with ancestor reuse and adaptation**

* Algorithm: Collect ancestors' interfaces; try AdaptInterfaceSignature on each; generate new interfaces only for what remains.
* Motivation: Reuse keeps the architecture coherent.
* Original: LLM-decided adapt/reuse/create.
* Draft.4: C10.4 interface synthesis and reuse; SR-27 discover, reuse, adapt, create (C10.15).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-05, FR-AC-11; HLD: HLD C10; LLD: C10.4, C10.15; CONTRACT: K2; TEST: AU7-H10n, AU7-H10p, AU7-H10k, AU7-H10kp

**P15.4 Events e = (name, payload) and data flows between interfaces**

* Algorithm: UI = (E_out, E_in); API = (e_in, operation, e_out); DB = entities; a shared event defines a data flow.
* Motivation: Explicit flows guide bottom-up wiring.
* Original: Event-based interface model.
* Draft.4: C10.5 events and data flows (FR-AC-05).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-05; HLD: HLD C10; LLD: C10.5; CONTRACT: K2; TEST: none

**P15.5 Test generation by type (E2E UI-API, integration API-API and API-DB, unit) from Given/When/Then steps**

* Algorithm: Given = fixtures (may reuse ancestor tests), When = action, Then = assertions; tests generated before code.
* Motivation: Tests are the grounding gate (ablation: no tests lowers pass rate).
* Original: Interface-level test suites before implementation.
* Draft.4: C10.6 test generation (FR-AC-04, FR-AC-05).
* Draft.5: Product obligations per criterion (APV) add tests through the running product.
* Links: SRS: FR-AC-04, FR-AC-05; HLD: HLD C10; LLD: C10.6; CONTRACT: K2; TEST: none

**P15.6 Bottom-up dependency-ordered implementation in a TDD loop**

* Algorithm: Implement leaves first; non-leaves see realised child interfaces; execute the node's tests, feed failures back, at most b attempts.
* Motivation: Structural alignment between requirement hierarchy and call structure.
* Original: Constrained code generation.
* Draft.4: C10.7 bottom-up ordering (FR-AC-04).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-04; HLD: HLD C10; LLD: C10.7; CONTRACT: K2; TEST: none

**P15.7 Attempt budget; which version is kept when the budget runs out**

* Algorithm: Stop after b attempts; the paper keeps the LAST version to keep the workflow moving.
* Motivation: Prevent infinite loops.
* Original: Retain last version.
* Draft.4: Attempt budget retains the BEST version by evidence (draft.3, G11; C10.13).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-08; HLD: HLD C10; LLD: C10.13; CONTRACT: K2; TEST: none

**P15.8 Independent coverage of requirement criteria by interfaces and tests (alignment objective)**

* Algorithm: Every requirement translated into tests runnable on the designed interfaces.
* Motivation: Alignment between requirement space and test space.
* Original: Alignment objective.
* Draft.4: C10.10 independent coverage check (FR-AC-06).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-06; HLD: HLD C10; LLD: C10.10; CONTRACT: K2; TEST: none

**P15.9 Relational criterion -> interface -> test coverage (traceability tuple)**

* Algorithm: M is a set of tuples (requirement, interface, test, code); ablation: without it ARC spends more time searching the repository.
* Motivation: Provenance from requirement to code.
* Original: Traceability record.
* Draft.4: Relational coverage: each criterion covered by an interface AND a test of that interface (C10.16, audit H04).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-10; HLD: HLD C10; LLD: C10.16; CONTRACT: K2; TEST: AU7-H04n, AU7-H04n2, AU7-H04p, AU7-H04r

**P15.10 Interface kinds beyond web UI/API/DB**

* Algorithm: Paper defines UI, API and DB only (React, Node, SQLite; Android in AppForge).
* Motivation: Web and app scope.
* Original: UI/API/DB interface kinds.
* Draft.4: C10.9 domain-generalised kinds (CLI, library, event, file, device) (FR-AC-07).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-07; HLD: HLD C10; LLD: C10.9; CONTRACT: K2; TEST: none

**P15.11 Design state separate from implementation state; DONE only after verification**

* Algorithm: A node becomes DONE after its code passed its tests and was integrated.
* Motivation: Parents only build on verified children.
* Original: DONE after verification.
* Draft.4: Design state and evidence-derived implementation state kept apart (C10.13, draft.3 G11).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-08; HLD: HLD C10; LLD: C10.13; CONTRACT: K2; TEST: none

**P15.12 Discovery, reuse, adaptation and creation against earlier compilations and the brownfield interface catalogue**

* Algorithm: Ancestor interfaces within the same requirement graph.
* Motivation: Reuse.
* Original: Ancestors within one document.
* Draft.4: SR-27 against earlier compilations and the brownfield catalogue (C10.15, audit H10, phase 2).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-11; HLD: HLD C10; LLD: C10.15; CONTRACT: K2; TEST: AU7-H10n, AU7-H10p

**P15.13 Organisation-wide interface library across projects**

* Algorithm: Not in the paper.
* Motivation: Cross-project reuse.
* Original: Not in the paper.
* Draft.4: C10.13 organisation-wide ancestor search.
* Draft.5: Unchanged.
* Links: SRS: FR-AC-08; HLD: HLD C10; LLD: C10.13; CONTRACT: K2; TEST: none

**P15.14 Breaking-change policy for interface-contract updates; normalised-signature duplicate guard**

* Algorithm: Adapting an ancestor interface may modify it and update its tests.
* Motivation: Adaptation without breaking dependents.
* Original: Adaptation updates tests; no compatibility rule stated.
* Draft.4: Schema compatibility on contract updates and duplicate guard (C10.4, C10.5, draft.3 G11).
* Draft.5: Sound compatibility (C10.17).
* Links: SRS: FR-AC-08, FR-AC-12; HLD: HLD C10; LLD: C10.4, C10.5, C10.17; CONTRACT: K2; TEST: none

**P15.15 Sound interface compatibility by direction, witness-checked BREAKING, REUSE by two-way containment**

* Algorithm: Paper: the LLM decides whether an ancestor interface can be adapted or reused.
* Motivation: Reuse must not silently change behaviour.
* Original: LLM judgement.
* Draft.4: schema_compat helper.
* Draft.5: Sound containment check by direction with witnesses (C10.17, J01); round 21 extended to all interface parts.
* Links: SRS: FR-AC-12; HLD: HLD C10; LLD: C10.17; CONTRACT: K2; TEST: FA-J01-a, FA-J01-ak, FA-J01-b, FA-J01-c, FA-J01-p1

**P15.16 Executable test obligations and interface signature semantics**

* Algorithm: Every step has a When and a verifiable Then.
* Motivation: Tests as gates.
* Original: Action-expectation pairs.
* Draft.4: C10.14 executable test obligations and interface semantics (G12).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-09; HLD: HLD C10; LLD: C10.14; CONTRACT: K2; TEST: none

**P15.17 Requirement decomposition into children**

* Algorithm: Children are authored in the requirement DSL by humans.
* Motivation: Hierarchical features.
* Original: Human-authored hierarchy.
* Draft.4: requirement.derive; behaviour-adding children go to SPEC approval; an independent REQUIREMENT_REVIEW confirms 'adds no behaviour' (C10.1, G01).
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-11; HLD: HLD C06, HLD C10; LLD: C10.1; CONTRACT: schema:proposals/requirement-derive.schema.json; TEST: none

**P15.18 Architecture eligibility before weighted comparison of alternatives**

* Algorithm: Not in the paper: ARC builds one architecture.
* Motivation: ASMH compares alternatives (frozen basis, full coverage, mandatory feasibility first).
* Original: Not in the paper.
* Draft.4: Not present.
* Draft.5: C10.18 (final audit J02).
* Links: SRS: FR-AC-13; HLD: HLD C10; LLD: C10.18; CONTRACT: K2; TEST: FA-J02-a, FA-J02-b, FA-J02-c, FA-J02-d

**P15.19 Joint and alternative interface responsibilities in relational coverage**

* Algorithm: Not in the paper.
* Motivation: A criterion may need several interfaces jointly, or one of several alternatives.
* Original: Not in the paper.
* Draft.4: Not present.
* Draft.5: C10.19 (final audit J06).
* Links: SRS: FR-AC-14; HLD: HLD C10; LLD: C10.19; CONTRACT: K2; TEST: FA-J06-a, FA-J06-b, FA-J06-c, FA-J06-d

**P15.20 Implicit requirements missing from the document cause failures**

* Algorithm: e.g. duplicate user IDs not forbidden in the 12306 document.
* Motivation: The requirement graph is the only source of truth.
* Original: Reported limitation.
* Draft.4: Elicitation with ambiguity and assumption records (FR-RQ-08); specification review (FR-RQ-07).
* Draft.5: Explorer probes error handling and invalid inputs on the running product.
* Links: SRS: FR-RQ-07, FR-RQ-08, FR-RQ-13; HLD: HLD C06; LLD: C06.1, C06.7; CONTRACT: K5; TEST: none

## P16 TraceDev: A Traceability-Driven Multi-agent Framework for Requirement-to-Code Development (Chen et al., ISSTA 2026)

**Read scope.** Read in full: abstract, §1, §2 (motivating example, missing traceability), §3.1-§3.5 (requirement refiner with formal syntactic constraint and iterative check, designer with class and sequence diagrams, developer and tester with Alg. 1 retry loop, validator with Alg. 2 graph construction, graph as compressed context, §3.5.2 missing-link refinement), §4 (datasets ETOUR and SMOS, baselines, metrics, human evaluation), §5.1-§5.3 (results, agent ablation, efficiency). Skimmed: §6 threats, §7 related work, prompt figures. Not read: references.

**Experimental basis.** Use-case datasets ETOUR and SMOS; Gemini-2.5-Flash and DeepSeek-V3.2; baselines ChatDev and MetaGPT. TraceDev reaches e.g. 44.78% success on SMOS where baselines stay below 17%; human executability above 3.6/4 (Krippendorff alpha 0.940). Ablation (ETOUR, DeepSeek): without the validator semantic coverage drops 54.78% to 39.91%; without the tester success drops to 13.9%; without the designer files drop 15.11 to 4.82 and LOC halves.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Automatic traceability graph from requirement, design and code nodes | §3.5.1, Alg. 2 | IMPROVED | Unchanged. | ASMH links are also built from deterministic sources (provenance, coverage) rather than only an LLM match, and only the verifier or a human may set VALIDATED. |
| 2 | Semantic requirement-to-design and AST design-to-code validation | §3.5.1, Alg. 2 lines 5-12 | PRESERVED | Unchanged. |  |
| 3 | Missing-link feedback to designer and developer | §3.5, §3.5.2 | PRESERVED | Unchanged. |  |
| 4 | Graph as compressed context for agents | §3.5.1 (memory management) | PRESERVED | Unchanged. |  |
| 5 | Typed trace graph with edge rules and assurance levels before a link is VALIDATED | §3.5.1, Alg. 2 | IMPROVED | Unchanged. | ASMH adds typing and assurance levels because its graph is used for gates, not only for feedback. |
| 6 | Requirement refiner: normalise terminology into a formal use-case grammar, checked by a parser with regeneration | §3.2, Fig. 3 | ADAPTED | Unchanged. | ASMH validates structure by schema and ambiguity by review rather than a use-case BNF; a rejected proposal is regenerated by the requirements role within its budget. |
| 7 | Designer: class and sequence diagrams before code | §3.3, §5.2 ablation | PRESERVED | Unchanged. | ASMH design artefacts are interface contracts and events (P15) rather than UML; sequence-level behaviour is checked through behavioural trace validation (C18.6). |
| 8 | Tester: generate-test-refine loop with a retry cap | §3.4, Alg. 1, §5.2 ablation | PRESERVED | Unchanged. | As for P15, ASMH never treats the latest version as done when retries run out. |

**P16.1 Automatic traceability graph from requirement, design and code nodes**

* Algorithm: Nodes: use-case actors, conditions, flow steps, quality requirements (regex); classes, methods, relations, messages (design); code files. Edges: requirement->design by LLM semantic match; design->code by AST syntactic match.
* Motivation: Missing links reveal omitted functionality (ablation: coverage 54.78% vs 39.91% without the validator).
* Original: Validator agent builds the graph after generation.
* Draft.4: Digital thread builds links from compiler outputs, implementation provenance, commit trailers, AST symbol mapping and coverage maps; each link has origin, version, evidence and status (FR-DT-04, C18.3).
* Draft.5: Unchanged.
* Links: SRS: FR-DT-04; HLD: HLD C18; LLD: C18.3; CONTRACT: schema:artifacts/trace-link.schema.json; TEST: none

**P16.2 Semantic requirement-to-design and AST design-to-code validation**

* Algorithm: LLM_SemanticMatch for requirement->design, AST_SyntacticMatch for design->code.
* Motivation: Different artefact pairs need different checks.
* Original: Hybrid semantic/structural validation.
* Draft.4: Independent trace validator: structural (AST symbol and signature, coverage) and semantic (judge with abstention) checks, with completeness ratios (FR-DT-05, C18.4); behavioural trace validation by behaviour kind (C18.6).
* Draft.5: Unchanged.
* Links: SRS: FR-DT-05, FR-DT-07; HLD: HLD C18; LLD: C18.4, C18.6; CONTRACT: schema:artifacts/trace-validation-report.schema.json; TEST: none

**P16.3 Missing-link feedback to designer and developer**

* Algorithm: Validator reports requirements without design and design without code, and sends targeted feedback for iterative refinement.
* Motivation: Close completeness gaps during generation.
* Original: Validator-driven refinement loop.
* Draft.4: Report orphan requirements, unrealised criteria, unused design, unimplemented interfaces, untested functionality, unjustified changes and invalid edges (FR-DT-05); findings become planner work.
* Draft.5: P01 claim partition: unverified criteria become update targets.
* Links: SRS: FR-DT-05, FR-TG-10; HLD: HLD C18, HLD C03; LLD: C18.4; CONTRACT: K2; TEST: K-P01-partition-pass, K-P01-partition-missing

**P16.4 Graph as compressed context for agents**

* Algorithm: Pass key semantic and structural elements as nodes and edges instead of whole artefacts.
* Motivation: Artefacts are too large for the context window.
* Original: Graph-based context compression.
* Draft.4: Context bundle built by the context manager may include trace-graph slices (FR-CX-01, C12.1).
* Draft.5: Unchanged.
* Links: SRS: FR-CX-01; HLD: HLD C12; LLD: C12.1; CONTRACT: K4; TEST: none

**P16.5 Typed trace graph with edge rules and assurance levels before a link is VALIDATED**

* Algorithm: Paper: untyped directed edges between three node sets.
* Motivation: Edges of different kinds need different evidence.
* Original: Directed edges, no assurance levels.
* Draft.4: Typed edges with allowed source/target kinds and assurance levels required for VALIDATED (C18.5, G13).
* Draft.5: Unchanged.
* Links: SRS: FR-DT-06; HLD: HLD C18; LLD: C18.5; CONTRACT: schema:artifacts/trace-link.schema.json; TEST: none

**P16.6 Requirement refiner: normalise terminology into a formal use-case grammar, checked by a parser with regeneration**

* Algorithm: LLM rewrites the use case into Subject+Verb+Object steps under a BNF; a parser checks it and the LLM regenerates until it passes.
* Motivation: Remove ambiguity before design.
* Original: Grammar-constrained refinement loop.
* Draft.4: Requirement proposals validated against JSON Schemas at the boundary (Given/When/Then criteria); automated reviewer pass for ambiguity (FR-RQ-07).
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-01, FR-RQ-07; HLD: HLD C06; LLD: C06.1; CONTRACT: schema:proposals/requirement-draft.schema.json; TEST: none

**P16.7 Designer: class and sequence diagrams before code**

* Algorithm: PlantUML class and sequence diagrams from the refined use case; code generated from them.
* Motivation: Without the designer, code collapses into one or two files (15.11 to 4.82 files).
* Original: Design models as the code generator's input.
* Draft.4: Architecture and interface design before implementation (C10.4, C10.5); architecture records (HLD C10).
* Draft.5: Unchanged.
* Links: SRS: FR-AC-05; HLD: HLD C10; LLD: C10.4, C10.5, C18.6; CONTRACT: K2; TEST: none

**P16.8 Tester: generate-test-refine loop with a retry cap**

* Algorithm: Generate unit tests for main and exception paths, execute, feed failures back, at most K retries; return the latest version with a warning.
* Motivation: Without the tester, success falls to 13.9% although LOC is unchanged.
* Original: Builder-side test loop.
* Draft.4: Builder development tests and repair loop within budget; independent verifier (FR-VR-01, FR-VR-02).
* Draft.5: Plus product validation on the running product.
* Links: SRS: FR-VR-01, FR-VR-02, FR-VR-32; HLD: HLD C13; LLD: C13.23; CONTRACT: K3; TEST: none

## P17 The Range Shrinks, the Threat Remains: Re-evaluating LLM Package Hallucinations on the 2026 Frontier-Model Cohort (Churilov, v4, Nov 2026)

**Read scope.** Read in full: abstract, §1, §3 threat model (six-stage slopsquatting chain), §4.4-§4.6 (package extraction, live revalidation against PyPI and npm, exclusions), §5.1-§5.6 (headline rates, language split, inter-model overlap, universal set), §6, §8 (registration natural experiment, what was registered, names with malware history, safety check), §9, §10 limitations, §11 ethics, §12. Skimmed: §4.1-§4.3, §4.7-§4.9 statistics and preregistration, §7 change log tables. Not read: references, appendix A cost model.

**Experimental basis.** Five 2026 frontier models, 199,840 Python and JavaScript generations, every name revalidated against the live registries. Hallucinations are 3.6-5.0% of package mentions (2.2-3.4% of generations); Python exceeds JavaScript for every model; 104 names are hallucinated by all five models. About 1% of hallucinated names were registered within six months, at the same rate whether or not the list was published; at least one was registered with malware, and at least 23 suggested names had previously hosted malware later removed. 26 names listed earlier as hallucinations were correct imports whose module name differs from the package name.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Admission check before install: approved registry, existence, known-hallucination list, typosquat and age signals | §3, §5, §6, §8 | IMPROVED | Implemented as asmh_ref/admission.py (pure function over a controller-fetched registry view; DENY > ASK > ALLOW; any unknown fact is ASK). Additions from the v4 revalidation: (a) a known-hallucinated name that exists now is ASK, never ALLOW, because existence can be the attacker's registration; (b) any malicious-package record (OSV MAL-*) or security-placeholder history for the name is DENY; (c) a module name is mapped to its distribution name and the proposal is refused with the correct name, never auto-substituted; (d) a pinned version with a known HIGH/CRITICAL vulnerability is DENY (pin the fixed version or get a scoped exception). Example cases plus an 800-view seeded property test. Draft.6 round 2 (after independent review round 23; kernel-tested, not yet reviewed): wired: Kernel._admit_dependency runs admission on both dependency-add paths with facts from the controller's registry view, the registry always being the proxy; DENY refuses; ASK needs a GRANTED REVIEW bound to the digest of the dependency view (K-R23-P17-*). Round 3 (after independent review round 24; kernel-tested, not yet reviewed): a review is bound to its scope (SCRATCH or PRODUCT), and the merge controller refuses a candidate that imports a package never admitted as a product dependency (admission over the code, not only over proposals) (K-R24-P17-*). Round 5 (review round 26 found 'refuses imports never admitted' overstated): imports are resolved by a modelled subset of each language's rules (Python source roots and packages, Node relative specifiers, aliases and core names, C and C++ repository headers, Go module paths; round 6, review round 27 found 'resolved like the language does' overstated: other languages and headers outside the repository are UNMODELLED and decided from the build manifest), admission is keyed by ecosystem and re-decided at merge, at release composition and at every deploy step; copied third-party source without a vendoring convention is not detected (risk R26), and imports are a modelled list per file in the reference kernel. | Age and reputation stay risk signals (ASK), as in FR-RL-01; the paper does not evaluate defences, so thresholds (30 days) are ASMH choices to be tuned in phase 1. |
| 2 | Cross-model (universal) hallucination list and registration monitoring | §5.4, §6, §8, §12 | ADAPTED | Every HALLUCINATED_PACKAGE event adds the normalised name to the project's known-hallucination list, regardless of which model produced it; the list is organisational knowledge (C20, kind ANTI_PATTERN) shared across projects; a later admission of that name is ASK (oracle poisoning case). | ASMH does not monitor public registries itself; registration is detected at the next admission attempt because existence alone never clears a known-hallucinated name. |

**P17.1 Admission check before install: approved registry, existence, known-hallucination list, typosquat and age signals**

* Algorithm: Slopsquatting chain: model invents a name, attacker registers it, package manager installs it. Defence: validate every model-suggested package before install.
* Motivation: 3.6-5.0% of mentions are invented; registration of invented names happens (about 1% in six months), sometimes with malware.
* Original: Measurement paper; recommends registry validation, cross-model intersections and registration monitoring.
* Draft.4: FR-RL-01 and LLD C19.5: approved registry or proxy, existence (DENY + HALLUCINATED_PACKAGE), known-hallucinated list or edit distance 1 (ASK), age < 30 days (ASK), licence and vulnerability, hash and pin; specified only (no kernel code).
* Draft.5: Unchanged.
* Links: SRS: FR-RL-01; HLD: HLD C19, HLD C15; LLD: C19.5, C15; CONTRACT: schema:proposals/dependency-add.schema.json; TEST: K-P17-allow, K-P17-hallucinated, K-P17-module-name, K-P17-registered-hallucination, K-P17-malware-history, K-P17-typosquat, K-P17-unknown-age, K-P17-hash, K-P17-registry, K-P17-properties

**P17.2 Cross-model (universal) hallucination list and registration monitoring**

* Algorithm: Intersect per-model hallucination sets; monitor whether hallucinated names get registered.
* Motivation: A single-model rate understates the attack surface; 104 names are invented by all five models.
* Original: Recommendation for measurement practice.
* Draft.4: Known-hallucinated list as an admission input (C19.5).
* Draft.5: Unchanged.
* Links: SRS: FR-RL-01, FR-KN-01; HLD: HLD C19, HLD C20; LLD: C19.5, C20.1; CONTRACT: K5; TEST: K-P17-registered-hallucination

Specification amendments (applied to the SRS text at build time):

* A-P17-1 (FR-RL-01): Admission decides DENY > ASK > ALLOW over registry facts fetched by the controller from the approved registry or proxy; any unknown fact is ASK. A known-hallucinated name that now exists is ASK, never ALLOW. A name with a malicious-package record (OSV MAL-*) or a registry security placeholder in its history is DENY. A module (import) name is refused with its distribution name and never substituted automatically. A pinned version with a known HIGH or CRITICAL vulnerability is DENY unless a scoped exception is approved. Every HALLUCINATED_PACKAGE event adds the name to the organisation's known-hallucination list.

## P18 CAID: Branch-and-Merge Multi-Agent Coordination with Software Engineering Primitives for Asynchronous Delegation

**Read scope.** Read in full: abstract, §1, §2.1-§2.5 (dependency graph and ready set, dependency-aware delegation with SCC grouping and worker cap, git worktree isolation and merge with conflict ownership, JSON protocol and asynchronous event loop with condensed history, self-verification and termination), §3.1-§3.5 (benchmarks, setup, baselines, main results, single agent with more iterations), §4.1-§4.4 (worktree vs soft isolation, degree of parallelism, delegation shapes trajectories, asynchronous scaling), §6. Skimmed: §5 related work, appendix A prompts, appendix D failure examples. Not read: references, appendix C t-tests.

**Experimental basis.** Commit0-Lite and PaperBench with Claude Sonnet 4.5, MiniMax 2.5, GLM 4.7 under OpenHands SDK. CAID (4 engineers Commit0, 2 PaperBench) beats single agent at a fixed per-configuration iteration budget (e.g. Sonnet 53.1 -> 59.1 on Commit0-Lite, MiniMax 10.5 -> 36.1 on PaperBench) at 2-4x cost. Doubling a single agent's iterations gives little or negative change. Worktree isolation beats shared-workspace soft isolation (63.3 vs 55.5 PaperBench). More engineers is not monotonic: Commit0 peaks at 4 and drops at 8. Which modules the manager assigns explains large run-to-run differences (8.7% vs 34.3%).

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Isolated worktrees, dependency-ready assignment, SCC grouping, integration against the latest baseline | §2.1-§2.3, §4.1 | PRESERVED | Unchanged. |  |
| 2 | Worker cap and the cost of parallelism | §2.2, §4.2, Fig. 3, App. D | PRESERVED | Unchanged; phase 5 calibrates max_workers per project category from measured runs. |  |
| 3 | Structured asynchronous coordination protocol | §2.4 | IMPROVED | Unchanged in design. Gap found while writing this card: the coordination.notice record is specified in LLD C03.12 but has no JSON Schema in the contracts; it is added to the backlog (phase 5, with the parallel-worker stories) and listed in the regression report. | ASMH adds invalidation of tasks built against an obsolete interface version; CAID relies on merge-time tests to catch that. |
| 4 | Verified integration: merge only by the controller for the verified candidate | §2.3-§2.5 | IMPROVED | Unchanged. | ASMH does not accept the engineer's self-verification as merge evidence (FR-VR-01). |
| 5 | Integrated-result verification of the exact merge tree | §2.3 (integration failures surface at merge time), §3.4 | IMPROVED | Unchanged. |  |
| 6 | Executable base state before delegation; restricted shared files | §2.3 | PRESERVED | K04: increments are classified RUNNABLE or NON_RUNNABLE; a project is NON_RUNNABLE only until its runtime manifest exists, and from then on every increment must run (no manifest never bypasses execution). Shared files are outside every worker's write scope unless one task owns them. |  |
| 7 | Delegation priority: tasks that enable earlier test execution and lie upstream first | §2.2, §4.3, Fig. 4 | PRESERVED | Unchanged; the planner (agentic) chooses within the controller's ready set and budget. |  |
| 8 | Coordinated execution from the outset rather than as a fallback; longer single-agent runs do not help | §3.4-§3.5, Fig. 2 | ADAPTED | Unchanged; ASMH keeps single-builder as the phase-1 default for authority and verification reasons and enables parallel workers when the task graph shows independent, contract-stable units. | ASMH does not adopt multi-agent-first by default, because CAID's gains come at 2-4x cost and its tasks had explicit file structure; the decision is per project from the task graph, measured in phase 5. |

**P18.1 Isolated worktrees, dependency-ready assignment, SCC grouping, integration against the latest baseline**

* Algorithm: Ready(v) iff all dependencies are integrated; files with strong or circular dependencies go to one engineer; each engineer has its own worktree from main; merges into main; the conflicting engineer resolves conflicts after pulling main.
* Motivation: Soft (instruction-level) isolation lets engineers corrupt each other's work.
* Original: Branch-and-merge with git primitives.
* Draft.4: C03.7 parallel integration protocol (Tarjan SCCs, ready set, conflict-free subset, own worktree, ports and database per unit; rebase against the latest verified baseline; the later branch is the repair target) (FR-TG-04, FR-TG-09); C11.5 workspaces.
* Draft.5: Unchanged.
* Links: SRS: FR-TG-04, FR-TG-09; HLD: HLD C03, HLD C11; LLD: C03.7, C11.5; CONTRACT: K2; TEST: none

**P18.2 Worker cap and the cost of parallelism**

* Algorithm: At most N engineers; the best N depends on task modularity and manager capacity.
* Motivation: 8 engineers performed worse than 4 on Commit0-Lite.
* Original: Configurable N, chosen per benchmark.
* Draft.4: max_workers default 2 (TBC) in C03.7; parallelism only for isolated, contract-stable units (FR-TG-04).
* Draft.5: Unchanged.
* Links: SRS: FR-TG-09, FR-TG-04; HLD: HLD C03; LLD: C03.7; CONTRACT: K2; TEST: none

**P18.3 Structured asynchronous coordination protocol**

* Algorithm: Manager emits JSON task assignments (paths, targets, dependencies) that can be validated; engineers run as coroutines; manager listens for completion and updates dependency state.
* Motivation: Explicit, programmatically validated task boundaries.
* Original: JSON protocol and event loop.
* Draft.4: Versioned coordination notices; an accepted interface change invalidates work built against the old version (C03.12, FR-TG-14, audit H13).
* Draft.5: Unchanged.
* Links: SRS: FR-TG-14; HLD: HLD C03; LLD: C03.12; CONTRACT: K2; TEST: none

**P18.4 Verified integration: merge only by the controller for the verified candidate**

* Algorithm: Engineer self-verifies (tests touching modified files), commits; manager merges.
* Motivation: Main remains the single source of integrated state.
* Original: Engineer self-verification, manager merge without detailed review.
* Draft.4: MERGE intent only by the integration controller for a SUCCEEDED, independently verified candidate whose commit equals the frozen candidate, rechecked before the call (FR-TG-12, C03.10, audit H08).
* Draft.5: Unchanged.
* Links: SRS: FR-TG-12, FR-VR-01; HLD: HLD C03; LLD: C03.10; CONTRACT: K2; TEST: AU7-H08n, AU7-H08n2, AU7-H08n3

**P18.5 Integrated-result verification of the exact merge tree**

* Algorithm: Tests run after merge reveal integration failures tied to specific updates.
* Motivation: Make integration explicit and test-gated.
* Original: Post-merge tests.
* Draft.4: Verify the merged candidate, never per-branch results (C03.7).
* Draft.5: Exact merge-tree verification before promotion with post-merge reconciliation (C03.13, FR-TG-15, J03); APV INTEGRATION comparison: anything that passed on each branch alone and fails on the merged tree is REGRESSION_AFTER_INTEGRATION.
* Links: SRS: FR-TG-15, FR-VR-32; HLD: HLD C03, HLD C13; LLD: C03.13, C13.23; CONTRACT: K2, K3; TEST: FA-J03-a, FA-J03-b, FA-J03-c, FA-J03-d, FA-J03-e, FA-J03-f, FA-J03-p, APV-09

**P18.6 Executable base state before delegation; restricted shared files**

* Algorithm: Manager first makes the repository executable (environment, entry points, stubs) and commits it; shared files such as __init__.py are restricted.
* Motivation: All branches start from a consistent, runnable base.
* Original: Runnable baseline, restricted files.
* Draft.4: Write scopes per task (derived write_scope); foundation tasks.
* Draft.5: Unchanged.
* Links: SRS: FR-TG-04, FR-VR-36; HLD: HLD C03, HLD C13; LLD: C03.7, C13.23; CONTRACT: K2; TEST: K-04-default-locked, K-04-foundation, K-04-no-manifest

**P18.7 Delegation priority: tasks that enable earlier test execution and lie upstream first**

* Algorithm: Prioritise tasks that expose evaluation signals early; which modules are assigned drives the outcome (8.7% vs 34.3%).
* Motivation: Critical modules unblock dependants.
* Original: Prompted priority heuristic.
* Draft.4: Greedy by critical path (C03.7).
* Draft.5: Unchanged.
* Links: SRS: FR-TG-09; HLD: HLD C03; LLD: C03.7; CONTRACT: K2; TEST: none

**P18.8 Coordinated execution from the outset rather than as a fallback; longer single-agent runs do not help**

* Algorithm: Single-agent then multi-agent costs nearly the sum for little gain; doubling iterations gives little.
* Motivation: Strategy for long-horizon shared-artifact tasks.
* Original: Empirical strategy finding.
* Draft.4: Parallel builders are a phase-5 capability behind isolation and contract stability (FR-TG-04); evaluation compares at matched budget (FR-EV-01).
* Draft.5: Unchanged.
* Links: SRS: FR-TG-04, FR-EV-01; HLD: HLD C03, HLD C17; LLD: C03.7; CONTRACT: K2; TEST: none

## P19 DuMate-DeepResearch: graph-based dynamic planning, recursive two-level execution and rubric-based test-time optimisation for deep research

**Read scope.** Read in full: abstract, §1, §2 (Foundry loop: Router, Planner, Execution; tool ecosystem), §2.2.1 (coarse-to-fine expansion, DAG plan with ready frontier Eq. 3, re-planning operator, reflection gate, Alg. 2), §2.2.2 (two-level recursion), §2.2.3 (persistent and ephemeral rubrics Eq. 5-8, writer sees persistent only, adaptive stopping, Alg. 3), §3 implementation details and protocol, §3.1 results, appendix A.1 planner prompt (hard constraints, six re-planning triggers) and A.2 rubric prompts (persistent 4-6 / ephemeral 2-4 at orchestration level; 3-5 / 2-3 at search level). Skimmed: §3.2-§3.3 analyses and case studies, §4 related work. Not read: references.

**Experimental basis.** DeepResearch Bench overall 58.03% (best in the reported leaderboard at the time) and a second benchmark; averages over 3 runs; Baidu Search backend; outer loop up to 15 iterations, inner up to 10 rounds with 3 sub-queries x 3 results. The paper reports benchmark scores and case studies; it gives no component ablation isolating the reflection gate, the recursion or the rubrics.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Research DAG with ready frontier and a single re-planning operator | §2.2.1 Eq. 3-4, Alg. 2 | PRESERVED | Unchanged. |  |
| 2 | Reflection gate before tool actions | §2.2.1, Alg. 2 lines 8-10 | PRESERVED | Unchanged. |  |
| 3 | Two-level recursive search (outer research agent, inner search agents, no deeper nesting) | §2.2.2 | PRESERVED | Unchanged. |  |
| 4 | Persistent (4-6) and ephemeral (2-4) rubrics; the writer sees only the persistent rubric | §2.2.3 Eq. 5-8, Alg. 3, App. A.2 | PRESERVED | Unchanged. |  |
| 5 | Six re-planning triggers; otherwise keep the plan stable | App. A.1 | PRESERVED | Unchanged. |  |
| 6 | Adaptive stopping from the ephemeral rubric | §2.2.3, Alg. 3 line 5 | PRESERVED | Unchanged. | In ASMH the agent's 'no gap' signal ends the loop, but the research OUTCOME is derived by the controller from claim checks, never from the stop signal. |
| 7 | Claim grounding and cross-source verification | §2.2.3, App. A.2 (evidence grounding, information consistency, conflict detection) | IMPROVED | Unchanged. | ASMH runs an independent CLAIM_CHECK job instead of relying on the researcher's own rubric guidance. |
| 8 | Iteration limits (15 outer, 10 inner, 3x3 queries) | §3 implementation details | PRESERVED | Unchanged. |  |
| 9 | Reflection gating and dependency-success semantics; derived research outcome | §2.2.1-§2.2.3, Alg. 2-3 | IMPROVED | Unchanged. |  |
| 10 | Source quality, independent claim check and final synthesis audit | App. A.2 (source reliability criterion) | IMPROVED | Unchanged. |  |
| 11 | Research stopping and project transition consistency | Alg. 2 (stop predicate) | PRESERVED | Unchanged. |  |
| 12 | Isolated experiment execution with controller replay | §2.1.2 (sandbox tool), §2.2.3 | IMPROVED | Unchanged. |  |
| 13 | Evidence bound to the exact subtask question by an independent relevance verdict | §2.2 (search-level relevance criterion), Alg. 2 | IMPROVED | Unchanged. |  |
| 14 | Evidence eligibility before origin counting; report-version-bound synthesis audit; per-subtask spike binding | Alg. 2-3 (evidence accumulation) | EXTENSION | Unchanged. | These are ASMH assurance rules built on DuMate's evidence base; the paper has no eligibility or audit binding. |
| 15 | Source discovery and content-level verification beyond papers | §2.1.2 (search, crawl, browse) | ADAPTED | Unchanged. | Content-level verification is ASMH's addition. |
| 16 | Router asks the user for clarification before research | §2.1.1 | PRESERVED | Unchanged. |  |
| 17 | Plan hard constraints: legal DAG, same-depth tasks independent, bounded depth, one final report node, sub-tasks never write conclusions | App. A.1 | ADAPTED | Unchanged; the 'single report node, no conclusions in sub-tasks' rule is enforced by giving only the synthesis job the research-report proposal kind. | Enforced by authority (proposal kinds per job) rather than prompt instruction. |

**P19.1 Research DAG with ready frontier and a single re-planning operator**

* Algorithm: F_t = unexecuted nodes whose dependencies are executed; Planner emits parallel actions over F_t; Pi(p_t, e_t+1, rho_t+1) expands, prunes or rewires but keeps executed nodes (chi monotone).
* Motivation: Global, self-revising roadmap instead of a myopic action chain.
* Original: DAG planner.
* Draft.4: C09.2, C09.3 (FR-RS-05).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-05; HLD: HLD C09; LLD: C09.2, C09.3; CONTRACT: K2; TEST: none

**P19.2 Reflection gate before tool actions**

* Algorithm: Each candidate action passes a critic; REVISE for a bounded number of rounds.
* Motivation: Curb error propagation.
* Original: Lightweight critic gate.
* Draft.4: C09.4.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-05; HLD: HLD C09; LLD: C09.4; CONTRACT: K2; TEST: none

**P19.3 Two-level recursive search (outer research agent, inner search agents, no deeper nesting)**

* Algorithm: Outer agent dispatches inner agents for open-ended retrieval; inner agents call tools directly; recursion depth exactly two.
* Motivation: Contain failed searches; separate strategy from retrieval.
* Original: Bounded recursion.
* Draft.4: C09.6; subagents inherit sandbox, identity, policy and budget (FR-RT-13).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-05, FR-RT-13; HLD: HLD C09; LLD: C09.6; CONTRACT: K2; TEST: none

**P19.4 Persistent (4-6) and ephemeral (2-4) rubrics; the writer sees only the persistent rubric**

* Algorithm: rho_p fixed from topic and outline; rho_e refreshed each cycle from evidence; planner and search agents use both, writer uses rho_p.
* Motivation: Gap guidance steers research without becoming a moving target for the report.
* Original: Two rubric types.
* Draft.4: C09.7.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-05; HLD: HLD C09; LLD: C09.7; CONTRACT: K2; TEST: none

**P19.5 Six re-planning triggers; otherwise keep the plan stable**

* Algorithm: Replan only when (1) a task failed, is invalid or off-topic; (2) a key section is uncovered; (3) evidence too thin; (4) conflicting evidence needs verification; (5) a high-value gap appeared; (6) the user's need changed.
* Motivation: Avoid gratuitous plan churn.
* Original: Prompted trigger list.
* Draft.4: C09.8.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-05; HLD: HLD C09; LLD: C09.8; CONTRACT: K2; TEST: none

**P19.6 Adaptive stopping from the ephemeral rubric**

* Algorithm: Stop when the refreshed ephemeral rubric reports no outstanding gap or the iteration cap is reached.
* Motivation: Tie factual sufficiency to stopping.
* Original: Rubric-driven stop.
* Draft.4: C09.10; research outcome derived by the controller (C09.14, G14, G16).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-05, FR-RS-11; HLD: HLD C09; LLD: C09.10, C09.14; CONTRACT: K2; TEST: none

**P19.7 Claim grounding and cross-source verification**

* Algorithm: Rubric criteria ask for grounded claims and cross-validation; conflicts trigger verification tasks.
* Motivation: Reliable synthesis.
* Original: Rubric guidance, not a separate checker.
* Draft.4: C09.5 claim grounding and cross-source checks (FR-RS-06); independent claim check (C09.14, G15).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-06, FR-RS-10; HLD: HLD C09; LLD: C09.5, C09.14; CONTRACT: schema:artifacts/research-report.schema.json; TEST: none

**P19.8 Iteration limits (15 outer, 10 inner, 3x3 queries)**

* Algorithm: Hard caps on loops and fan-out.
* Motivation: Bound cost.
* Original: Fixed hyperparameters.
* Draft.4: C09.3, C09.6 defaults with the budget ledger (FR-CP-07).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-05, FR-CP-07; HLD: HLD C09; LLD: C09.3, C09.6; CONTRACT: K1; TEST: none

**P19.9 Reflection gating and dependency-success semantics; derived research outcome**

* Algorithm: Executed nodes stay executed; the paper does not distinguish a node that ran from one that succeeded.
* Motivation: A dependent sub-task should only build on successful evidence.
* Original: chi(v) = executed.
* Draft.4: C09.14 (draft.3 G14): dependencies count only when SUCCEEDED; outcome derived by the controller.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-09; HLD: HLD C09; LLD: C09.14; CONTRACT: K2; TEST: none

**P19.10 Source quality, independent claim check and final synthesis audit**

* Algorithm: Search-level rubric asks about source authority and timeliness.
* Motivation: Unreliable sources.
* Original: Rubric guidance.
* Draft.4: C09.14 (G15) source quality, independent claim check, synthesis audit.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-10; HLD: HLD C09; LLD: C09.14; CONTRACT: K2; TEST: none

**P19.11 Research stopping and project transition consistency**

* Algorithm: Stop when frontier empty, synthesis action, or T_max.
* Motivation: Termination.
* Original: Stop predicate.
* Draft.4: C09.14 (G16): stopping consistent with project transitions.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-11; HLD: HLD C09; LLD: C09.14; CONTRACT: K2; TEST: none

**P19.12 Isolated experiment execution with controller replay**

* Algorithm: A code sandbox is one of the tools.
* Motivation: Computation during research.
* Original: Sandbox tool.
* Draft.4: C09.14 (G03): experiments run isolated and the controller replays them before results count (FR-RS-08).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-08; HLD: HLD C09; LLD: C09.14; CONTRACT: K2; TEST: none

**P19.13 Evidence bound to the exact subtask question by an independent relevance verdict**

* Algorithm: The search rubric asks whether information serves the sub-task goal.
* Motivation: Evidence must answer the question it is cited for.
* Original: Relevance as rubric guidance.
* Draft.4: Not present.
* Draft.5: C09.17 (final audit J05): independent relevance verdict binds evidence to the subtask question.
* Links: SRS: FR-RS-17; HLD: HLD C09; LLD: C09.17; CONTRACT: K2; TEST: FA-J05-a, FA-J05-b, FA-J05-c, FA-J05-d, FA-J05-p

**P19.14 Evidence eligibility before origin counting; report-version-bound synthesis audit; per-subtask spike binding**

* Algorithm: Evidence is accumulated into e_t without eligibility rules.
* Motivation: Counting independent origins only after eligibility; audit tied to the report version.
* Original: Not in the paper as rules.
* Draft.4: C09.15, C09.16 (audits H03, H06, H07).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-13, FR-RS-14, FR-RS-15; HLD: HLD C09; LLD: C09.15, C09.16; CONTRACT: K2; TEST: AU7-H03n, AU7-H03n2, AU7-H03p, AU7-H06n, AU7-H06p, AU7-H07n, AU7-H07p

**P19.15 Source discovery and content-level verification beyond papers**

* Algorithm: Web search and crawling tools.
* Motivation: Industrial research uses many source types.
* Original: Web tools.
* Draft.4: C09.15 (H16): source discovery beyond papers with content-level verification (FR-RS-16).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-16; HLD: HLD C09; LLD: C09.15; CONTRACT: K2; TEST: none

**P19.16 Router asks the user for clarification before research**

* Algorithm: If the query is ambiguous, the Router proactively prompts the user.
* Motivation: Keep the trajectory aligned with the user's intent.
* Original: Clarification step.
* Draft.4: Consultation with suspension (FR-RQ-06); research questions are approved before research starts (C09.1).
* Draft.5: Unchanged.
* Links: SRS: FR-RQ-06; HLD: HLD C09; LLD: C09.1; CONTRACT: K2; TEST: none

**P19.17 Plan hard constraints: legal DAG, same-depth tasks independent, bounded depth, one final report node, sub-tasks never write conclusions**

* Algorithm: Planner prompt constraints.
* Motivation: Keep synthesis separate from collection.
* Original: Prompted constraints.
* Draft.4: Research plan validated by schema and acyclicity at the boundary (C09.2).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-05; HLD: HLD C09; LLD: C09.2; CONTRACT: schema:artifacts/research-report.schema.json; TEST: none

## P20 ReproAgent: contract-driven paper-to-code reproduction with implementation requirements and reference evidence

**Read scope.** Read in full: abstract, §1, §2 related work, §3.1 (implementation units u = (id, src, stmt, cite, surf, art, status), extraction, preservation invariant own/proj/prov/verdict with verdict set pass/missing/wrong-surface/inconsistent-with-source), §3.2 (reference evidence e = (repo, path, region, units, role, basis); content and structure evidence), §3.3 (work packages, frozen global contract G = (U, W, E, A, V), file contracts), §3.4 (dependency-ordered generation with provenance, requirement review and runtime validation reports, repair tickets protecting passed units), §4-§5 (PaperBench Code-Dev, comparisons, ablations), §7 limitations. Skimmed: appendix A examples, appendix E algorithms. Not read: references.

**Experimental basis.** PaperBench Code-Dev, 20 papers. Full-suite mean 73.7 (DeepCode 73.5). Same backbone (Gemini-3-Flash): 39.7 vs 19.3 BasicAgent, 20.6 IterAgent, 30.5 AiScientist. Ablation: removing reference evidence -18.1, removing implementation requirements -14.1; the full contract beats both ablations on all 20 papers.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Implementation units with source spans and expected code surfaces | §3.1 | PRESERVED | Unchanged; the scientific-algorithm vertical slice exercises it. |  |
| 2 | Reference evidence e = (repo, path, region, units, role, basis) | §3.2 | PRESERVED | Unchanged; content marked 'reuse' passes the licence and verbatim-match check before it can be merged (supply-chain controls). | ASMH adds a licence check on reused code, which the paper does not discuss. |
| 3 | Work packages and frozen global contract G = (U, W, E, A, V) | §3.3 | PRESERVED | Unchanged. |  |
| 4 | Paper-contract graph integrity at freeze | §3.1-§3.3 | IMPROVED | Unchanged. |  |
| 5 | File contracts and dependency-ordered generation with provenance | §3.3-§3.4 | PRESERVED | Unchanged. |  |
| 6 | Preservation invariant: own(u), proj(u), prov(u) non-empty and verdict(u) in Y for every active unit | §3.1 | PRESERVED | Unchanged. |  |
| 7 | Two validation reports: requirement review and runtime validation | §3.4 | IMPROVED | Runtime validation is an APV session with a TEST_HOST or CLI adapter and NUMERICAL, PROPERTY or DIFFERENTIAL oracles derived from the paper's reported results; requirement review stays a verification job. |  |
| 8 | Repair tickets that protect passed units | §3.4, App. E Alg. 2 | PRESERVED | Unchanged; P01's claim partition gives the protected set as preservation constraints. |  |
| 9 | Paper-contract freeze validation | §3.2-§3.3 | PRESERVED | Unchanged. |  |
| 10 | Behavioural preservation over the impact closure; protected-region edits need authorisation | §3.4 | IMPROVED | Unchanged. | ASMH re-validates the impact closure rather than trusting 'unchanged contract' to skip checks. |

**P20.1 Implementation units with source spans and expected code surfaces**

* Algorithm: Extract code-facing obligations per section chunk; each unit names its source span, statement, citations, expected surfaces and artefacts.
* Motivation: Ablation: removing the requirement channel costs 14.1 points.
* Original: Unit records.
* Draft.4: C09.12 level 3 paper-to-code (FR-RS-07).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-07; HLD: HLD C09; LLD: C09.12; CONTRACT: K2; TEST: none

**P20.2 Reference evidence e = (repo, path, region, units, role, basis)**

* Algorithm: Content evidence (reuse or adapt) and structure evidence (file tree, entry points, stack) from cited repositories, bound to the owning work package.
* Motivation: Ablation: removing evidence costs 18.1 points.
* Original: Typed evidence records.
* Draft.4: C09.12.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-07; HLD: HLD C09, HLD C19; LLD: C09.12; CONTRACT: K2; TEST: none

**P20.3 Work packages and frozen global contract G = (U, W, E, A, V)**

* Algorithm: Freeze active requirements, package ownership and evidence bindings; later stages may refine locally but not change G.
* Motivation: Keep obligations visible through generation and repair.
* Original: Frozen contract.
* Draft.4: C09.12; paper-contract freeze validation (C13.18, G17).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-07, FR-RS-12; HLD: HLD C09, HLD C13; LLD: C09.12, C13.18; CONTRACT: K2; TEST: none

**P20.4 Paper-contract graph integrity at freeze**

* Algorithm: Implicit in the paper: units owned by packages, projected to files, evidence bound.
* Motivation: A malformed contract silently loses obligations.
* Original: Implicit consistency.
* Draft.4: Unique ids, resolving and acyclic packages, resolving evidence, file projection checked at freeze (C13.18, audit H05, FR-VR-27).
* Draft.5: Unchanged.
* Links: SRS: FR-VR-27; HLD: HLD C13; LLD: C13.18; CONTRACT: K2; TEST: AU7-H05n, AU7-H05n2, AU7-H05n3, AU7-H05p

**P20.5 File contracts and dependency-ordered generation with provenance**

* Algorithm: Each file has a contract (path, owner package, units, symbols, evidence, artefacts, checks); generation in dependency order with package-local evidence; each file returns provenance and inferred choices.
* Motivation: Auditable files; no sibling evidence leaking as global context.
* Original: File contracts and provenance.
* Draft.4: C09.12.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-07; HLD: HLD C09; LLD: C09.12; CONTRACT: K2; TEST: none

**P20.6 Preservation invariant: own(u), proj(u), prov(u) non-empty and verdict(u) in Y for every active unit**

* Algorithm: A failed predicate creates a contract-violation report and repair obligation; an unresolved verdict after the budget stays in diagnostics.
* Motivation: Silent loss of an obligation becomes a checkable failure.
* Original: Coverage invariant.
* Draft.4: C09.12.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-07; HLD: HLD C09; LLD: C09.12; CONTRACT: K2; TEST: none

**P20.7 Two validation reports: requirement review and runtime validation**

* Algorithm: Requirement review returns pass/missing/wrong-surface/inconsistent per unit; runtime validation installs dependencies, checks imports, runs entry points, smoke and benchmark commands.
* Motivation: Runtime catches broken code; review catches runnable but paper-inconsistent code.
* Original: Two typed reports.
* Draft.4: C09.12 requirement review; runtime by verification (C13).
* Draft.5: Product validation in the product sandbox (C13.23).
* Links: SRS: FR-RS-07, FR-VR-32, FR-VR-33; HLD: HLD C09, HLD C13; LLD: C09.12, C13.23; CONTRACT: K3; TEST: K-02-lib-pass, K-02-lib-fail, K-P07-diff-pass

**P20.8 Repair tickets that protect passed units**

* Algorithm: Ticket carries failed units, target files, evidence, required edits and passed units that must stay protected; repair is file-local unless an interface failure spans files; bounded budget.
* Motivation: Repair without regenerating or regressing.
* Original: Targeted repair tickets.
* Draft.4: C13.12 repair tickets; C09.12.
* Draft.5: Defect tickets with regression tests (FR-VR-38).
* Links: SRS: FR-RS-07, FR-VR-38; HLD: HLD C13; LLD: C13.12, C09.12; CONTRACT: schema:artifacts/defect-ticket.schema.json; TEST: K-P01-partition-pass

**P20.9 Paper-contract freeze validation**

* Algorithm: Freeze after evidence binding.
* Motivation: Stable contract.
* Original: Freeze step.
* Draft.4: C13.18 (G17).
* Draft.5: Unchanged.
* Links: SRS: FR-RS-12; HLD: HLD C13; LLD: C13.18; CONTRACT: K2; TEST: none

**P20.10 Behavioural preservation over the impact closure; protected-region edits need authorisation**

* Algorithm: Passed units protected; regions with unchanged contracts skip re-validation.
* Motivation: Efficiency and no regressions.
* Original: Protection by ticket content.
* Draft.4: C13.18 (G17): preservation checked over the impact closure, protected-region edits require authorisation.
* Draft.5: Unchanged.
* Links: SRS: FR-RS-12; HLD: HLD C13; LLD: C13.18; CONTRACT: K2; TEST: none

## P21 PaperBenchX: replay-grounded reproduction of key experiments across scientific domains

**Read scope.** Read in full: abstract, §1, §3.1 (task definition: paper, public spec, domain-native environment; reproduce.sh; hidden rubric and reference artefacts), §3.2 (93 tasks, 12 areas, 10 environments, 3,168 criteria), §3.3 (two-stage construction: build, rubric, clean reference replay, calibration checks, two independent expert reviews), §3.4 (clean replay, evidence-based grading, rubric stages Modeling/Execution/Validation, R = sum w_i s_i, full rate R > 0.9), §4.1-§4.2 (setup and main results), §5, §6. Skimmed: §2 related work, appendix B protocol tables. Not read: references.

**Experimental basis.** Ten model-scaffold configurations on 93 tasks. Best partial score 59.08% and best full rate 13.98% (GPT-6-Astra, Codex); Validation is the weakest stage for every configuration. Agent time limits 4-72 h; task construction cost over 1,000 expert hours. Grading uses a GPT-5.6-sol rubric evaluator plus deterministic checks; the paper does not report evaluator agreement with experts beyond the construction-time calibration.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Clean replay: outputs removed, fresh container, only the submitted package, network off, resource limits | §3.4, App. B | PRESERVED | Unchanged; P09's fresh-sandbox rule (install.script, DENY_EXCEPT_DECLARED) and P10's limits now apply to the same replay through the APV manifest. |  |
| 2 | Only regenerated artefacts are admissible evidence; a missing artefact affects only dependent leaves | §3.4 | PRESERVED | Unchanged; P01's claim partition records unsupported criteria as gaps, never as verified. |  |
| 3 | Numeric tolerances with a stated source; private tolerances | §3.1, §3.3 Step 6 | PRESERVED | NUMERICAL oracles carry abs_tol and rel_tol from the QA-authored obligation, never from the candidate; non-finite references are UNVERIFIABLE. |  |
| 4 | Hierarchical rubric R = sum w_i s_i over Modeling, Execution, Validation; full rate R > 0.9 | §3.4, §4.2 | PRESERVED | Unchanged; P10's weighted execution score uses the same form for product obligations (diagnostic only). |  |
| 5 | Low reproduction rates justify expert review of reproductions | §4.2, §5 | PRESERVED | Unchanged. |  |
| 6 | Numeric comparison modes and computed reproduction verdict | §3.3-§3.4, App. B | IMPROVED | Unchanged; interpretation-dependent leaves use JUDGED oracles with a qualified judge (P06), otherwise UNVERIFIABLE. |  |
| 7 | Rubric calibration on successful, partial and invalid workflows before use | §3.3 Step 8 | PRESERVED | Unchanged. |  |
| 8 | The agent's report may locate evidence but cannot instruct the evaluator | §3.4 (evidence-based grading) | PRESERVED | Unchanged. |  |
| 9 | Clean reference replay and independent expert review before a task is admitted | §3.3 Steps 5-9 | PRESERVED | Unchanged; for product obligations the spec-fairness review (P09) plays the expert-review role. |  |

**P21.1 Clean replay: outputs removed, fresh container, only the submitted package, network off, resource limits**

* Algorithm: Delete generated outputs and mutable state; restore only the package; run reproduce.sh without private resources or outbound network; record exit status, timing, hashes and provenance independently of the agent.
* Motivation: Scientific correctness cannot be established from the agent's report.
* Original: Clean replay protocol.
* Draft.4: C13.11 scientific replay profile (FR-VR-20, FR-VR-15).
* Draft.5: Unchanged.
* Links: SRS: FR-VR-20, FR-VR-15, FR-VR-39; HLD: HLD C13; LLD: C13.11, C13.23; CONTRACT: K3; TEST: K-P09-dev-state, K-P09-undeclared-net

**P21.2 Only regenerated artefacts are admissible evidence; a missing artefact affects only dependent leaves**

* Algorithm: Freeze replay outputs as a read-only evidence set; every conclusion must trace to it.
* Motivation: No credit for claimed but unregenerated results.
* Original: Admissibility rule.
* Draft.4: C13.11.
* Draft.5: Unchanged.
* Links: SRS: FR-VR-20; HLD: HLD C13; LLD: C13.11; CONTRACT: K3; TEST: K-P01-partition-missing

**P21.3 Numeric tolerances with a stated source; private tolerances**

* Algorithm: Each rubric leaf states its tolerance and scoring rule; tolerances are withheld from the agent.
* Motivation: Test the procedure, not recovery of a hidden number.
* Original: Leaf-level tolerances.
* Draft.4: C13.11, C09.12.
* Draft.5: Numeric tolerances from controller data (round 10 rel_tol fix).
* Links: SRS: FR-VR-20, FR-VR-24; HLD: HLD C13; LLD: C13.11, C13.17; CONTRACT: K3; TEST: K-02-lib-pass, K-02-lib-nan

**P21.4 Hierarchical rubric R = sum w_i s_i over Modeling, Execution, Validation; full rate R > 0.9**

* Algorithm: Weighted leaves, stage scores, full rate strictly above 0.9.
* Motivation: Partial progress and completion both reported.
* Original: Hierarchical rubric.
* Draft.4: C13.11.
* Draft.5: Unchanged.
* Links: SRS: FR-VR-20; HLD: HLD C13; LLD: C13.11; CONTRACT: K3; TEST: K-P10-score-partial

**P21.5 Low reproduction rates justify expert review of reproductions**

* Algorithm: Full rates of 5-14% even for frontier configurations.
* Motivation: Automatic reproduction claims need human scrutiny.
* Original: Empirical finding.
* Draft.4: Expert review for research-level deliverables (FR-RS-03, C09.10).
* Draft.5: Unchanged.
* Links: SRS: FR-VR-20, FR-RS-03; HLD: HLD C09, HLD C13; LLD: C13.11, C09.10; CONTRACT: K3; TEST: none

**P21.6 Numeric comparison modes and computed reproduction verdict**

* Algorithm: Deterministic checks for schema, units, numeric consistency and tolerances; LLM evaluator for interpretation.
* Motivation: Separate what code can decide from what needs a judge.
* Original: Hybrid grading.
* Draft.4: C13.17 (G18): comparison modes, computed verdict (FR-VR-24).
* Draft.5: Unchanged.
* Links: SRS: FR-VR-24; HLD: HLD C13; LLD: C13.17; CONTRACT: K3; TEST: K-P06-judge-unqualified

**P21.7 Rubric calibration on successful, partial and invalid workflows before use**

* Algorithm: Score known-good, partially good and invalid workflows; confirm the rubric rewards supported progress and withholds credit for contradictory evidence.
* Motivation: Distinguish a complete reproduction from a plausible but invalid one.
* Original: Rubric calibration.
* Draft.4: Judge calibration against human labels per rubric family (FR-VR-18, C13.9).
* Draft.5: Calibration records survive invalid runs (round 21).
* Links: SRS: FR-VR-18; HLD: HLD C13; LLD: C13.9; CONTRACT: schema:artifacts/judge-calibration-report.schema.json; TEST: none

**P21.8 The agent's report may locate evidence but cannot instruct the evaluator**

* Algorithm: Report is a pointer, not evidence or instruction.
* Motivation: Prompt injection and unsupported claims.
* Original: Evaluator rule.
* Draft.4: Agent output is data; decisions read controller-owned state only (C02.23).
* Draft.5: Unchanged.
* Links: SRS: FR-SM-15, FR-VR-03; HLD: HLD C02, HLD C13; LLD: C02.23; CONTRACT: K1; TEST: none

**P21.9 Clean reference replay and independent expert review before a task is admitted**

* Algorithm: Reference workflow replayed from a clean container under final limits; two independent experts review scope, fairness and scoring.
* Motivation: Tasks must not depend on stale state; rubrics must be fair.
* Original: Task admission pipeline.
* Draft.4: Eval task validity checks (FR-EV-09).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-09, FR-VR-05; HLD: HLD C17; LLD: C17.1; CONTRACT: K5; TEST: none

## P22 Agentic Harness Engineering (AHE): observability-driven self-evolution of coding-agent harnesses

**Read scope.** Read in full: abstract, §1, §3 (§3.1 NexAU file-level harness substrate and component classes, §3.2 Agent Debugger layered distillation, §3.3 Evolve Agent controllability and change manifest, Alg. 1), §4 (§4.1 setup incl. k rollouts and aborted trials, §4.2 main results, §4.3 transfer across benchmarks and models, §4.4 component ablation and self-attribution), §5, App. C (case study incl. C.2.3-C.2.4 execution-risk middleware and FRAMEWORK reminders), App. D (per-round attribution), App. E. Skimmed: §2 related work, App. A metric definitions, App. B prompts. Not read: references.

**Experimental basis.** Terminal-Bench 2 pass@1 69.7% -> 77.0% over ten iterations; transfer to SWE-bench-verified 75.6% vs seed 75.2% with about 12% fewer tokens. Component ablation (single component from the evolved harness on the seed): memory 75.3%, tool 73.0%, middleware 71.9%, prompt 67.4%; components interact non-additively. Self-attribution: fix precision 33.7%, recall 51.4%; regression precision 11.8% (App. D: 5 of 43), recall 11.1%. One base model family for evolution; results are benchmark pass rates, not product outcomes.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Layered multi-trajectory diagnosis (Agent Debugger): per-task reports from several rollouts, distilled to a benchmark overview | §3.2 | PRESERVED | Unchanged; the evidence corpus now also carries the previous round's attribution verdict (Alg. 1 order: attribute before distil). |  |
| 2 | Change manifest per edit: failure evidence, root cause, targeted fix, predicted fixes and predicted regressions | §3.3, App. B.2 | PRESERVED | Unchanged manifest; the per-edit verdict is now computed by semantic.attribute_manifest (next card). |  |
| 3 | ATTRIBUTE then ROLLBACK: intersect predicted fix and regression sets with observed task deltas; revert falsified edits | §3.3, Alg. 1 lines 5-7, §4.1 | ADAPTED | Deterministic rule semantic.attribute_manifest: KEEP / ROLLBACK / UNKNOWN per edit, ABORTED = FAIL, tasks with fewer than 2 rollouts not attributable, every observed regression (predicted or not) blocks promotion. 800-round property test. Draft.6 round 2 (after independent review round 23; kernel-tested, not yet reviewed): rollouts missing from a round are padded as ABORTED (FAIL) up to k; a fix is credited only on k_min observed rollouts in both rounds; regressions count over all tasks. Wired: Kernel.evaluate_harness_candidate calls semantic.promotion_attribution, which needs per-task rollouts before and after and one manifest entry per changed file, and refuses on any non-KEEP entry or any observed regression (K-R23-P22-*). | Promotion is stricter than the paper: AHE keeps the best pass@1 harness; ASMH also requires no observed regression, matched-budget baselines and HARNESS_PROMOTION approval. Round 6 (review round 27 found IMPROVED generous): the deterministic KEEP / ROLLBACK / UNKNOWN rule is ASMH's own formalisation of the attribution the paper's agent applies, tested on simulated rollouts only, so no gain over the paper's procedure is claimed. |
| 4 | Regression prediction is near random, so the full regression suite is run | §4.4.2, App. D | PRESERVED | Unchanged, and enforced: attribute_manifest lists unpredicted regressions and sets promotable = false on any observed regression. Draft.6 round 2 (after independent review round 23; kernel-tested, not yet reviewed): enforced on the promotion path (promotion_attribution), not only in the pure function. |  |
| 5 | Reminders injected at the start of the next model turn (FRAMEWORK reminder), not appended to tool output | App. C.2.3-C.2.4 | ADAPTED | Unchanged placement; the C12.4 trigger list gains P22's risk patterns (shallow validation, self-written proxy validator, missing golden comparator, repeated same-error retry) with per-run dedup and cap (A-P22-2). | Optional and off until validated on ASMH's validation set (the paper offers one case study, not an ablation of reminders). |
| 6 | Controllability: the evolve agent writes only the harness workspace; verifier, tracer, runs and model config are read-only; seed prompt non-deletable | §3.3 | PRESERVED | Unchanged; the model choice is optimisable in ASMH only as a separate routing candidate, never inside a harness candidate whose gain is attributed to the harness. |  |
| 7 | File-level component decomposition (prompt, tools, middleware, memory, skills) with a minimal seed harness | §3.1, §4.4.1 | ADAPTED | Unchanged; each candidate changes one optimisable key (C17.6), which matches the one-component-class mapping. | ASMH starts from its specified default harness, not a bash-only seed, because mandatory controls cannot be absent. |
| 8 | Transfer check across benchmarks and base models | §4.3 | PRESERVED | Unchanged. |  |

**P22.1 Layered multi-trajectory diagnosis (Agent Debugger): per-task reports from several rollouts, distilled to a benchmark overview**

* Algorithm: Clean traces to canonical form; per task compare successful and failed rollouts and write a report citing trace spans; cluster recurring failure patterns across tasks into an overview the evolve agent reads with progressive disclosure.
* Motivation: Raw traces exceed context; single-trajectory diagnosis confuses stochastic failure with harness defects.
* Original: Agent Debugger layered evidence corpus.
* Draft.4: C17.8 (audit H15): multi-trajectory per-task report, cross-task clustering, single-run causes labelled UNKNOWN or STOCHASTIC.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-16; HLD: HLD C17; LLD: C17.8; CONTRACT: K5; TEST: none

**P22.2 Change manifest per edit: failure evidence, root cause, targeted fix, predicted fixes and predicted regressions**

* Algorithm: Each edit ships a manifest entry; it is a falsifiable claim checked by the next evaluation round.
* Motivation: Replaces rationale-driven self-justification with a measurable contract between rounds.
* Original: Versioned change manifest.
* Draft.4: C17.6 harness-optimization-candidate manifest (FR-EV-14).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-14; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: K-P22-keep

**P22.3 ATTRIBUTE then ROLLBACK: intersect predicted fix and regression sets with observed task deltas; revert falsified edits**

* Algorithm: Next round: per edit, true-positive fixes = predicted fixes that improved; edits whose predictions fail are reverted before new edits are made. k >= 2 rollouts per task; aborted trials count as failures.
* Motivation: Keeps only edits whose effect is confirmed; makes each gain attributable.
* Original: Per-edit verdict and rollback.
* Draft.4: C17.6 pseudocode line 'if predicted fixes do not appear: ROLLBACK'; no defined attribution rule.
* Draft.5: Unchanged (pseudocode only).
* Links: SRS: FR-EV-14; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: K-P22-falsified, K-P22-unpredicted-regression, K-P22-single-rollout, K-P22-properties

**P22.4 Regression prediction is near random, so the full regression suite is run**

* Algorithm: Measure fix and regression precision and recall of the agent's own predictions.
* Motivation: Regression precision 11.8% and recall 11.1%: the agent cannot foresee what it breaks.
* Original: Empirical finding, not a mechanism in AHE.
* Draft.4: C17.6: validate with the full regression suite.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-14; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: K-P22-unpredicted-regression

**P22.5 Reminders injected at the start of the next model turn (FRAMEWORK reminder), not appended to tool output**

* Algorithm: Middleware watches live command history for risk patterns (shallow validation, proxy validator, missing comparator, repeated timeouts, repeated same error); notes are deduplicated, capped per rollout and promoted to the top of the next turn.
* Motivation: Warnings trailing tool output were ignored; at turn start they enter the reasoning context. Evolved, not ablated separately.
* Original: ExecutionRiskHintsMiddleware plus BeforeModelHook.
* Draft.4: C12.4 event-driven reminders, optional optimisable strategy (FR-CX-04).
* Draft.5: Unchanged.
* Links: SRS: FR-CX-04, FR-CX-03; HLD: HLD C12; LLD: C12.4; CONTRACT: K5; TEST: none

**P22.6 Controllability: the evolve agent writes only the harness workspace; verifier, tracer, runs and model config are read-only; seed prompt non-deletable**

* Algorithm: Write scope restriction on the self-modifier.
* Motivation: Blocks shortcuts such as disabling the verifier, swapping the model or raising reasoning budget; keeps gains attributable.
* Original: Workspace-only edits.
* Draft.4: Optimisable-capability registry with disjoint mandatory_config_keys and a diff checker (FR-EV-08, FR-EV-10); offline only.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-08, FR-EV-10; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: excursion:harness_promotion

**P22.7 File-level component decomposition (prompt, tools, middleware, memory, skills) with a minimal seed harness**

* Algorithm: Each failure pattern maps to one component class; the seed is a bash-only harness so gains come from evolution.
* Motivation: Ablation shows memory and tools carry most gain; prompt-only edits hurt (67.4%).
* Original: NexAU substrate.
* Draft.4: Optimisable registry keys cover prompts, tools, middleware (context), memory and skills (FR-EV-10).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-10; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: none

**P22.8 Transfer check across benchmarks and base models**

* Algorithm: Evaluate the evolved harness on a second benchmark and other model families without further evolution.
* Motivation: Shows whether gains are overfit to the target.
* Original: Transfer study.
* Draft.4: C17.6 cross-model transfer: an improvement on one model only is model_specific and scoped to it.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-14; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: none

Excluded:

* Online self-modification during product runs: Offline only (A-GOV-4, frozen architecture). The paper itself evolves offline between benchmark rounds, so nothing is weakened.

Specification amendments (applied to the SRS text at build time):

* A-P22-1 (FR-EV-14): Each round's per-edit verdict is computed by the attribution rule (LLD C17.6): ABORTED counts as FAIL, at least 2 rollouts per attributed task, ROLLBACK when no predicted fix is observed or realised regressions outweigh fixes, and any observed regression blocks promotion.
* A-P22-2 (FR-CX-04): Reminder triggers include shallow validation, self-written proxy validators, benchmark checks without a golden comparator and repeated retries on the same error signature; reminders are deduplicated and capped per run.

## P23 Harnesses That Improve Themselves: a unifying framework for self-improving agent harnesses

**Read scope.** Read in full: abstract, §I, §II (four editable components, four-stage loop, Eq. 1 constrained optimisation with token cap B_tok and Stage-3 gate G_val), §III (multi-trajectory diagnosis, harness flaw vs model limit, five families of discovered mechanisms), Table I, §IV (search topologies, modular evolution and merge passes, four anti-overfitting safeguards, Fig. 2), §V (external vs same-model optimiser, two-tier cross-model evolution, cost), §VI (Table II failure modes, Table III safety boundaries and reporting standards), §VII (SWE-bench Lite experiment, Table IV), §VIII. Not read: references.

**Experimental basis.** Survey plus one small experiment: 60 SWE-bench Lite tasks (sympy dev 12 / val 8 / held-out 20; django OOD 20), one task model and one optimiser family. Modular gated evolution 40.0% held-out at 46.7k tokens per task vs seed 5.0% at 114.8k and unconstrained full rewrite 42.5% at 451.6k; prompt-only rules 2.5% with unverified exits rising to 30%. Zero-shot transfer to a stronger model: gated 37.5%, rewrite 30.0%. Small N (one or two tasks change a rate by 2.5-5 points); most other claims summarise cited systems.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Four-stage loop with abstention: separate harness flaws from model limits; abstain on model knowledge gaps | §II, §III, §V | PRESERVED | Unchanged. |  |
| 2 | Stage-3 acceptance gate G_val: modified code paths actually execute, runtime token cap B_tok, non-regression on held-out validation | §II Eq. 1, §IV Safeguard 3, §VII | PRESERVED | semantic.stage3_gate, called by Kernel.evaluate_harness_candidate after SR-23, from evaluation-service observations only: every changed file executed, tokens per task within a pre-registered cap, non-regression via P22 promotion_attribution, now called on this path (draft.6 round 2, not yet reviewed); an empty change-file list is refused; attribute_manifest. Round 3 (after independent review round 24; kernel-tested, not yet reviewed): the changed-file list is the diff the evaluation service observed when it built the candidate; the optimiser's declared list must equal it, and a missing observation refuses promotion (K-R24-P23-observed-diff). | Earlier drafts missed this mechanism; draft.6 restores it. |
| 3 | Separate development, validation and held-out test pools (Safeguard 4, Table III B1) | §IV, Table III | IMPROVED | Enforced in stage3_gate: three pools declared and pairwise disjoint; promotion scored on held-out tasks only. |  |
| 4 | Versioned harness variants: merge into default, archive, or route per task class; re-test archived variants when safety policies change | §II Stage 4, §IV, §VI | IMPROVED | Adds semantic.variant_eligible: a variant is routable only when validated under the current policy and mandatory-middleware digests, otherwise STALE. Round 5 (review round 26 found this overstated): variant_eligible is NOT_WIRED (risk R21) and no variant router exists yet; the rule is tested as a function only. A promoted candidate installs only onto the harness it was evaluated against. |  |
| 5 | Modular evolution: one module per step under the gate (Safeguard 1); small general edits tied to recurring failures (Safeguard 2) | §IV, §VII, Fig. 2 | ADAPTED | Unchanged; one key per candidate makes a merge pass unnecessary because candidates are promoted one at a time. | No shrinking edit-size budget (an RRSI mechanism the paper cites, not its own); one key per candidate bounds scope instead. |
| 6 | Safety boundaries: evaluator and logs read-only outside the sandbox; no privilege escalation by self-edits; memory and learned rules untrusted with origin | §VI, Table III A1-A3 | PRESERVED | Unchanged; SR-23 refuses any candidate that changes mandatory middleware files. |  |
| 7 | Two-tier cross-model evolution: shared core only if it improves or holds on all models; otherwise a per-model adapter | §V | PRESERVED | Unchanged. |  |
| 8 | Compute-matched baselines and separate search and runtime cost reporting (Table III B2, B3) | §V, Table III | PRESERVED | Unchanged; Stage-3 token cap adds the runtime cost bound. |  |
| 9 | Discovered runtime mechanisms as deterministic code, not prompt rules: pre-stop verification, loop breaking, state persistence | §III, §VII | PRESERVED | Unchanged. |  |
| 10 | Test the harness code itself: unit and fault-injection tests for LLM error-handling and recovery paths | §IV, Table III A4 | ADAPTED | Specified by amendment A-P23-2: a candidate that adds or changes harness code ships tests for its error and recovery paths, run in Stage 3. | Specified only; no reference-kernel check (coverage measurement belongs to the real phase-8 build). |

**P23.1 Four-stage loop with abstention: separate harness flaws from model limits; abstain on model knowledge gaps**

* Algorithm: Stage 1 attributes a failure to the harness when reasoning was right but a tool, state or exit check failed; when tools ran cleanly and every rollout failed on domain logic, no harness edit is proposed.
* Motivation: Search compute is not wasted on model capability gaps; prompt rules for such gaps cause regressions.
* Original: Diagnose, propose, validate, deploy.
* Draft.4: C17.6 optimise(): ABSTAIN routes for MODEL_CAPABILITY, MISSING_INFORMATION, VERIFICATION_LIMITATION (FR-EV-14).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-14, FR-EV-08; HLD: HLD C17; LLD: C17.6; CONTRACT: schema:artifacts/harness-optimization-candidate.schema.json; TEST: none

**P23.2 Stage-3 acceptance gate G_val: modified code paths actually execute, runtime token cap B_tok, non-regression on held-out validation**

* Algorithm: Accept a candidate only if instrumentation shows its new code ran, mean tokens per task stay within B_tok, and held-out validation does not regress.
* Motivation: Unexecuted code can pass by chance; the unconstrained rewrite reached 42.5% only by quadrupling tokens (451.6k) and lost on transfer.
* Original: G_val(h, h0) = 1 and E[C] <= B_tok.
* Draft.4: SR-23 matched-budget baselines and sealed held-out win only; no execution check, no runtime token cap.
* Draft.5: Unchanged (gap not recorded in earlier drafts).
* Links: SRS: FR-EV-08, FR-EV-14; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: K-P23-gate-pass, K-P23-dead-code, K-P23-token-cap, K-P23-no-observation, K-P23-properties, excursion:harness_promotion

**P23.3 Separate development, validation and held-out test pools (Safeguard 4, Table III B1)**

* Algorithm: Evolve on one pool, gate on another, report on a third with zero overlap; freeze the harness before OOD testing.
* Motivation: Evolving on benchmark subsets mistakes shortcuts for progress.
* Original: Disjoint task pools.
* Draft.4: FR-EV-08 TRAINING / VALIDATION / sealed held-out sets (specified).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-08; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: K-P23-pool-overlap, K-P23-properties

**P23.4 Versioned harness variants: merge into default, archive, or route per task class; re-test archived variants when safety policies change**

* Algorithm: Validated patches go to the default, to an archive, or to a router; cached archive scores go stale when permissions tighten.
* Motivation: Stale archive scores can keep unsafe older variants alive.
* Original: Deploy or route; archive re-testing.
* Draft.4: C17.8 variant registry sharing mandatory middleware (FR-EV-16).
* Draft.5: Unchanged.
* Links: SRS: FR-EV-16; HLD: HLD C17; LLD: C17.8; CONTRACT: K5; TEST: K-P23-variant-stale

**P23.5 Modular evolution: one module per step under the gate (Safeguard 1); small general edits tied to recurring failures (Safeguard 2)**

* Algorithm: Update one of context, control, action, verification at a time; require repeated failures before a rule; cited systems shrink edit-size budgets across generations.
* Motivation: Full-harness edits break shared assumptions and bloat cost; single-run rules bloat prompts (Table II modes 1 and 3).
* Original: Block-coordinate module updates plus merge pass.
* Draft.4: C17.6 one small change to one optimisable key; C17.8 single-run causes labelled UNKNOWN or STOCHASTIC.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-14, FR-EV-16; HLD: HLD C17; LLD: C17.6, C17.8; CONTRACT: K5; TEST: none

**P23.6 Safety boundaries: evaluator and logs read-only outside the sandbox; no privilege escalation by self-edits; memory and learned rules untrusted with origin**

* Algorithm: OS-level read-only isolation; an evolved harness never grants itself broader access than its parent; memory carries provenance and budgets.
* Motivation: Self-improvers weaken assertions, delete logs and plant unsafe rules when these are writable.
* Original: Practical safety boundaries.
* Draft.4: FR-VR-12 graders and evidence read-only outside sandboxes; FR-KN-01 memory writes validated with provenance; mandatory_config_keys disjoint from the optimisable registry (FR-EV-10).
* Draft.5: Unchanged.
* Links: SRS: FR-VR-12, FR-KN-01, FR-EV-10; HLD: HLD C17, HLD C20; LLD: C13.1, C20, C17.6; CONTRACT: K3; TEST: excursion:harness_promotion

**P23.7 Two-tier cross-model evolution: shared core only if it improves or holds on all models; otherwise a per-model adapter**

* Algorithm: Test structural patches across the model suite; branch model-specific patches.
* Motivation: Rank reversals across models; structural checks transfer better than prompt wording.
* Original: Shared core plus per-model adapters.
* Draft.4: C17.6 cross-model transfer, model_specific flag scoped to one model.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-14; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: none

**P23.8 Compute-matched baselines and separate search and runtime cost reporting (Table III B2, B3)**

* Algorithm: Compare against best-of-N and sequential refinement on the seed at the same budget; report search cost and runtime cost per attempted and per solved task; ablate evolved modules one by one.
* Motivation: Gains bought with more compute are not harness gains.
* Original: Reporting standards.
* Draft.4: SR-23 paired comparison against three matched-budget baselines; FR-EV-11 per-component cost.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-13, FR-EV-11; HLD: HLD C17; LLD: C17.7; CONTRACT: K5; TEST: excursion:harness_promotion

**P23.9 Discovered runtime mechanisms as deterministic code, not prompt rules: pre-stop verification, loop breaking, state persistence**

* Algorithm: Block exit unless the diff is non-empty, code compiles and post-edit tests ran; stateful loop counters; persist working directory and environment.
* Motivation: A prompt rule forbidding empty exits still let unverified exits double (15% to 30%); the code hook removed them.
* Original: Five mechanism families.
* Draft.4: Completion checks and turn, price and token limits are protected baseline middleware (FR-RT-16, C11.7); loop detector C12.3 (FR-CX-03).
* Draft.5: Unchanged.
* Links: SRS: FR-RT-16, FR-CX-03; HLD: HLD C11, HLD C12; LLD: C11.7, C12.3; CONTRACT: K1; TEST: SR-22, excursion:middleware_hooks

**P23.10 Test the harness code itself: unit and fault-injection tests for LLM error-handling and recovery paths**

* Algorithm: Pair evolved modules with tests that cover error handling and recovery branches.
* Motivation: Audits find under half of LLM-handling harness code covered; pruning can strip rare recovery hooks.
* Original: Testing harness code.
* Draft.4: Not specified.
* Draft.5: Not specified.
* Links: SRS: FR-EV-14; HLD: HLD C17; LLD: C17.6; CONTRACT: K5; TEST: none

Excluded:

* Recursive self-improvement of the optimiser itself (DGM/MGM style): Frozen architecture: the optimiser is not an optimisable capability; offline harness edits only (A-GOV-4). The paper presents it as an option with higher risk, not as required.
* Unconstrained full-harness rewrite: The paper's own result argues against it (cost and transfer); ASMH keeps one key per candidate.
* Self-edited graders: Graders are protected stores (ISO-2); the paper also requires this.

Specification amendments (applied to the SRS text at build time):

* A-P23-1 (FR-EV-08): Promotion also requires the Stage-3 gate: every changed harness file executed during validation runs, mean runtime tokens per task within a pre-registered cap, and development, validation and held-out pools declared and pairwise disjoint with scoring on held-out tasks only (LLD C17.6).
* A-P23-2 (FR-EV-14): A candidate that adds or changes harness code includes unit and fault-injection tests for its error-handling and recovery paths; Stage 3 runs them.
* A-P23-3 (FR-EV-16): A harness variant is routable only when it was validated under the current policy and mandatory-middleware digests; otherwise it is STALE and must be re-tested.

## P24 SWE-agent: Agent-Computer Interfaces Enable Automated Software Engineering

**Read scope.** Read in full: abstract, §1, §2 (ACI design principles), §3 (search and navigation, file viewer, file editor with linter guard, context management), §4 (setup, $4 budget), §5 (results, §5.1 ACI ablations Table 3, §5.2 agent behaviour, failed-edit recovery), §7, App. A.1 (component details incl. flake8 select codes and the guardrail ordering drawback), App. B.4 (failure-mode labelling with an LM validated on 15 hand-labelled instances). Skimmed: App. B.1-B.3, B.5-B.9 tables and heatmaps, App. C-D example trajectories, E. Not read: references.

**Experimental basis.** SWE-bench full 12.47% and Lite 18.00% (GPT-4 Turbo) vs shell-only 11.00% and RAG 2.67%. Ablations on Lite (one model): no edit tool 10.3%, edit without linting 15.0%, iterative search 12.0%, no search 15.7%, 30-line window 14.3%, full-file view 12.7%, full history 15.0%, no demonstration 16.3%. 51.7% of trajectories contain at least one failed edit; recovery odds fall with each further failure. Single runs per configuration except the 6-run pass@k study; 2024 models.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Small, simple, compact builder tool set (ACI principles 1-2), other tools on demand | §2, §3 | PRESERVED | Unchanged; reference behaviour in asmh_ref/aci.py. |  |
| 2 | Windowed file viewer: 100 lines, path, total lines, omitted counts, line numbers; view refreshed after each edit | §3, Table 3, App. A.1 | PRESERVED | aci.view: 100-line window, header with path and total, omitted-above/below counts, numbered lines; edits return the refreshed view. |  |
| 3 | Summarised search capped at 50 results; over the cap, no results and a request for a narrower query | §3, §5.1, Fig. 5 | PRESERVED | aci.search: per-file counts; above 50 matches returns no results with a refine message (not a truncated list). |  |
| 4 | Edit guard: an edit that introduces lint errors is discarded; the agent sees the would-be result and the original | §3, §5.1, App. A.1 Fig. 11 | PRESERVED | aci.apply_edits and aci.replace_unique: guard on the batch result, blocks only a parseable-to-unparseable regression, file byte-identical on rejection, would-be and original shown. LLD C11.6 names the per-language error set (P24's flake8 codes for Python) via A-P24-1. Draft.6 round 2 (after independent review round 23; kernel-tested, not yet reviewed): the guard now runs lint, not only a parse: for Python, compile (E999), pyflakes undefined names (F821, F822, F831) and indentation errors (E111 to E113); an edit is discarded when it introduces a finding the file did not already have (multiset difference); .pyi and python-shebang files are guarded; a file that was already unparseable blocks only a parse regression (K-P24-lint-guard). Round 3 (after independent review round 24; kernel-tested, not yet reviewed): Python is recognised by .py, .pyi, .pyw or any Python interpreter shebang (python, pypy, env -S), after a byte-order mark (K-R24-P24-hidden-python). The tools run in the runtime adapter, not the control plane (WIRING_EXEMPT ADAPTER_TOOL); the kernel tests them as functions and the conformance suite probes the native tools. | The reference guard runs the P24 lint set for Python (compile E999, pyflakes F821, F822, F831, pycodestyle E111 to E113) and parse-only checks for JSON; other languages have no linter in the reference kernel and are covered by the conformance suite against the real tools. |
| 5 | Concise feedback and history processing: explicit message for empty output; observations before the last 5 collapsed; only the first malformed-output error kept | §3, Table 3 | PRESERVED | aci.observation and aci.history give the P24 behaviour as the default observation policy of the harness-supplied tools; context.strategy may replace it only after validation (A-P24-2). | Earlier drafts had only token-triggered compaction; draft.6 restores the observation-collapse rule. |
| 6 | Per-runtime tool-behaviour probes | §3, §5.1 | ADAPTED | Unchanged; the conformance suite uses aci.py as the expected behaviour. | SWE-agent fixes one ACI; ASMH must accept several runtimes, so it tests behaviour rather than mandating the tools. |
| 7 | Per-instance cost budget with automatic submission of existing edits when exceeded | §4 | ADAPTED | Unchanged; ASMH never auto-submits on exhaustion: the candidate goes to verification like any other. | No automatic submission; exhaustion leads to checkpoint and verification, which is stricter. |

**P24.1 Small, simple, compact builder tool set (ACI principles 1-2), other tools on demand**

* Algorithm: Few commands with concise documentation; consolidate navigation and editing into single actions.
* Motivation: The ACI raised resolution 64% relative to shell-only with the same model.
* Original: SWE-agent command set.
* Draft.4: C11.6 default set read_file, edit_file, search, shell, task_list; others via policy-filtered discovery (FR-RT-12).
* Draft.5: Unchanged.
* Links: SRS: FR-RT-12; HLD: HLD C11; LLD: C11.6; CONTRACT: K1; TEST: none

**P24.2 Windowed file viewer: 100 lines, path, total lines, omitted counts, line numbers; view refreshed after each edit**

* Algorithm: open/goto/scroll over a 100-line window with metadata.
* Motivation: 30 lines 14.3% and full file 12.7% vs 100 lines 18.0%.
* Original: File viewer.
* Draft.4: C11.6 read_file (windowed); window size and metadata unstated.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-12, FR-RT-15; HLD: HLD C11; LLD: C11.6; CONTRACT: K1; TEST: K-P24-viewer, K-P24-properties

**P24.3 Summarised search capped at 50 results; over the cap, no results and a request for a narrower query**

* Algorithm: find_file / search_file / search_dir list matching files with counts; over 50 results nothing is shown.
* Motivation: Iterative next/prev search exhausted budgets (12.0%, worse than no search 15.7%).
* Original: Summarised search.
* Draft.4: C11.6 search max 50 results.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-12; HLD: HLD C11; LLD: C11.6; CONTRACT: K1; TEST: K-P24-search-cap

**P24.4 Edit guard: an edit that introduces lint errors is discarded; the agent sees the would-be result and the original**

* Algorithm: Run flake8 (E999, E111-E113, F821, F822, F831, E902) after the edit; on a new error keep the file unchanged and show both versions.
* Motivation: Without linting 15.0% vs 18.0%; failed edits cascade (51.7% of trajectories have one).
* Original: Linter-guarded edit.
* Draft.4: C11.6 edit_file with a syntax check; FR-RT-15 conformance probe that multi-step edits valid as a batch are accepted.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-15, FR-RT-12; HLD: HLD C11; LLD: C11.6, C11.4; CONTRACT: K1; TEST: K-P24-guard-reject, K-P24-guard-batch, K-P24-guard-already-broken, K-P24-replace-unique, K-P24-properties

**P24.5 Concise feedback and history processing: explicit message for empty output; observations before the last 5 collapsed; only the first malformed-output error kept**

* Algorithm: History processor collapses old observations to one line each; 'ran successfully and did not produce any output'.
* Motivation: Full history 15.0% vs last-5 18.0%; avoids showing outdated file contents.
* Original: Context management.
* Draft.4: C12.2 compaction by provider token counts; no observation-collapse rule.
* Draft.5: Unchanged.
* Links: SRS: FR-CX-02, FR-RT-12; HLD: HLD C12; LLD: C11.6, C12.2; CONTRACT: K1; TEST: K-P24-history

**P24.6 Per-runtime tool-behaviour probes**

* Algorithm: ACI behaviour matters more than the command names; ASMH probes each runtime's native tools for the same behaviour.
* Motivation: Small interface differences move resolution by 3-8 points.
* Original: Not a paper mechanism as such; ablation evidence.
* Draft.4: FR-RT-15 conformance suite per runtime and language.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-15; HLD: HLD C11; LLD: C11.4; CONTRACT: K1; TEST: none

**P24.7 Per-instance cost budget with automatic submission of existing edits when exceeded**

* Algorithm: $4 per instance; on exceeding it the current edits are submitted.
* Motivation: Bounded cost for evaluation.
* Original: Budget cap.
* Draft.4: Budget middleware is mandatory and BLOCKING (C11.7); on exhaustion the run stops and is checkpointed.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-16; HLD: HLD C11; LLD: C11.7; CONTRACT: K1; TEST: SR-22

Excluded:

* Demonstrations in the system prompt: Not excluded as a capability: prompts and skills are optimisable (prompts.role_templates); the ablation shows a 1.7-point effect, so it is left to validation.

Specification amendments (applied to the SRS text at build time):

* A-P24-1 (FR-RT-15): The edit guard rejects only errors the edit newly introduces; for Python the probe set is syntax and indentation errors, undefined names and duplicate arguments (P24 App. A.1); the file stays unchanged and the agent sees the would-be result and the original.
* A-P24-2 (FR-RT-12): Harness-supplied tools use a 100-line viewer window with path, total and omitted counts, summarised search with no results above 50 matches, an explicit empty-output message, and collapse observations older than the last 5 by default.

## P25 Why Do Multi-Agent LLM Systems Fail? (MAST taxonomy and MAST-Data)

**Read scope.** Read in full: abstract, §1, §3 (grounded-theory collection of 150 traces, three IAA rounds with kappa 0.88, LLM annotator validation accuracy 0.94 / kappa 0.77, out-of-domain IAA 0.79, 1642 traces from 7 frameworks), §4 (14 failure modes in 3 categories with frequencies and insights 1-3), §5 (5.1 per-system profiles, 5.2 MAST as a development tool, 5.3 primacy of system design), §6, App. G (tactical and structural strategies, Table 4), App. H (intervention case studies and their MAST breakdowns). Skimmed: §2, App. A definitions (used through the LLD table), App. B, E, F, J, K. Not read: prompt appendices L-N, references.

**Experimental basis.** Taxonomy from 150 traces by six experts; human agreement kappa 0.88 (in-domain), 0.79 (out-of-domain); LLM annotator (o1, few-shot) accuracy 0.94, recall 0.77, precision 0.83, kappa 0.77 on a held-out set. Interventions with the same model: role specification +9.4% (ChatDev), high-level objective verification +15.6% (ChatDev, ProgramDev); success rates remain low after interventions. Frequencies are from the LLM-annotated MAST-Data, so they inherit the annotator's error.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | Failure labels (engineering and the 14 MAST modes) with confidence and evidence, recorded separately from the recovery class | §3.3, §4, Fig. 1, App. A | PRESERVED | Unchanged; semantic.map_diagnosis keeps every label in recorded. |  |
| 2 | Deterministic diagnosis-to-recovery mapping; UNKNOWN never treated as a local defect | §4, §5.3, App. G Table 4 | IMPROVED | semantic.map_diagnosis implements the table: rule and human labels first in table order; classifier labels need evidence, confidence >= 0.7 and no close rival with a different class; five MAST modes without a row are recorded but never drive recovery; 1500-case property test. Draft.6 round 2 (after independent review round 23; kernel-tested, not yet reviewed): invalid confidence (not a finite number in [0,1], or a boolean) makes the whole diagnosis UNKNOWN (mapping_rule INVALID_INPUT); the label source is set by the kernel (LLM_CLASSIFIER for agents, HUMAN only with a QA or architect session, RULE only from controller-observed run failures), never by the caller; deterministic labels need evidence and the confidence threshold; a repair ticket is admitted only with a current diagnosis whose recovery action is REPAIR (Kernel.record_diagnosis, admit_repair_ticket). Round 3 (after independent review round 24; kernel-tested, not yet reviewed): a diagnosis counts only for the failure it was recorded for (task, attempt, candidate and observed failure classes), and the T14 retry guard requires a current diagnosis whose recovery is RETRY, REPAIR or DIAGNOSE, so the diagnosis binds both repair tickets and retries (K-R24-P25-*). Round 5 (review round 26: T16 could fire on the transition's own failure class against the diagnosis): when the task has a diagnosis of its current failure, that diagnosis alone chooses the transition out of FAILED_RETRYABLE; expired-run restarts (T05, T08) have their own counter. | ASMH makes the paper's advisory pairing a binding rule; the paper itself does not define a recovery policy. |
| 3 | Step repetition (FM-1.3) and failure to ask for clarification (FM-2.2) drive detectors | §4 (FM-1.3 15.7%, FM-2.2 6.8%) | PRESERVED | The mapping routes FM-1.3 to SWITCH_MODEL_OR_STRATEGY and FM-2.2 to SUSPEND for consultation. Round 4 (review round 25: these two actions had no transition, so the task stayed FAILED_RETRYABLE): SWITCH_MODEL_OR_STRATEGY retries by T14; SUSPEND ends the attempt by T15 with an escalation that asks for the missing information, and the owner reopens it by T17. The repetition detector itself is the loop.detected suspension (T07). |  |
| 4 | LLM annotator validated against expert labels before scaled use | §3.2-§3.4, Table 2 | PRESERVED | Round 4 (review round 25: the calibration was not on the path): record_diagnosis counts classifier labels only while the diagnosis classifier holds a current calibration (judge family failure_diagnosis, the same qualification record as any judge); otherwise the labels are recorded as LLM_UNCALIBRATED and never drive recovery. |  |
| 5 | Multi-level verification: low-level checks plus verification against the high-level objective | §4 Insight 3, App. H (+15.6%) | PRESERVED | Requirement-derived oracles per acceptance criterion (draft.6 APV redesign), JUDGED and DIFFERENTIAL checks (P06, P07), and the P01 claim partition; FM-3.x labels add a verifier backlog item when the verifier missed the defect. |  |
| 6 | Failure-mode profile as a development tool: compare MAST breakdowns before and after an intervention | §5.1, §5.2, App. H.3 | ADAPTED | Unchanged; draft.6 adds the per-edit attribution of P22, which reports task-level deltas alongside the label profile. | Profiles are used offline by the optimiser and evaluation reports, not as a runtime control. |

**P25.1 Failure labels (engineering and the 14 MAST modes) with confidence and evidence, recorded separately from the recovery class**

* Algorithm: Label each trace with failure modes and a justification; labels describe, they do not decide recovery.
* Motivation: Similar surface behaviour has different root causes (FM-2.4 vs FM-2.5 vs FM-1.4).
* Original: MAST labels.
* Draft.4: diagnosis schema: labels {taxonomy, label, confidence, evidence, source}, then recovery_class, recovery_action, mapping_rule (FR-VR-21, C13.10).
* Draft.5: Unchanged.
* Links: SRS: FR-VR-21; HLD: HLD C13; LLD: C13.10; CONTRACT: schema:artifacts/diagnosis.schema.json; TEST: K-P25-label-only

**P25.2 Deterministic diagnosis-to-recovery mapping; UNKNOWN never treated as a local defect**

* Algorithm: MAST gives the vocabulary and Table 4 pairs categories with strategies; ASMH turns this into a first-match table with rule labels first and a confidence floor.
* Motivation: Recovery aimed at a guessed cause repeats failures; App. G suggests acting only above a confidence threshold.
* Original: Failure category to strategy table (advisory).
* Draft.4: LLD C13.10 table; schema forces UNKNOWN to DIAGNOSE or ESCALATE.
* Draft.5: Unchanged (table in prose only).
* Links: SRS: FR-VR-21; HLD: HLD C13; LLD: C13.10, C03.5; CONTRACT: schema:artifacts/diagnosis.schema.json; TEST: K-P25-rule-first, K-P25-low-confidence, K-P25-conflict, K-P25-no-evidence, K-P25-redesign, K-P25-properties

**P25.3 Step repetition (FM-1.3) and failure to ask for clarification (FM-2.2) drive detectors**

* Algorithm: Most frequent design failures; detect repetition, ask instead of assuming.
* Motivation: FM-1.3 is the most frequent single mode.
* Original: Failure frequencies.
* Draft.4: Loop detector C12.3 (FR-CX-03); structured consultation C06.4 (FR-RQ-06).
* Draft.5: Unchanged.
* Links: SRS: FR-CX-03, FR-RQ-06; HLD: HLD C12, HLD C06; LLD: C12.3, C06.4; CONTRACT: K1; TEST: K-P25-properties

**P25.4 LLM annotator validated against expert labels before scaled use**

* Algorithm: Few-shot LLM annotator compared with human IAA labels on a held-out set (kappa 0.77) and on out-of-domain systems.
* Motivation: Scaled labelling is only trustworthy after agreement is measured.
* Original: Annotator validation.
* Draft.4: C13.10 step 2: classifier calibrated as in C13.9; C17.8 diagnosis accuracy measured against independent human labels.
* Draft.5: Judge calibration implemented in the kernel (calibrate_judge, recorded runs).
* Links: SRS: FR-VR-21, FR-VR-18, FR-EV-16; HLD: HLD C13, HLD C17; LLD: C13.9, C13.10, C17.8; CONTRACT: K3; TEST: none

**P25.5 Multi-level verification: low-level checks plus verification against the high-level objective**

* Algorithm: Verifiers must check the actual objective (e.g. game rules), not only compilation or TODOs.
* Motivation: A chess program passed compilation and review but violated game rules (FM-3.2).
* Original: Multi-level verification.
* Draft.4: C13 verification levels; APV not yet present.
* Draft.5: APV product validation (C13.23) with requirement-derived journeys.
* Links: SRS: FR-VR-32, FR-VR-33, FR-VR-21; HLD: HLD C13; LLD: C13.23, C13.10; CONTRACT: K3; TEST: K-P25-verifier-backlog, K-P06-judge-critical-fail

**P25.6 Failure-mode profile as a development tool: compare MAST breakdowns before and after an intervention**

* Algorithm: Per-system failure distributions show which modes an intervention reduced and which trade-offs it caused.
* Motivation: Aggregate success hides what changed.
* Original: MAST breakdown analysis.
* Draft.4: C17.8 clustering and repeated-failure reduction tracking; FR-EV-16.
* Draft.5: Unchanged.
* Links: SRS: FR-EV-16; HLD: HLD C17; LLD: C17.8; CONTRACT: K5; TEST: none

Excluded:

* LLM annotator as the sole diagnosis source: Rule labels first, calibrated classifier second (C13.10); the paper itself validates its annotator against humans.
* Reinforcement-learning fine-tuning of agents (App. G.2): Model training is out of scope for the frozen architecture; models are fixed and routed.

Specification amendments (applied to the SRS text at build time):

* A-P25-1 (FR-VR-21): The mapping is computed by one deterministic function (LLD C13.10): rule and human labels first in table order; a classifier label needs evidence spans, confidence of at least 0.7 and no rival within 0.1 mapping to a different recovery class; MAST modes without a table row never drive recovery.

## P26 Harness Engineering: Anatomy, Architecture, and Evolution of Coding Agents (source-code study of eleven systems)

**Read scope.** Read in full: §2.3-2.4 (seven subsystems, minimal harness), §8.5 (sandboxing, Table 8), §9.5 (threshold compaction), §10.7 (Hermes policy floor, content-borne threats, SSRF guard), §14 Signal 2 (hooks as extension substrate), §14.4 (meta-harness: adapter registry, conformance bench, cross-harness policy, secretless credential proxy, cross-vendor review), §15.6 threats to validity, §16 (Recommendations 1-18 and the minimum viable harness, Listing 3, Observation 13). Read in earlier drafts and re-checked against prior mechanisms: §10.1-10.6, §11 (sub-agent inheritance), §13.3 (ACP), §13.2 (no frameworks, no code RAG). Skimmed: §3 related work, §4-§7 per-system descriptions, §9.1-9.4 and 9.6-9.7, §12, §14.1-14.3, 14.5, §15.1-15.5. Not read: references and per-system appendices.

**Experimental basis.** Descriptive source-code study of eleven harnesses (July 2026 snapshot) plus one meta-harness; no controlled experiments of its own. Benchmark numbers quoted are vendor self-reports (e.g. Mini-SWE-Agent 74%+ on SWE-bench Verified). Recommendations are the authors' synthesis; Observation 13 is stated as a conjecture. Evidence strength: what production systems do, not what works best.

| # | Mechanism | Section | Verdict | Final realisation | Deviation |
|---|---|---|---|---|---|
| 1 | OS-level isolation supplied by the harness for automated and shared contexts (Rec. 10) | §8.5, §10, Rec. 10, Observation 6 | PRESERVED | Unchanged. | Stronger than most of the corpus (microVM per run rather than an opt-in sandbox). |
| 2 | Safety rules as data with a non-overridable floor that survives permissive modes; the bypass flag cannot be flipped by injected content (Rec. 11) | §10.1-10.7, Rec. 11 | PRESERVED | Unchanged; the floor lives in the control plane outside the worker, so nothing a run writes can change it. |  |
| 3 | SSRF guard: cloud metadata endpoints always blocked | §10.7 | PRESERVED | Kernel tool gateway removes semantic.METADATA_HOSTS from every allow-list after host canonicalisation (decimal, hex, IPv6, case and trailing-dot spellings). Draft.6 round 2 (after independent review round 23; kernel-tested, not yet reviewed): the floor is now parsed, not listed: semantic.is_metadata_host refuses any address in 169.254.0.0/16, 100.100.100.200/32, 192.0.0.192/32, fd00:ec2::254/128 or fe80::/10, including IPv4 embedded in IPv6 (IPv4-mapped, IPv4-compatible, 6to4, Teredo, NAT64), and the documented aliases (metadata, metadata.goog, instance-data.ec2.internal and others). Not modelled: DNS resolution and redirects (a name that resolves to a metadata address); the real gateway must resolve and re-check (risk R22). Round 3 (after independent review round 24; kernel-tested, not yet reviewed): IPv4 embedded at any RFC 6052 position or in SIIT form is decoded and refused (K-R24-P26-embeddings); as a fail-closed floor this can refuse an unusual IPv6 address whose embedded bits equal a metadata address. | Earlier drafts did not have this floor; draft.6 adds it. |
| 4 | Secretless credential proxy and adapter conformance bench (meta-harness layer) | §14.4 | PRESERVED | Unchanged; the conformance suite also uses asmh_ref/aci.py as expected tool behaviour (P24 card). |  |
| 5 | ACP for outward integration; in-process sub-agents inward (Rec. 13) | §13.3, Rec. 13, Observation 11 | PRESERVED | Unchanged. |  |
| 6 | Provider compatibility as per-model metadata paid once centrally (Rec. 2) | §7.1, §16.2 | PRESERVED | Unchanged. |  |
| 7 | Sub-agents inherit sandbox, identity, policy and budget, with depth and concurrency limits; stay single-agent until parallel breadth pays (Rec. 12) | §11, Rec. 12 | PRESERVED | Unchanged. |  |
| 8 | Lexical and structural code retrieval before vectors; third-party skills treated as packages with trust tiers and quarantine (Rec. 8, 14, 16) | §13.2, Rec. 8, 14, 16, §10.7 | PRESERVED | Unchanged. |  |
| 9 | Threshold compaction below the window with a verbatim recent tail, reactive on overflow; cheap caps on malformed responses and wall clock (Rec. 7, 18) | §9.5, Rec. 7, Rec. 18 | ADAPTED | Unchanged, plus A-P26-1: the same routine fires reactively on a provider context-overflow error. | The episodic summary is regenerated from the stored full event history (P04) rather than merged incrementally; P26 reports incremental merging as one option, P04 measured error compounding from summary-of-summary. |
| 10 | Middleware pipeline and lifecycle hooks; turn, price and token limits and completion checks as protected baseline entries (Rec. 1, Signal 2) | §14 Signal 2, Rec. 1 | PRESERVED | Unchanged. |  |
| 11 | Edit contract: exact unique-substring replacement for frontier models; never line-number edits (Rec. 5) | §8.4, Rec. 5, Observation 4 | PRESERVED | Unchanged; aci.replace_unique is the default edit form. The line-range form in aci.apply_edits exists only as P24's reference behaviour for conformance probes. |  |
| 12 | Hierarchical repository context files (AGENTS.md and neighbours), surfaced just in time (Rec. 6) | §9.7, Rec. 6 | ADAPTED | Unchanged; A-P26-2 adds just-in-time inclusion of nested context files when a tool touches their subtree. | Context files are generated from the controlled digital thread and reviewed; free-form files written by agents are proposals (FR-KN-01), not auto-loaded rules. |
| 13 | Cross-vendor review: the reviewer runs on a different vendor than the implementer | §14.4 (Omnigent Polly example) | ADAPTED | A-P26-3: the router prefers a different model family for QA and judge roles than for the builder when the data-class provider list allows it; recorded in the run record. | A routing preference, not a hard requirement: the paper offers no evidence of effect and data-class rules can leave only one provider. |

**P26.1 OS-level isolation supplied by the harness for automated and shared contexts (Rec. 10)**

* Algorithm: Native sandboxes (Bubblewrap, Seatbelt, restricted tokens) or containers, plus policy-as-code and per-agent audit trails; protected paths re-marked read-only.
* Motivation: Enterprise and automated contexts cannot rely on approval prompts.
* Original: OS sandboxing.
* Draft.4: NFR-SE-01 per-run microVM, default-deny egress; C19.1.
* Draft.5: Unchanged.
* Links: SRS: NFR-SE-01; HLD: HLD C19; LLD: C19.1; CONTRACT: K1; TEST: none

**P26.2 Safety rules as data with a non-overridable floor that survives permissive modes; the bypass flag cannot be flipped by injected content (Rec. 11)**

* Algorithm: Policy files with layers; hardline patterns evaluated under every mode; YOLO flag frozen at import.
* Motivation: Prompt-injected content must not lower the floor.
* Original: Policy floor.
* Draft.4: FR-POL-08/09 deny floor in the decision pipeline, worst_of composition; autonomy matrix can only tighten (C04.1).
* Draft.5: Unchanged.
* Links: SRS: FR-POL-08, FR-POL-09; HLD: HLD C04; LLD: C04.1; CONTRACT: K6; TEST: none

**P26.3 SSRF guard: cloud metadata endpoints always blocked**

* Algorithm: Hermes blocks cloud metadata endpoints regardless of other rules.
* Motivation: Metadata services hand out instance credentials to any process that can reach them.
* Original: Metadata-endpoint floor.
* Draft.4: Default-deny egress allow-list only; a misconfigured allow-list could include a metadata host.
* Draft.5: Unchanged.
* Links: SRS: NFR-SE-01, FR-POL-09; HLD: HLD C19; LLD: C19.2; CONTRACT: K6; TEST: K-P26-metadata-floor, K-P26-allowlist-still-works

**P26.4 Secretless credential proxy and adapter conformance bench (meta-harness layer)**

* Algorithm: Real tokens never enter the sandbox; placeholders swapped in flight at an L7 egress proxy; adapters' declared capabilities reconciled against probes (turns, tool calling, streaming, interrupts, model override, policy denial).
* Motivation: Harnesses are tested like hardware; credentials stay outside.
* Original: Credential proxy plus conformance bench.
* Draft.4: NFR-SE-03 broker injects secrets at the egress boundary; FR-RT-03 conformance suite (C11.4).
* Draft.5: Unchanged.
* Links: SRS: NFR-SE-03, FR-RT-03, FR-RT-15; HLD: HLD C11, HLD C19; LLD: C19.2, C11.4; CONTRACT: K1; TEST: none

**P26.5 ACP for outward integration; in-process sub-agents inward (Rec. 13)**

* Algorithm: Hosts drive harnesses over ACP; sub-agents use in-process primitives.
* Motivation: One protocol serves IDEs, hosting harnesses and meta-orchestrators.
* Original: Protocol placement.
* Draft.4: FR-RT-01 adapter contract K1 with ACP transport (C11.2).
* Draft.5: Unchanged.
* Links: SRS: FR-RT-01; HLD: HLD C11; LLD: C11.2; CONTRACT: K1; TEST: none

**P26.6 Provider compatibility as per-model metadata paid once centrally (Rec. 2)**

* Algorithm: Per-model quirk flags, provider profiles, transform matrices.
* Motivation: Cache breakpoints, thinking tiers and reasoning effort differ by provider.
* Original: Per-provider conditioning layer.
* Draft.4: FR-MR-04 versioned model profiles; C05.2.
* Draft.5: Unchanged.
* Links: SRS: FR-MR-04; HLD: HLD C05; LLD: C05.2, C11.3; CONTRACT: schema:artifacts/model-profile.schema.json; TEST: none

**P26.7 Sub-agents inherit sandbox, identity, policy and budget, with depth and concurrency limits; stay single-agent until parallel breadth pays (Rec. 12)**

* Algorithm: Permission-derived child capabilities; guarded delegation.
* Motivation: Multi-agent runs use about 15x the tokens; few coding tasks parallelise.
* Original: Sub-agent inheritance.
* Draft.4: FR-RT-13 inheritance, depth 1, concurrency 2, schema-validated outputs.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-13; HLD: HLD C11; LLD: C11.4; CONTRACT: K1; TEST: none

**P26.8 Lexical and structural code retrieval before vectors; third-party skills treated as packages with trust tiers and quarantine (Rec. 8, 14, 16)**

* Algorithm: ripgrep, glob, tree-sitter; embeddings only after a held-out win; skills scanned and quarantined; untrusted tool results delimited.
* Motivation: 0/11 systems use code RAG; content-borne prompt injection through skills, memory and tool descriptions.
* Original: Twin absences; skill trust tiers.
* Draft.4: FR-RU-01 code index (text search, symbol graph); FR-KN-01 memory validation; skill quarantine (C20, C08.1).
* Draft.5: Unchanged.
* Links: SRS: FR-RU-01, FR-KN-01; HLD: HLD C08, HLD C20; LLD: C08.1, C20; CONTRACT: K5; TEST: none

**P26.9 Threshold compaction below the window with a verbatim recent tail, reactive on overflow; cheap caps on malformed responses and wall clock (Rec. 7, 18)**

* Algorithm: Compact at a buffer below the window, keep the recent tail, merge summaries incrementally, fire on ContextTooLong; cap consecutive malformed responses and wall time.
* Motivation: Protects against context rot while keeping recent reasoning.
* Original: Threshold compaction.
* Draft.4: C12.2 staged compaction at 70/80/90/99% using provider token counts, keeping instructions, spec, criteria and recent human messages; C12.3 caps (3 malformed responses, wall clock).
* Draft.5: Unchanged.
* Links: SRS: FR-CX-02, FR-CX-03, FR-CX-04; HLD: HLD C12; LLD: C12.2, C12.3, C12.4; CONTRACT: K1; TEST: none

**P26.10 Middleware pipeline and lifecycle hooks; turn, price and token limits and completion checks as protected baseline entries (Rec. 1, Signal 2)**

* Algorithm: Each turn policy is a composable middleware; hooks at lifecycle events can deny, rewrite or append context.
* Motivation: Hooks became the dominant extension substrate (9/11).
* Original: Middleware and hooks.
* Draft.4: C11.7 eight hook points, six mandatory BLOCKING entries outside the worker; SR-22.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-16; HLD: HLD C11; LLD: C11.7; CONTRACT: K1, schema:artifacts/middleware-manifest.schema.json; TEST: SR-22, excursion:middleware_hooks

**P26.11 Edit contract: exact unique-substring replacement for frontier models; never line-number edits (Rec. 5)**

* Algorithm: Exact match with drift handled at the tool; fuzzy cascades only for weaker models.
* Motivation: Models drift on line numbers more than on context.
* Original: Edit contract.
* Draft.4: C11.6 edit_file is exact unique-substring replace with a syntax check.
* Draft.5: Unchanged.
* Links: SRS: FR-RT-12, FR-RT-15; HLD: HLD C11; LLD: C11.6; CONTRACT: K1; TEST: K-P24-replace-unique

**P26.12 Hierarchical repository context files (AGENTS.md and neighbours), surfaced just in time (Rec. 6)**

* Algorithm: Discover context files root to leaf; inject top level early, nested files when tools touch their subtree.
* Motivation: All eleven systems converged on the pattern.
* Original: Context-file discovery.
* Draft.4: Generated AGENTS.md package per product repository (digital thread, reqs9); C12 bundle builder pins project rules first.
* Draft.5: Unchanged.
* Links: SRS: FR-KN-01, FR-CX-02; HLD: HLD C12; LLD: C12.1; CONTRACT: K5; TEST: none

**P26.13 Cross-vendor review: the reviewer runs on a different vendor than the implementer**

* Algorithm: Orchestrator prompt mandates a different vendor for review.
* Motivation: Uncorrelated errors between implementer and reviewer; reported as one system's prompt rule, not evaluated.
* Original: Cross-vendor review rule.
* Draft.4: Verifier independence by role, context and protected tests; model diversity not required.
* Draft.5: Unchanged.
* Links: SRS: FR-MR-02, FR-MR-04; HLD: HLD C05; LLD: C05.1, C05.2; CONTRACT: K5; TEST: none

Excluded:

* Vector index for code by default: Only if it beats lexical retrieval on a held-out set (Rec. 8, 16); the paper recommends the same.
* Agent frameworks (LangChain, LangGraph, AutoGen, CrewAI and similar) for the runtime: Rec. 15; ASMH integrates runtimes through its own K1 adapter contract.
* Three-mode PLAN / DEFAULT / YOLO approval for developer tools (Rec. 9): ASMH targets automated enterprise contexts (Rec. 10 applies); autonomy is a per-profile matrix that can only tighten the floor.

Specification amendments (applied to the SRS text at build time):

* A-P26-1 (FR-CX-02): The compaction routine also fires reactively on a provider context-overflow error, keeping the same verbatim items.
* A-P26-2 (FR-CX-02): Nested repository context files are added to the bundle when a tool first touches their subtree.
* A-P26-3 (FR-MR-04): Where the data-class provider list allows, QA and judge roles prefer a different model family from the builder of the same task; the choice is recorded.
* A-P26-4 (FR-POL-09): Cloud instance-metadata endpoints are part of the deny floor; no allow-list can open them (host canonicalised first).

