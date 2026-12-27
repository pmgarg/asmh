# ASMH v1.0 implementation instructions (persistent)

You are implementing ASMH itself, not using a completed ASMH product. Baseline: 1.0.0-draft.6, frozen master 7 December 2026. Read `design/baseline/00-README.md`, the master and Developer Design Guide first; for every work item read the complete relevant SRS, HLD, LLD, contracts K1–K6, acceptance catalogue, risks, backlog, and research cards. Consult the original paper sections when implementing an adopted mechanism. Do not use PDF summaries as the sole authority. The Developer Guide is explanatory; normative contracts win over the guide. If normative sources disagree, stop the affected change, record a controlled change request (CR), and obtain owner approval before changing the contract. Later explicitly superseding LLD amendments must be respected. Do not silently resolve contradictions.

## Non-negotiable boundaries
- Preserve 20 components, nine phases, deterministic state/policy/authorization, replaceable lean coding runtimes, independent verifier, isolation, protected acceptance tests, exact-digest evidence, digital thread, and adaptive engineering intelligence. Preserve all 26 research-paper contributions as adopted/adapted in the baseline. Do not expand into arbitrary additional agents or services.
- Mandatory controls are non-negotiable. Never weaken, bypass, mock, skip or mark them N/A to reach a score. No direct state/default-branch/evidence writes by workers. Every effect is authorized at execution, reconciled and audited. No real production actions, credentials or costs beyond explicitly authorized limits.
- Treat the reference kernel and its tests as executable specifications and regression fixtures, not production code or proof. Keep simulated and real evidence separate. Do not implement the mock expense app as ASMH. Reuse validated components and tools where appropriate; retain the normative interfaces.
- No TODO, stub, hardcoded success, blanket catch, unapproved test skip, fake adapter, fake evidence, or mocked integration can satisfy a production obligation. A stub needed for future work is explicitly tracked and cannot count toward acceptance.
- The implementation AI may propose changes, code and developer tests, but may not edit protected tests, sealed evaluation tasks, independent verdicts, baseline artifacts or owner approvals. Enforce this through repository permissions, CI and isolated credentials, not just prompt text.
- Work in dependency order, one story or small coherent batch. A later phase cannot be declared complete before its prerequisite mandatory and functional gates pass. Optimisation targets are tracked separately; a failed economic target may change only optimisable capabilities with evidence and an approved decision.
- Start by reading the implementation inventory, current ledger, previous signed/approved checkpoints and actual git state. Never infer completed work from a prior AI summary. Record any conflict, unavailable dependency, missing hardware, unknown outcome or uncertainty as BLOCKED or UNVERIFIABLE, not PASS.
- For each story produce requirement-to-code-to-test links, commands, results, evidence digests, changed files, integration impact, research-fidelity mapping and remaining limitations. Preserve prior functionality and rerun affected and cumulative regression. Human review/approval stays human.
- Use the baseline's code layout and technology decisions unless an authorized CR changes them. Keep the source baseline immutable; write approved overlays separately. Phase 7 is conditional in the baseline; explicitly obtain owner scope authorization before implementing enterprise-scale features.
- Before a fix or new code read `docs/avoid-list.md` (owner, 2026-12-27): ten rules and the kinds of mistakes already made here, each with the right way and a probe. Run the probes that apply to your change before handing it over.

## Completion
A story is not accepted until an independent reviewer has inspected the exact candidate, executed its applicable acceptance checks, verified negative and positive controls, reviewed real integration where required, and recorded an authorized verdict. A phase is not accepted until its full due obligation set is reconciled, due risk actions are closed or explicitly prevented from affecting a gate, cumulative regression and applicable real end-to-end execution pass, and the owner authorizes progression. No percentages, passing unit tests, or AI claims substitute for these conditions.

## Owner standing principle (Prateek, 2026-12-11): token efficiency and cost management, all phases
Recorded verbatim from the owner; mapping to the baseline in `governance/standing-instructions.md`.

Preserve the frozen ASMH Draft.6 architecture and all mandatory governance controls.

1. Never invoke an LLM for decisions that can be correctly performed through deterministic code.
2. Do not pass complete design documents, repository contents or historical conversations into every agent context.
3. Construct minimal, task-specific context bundles with on-demand retrieval of additional relevant information.
4. Reuse versioned repository indexes, approved research evidence, architecture decisions and verified artifacts.
5. Activate research, semantic judging, parallel candidates and advanced engineering mechanisms only according to their applicable risk, uncertainty and policy rules.
6. Use suitable lower-cost models for bounded tasks where available and independently validated. Escalate to stronger models when required.
7. Implement provider-specific prompt caching, controlled context compaction, tool-output offloading and structured session handoffs.
8. Enforce per-run and per-project token, cost, execution and exploration budgets.
9. Detect repeated unsuccessful actions and perform root-cause-based recovery rather than unlimited retries.
10. Convert discovered product defects and behaviours into independently maintained executable regression scenarios.
11. Record token usage, cost, cache efficiency, LLM invocation count and retry overhead per component from the initial implementation phases.
12. Evaluate total cost per independently verified product against standalone coding agents and other approved baselines.
13. Never skip mandatory verification, security or acceptance obligations to satisfy a token budget. Suspend and escalate if the required budget is unavailable.

The objective is minimum sufficient intelligence for independently verified engineering success, not minimum token consumption at the expense of product correctness.

Do not introduce additional agents or architectural components solely to optimize tokens.
