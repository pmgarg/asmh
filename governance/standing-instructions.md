# Standing owner instructions and where the baseline already realises them

## SI-01 Token efficiency and cost management (Prateek, 2026-12-11, all phases; verbatim text in AGENTS.md)
These principles add no component and change no contract: each maps onto mechanisms the frozen baseline already
specifies. Every batch handoff states how its scope applies them. Where a principle needs more than the baseline
says, a CR is raised instead of a silent addition.

| # | Principle (short) | Baseline mechanism | Applies from |
|---|---|---|---|
| 1 | Deterministic code before LLM | Control plane, guards, policy, gates, semantic rules and validators are deterministic code (C02, C04, C14, SR rules); LLMs only behind K1 proposals | Now (all phase 0 tooling is deterministic) |
| 2-3 | Minimal task bundles, on-demand retrieval | C12.1 context bundle, C12.2 strategy, K1 context-bundle schema | Phase 1 (E1.8) |
| 4 | Reuse indexes, evidence, ADRs, verified artifacts | C08 versioned index, C09 claim ledger reuse, C12.5 artifact warm-start, C18 artifact store | Phases 1-2 |
| 5 | Risk-gated research, judging, parallelism | C09 research levels by risk, C13 judge only where rubric applies, best-of-N/parallelism are optimisable (FR-EV-10) | Phases 2, 5 |
| 6 | Cheaper models for bounded tasks, escalate | C05.1 routing, C05.3 workload routing and fallback chains, routing change needs an evaluation reference (FR-MR-03) | Phase 1 (router), phase 5 (escalation) |
| 7 | Caching, compaction, offloading, handoffs | C05.2 model profile caching fields, C12.2/C12.4, mw.compaction_guard, structured checkpoints C02.4 | Phase 1 |
| 8 | Budgets per run/project | C02.5 budget ledger, mw.budget, `budget.suspend_on_exhaustion` (mandatory key) | Phase 1 (E1.3) |
| 9 | Loop detection, root-cause recovery | C12.3 loop detector, C13.5 diagnosis and recovery class, retry budgets | Phase 1 |
| 10 | Defects become regression scenarios | FR-VR-38 defect tickets with regression test ids, C13 regression selector | Phases 1-2 |
| 11 | Record usage per component early | C17.4 usage records (usage-record schema requires cache split), cost attribution | Phase 0: the evaluation runner (S0.3.4) and baselines record tokens, cost, cache reads/writes, invocation count and retry overhead per component |
| 12 | Cost per verified product vs baselines | C17.2 metrics (cost per verified project, FR-EV-04), S0.3.5 baselines, S0.5.2 protocol | Phase 0 |
| 13 | Never trade mandatory checks for budget | budget exhaustion suspends (mandatory key), FR-EV-01 same controls in every configuration | Always |

For this implementation work itself: deterministic tools are used wherever possible, and no agents are added.
