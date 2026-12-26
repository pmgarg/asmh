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

## SI-02 The owner approves in the project chat; GitHub merges (Prateek, 2026-12-26 15:42 UTC)
Owner's words: "also try to fix github issue so you can do auto merge and no need to wait me for merge that".

Where a record on `governance/phase1-controls` says it takes effect when "the owner merges" it, the owner's approval of
that exact change in the project (a decision card option or a message he wrote) followed by the merge has the same
effect as him pressing Merge. The date of effect is still the merge.

1. The builder pushes the PR, shows the owner what it changes, and turns on auto-merge only after he has said yes.
2. The PR description quotes the approval on one line, with its time and the commit he approved:
   `Owner approval: "<his words or the option he picked>" YYYY-MM-DD HH:MM UTC commit <sha>`.
   A later change to the content needs a new yes. Merging the base branch in does not.
3. No new yes is needed to record the actual cost of a run that was already reserved, or to add an archive checkpoint
   that the owner signed with his own key: the signature is the approval.
4. The `governance-record` check enforces 2 and 3 and is required on this branch. It cannot prove that the owner said
   the quoted words; the project chat holds the original.
5. Unchanged: what needs the owner's signing key, the independent reviewer's acceptance, and formal phase acceptance.
