# Phase 7 build plan: advanced enterprise scale (skeleton workstream S-2)

Status: PLAN ONLY. Written 2026-12-14 on branch `skeleton/phase7-plan` from `main` af97e7a. No code and no specs
beyond this plan. Phase 7 is conditional in the baseline: "only if offered to many teams" (NFR-MT-02). AGENTS.md:
"explicitly obtain owner scope authorization before implementing enterprise-scale features". Phase 7 is NOT
authorised; no ledger change; all phase 7 stories stay NOT_STARTED. Architecture frozen.

Sources: `design/baseline/06-backlog.md` (Phase 7, E7.1, E7.2), 02-SRS.md NFR-MT-02, NFR-MT-03, FR-MR-05,
09-acceptance-tests.md, 04-LLD.md C04.9, C05.3, C02 (repository interfaces), 03-HLD.md DD-01 and DD-02.

## Decision needed before any work

**Owner scope decision (gate 0):** will ASMH be offered to many teams? If no, phase 7 is skipped and its stories are
recorded as NOT_APPLICABLE by an owner decision (never by the builder). If yes, the owner authorises the phase and
names the target scale (projects, concurrent runs, teams) the scale and failover tests must prove.
Note for the 20-day plan: phases 5, 6 and 8 do not depend on phase 7.

## Phase gate (backlog)

* Mandatory: isolation tests pass at scale.
* Functional: multi-project scheduling, quotas, high availability and isolation at scale pass their functional tests.
* Optimisation: scale and failover tests pass.

## Story map

| Story | LLD / HLD | Req | Where it lands | Acceptance (backlog + AT) | Depends on |
|---|---|---|---|---|---|
| S7.1.1 (L) PostgreSQL and Temporal implementations, multi-project scheduling, quotas, HA, large-scale private model hosting | DD-01, DD-02, C02 repository interfaces (FR-CP-10), C03, C19 | NFR-MT-02 | New `StateStore` implementation beside `SqliteStateStore`/`InMemoryStateStore` (asmh/core/store.py interface, A); Temporal-backed workflow driver behind the C02 engine interface; scheduler multi-project fairness (A); model hosting through the gateway (B, C19) | Scale, failover and isolation tests pass. AT-NFR-MT-02 (Inspection): phase 7 exit report | Phase 1 contract suite runs unchanged against the new store (AT-FR-CP-10 pattern: same suite on every implementation) |
| S7.2.1 (M) Workload-class routing and fallback chains | C05.3 | FR-MR-05 | `asmh/router/` (C): classes ACTION, THINKING, CRITIQUE, VISION, COMPACTION, each an ordered chain of inventoried models (C04.6) that passed conformance for that class | Per-class cost and success report. AT-FR-MR-05: phase 7 evaluation report per class | C05.1/C05.2 (phase 1), S5.1.2 escalation (phase 5), usage records per component (C17.4) |
| S7.2.2 (M) Enterprise administration: quotas, ownership, organisation policies, cross-project reporting | C04.9 | NFR-MT-03 | Budget ledger quotas (A, asmh/core/budget.py), ownership/transfer approvals and org policy inheritance with recorded overrides (B, asmh/policy), cross-project report (A/EXIT, asmh/evals) | Over-quota project refused new runs; overrides need approval; report reconciles with ledgers. AT-NFR-MT-03 | K5 `entities/organization-policy` exists already |

## Build order (only after gate 0)

1. S7.1.1 storage first: PostgreSQL `StateStore` passing the full phase 1 control-plane contract suite unchanged
   (event-chain, atomic transition, idempotency, outbox, projections), then failover and crash-recovery suites
   (kill at 20 points, AT-FR-CP-05 pattern) on a two-node setup. Then the Temporal driver, same suites.
2. S7.2.2 quotas (budget ledger refusal is deterministic) and org policy inheritance; then the cross-project report
   reconciled against per-project ledgers.
3. S7.2.1 workload-class routing, evaluated per class with the existing runner; cheap classes (COMPACTION) must not
   default to the most expensive model (SI-01 rule 6).
4. Multi-project scheduling fairness and isolation at scale (sandbox, identity, memory.project_isolation per project).
5. Exit report (Inspection), owner decision.

## Open items

* **OI-7.1 (owner):** gate 0 scope decision above, and target scale numbers.
* **OI-7.2:** infrastructure for HA and failover tests (at least two nodes, PostgreSQL, Temporal server) is not
  available in the current runners; needs owner-provided hosts or a hosted service, with cost approval.
* **OI-7.3:** "large-scale private model hosting" needs hardware (GPUs) the project does not have; treat as BLOCKED
  until the owner provides it, never as PASS.
