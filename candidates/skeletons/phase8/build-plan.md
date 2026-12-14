# Phase 8 build plan: harness optimisation (skeleton workstream S-2)

Status: PLAN. Builder preparation only, written 2026-12-14 on branch `skeleton/phase8-optimiser` (stacked on
`skeleton/phase5-adaptive`, which carries the shared skeleton test support). Phase 8 is NOT authorised; no ledger
change; every phase 8 story stays NOT_STARTED. Architecture frozen: no new agents or components (the optimiser is
part of C17, LLD C17.6 and C17.8).

Sources: `design/baseline/06-backlog.md` (Phase 8, E8.1, E8.2), 07-rtm.csv, 09-acceptance-tests.md, 04-LLD.md
(C17.3, C17.6, C17.8, C13.10), 05-contracts (optimisable-capabilities.yaml, semantic-rules.yaml SR-22, SR-23,
K5 harness-optimization-candidate), reference kernel `design/baseline/tools/asmh_ref/` (semantic.attribute_manifest,
stage3_gate, variant_eligible, sr23_optimisation; k_cases.py P22-*/P23-*; lifecycle.harness_promotion).

## Phase gate (backlog)

* Mandatory: the optimiser rejects every candidate touching a mandatory control.
* Functional: produces manifests, abstains on non-harness root causes, and the promotion pipeline enforces sealed,
  transfer and behavioural security checks.
* Optimisation (separate, not blocking): beats matched-budget sampling on sealed held-out projects.

## What already exists and must be reused (do not rebuild)

| Piece | File | Note |
|---|---|---|
| SR-23 promotion decision, matched-budget baselines within 5%, Bonferroni lower bound, signed evaluation evidence | `asmh/evals/promotion.py` | Rule 3 rejects any source-tree change "until the mandatory-control path map of C17.6 exists": S8.1.1 delivers that map |
| Signed harness release (only PROMOTE from SR-23 deploys) | `asmh/security/harness_release.py` (B) | The optimiser never installs anything |
| Mandatory and optimisable key registry | `asmh/core/contracts/optimisable-capabilities.yaml`, `asmh/core/config.py` | `mandatory_config_keys` (20 keys) can only be tightened |
| Middleware manifest SR-22 | `asmh/adapters/middleware.py` (C) | Variants share the same mandatory middleware |
| Diagnosis labels and recovery mapping C13.10 | `asmh/verify/diagnosis.py` (D) | Reuse through `asmh.verify.api`, not a second taxonomy |
| Runner, protocol, stats, sealed sets, usage records | `asmh/evals/runner.py`, `protocol.py`, `stats.py`, `sealed.py` | Held-out tasks never enter optimiser input (C17.10 contamination control) |

## Story map

| Story | LLD | Req | Records | Files | Acceptance (backlog + AT) | Port from | Depends on |
|---|---|---|---|---|---|---|---|
| S8.1.1 (L) Diagnose, propose, validate, promote loop with manifests and mc diff checker | C17.6 | FR-EV-08 (MC) | harness-optimization-candidate, diagnosis | `asmh/evals/optimiser/loop.py`, `diff_checker.py` | Seeded mandatory-control edits rejected; promotion only on sealed win. AT-FR-EV-08: diff-checker rejects seeded candidates that modify policy bundles, gates, sandbox or identity configuration | `semantic.sr23_optimisation`; `lifecycle.harness_promotion` | SR-23 (exists), C13.10 labels, protocol digest approval |
| S8.1.2 (L) Manifests, abstention, cross-model transfer, behavioural security regression suite | C17.6 + draft.6 P22/P23 cards | FR-EV-14 (MC) | harness-optimization-candidate, usage-record | `asmh/evals/optimiser/manifest.py` | Abstention cases produce no change; security suite catches indirect control weakening. AT-FR-EV-14: no manifest -> not evaluable; abstention never changes anything; a candidate that weakens a mandatory control through configuration outside protected paths fails the security suite | `semantic.attribute_manifest` (P22-keep, -falsified, -unpredicted-regression, -single-rollout, -properties), `semantic.stage3_gate` (P23-gate-pass, -dead-code, -token-cap, -pool-overlap, -no-observation) | S8.1.1; a second pinned model for transfer |
| S8.2.1 (L) Layered multi-trajectory diagnosis and harness variants | C17.8 | FR-EV-16 | diagnosis, middleware-manifest | `asmh/evals/optimiser/diagnosis.py`, `variants.py` | Single-occurrence failures not promoted; accuracy vs human labels reported. AT-FR-EV-16: a single-occurrence failure is not promoted as HARNESS_DEFECT; diagnosis accuracy reported against human labels | `semantic.variant_eligible` (K-P23-variant-stale) | S8.1.1; independent human labels (owner supplies labellers) |

## Skeleton on this branch (fail closed)

All operations raise `Unavailable` (503) with `story`, `phase=8`, `operation`, `skeleton=True`. Nothing imports them;
no api.py exports them. `tests/dev/test_phase8_skeleton.py` proves refusal, K5 record validity, no wiring, phase 8
not enabled, and story coverage. The diff checker refusing means no candidate can pass: the fail-closed direction.

| File | Operations |
|---|---|
| `asmh/evals/optimiser/loop.py` | `diagnose_failures`, `propose_change`, `validate_candidate`, `request_promotion` |
| `asmh/evals/optimiser/diff_checker.py` | `mandatory_control_paths`, `check_candidate_diff` |
| `asmh/evals/optimiser/manifest.py` | `admit_manifest`, `attribute_manifest`, `transfer_check`, `security_regression`, `stage3_gate` |
| `asmh/evals/optimiser/diagnosis.py` | `diagnose_task`, `cluster_failures`, `label_accuracy` |
| `asmh/evals/optimiser/variants.py` | `register_variant`, `variant_eligible`, `route_variant` |

## Build order

1. **8a, deterministic gates first (no model spend):** `diff_checker` (path map + key derivation from two config
   documents, reusing `validate_config`; seeded edits of policy bundles, gates, sandbox, identity rejected),
   `attribute_manifest`, `stage3_gate`, `variant_eligible`, `admit_manifest`. All ports of the reference kernel with
   its P22/P23 cases as tests. Then lift promotion.py rule 3's blanket source-tree refusal ONLY through a reviewed
   change that consults the path map (owner thread A/EXIT owns promotion.py).
2. **8b, behavioural security regression suite:** prompt injection, exfiltration, monitor patterns, and indirect
   weakening through configuration outside protected paths (AT-FR-EV-14). Deterministic harness, recorded fixtures.
3. **8c, diagnosis:** per-task multi-trajectory reports, clustering, recurrence threshold, accuracy vs human labels.
   Use the cheapest adequate model for span summarisation (SI-01 rule 6); clustering is deterministic.
4. **8d, loop and promotion:** propose (one key, one change), validate on VALIDATION, rollback, transfer to a second
   pinned model, SR-23 sealed comparison, HARNESS_PROMOTION approval. Paid runs only through A's reservations; each
   under USD 5; protocol digest owner-approved; SEALED sets consumed only per protocol.
5. **8e, variants:** registry and routing after a validated change exists.
6. **Exit:** phase 8 exit report, cumulative regression, owner decision.

## Open items

* **OI-8.1:** the mandatory-control PATH map (not only config keys) is not enumerated in the baseline; C17.6 names
  "keys or paths in mandatory_config_keys". Proposed reading: derive paths from the phase 1 protected/owner map plus
  the packages that implement each mandatory key. Raise a focused CR if the owner wants the map itself to be a
  baseline contract.
* **OI-8.2:** human labels for diagnosis accuracy (S8.2.1) need labellers independent of the builder (C13.21 labeller
  independence). Owner to name them when phase 8 opens.
* **OI-8.3:** a second pinned model for cross-model transfer needs a model-profile and conformance probe (C05.2).
