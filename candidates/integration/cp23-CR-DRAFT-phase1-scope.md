# CR draft (checkpoint 23) - Phase 1 closes on the verified functional core; the benchmark comparison moves to a tracked milestone

* Raised 2026-12-18 by the integration owner (A/EXIT). Status: **DRAFT - direction chosen by the owner, text not yet approved.**
* Owner decision (card "How should we close phase 1?", 2026-12-18 13:56 UTC): option **"Functional core now, benchmarks via CR"**
  (the other options were "Keep full scope" and "Pause and rethink"). This draft turns that direction into exact scope text.
  It does not amend the frozen baseline (design/baseline/** stays byte-identical); like CR-0012 to CR-0024 it is an overlay
  record that governs how the phase 1 exit is evaluated. It becomes effective only when the owner approves this text and it is
  copied verbatim to governance/change-requests/ on the governance branch.

## 1. Why

The frozen backlog (06-backlog.md, "Phase 1: Reliable core") has three exit parts: mandatory acceptance, functional acceptance
and an optimisation target ("Beats best-of-N at equal cost on sealed held-out projects with every mandatory control active in
every configuration", plus S1.15.1 second half and S1.15.2). Checkpoints 12 to 23 show that the benchmark half (qualified trial
runner, protocol v3, comparison arms, sealed held-out sets, archive replay authority, runner isolation, owner-signed chains)
carries most of the open findings and most of the owner-only steps, while the owner's stated primary objective (CR-0016 rev 2)
is a real-model SDLC run that produces an independently verified working product. Phase 1 cannot finish while every benchmark
control has to be perfect first, and the comparison cannot be run honestly until the core is stable.

## 2. Change

### 2.1 Stays in the phase 1 exit (unchanged, nothing weakened)

* **Mandatory acceptance**, exactly as frozen: every phase 1 MC = Yes requirement passes its security and correctness tests
  (sandbox escape, policy fail-closed chaos, fencing, tier leakage, evidence signatures), including the owner's 2026-12-18
  decisions: per-project encryption with data-class tagging (decision 1), the independent human REQUIREMENT_REVIEW and
  stakeholder map (decision 2), malformed-result handling (decision 3), evidence staleness at task/merge/system/release
  (decision 4), the replay gate with owner-only invalidation before any paid run (decision 5), runner separation (decision 6).
* **Functional acceptance**, exactly as frozen: a greenfield request runs end to end (discovery and elicitation before any
  spec, spec sign-off, planning, build, independent verification with signed evidence, gate evaluation); crash, cancel,
  suspend, expiry-restart and invalidation scenarios recover; every phase 1 functional acceptance test passes.
* **Real-model evidence** (CR-0016 rev 2 primary objective): at least one owner-authorized real-model run on the exact
  reviewed commit reaches DONE with the product independently verified, the requirement review decided by a real human through
  the signed channel, and the run's cost recorded. This is a DEVELOPMENT run (CR-0024 labelling), not a qualified benchmark.
* **S1.15.1 first half**: the mandatory-control security and correctness suites run and are reported in the exit report.

### 2.2 Moves out of the phase 1 exit into milestone **B1 "Phase 1 benchmark comparison"** (deferred, not deleted)

* The phase 1 **optimisation target** (beats best-of-N at equal cost on sealed held-out projects, every mandatory control on
  in every configuration).
* **S1.15.1 second half** (core-loop comparison on a fresh sealed set) and **S1.15.2** (re-measure baselines 1 to 3 under the
  full phase 1 controls).
* Work that serves only the comparison: protocol v3 digest approval, qualified (QUALIFIED-labelled) trials and their arms
  (shared run controls, owner decision 2026-12-17 14:13 UTC), sealed-set consumption, the CR-0012 operator's benchmark-only
  duties and its 10 % audit, the held-out classifier threshold comparison (S1.9.5 threshold part).
* The code already built for these stays in the tree, keeps its tests and keeps failing closed (QualifiedTrialRunner refuses
  without every owner precondition). No control is removed to make the core close.

### 2.3 Rules for B1

1. No superiority, efficiency or "beats best-of-N" claim is made anywhere until B1 passes its own independent review.
2. B1 must complete before phase 8 (harness optimisation) starts and before any external claim about ASMH performance.
   It may run in parallel with phase 2 once its owner preconditions exist (OWNER_APPROVER key, archive chain checkpoint,
   separate OS identity for the paid runner, protocol approval, budget).
3. B1 uses the frozen phase 0 protocol, the sealed sets and the cost rules as approved; any change to them needs its own CR.
4. Paid B1 runs need the owner's explicit authorization per batch; the existing replay gate and spend caps apply.

## 3. Effect on registers (applied only after approval)

* RTM / ledger: S1.15.2 and the comparison half of S1.15.1 -> `DEFERRED_BY_CR (B1)`; the optimisation-target row of the
  phase 1 exit -> `DEFERRED_BY_CR (B1)`. All other phase 1 stories keep their status; none becomes ACCEPTED by this CR.
* Finding register: findings whose only consequence is benchmark qualification (listed per finding at approval time) stay
  OPEN with `scope: B1`; every finding that touches a mandatory control or the functional path stays in phase 1 scope.
* Exit report: a section "Deferred to B1" listing each deferred item, its code location and its fail-closed behaviour.

## 4. What still closes phase 1 after this CR (owner steps marked)

1. Independent review of checkpoint 23 passes (no open P0/P1 in phase 1 scope).
2. OWNER: OWNER_APPROVER key in governance/reviewers/register.json; branch protection on main and governance/phase1-controls.
3. OWNER: authorize one real-model functional run on the reviewed commit (estimated USD 4.50 to 6, inside the dev cap) and
   decide its requirement review with the signed reviewer CLI.
4. Exit report with mandatory + functional sections and the B1 deferral section; owner acceptance.

## 5. Risks

* A deferred comparison can drift: mitigated by rule 2 (B1 blocks phase 8 and any claim) and by keeping its code under test.
* The functional run is still a single development run: the exit report must say so and must not present it as qualified.
