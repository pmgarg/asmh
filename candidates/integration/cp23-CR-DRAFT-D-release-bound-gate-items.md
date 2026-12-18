# CR draft (workstream D): release-bound gate items in phase 1

Status: DRAFT for the owner. Raised by workstream D. Checkpoint 19 finding CP19-07, repeated in the checkpoint 20 review
section 8 ("For release-bound gate items, present the narrow contract conflict and proposed CR. Do not prematurely
enable Phase 4 release authority").

## 1. The conflict

Two frozen normative sources disagree about when five acceptance criteria can be exercised in production.

The phase 1 backlog places these gate acceptance criteria in phase 1:

| Story | Acceptance criterion (backlog) | Requirement |
|---|---|---|
| S1.9.8 | "one failed mandatory item fails the gate" | FR-VR-17 |
| S1.11.3 | "Stale approvals block readiness" | FR-GT-05, FR-GT-06 |
| S1.17.4 | "obligations in gate" (SEC-TM-* threat-model items in the SECURITY gate) | FR-VR-28 |
| S1.17.6 | "Missing E2E environment fails the gate, never skipped" | FR-VR-29 |
| S1.18.4 | "APV-1 blocks a release ... with a failing session" | FR-VR-37 |

The frozen LLD and the owner's enablement rule put the trigger of every one of them in phase 4:

* LLD C14.2 evaluates a gate against a **release**: `if release.state not in allowed_states(g.stage): return PENDING`.
* LLD C14.3 readiness is the guard of the release transitions L03/L08.
* LLD C13.23 APV-1 needs "a CURRENT PASS RELEASE_CANDIDATE session for the exact release artifacts".
* The release entity (C15) is refused at runtime until phase 4 (asmh/core/enablement.py; owner review 2026-12-12 item 5:
  "runtime fail-closed for release/deploy/ops").
* No component produces `GATE_ITEM` evidence in phase 1 (only the schema enum names it).

So in phase 1 these five criteria have a mechanism that is tested at component level and through the composed gate
service, but no production trigger. Implementing a trigger would either enable release authority early (forbidden) or
invent a gate subject the LLD does not define.

## 2. What exists today (not changed by this CR)

* Gate evaluation, waivers, applicability, stale-on-change in the same transaction and revocation: GateService on the
  composed control plane (tests/dev/test_gates_composed.py, test_gates_stale_composed.py).
* Mandatory-item rule: asmh/verify/rubrics.py (an evidence-less score is refused; a failed mandatory item fails).
* SEC-TM-* items: asmh/verify/threat_model.py `with_threat_model_items`; SPEC approval is already blocked without a
  current reviewed threat model on the composed plane (test_threat_model_composed).
* Missing environment = FAIL ENVIRONMENT_UNAVAILABLE: asmh/verify/test_plan.py `profile_gate_evidence_outcomes`.
* APV-1/APV-2 items: asmh/verify/product_validation.py; MERGE_CANDIDATE sessions already block merges in phase 1.

## 3. Options

**Option A (recommended).** Record that the release-bound gate evaluations of these five criteria start with C15 in
phase 4. Phase 1 evidence for them stays at component plus composed gate-service level, and each story's ledger entry
says "release-bound, phase 4 trigger" instead of an open integration item. No code change. No release authority.

**Option B.** Add a phase 1 "increment gate check" on each merged baseline that produces `GATE_ITEM` evidence from the
existing signed evidence (a new D producer and an A trigger). Not recommended: it adds a gate subject the LLD does not
define, it would be thrown away or reworked when C15 arrives, and it risks being read as release readiness.

## 4. Conditions proposed with option A

1. No release, deploy or operations transition is enabled in phase 1; enablement.py is unchanged.
2. The five stories cannot be ACCEPTED on the strength of the gate parts in phase 1; the ledger names the gate part as
   release-bound with this CR as the reference, and the phase 4 plan carries them as entry criteria for C15.
3. The existing component and composed tests stay mandatory in CI (no skip, no xfail).
4. Phase 1 merges keep their own blocking checks (MERGE_CANDIDATE product validation, SR-10 obligation rule, P13 judged
   review), so no phase 1 behaviour depends on a release gate.
5. The phase 1 exit report lists these five criteria as "mechanism verified, release trigger deferred (CR-xxxx)", never
   as passed.

## 5. Decision needed

The owner picks A or B (or amends). Workstream D implements nothing until the decision is recorded.

---

## Checkpoint 23 record (B7 c; branch cp23-d7)

Status of this CR: still a DRAFT; no owner decision is recorded on it, so nothing was implemented for it and no phase
was migrated. The reviewer's checkpoint 23 item B7 asks to "decide S1.9.8, S1.11.3, S1.17.4, S1.17.6, S1.18.4 against
precise baseline release prerequisites. No unapproved phase migration; retain blocked evidence or implement applicable
Phase 1 behavior."

The per-story analysis with exact baseline quotes (backlog, SRS, LLD, K2, gate catalogue) is in
`candidates/integration/cp23-release-bound-gates-analysis.md`. Its findings change option A as follows:

* Each story has a **phase 1 part that is not release-bound** and still has open integration items (S1.9.8: rubric
  verdicts from signed evidence; S1.11.3: binds digest unification; S1.17.4: SEC-TM items in the evaluated gate
  definition; S1.17.6: risk register / NFR / runner environment items, missing environment FAILs phase 1 verification;
  S1.18.4: merge-path composition and CI evidence). Option A must not be read as deferring these: they stay OPEN as
  phase 1 work.
* Only the clauses phrased against a release ("fails the gate" of a release, readiness, "checked at the release gate",
  APV-1/2/3 on release or staging artifacts) have no phase 1 trigger: K2 raises `gate.evaluate` only from the waiver
  transitions (W01/W03/W04/W05) and the release transition L02, and release entities are refused until phase 4.
* Two further options are listed for the owner: C (keep all five wholly BLOCKED until phase 4, excluded from the phase 1
  exit claim) and D (amend the backlog to move the release-bound clauses to phase 4 stories: a phase migration, needs an
  explicit owner-approved CR).

Decision still needed: the owner picks A (amended as above), B, C or D. Until then the five stories stay open; the
release-bound clauses are kept as blocked evidence, never PASS; enablement.py is unchanged.
