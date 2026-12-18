# Checkpoint 23 B7(c): release-bound gate acceptance criteria — baseline analysis for the owner

Status: ANALYSIS for an owner decision. No code changed for this part. No story is marked ACCEPTED or CANDIDATE_READY by
this document; no phase migration is proposed without the owner's approval. Source of the item: reviewer's checkpoint 23
prompt, section B item 7 ("D release-bound gate CR: decide S1.9.8, S1.11.3, S1.17.4, S1.17.6, S1.18.4 against precise
baseline release prerequisites. No unapproved phase migration; retain blocked evidence or implement applicable Phase 1
behavior."). Companion: `cp23-CR-DRAFT-D-release-bound-gate-items.md` (updated copy of the workstream D CR draft).

All quotes are from the frozen baseline in this repository (`design/baseline/`, ASMH v1.0 1.0.0-draft.6) and the frozen
contracts copied under `asmh/core/contracts/`. Line numbers are of the files at bd90148.

## 0. The common release prerequisites (quoted once)

* Backlog, phase 1 functional acceptance (`06-backlog.md` l.71): "A greenfield request runs end to end: discovery and
  elicitation tasks run before any spec exists, then spec sign-off, planning, build, independent verification with signed
  evidence and **gate evaluation**; ...; every phase 1 functional acceptance test passes."
* Backlog, phase 4 functional acceptance (`06-backlog.md` l.379): "A release runs pre-staging gates, staging
  authorisation, staging verification, all gates, production approval, canary, confirmed full rollout, rollback and
  migration rehearsal".
* LLD C14.2 (`04-LLD.md` l.1939-1953): `evaluate(g, release): ... if release.state not in allowed_states(g.stage): return
  PENDING ... if any mandatory item has no evidence yet: return PENDING; if pass_rule(g): return PASS ...`. The gate
  subject is a **release**.
* LLD C14.3 (`04-LLD.md` l.1956-1961): "Two readiness checks, matching the release machine (K2 `release`): Staging
  readiness (guard of L03) ... Production readiness (guard of L08) ...".
* LLD C15 heading (`04-LLD.md`): "LLD-C15 Release pipeline (phase 4)".
* K2 (`asmh/core/contracts/state-machines.yaml` l.118-122, 146-150, 188): `gate.evaluate` triggers G01-G05 are raised by
  the waiver transitions W01, W03, W04, W05 (phase 1 waiver lifecycle) and by L02 `release.evaluate` (release machine,
  phase 4). Nothing else raises it.
* Gate catalogue (`asmh/core/contracts/gates.yaml` l.2-3): "stage: PRE_STAGING gates must pass before staging (release
  L03); PRODUCTION gates need staging (level 5) evidence and are required at L08. evidence_states: release states in which
  the evidence for the gate is produced".
* Runtime enablement (`asmh/core/enablement.py`, owner review 2026-12-12 item 5): release entities, release intents and
  the project state RELEASE are refused until phase 4.

So every criterion below that is phrased against a **gate of a release** or **release readiness** has its production
trigger in the release machine (phase 4). The **mechanism** (gate evaluation as a pure function of records, waivers,
stale-on-change) is phase 1 and composed.

## 1. Per story

### S1.9.8 — Verification rubrics, evidence-cited scores and mandatory-item gate pass rules

* Backlog (`06-backlog.md` l.174): "| S1.9.8 | M | Verification rubrics, evidence-cited scores and mandatory-item gate pass
  rules | FR-VR-17 | - | Evidence-less scores rejected; one failed mandatory item fails the gate. |"
* SRS FR-VR-17 (`02-SRS.md` l.2155), Phase 1. Text: "... mandatory items shall each pass and never be averaged,
  UNVERIFIABLE shall count as failure for mandatory items, and gates shall apply the same semantics through typed pass
  rules." Acceptance: "A rubric score with a positive score and no evidence is rejected by schema; a candidate failing one
  mandatory item fails the gate whatever its weighted score."
* LLD: C14.1 pass rule (`04-LLD.md` l.1926-1936), C13.7 rubrics.
* Phase 1 trigger? **Partly.** The criterion names "the gate"; FR-VR-17 does not name a release. The pass rule is the
  same function for rubric verdicts (phase 1, task verification) and for gates. A gate evaluation in phase 1 is reached
  through the waiver transitions (W01/W03/W04/W05 raise `gate.evaluate`) on the composed GateService; the release trigger
  (L02) is phase 4.
* Implemented: `asmh/verify/rubrics.py` (evidence-less score refused, failed mandatory item fails the verdict),
  `asmh/gates/evaluator.py` (typed pass rule, mandatory never averaged), GateService composed on the control plane
  (`tests/dev/test_gates_composed.py`, `test_gates_stale_composed.py`).
* Missing: a phase 1 production path that produces `GATE_ITEM` evidence for a gate of a real subject; the register lists
  two open integration items (HeldEvidence from B's store; `rubric_score.submit` routed to RubricScorer).
* Applicable phase 1 behaviour that CAN be implemented without a release: the two open integration items (rubric verdicts
  from signed evidence in production). That is ordinary phase 1 integration, not a phase change.

### S1.11.3 — Version-bound approvals and release readiness check

* Backlog (`06-backlog.md` l.191): "| S1.11.3 | S | Version-bound approvals and release readiness check | FR-GT-05, FR-GT-06
  | - | Stale approvals block readiness. |"
* SRS FR-GT-05 (`02-SRS.md` l.2540), Phase 1: "Every approval shall bind to the exact requirement, artifact and evidence
  versions (digests) it covers and shall become STALE when any of them changes." Acceptance: "Changing any bound version
  marks the approval STALE in the same transaction."
* SRS FR-GT-06 (`02-SRS.md` l.2553), Phase 1 attribute, but its text is about releases: "A release shall deploy to
  staging only when every applicable PRE_STAGING gate is PASS or validly WAIVED and staging is authorised, and to
  production only when ...". Acceptance: "Release attempts with any other combination are refused; the release machine
  passes the reachability and non-circularity check (validate_contracts CHK-11)."
* LLD C14.3: readiness is the guard of release transitions L03/L08 (release machine, C15 phase 4).
* Phase 1 trigger? **FR-GT-05: yes** (every approval, every phase; implemented and composed: stale in the same
  transaction, `restale_approvals` job, A04 fan-out). **FR-GT-06 readiness: no** phase 1 trigger: there is no release to
  be ready. The CHK-11 reachability check is a contract validation (phase 0/1 tooling), independent of a runtime release.
* Implemented: FR-GT-05 on the composed plane; the readiness predicate at component level.
* Missing: the release-bound part (readiness as L03/L08 guard) has no phase 1 subject. One open integration item (binds
  digest unification) is phase 1 work.

### S1.17.4 — Product threat model and ASVS-derived obligations (Web/SaaS)

* Backlog (`06-backlog.md` l.248): "| S1.17.4 | M | Product threat model and ASVS-derived obligations (Web/SaaS) |
  FR-VR-28 | - | SPEC blocked without threat model; obligations in gate. |"
* SRS FR-VR-28 (`02-SRS.md` l.2318), Phase 1: "Each product shall have a threat model ... and ASVS-derived security
  requirements before implementation, traced to verification obligations checked at the release gate." Acceptance:
  "Phase 1 acceptance: a Web/SaaS product without a threat model cannot pass SPEC approval; derived security obligations
  appear in the gate."
* Phase 1 trigger? **"SPEC blocked": yes** (implemented and composed: `test_threat_model_composed`). **"obligations in
  gate": the requirement text says "checked at the release gate"**, so the check is release-bound; "appear in the gate"
  (phase 1 acceptance) is satisfied by the gate's item list carrying the SEC-TM-* items (`with_threat_model_items`),
  which is a property of the gate definition, demonstrable without a release.
* Missing: the composition of `with_threat_model_items` into the gate definition that GateService evaluates
  (register: "SECURITY gate built with with_threat_model_items in gate.evaluate") — that is phase 1 wiring of the gate
  definition, not a release trigger.

### S1.17.6 — Risk-based test plan and Web/SaaS executable domain profile

* Backlog (`06-backlog.md` l.250): "| S1.17.6 | L | Risk-based test plan and Web/SaaS executable domain profile |
  FR-VR-29 | - | Missing E2E environment fails the gate, never skipped. |"
* SRS FR-VR-29 (`02-SRS.md` l.2332), Phase 1: "... run executable domain profiles (Web/SaaS first ...) whose mandatory
  checks fail when their environment is unavailable." Acceptance: "Phase 1 acceptance for Web/SaaS; phase 2 for the second
  profile."
* Phase 1 trigger? **Yes for the verification part**: a mandatory profile check whose environment is unavailable FAILs
  (ENVIRONMENT_UNAVAILABLE) wherever the profile runs — task verification, merge-tree verification and system
  verification are phase 1. FR-VR-29 does not name a release; only the backlog's "fails the gate" does.
* Implemented: `asmh/verify/test_plan.py` `profile_gate_evidence_outcomes` (missing environment = FAIL, never skipped),
  component level only (6 tests). Missing (3 open integration items): risks from the RiskRegister, NFRs from asmh.req,
  profile gate items fed into gate evaluation, browser/load environments reported by the runner.
* Applicable phase 1 behaviour: the profile's mandatory checks in phase 1 verification (missing environment FAILs the
  verification result, which already blocks T12/merge/P12 through the obligation rule). That is implementable without a
  release.

### S1.18.4 — Product validation as blocking gate items (APV-1, APV-2, APV-3)

* Backlog (`06-backlog.md` l.267): "| S1.18.4 | M | Product validation at increment and release candidate as blocking gate
  items (APV-1, APV-2, APV-3) | FR-VR-37 | - | The FUNCTIONALITY gate item APV-1 blocks a release with FUN-1 PASS and a
  failing session; the six assurance kinds are reported separately in the release evidence. |"
* SRS FR-VR-37 (`02-SRS.md` l.2444), Phase 1: "a runnable increment shall not merge without an active runtime manifest and
  a current passing integrated validation of the exact merge tree ... Product validation shall run at each runnable
  increment, before a merge candidate is promoted, on the release candidate ..., after staging deployment, and through
  authorised production health checks". Acceptance: "... APV-01 to APV-09 (gate or merge refused with FUN-1 PASS), APV-09n
  (merge without validation of the merge tree refused once a manifest exists), APV-15 (staging validation needs a
  confirmed staging deployment)."
* LLD C13.23 (`04-LLD.md` l.1716): "APV-1 CURRENT PASS RELEASE_CANDIDATE session for the exact release artifacts; APV-2
  no OPEN mandatory defect ticket on those artifacts. OPERATIONS gate APV-3: CURRENT PASS STAGING session (allowed only
  after a CONFIRMED staging deployment ...)". "Merge: once a project has registered a runtime manifest, `authorise_merge`
  also needs a CURRENT PASS MERGE_CANDIDATE session of the exact merge tree".
* Phase 1 trigger? **Merge part: yes** (implemented: MERGE_CANDIDATE session blocks the merge on the composed integration
  worker; APV-09n). **APV-1/APV-2/APV-3 as gate items: no** — they need release artifacts (RELEASE_CANDIDATE session) and a
  staging deployment, both phase 4.
* Missing: register shows "IMPLEMENTED, COMPONENT, no CI recorded" and composition items for the merge path; those are
  phase 1. The gate items have no phase 1 subject.

## 2. Summary table

| Story | Phase 1 trigger exists | Phase 1 part implemented | Phase 1 part still missing | Release-bound part (phase 4 trigger) |
|---|---|---|---|---|
| S1.9.8 | pass rule: yes (verification verdicts; gate via waiver W01/W03-W05) | rubric refusal, pass rule, composed GateService | rubric verdicts from signed evidence in production (2 items) | "fails the gate" of a release |
| S1.11.3 | FR-GT-05: yes | stale-on-change, same transaction, composed | binds digest unification (1 item) | readiness = L03/L08 guards |
| S1.17.4 | SPEC block: yes; items in gate definition: yes | SPEC block composed | SEC-TM items in the evaluated gate definition | "checked at the release gate" |
| S1.17.6 | profile checks in verification: yes | missing env = FAIL (component) | 3 integration items (risk register, NFRs, runner environments) | "fails the gate" of a release |
| S1.18.4 | merge-tree session: yes | merge blocked by MERGE_CANDIDATE session | CI evidence and composition items | APV-1/2/3 need RELEASE_CANDIDATE / STAGING |

## 3. Options for the owner (no phase migration without approval)

* **Option A (as in the D CR draft; recommended).** Split each story's acceptance into its phase 1 part and its
  release-bound part. The phase 1 parts listed in section 2 (column "still missing") are implemented as ordinary phase 1
  integration work and stay OPEN until done. The release-bound parts are recorded in the ledger as "mechanism verified,
  release trigger is C15 (phase 4)", kept as BLOCKED evidence (never PASS), and become entry criteria of C15. No story is
  ACCEPTED on the strength of the release-bound part; enablement.py is unchanged; no release authority is enabled. This is
  NOT a phase migration: FR phases stay 1; the CR records that the backlog acceptance clause "fails the gate / blocks a
  release" is exercised when its subject (a release) exists. Needs the owner's CR approval because it interprets backlog
  acceptance text.
* **Option B.** Phase 1 "increment gate check" producing `GATE_ITEM` evidence for each merged baseline (a new gate subject
  the LLD does not define). Not recommended: invents a subject, may be read as release readiness, would be reworked by C15.
  Requires a design CR (new subject, K5 binding), not only an acceptance interpretation.
* **Option C.** Keep the five stories wholly open (BLOCKED) until phase 4 and exclude them from the phase 1 exit claim.
  Honest but leaves phase 1 exit with five open stories; still requires an owner decision because the backlog places them
  in phase 1 (a de-facto phase move of the acceptance).
* **Option D.** Move the release-bound acceptance clauses to phase 4 stories (backlog amendment). This IS a phase
  migration and needs an explicit owner-approved CR amending the backlog; not proposed by the implementers.

Under every option: the existing component and composed tests stay mandatory in CI (no skip/xfail), and the phase 1 exit
report lists the release-bound clauses as "mechanism verified, release trigger deferred (CR ref)", never as passed.

## 4. What remains open regardless of the decision

The phase 1 integration items in the "still missing" column. They are not release-bound and are not resolved by any of
the options above.
