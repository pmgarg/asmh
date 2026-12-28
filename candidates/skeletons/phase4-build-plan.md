# Phase 4 build plan: Secure delivery (skeleton workstream S-1)

Status: PLAN + INTERFACE SPECS ONLY (markdown). No code: asmh/release stays disabled until phase 4 (R31;
governance/plans `disabled_until_phase`, asmh/core/enablement.py `RUNTIME_PHASE = 1`). Phase 4 is not authorised; all
phase 4 stories stay NOT_STARTED. Nothing here counts toward acceptance. Base: main af97e7a. Interfaces:
`phase4-interface-specs.md` (same folder).

Sources: design/baseline/06-backlog.md (Phase 4), 02-SRS.md, 04-LLD.md C15, C13.9, C13.21, C13.22, C04.8, C16.8,
C19.3, C19.5; 05-contracts K2 section 9 (release L01-L17), K3 sections 5, 6, 10, 12, gates.yaml, external-operations.yaml.

## Phase gates (backlog)

* Mandatory: the deployment verifier refuses every single-field mismatch in the provenance test matrix; non-waivable
  items cannot be waived.
* Functional: a release runs pre-staging gates, staging authorisation, staging verification, all gates, production
  approval, canary, confirmed full rollout, rollback and migration rehearsal; provenance verification refuses every
  seeded mismatch; judge calibration reports are valid.
* Optimisation (separate): every release fully traceable; provenance verified before deploy; rollback tested.

## What phase 1 already gives phase 4 (reuse, do not rebuild)

| Need | Already on main | Owner |
|---|---|---|
| DSSE + in-toto + SLSA provenance verification, subject digest = artifact bytes, trusted signer identity | asmh/security/harness_release.py `deploy_harness` (harness's own release path), asmh/security/dsse.py, signer.py (project-scoped keys, C19.3 CR) | B |
| SLSA Source L1/L2: controller-written source provenance per protected-branch revision, guarded ref update | asmh/security/source_track.py, asmh/sched/integration/githost.py | B, A |
| Release side-effect intents and their refusal until phase 4 | asmh/core/enablement.py (`release`, `release_intent`, `project_release`), outbox `subject_refusal` | A |
| Intent executor / reconciler, external-operation contracts (DEPLOY_* NATIVE, ROLLBACK, PUBLISH) | asmh/core/intents.py `SideEffectExecutor`, `Reconciler`, `TargetAdapter` | A |
| Gate catalogue, evaluator, readiness, waivers (non-waivable refusal) | asmh/gates, tests/dev/test_gate_*.py | D |
| Judge calibration, requalification, revocation, Wilson sizing, labeller independence, abstention bound | asmh/verify/judges.py (S1.17.13; port of kernel calibrate_judge/judge_qualification) gated by capability `calibrated_judge` from phase 4 | D |
| Dependency admission incl. SPDX licence outcome | asmh/security/admission.py `admit`, `licence_outcome` | B |
| Digital thread trace links (edges derives, built_from, deployed_as) | asmh/thread | B |

Consequence: S4.3.1, S4.4.1 and S4.5.1 are mostly enablement plus real human-labelled calibration sets and reports,
not new code. The heavy new code is C15 (S4.1.1, S4.1.2, S4.2.1, S4.2.2) and S4.5.2-S4.5.4.

## Story map

| Story | Req (MC) | LLD / contract | Package (new files) | Acceptance (09) | Depends on |
|---|---|---|---|---|---|
| S4.1.1 Isolated build service: SLSA provenance, SBOM, vuln report | FR-RL-02 (YES) | C15 step 1, K2 L01, K3 s10, s12 (`asmh-build-service`, Z5) | asmh/release/build.py | AT-FR-RL-02: every released artifact has provenance and SBOM whose subject digest equals the artifact digest | B signer (Z5 identity key), A release-branch tree (only CONFIRMED MERGE content, A-R2-2, A-R3-5) |
| S4.1.2 Deployment verifier per K3 s5 with trust policy | FR-RL-03, FR-RL-04 (YES) | K3 s5, s6; C15 steps 4, 7; L03, L10, L16 | asmh/release/deploy_verifier.py | AT-FR-RL-03 one-field-at-a-time mismatch matrix refused, all-match accepted; AT-FR-RL-04 tag manifests rejected | S4.1.1, B trust policy v3, D gates, B evidence verifier |
| S4.2.1 Staging, smoke, canary, automated rollback, rollback rehearsal | FR-RL-06 (no) | C15 steps 2-8 + rollback; K2 L02-L17 | asmh/release/pipeline.py, asmh/release/targets.py | AT-FR-RL-06 Demonstration: no prod deploy without staging evidence and RELEASE approval; DEPLOYED only after CONFIRMED DEPLOY_FULL; rollback rehearsal per candidate | S4.1.2, A executor, D level 5 jobs |
| S4.2.2 Data-migration rehearsal, backup verification, reconciliation | FR-RL-07 (no) | C15 step 5, gates.yaml DATA DAT-1 | asmh/release/data_checks.py | AT-FR-RL-07: missing any of the three records fails the Data gate | S4.2.1 |
| S4.3.1 Judge calibration sets, reports, expiry; uncalibrated -> HUMAN_REVIEW | FR-VR-18 (no) | C13.9, C13.22, K3 s11 | asmh/verify/judges.py (exists) | AT-FR-VR-18: every judge in use has a valid report; missing/expired cannot PASS | capability-availability `calibrated_judge` phase 4; human labellers (owner) |
| S4.4.1 Wilson sizing (n>=73 for 5%), expiry, rubric recompute | FR-VR-25 (no) | C13.9, SR-02, SR-07 | asmh/verify/judges.py, rubric scoring (exist) | AT-FR-VR-25: wilson and calibration property tests; judge total ignored; CX-4, CX-9, RX3-04 rejected | S4.3.1 |
| S4.5.1 Calibration coverage, labeller independence | FR-VR-26 (YES) | C13.21 | asmh/verify/judges.py (exists) | AT-FR-VR-26: AU7-H02n, n2, n3, k rejected; AU7-H02p CALIBRATED | S4.3.1 |
| S4.5.2 SLSA v1.2 Build and Source track controls | NFR-SE-09 (YES) | C19.3, K3 s5, source_track | asmh/release/deploy_verifier.py + B source_track (Source L3) | AT-NFR-SE-09 phase 4: artifact without matching build provenance refused; protected-branch revision without Source L3 controls refused | S4.1.1, S4.1.2; trust-policy change for signed source attestations (owner) |
| S4.5.3 Data lineage, migration reconciliation, restore verification, privacy checks | FR-OP-08 (YES) | C16.8 (phase 4 part), FR-RL-07 | asmh/release/data_checks.py; lineage via asmh.thread.api | AT-FR-OP-08: migration without reconciliation refused at Data gate; personal-data field without classification and deletion test fails; lineage answers derivations | S4.2.2, B thread, C19.4 lifecycle |
| S4.5.4 Licence obligations, generated-code licence scan, per-release NOTICE | FR-AD-05 (YES) | C04.8, SR-03 | asmh/release/licensing.py (NOTICE, scan) + B admission records | AT-FR-AD-05: release without current NOTICE or with unresolved copyleft refused; verbatim incompatible match blocks the merge | B admission (licences), A merge authoriser (block hook), D gate SUP-2 |

## Enablement (the R31 step, must come first and be reviewed)

Phase 4 cannot start by writing release code: CI refuses any change under asmh/release while the plan's phase is
below 4, and the engine refuses release entities and DEPLOY_*/ROLLBACK/PUBLISH intents at `RUNTIME_PHASE = 1`.
Order:
1. Owner authorises phase 4 in governance/plans (governance/* branch, owner merge) after phase 3 acceptance.
2. R31 treatment and an owner decision (design/baseline/18-open-risk-register.md R31, OPEN, High/High). Three of its
   six attacks sit directly on the phase 4 pipeline and must be designed out, by class, before S4.2.1:
   RV30-CAN-a (every release exposed to production is re-decided, a refused promotion rolls the canary back),
   RV30-RB-a (known-bad releases are excluded as rollback targets), RV30-REL-b (release order by a composition
   sequence, not the clock). RV30-INC-b (incident repair path) is phase 6 but shares the L17 edge. The fix path is a
   CR per class with tests that use only in-scope surfaces (tools/asmh_ref/rev30_attacks.py as fixtures). Only then a reviewed change raises
   `RUNTIME_PHASE` to 4 and test_enablement.py is updated by A.
3. Targets: staging and production are SIMULATED until the owner provides real targets. Real production actions stay
   out of scope unless explicitly authorised (AGENTS.md). Plan a local target (container or microVM on the KVM runner)
   implementing DEPLOY_* as NATIVE-idempotent with key lookup, so reconciliation semantics are real even if the
   environment is a sandbox.

## Build order

1. Enablement (above).
2. **S4.1.1 build service**: reproducible build in the Z5 sandbox from the release-branch commit; in-toto Statement v1
   with SLSA provenance v1 (builder id from the trust policy, resolvedDependencies = source commit, workflow path and
   ref), CycloneDX SBOM (Syft), vulnerability report (Grype or Trivy), all DSSE-signed by `asmh-build-service`.
   Reuse harness_release.py verification code paths.
3. **S4.1.2 deployment verifier + S4.5.2 build track**: implement K3 s5 exactly; one-field mutation matrix as a
   property test (identity, repository, commit, workflow, digest, evidence, policy, SLSA level, tag reference) ->
   REFUSE each, ACCEPT only all-match; verifier exceptions -> REFUSE. Called by the executor immediately before each
   DEPLOY_* perform (C02.6), never by the pipeline directly.
4. **S4.2.1 pipeline**: drive K2 L01-L17 through the TransitionEngine only; DEPLOY_* and ROLLBACK as intents; canary
   health watch from target health signals; rollback rehearsal record per candidate (level 5 evidence, scope
   STAGING_LEVEL5).
5. **S4.2.2 + S4.5.3 data**: migration rehearsal on a production-like copy, backup-restore verification, reconciliation
   (row counts, checksums, sampled values) as signed level 5 evidence feeding DAT-1; lineage as thread links
   (ARTIFACT nodes, `derives`), privacy obligations (classification, minimisation, retention, deletion test).
6. **S4.5.4 licensing**: NOTICE generated from admission records per release (digest-bound), copyleft obligation
   status, verbatim-match scan of generated code (deterministic fingerprinting against a licensed-code index) hooked
   into the merge authoriser as a block.
7. **S4.3.1 / S4.4.1 / S4.5.1 calibration**: flip capability `calibrated_judge` to phase 4 through its owner (D);
   register human-labelled calibration item sets (>= 73 negatives and >= 73 positives per family for 5% bounds,
   two independent human labellers, not the judge); run calibrations; reports signed by the verification controller.
   Paid judge runs only under A's reservations (owner cap). Until labels exist, every judged item stays HUMAN_REVIEW.
8. Phase 4 exit: end-to-end release on a sandbox target incl. rollback and migration rehearsal; full mismatch matrix;
   cumulative regression.

## CR candidates / ambiguities (raise as focused CR cards when the story starts)

* **CR-P4-1 (S4.5.4):** gates.yaml SUP-2 says "licence and vulnerability policy met" but names neither the per-release
  NOTICE nor unresolved copyleft obligations that FR-AD-05 requires the release gate to refuse. Recommend reading SUP-2
  as including both (no schema change) and recording that interpretation by CR, since SUP-2 is non-waivable.
* **CR-P4-2 (S4.5.3):** trace-link node types have no DATASET / DATA_STORE. Recommend ARTIFACT nodes with an
  `artifact_schema` for dataset descriptors and `derives` edges; CR only if the owner wants a typed node.
* **CR-P4-3 (S4.5.2):** Source L3 needs signed source attestations (VSA); the approved trust policy's record_signers do
  not include such a signer (noted in asmh/security/source_track.py). Trust-policy change = owner decision.
* Real deployment targets and any real production action: owner authorisation, separate from phase authorisation.

## Owner items to expect

Phase 4 authorisation and R31 decision; trust-policy changes (build-service key ceremony, source attestation signer);
sandbox staging/production targets; human labellers and their time for calibration sets (counted in benchmark cost);
RELEASE and STAGING_DEPLOY approvers (separation of duties).

## Cost notes (owner rule)

Everything in C15 is deterministic code (no model calls). Model spend in phase 4 is judge calibration runs only:
bounded item sets, cheapest judge configuration that calibrates, each run reserved under the cap.
