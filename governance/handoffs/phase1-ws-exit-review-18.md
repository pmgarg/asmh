# Handoff: A / EXIT corrections for the checkpoint 18 re-review (main 869f81d, CHANGES REQUIRED 8.9/10)

Builder evidence, not acceptance. Nothing here closes a finding; the reviewer does. No story changes to ACCEPTED.
Every finding, its correction, negative tests, production evidence and remaining limitations are in the consolidated
register `candidates/integration/phase1-finding-register.md` (built by `tools/finding_register.py` from one file per
owner under `candidates/integration/findings/`). The equivalent-defect search across every agent stage is
`candidates/integration/cp18-equivalent-defect-search.md`. This handoff only summarises A's and EXIT's part.

## CP17-01 / CP18-01: real-model SDLC run and the agent correction lifecycle (A, C, D; P0)

Not closed: no real-model run has yet completed the SDLC end to end (evidence class FUNCTIONAL_SDLC). Run 43 built the product and independently verified 7 of its 8 obligations (its no-persistence PASS is invalidated: the black-box test could not see the disk, RM-43, CR-0022); its merge waits on the owner's human source review (CR-0017), which only the owner can sign. Owner instruction (Dec 17): results resting on unsupported evidence are kept as history and not counted as verified success (RM-43 runs 40/41/43, RM-44 runs 36/37). Every run is
provider-backed through the budgeted gateway, every agent run in a Firecracker microVM, and classified honestly by
`tests/dev/kvm_real_model_trial.py`. Runs 10-45 use Sonnet 5.5. Run 21 was cancelled (USD 0.30 upper bound recorded).

| Run | Furthest point | Root cause of the stop | Class fix |
|---|---|---|---|
| 9 49449469976 (Haiku) | DESIGN | run refused at the run-token cap with no checkpoint; task stayed RUNNING to the wall limit | budget suspension checkpoints first (ws-a-cp18i), periodic lease reaper (cp18j), conductor runs maintenance |
| 10 49459259955 | DESIGN | 400K run-token cap too low for a real design | development trial caps 4M task / 40M project tokens (USD caps unchanged) |
| 11 49481603027 | TEST_AUTHORING | agents wrote tests to /tmp and typed digests; the stage had neither its obligations nor the output hand-back rule | C cp16j (obligation/interface context, in-run output field check), D cp29 (stale jobs superseded, actionable refusals) |
| 11 | idle | an open escalation held an unattended run ~75 minutes | development trials end AWAITING_HUMAN after 300 s (0c0f6e7) |
| 12 49504066819 | P07 (all pre-build stages, 9 protected tests accepted and reviewed) | ADRs SR-04 could never accept (phase 1 has no claim producer) stayed PROPOSED with no feedback | in-run SR-04 findings for adr.draft (ws-a-cp18m), ADR rule in the instructions (C cp16k) |
| 13 49510943881 | DESIGN | budget suspend/resume loop: the resume guard asked only for the first-call floor while the gateway reserves a full call (101 runs, 105 escalations) | T07 records the refused reservation; T11/T22 need headroom for it (ws-a-cp18n) |
| 14 49532711231 | IMPLEMENTATION lease (every stage through PLANNING, 3 build tasks admitted) | the first build task was never leased; the planner was offered a static policy list including one the Pi runtime does not serve, admission accepted it and the stall report did not dry-run T03 | admission check 9 (ws-a-cp18o), served policies only (C cp16l), T03 in the stall report |
| 15 49542550040 | first IMPLEMENTATION run | suspended on a planner-chosen task budget sized with no evidence of run cost | C cp16m (observed spend per kind, remaining budget, budget rule); budget-stop report (5dcaecd) |
| 16 49555651867 | P07 | agent interface contracts differed from the compilation; a REVIEW nobody requests | refused in run with the differing fields (ws-a-cp18p); C INTERFACE_RULE (cp16n) |
| 17 49570612362 | DESIGN | control-plane task budget (USD 1) below one run's spend plus its next reservation | development control-plane task budget = 40% of the run budget (e95668d) |
| 18 49580153320 | DESIGN | no compilation accepted, refusals invisible (NOT_SENT in the VM) | contract refused before a compilation (ws-a-cp18q); propose spans carry refusals (C cp16o/cp16p) |
| 19 49591548941 | first build task VERIFYING (every stage through PLANNING) | nothing fired K2 T13 after a failed verification | D cp31 (defect report + T13), C cp16q (builder sees defect reports) |
| 20 49598103433 | DESIGN | Pi cut every tool call at a fixed 8,192 output tokens (also runs 17/18) | C cp16r (limits from the model profile; stop_reason on spans) |
| 22 49612264317 | first build task | planner budget 0.80 below one worst-case call reservation (0.76) | check 9 needs 2 reservations from the call-reservation port (ws-a-cp18r); C cp16s |
| 23 49620859955 | first build verification failed, retry | the trial clock is frozen, so the retry backoff never elapsed (reported STALLED) | conductor timed wait for pending retries; real-model wait advances the clock |
| 24 49628190052 | 4 build attempts (T13 -> T14 x4 -> FAILED_TERMINAL) | the service bound to loopback; the verifier reaches candidate:8080 from its own container | C cp16t (verification-environment item), D SERVICE_NOT_READY with log tail |
| 25 49640615635 | 4 build attempts | protected tests did not read ASMH_TARGET (test authors never told) | C cp16u (test-environment item), D refuses such tests at submit |
| 26 49649101892 | **first agent-written build task passed independent verification (attempt 0)**; packaging task T10 | no phase 1 test mode can observe build.sh/install.sh | owner CR-0018 (install journey in product validation); D batch 57; A admission refuses all-CLI-only build tasks (7bbce14) |
| 27 49658098874 | none (0 model calls) | not determined; runs STARTING -> EXPIRED; scripted kvm-eval on the same commit passed | outbox failures in the report; did not recur in run 28 |
| 28 49701380954 | DESIGN (DISCOVERY, ELICITATION, RESEARCH SUCCEEDED) | CR-0018's informational coverage key was rendered as a finding, refusing a COMPLETE design | derive_coverage holds finding lists only (ws-a-core 63ac443), composed test through C's in-run check |
| 29 49712859007 | all stages + server build task verified | builders used main as source branch; merge refused only after SUCCEEDED | C cp16x (pinned merge-request rule); D cp37 (request-time merge checks, T20 integration refusal) |
| 30 49718242631 | merge (J03) | merge tree mapped an UNVERIFIABLE run outcome to FAIL | D cp38 (merge_tree_passes by expected obligations) |
| 31 49726783522 | merge refused (FR-VR-37/K04) | planner split service and packaging; every merge session validates the whole product | owner CR-0019 (first build task carries the whole installable product); A admission first_increment_errors; C cp16z |
| 32 49748005936 | **first MERGED increment**; P10 | one evidence record per obligation; no record for CLI-only criteria | D cp40/cp41 (per-criterion records, CLI-only evidence from the PASS merge session); B suite_environments |
| 33 49765288788 | merged; P10 (12/19 criteria) | QA stand-in registered the manifest before DESIGN; merge still authorised | D cp42 (manifest rechecked against the current design); A stand-in waits for the design |
| 34 49774162262 | merge refused (install journey) | install.sh run in the install target; pure GET called a write | D cp43 ({source} argv, pure operations); A stand-in |
| 35 49785934896 | 4 build attempts | a $PORT criterion no black-box test could observe | owner CR-0020 (launch settings); D cp44 test dispute route |
| 36 49820957946 | merged, PV PASS; P10 | CLI interfaces had no implements link | D cp48 (controller observation per CLI record); A $NAME criterion rule (PORT test was vacuous) |
| 37 49835531835 | **first past P10** (partly on stand-in CLI evidence its journey did not exercise, RM-44); system verification UNVERIFIABLE | CLI-only criteria never get a level-2 result; spec dropped $PORT; shim refused CR-0020 fields | D cp49; owner CR-0021 (request coverage, C cp17f, B cp38); C cp17h |
| 38 49853273154 | DESIGN | stage task budget (40% of USD 2.9) below spend + one reservation | larger run budget (owner cap USD 59.70); D cp50 (driver follows the launched port) |
| 39 49871140087 | build verification (crash) | microVM black-box executor had no launch settings | D cp52 (guest launch env), cp51 (TEST_REVIEW binds the launch) |
| 40 49877675828 | build verified after one repair, PV install journey PASS; merge refused | prohibition constraint graph UNEVALUATED; no human path for the judged source review | D batch 73; EXIT runner source review packet signed by the owner (owner card 19:51 UTC Dec 16: review after the run) |
| 41 49893759862 | build verified attempt 0; merge waits on review | P03/P04 advanced on 2 of 9 approved drafts (spec dropped 400/health/$PORT/build.sh) | C cp17k approved-set coverage; A P03/P04/P07/committer gates; operator re-decides on a changed review |
| 42 49908080832 | DESIGN (11 requirements, 23 criteria approved) | no DESIGN call for 15 min: SDK 600 s header timeout, silent retries | C cp17l model-channel keep-alive; report lists in-flight calls |
| 43 49920591244 | **design accepted; build verified attempt 0 (7 supported obligation PASS: sum, 400, health, PORT, no auth, stdlib, fallback; the no-persistence PASS is INVALIDATED, RM-43)**; install journey PASS; merge waits only on the owner's source review | DESIGN task suspended after its accepted compilation (budget share) | stage task budget 60% (A 81827e8); production raised the owner budget escalation as designed (RM-42) |
| 44 49989621564 | every stage through TEST_AUTHORING; P07 AWAITING_HUMAN (9 TEST_REVIEW denials, 6 escalations); USD 3.29 | CR-0024 test analysis falsely refused correct agent tests: a "/*" catch-all interface path, and assertions inside a helper (RM-49) | D cp61/cp62 analysis /3; EXIT run archive + USD 0 replay gate before every paid run (gov 7c54db9) |
| 45 50006116994 | **every stage SUCCEEDED; 8 protected tests passed the analysis and the operator review; build verified attempt 0 (8/8 obligations PASS); J03 PASS; product validation phases and install journey PASS**; merge waits only on the owner's source review (2 packets); USD 2.18 | none found: the run stopped where a human must decide (CR-0017) | the owner signs or refuses with `tools/review_source.sh --run 50006116994`; DIAGNOSTIC until merged, traced and system-verified |

CR-0017 (owner cards 2026-12-15 09:03 and 09:04 UTC) made the development QA stand-in able to verify this product:
installer file writes are product state (cli journey step + file expectation) and spec prohibitions are checked by a
human review of the source (D's HumanJudgedReview, composed as ProductValidation's judge). The stand-in is
DEVELOPMENT evidence and never qualified.

### Verifier capability corrections after run 43 (owner, Dec 17)

The owner required the full verifier capability inventory before further paid runs (CR-0022 conditions, 02:22 UTC)
and approved three focused CRs. Inventory: https://claude.ai/artifact/KnUM86VRPuhEwbv6o3ZFTe (gaps G1-G5 with fixes).

| CR / finding | What changed | Owners |
|---|---|---|
| CR-0022 (RM-43) | black-box tests may declare a `disk` expectation; the controller gives the candidate a fresh writable working directory, diffs its final state and records CONTROLLER_OBSERVED; unreadable = UNVERIFIABLE; an obligation no route can observe is escalated once per design digest as `record:verifier_capability_gap` and P07 refuses, never sent back as design rework | D cp54, B 51fdd6e/48efcaa, C cp17m/n, A P07 + escalation |
| G4 register limits | timing, concurrency, dependency services, non-Python bindings, PROTOCOL_CONFORMANCE/HIL levels are unroutable; TEMPORAL/PERFORMANCE oracles refused (uncalibrated) | D cp55, cp57 |
| CR-0023 (RM-47) | `constraint.add` refused in run (no phase 1 evaluator) | C cp17o |
| CR-0024 (RM-46) | development TEST_REVIEW stays automated but records `semantic_review: AUTOMATED_RULE`; the operator denies unless D's deterministic analysis (traceability, explicit Then values, assertion on candidate output, the obligation's operation, negative case) passes and the null-candidate run is not vacuous; reports list every test without human semantic review; only a HUMAN review binding test digest, requirement version and evidence qualifies; a refused constraint may be rewritten once with its meaning checked by C's facet comparison, else escalated | D cp56/cp58, C cp17p, B 6a41f11, A operator rule v5 |
| RM-44 | the DEV QA stand-in checks and journey now name only the criteria they observe | A |
| RM-45 | EXIT trial history accepted only one evidence key per obligation and refused D's per-criterion records | A |
| RM-49 | run 44: the CR-0024 analysis refused correct agent tests (catch-all path, helper assertions); fixed by D cp61/cp62, and every paid run is now preceded by a USD 0 replay of the current checks over archived real agent output | D, EXIT |
| RM-48 | a builder claim on a sibling criterion of a multi-criterion obligation was an unsupported claim though its per-criterion evidence was signed | D cp59 |

Operator rule v5 moves the protocol's operator_rule_digest to sha256:6c20eb06...; the owner approves it before any
qualified trial. Development TEST_REVIEW approvals never satisfy qualification (CR-0024 C2).

## CP18-02 unapproved CR-0016 behaviour (A)

CR-0016 original, amendment 1, revision 2 and CR-0012 amendment 4 are owner-approved (cards 01:37 and 02:20 UTC) and
on governance/phase1-controls. Synthetic QA keys have use DEVELOPMENT and every qualified path refuses them.

## CP18-03 benchmark mechanism and observed controls (EXIT, B)

Part 1 done: `asmh/evals/arms.py` derives the configuration identity from settings, kind, implementation and source
digest; the runner re-checks it at start, every round and finish; the signed controls are B's observed_controls from
committed enforcement records. Open: comparison arms A-E and ablations are not composed, so their trials are refused.

## CP18-04 / CP18-05 / CP18-06 runner recovery, protected roots, no-product trials (EXIT)

Recovery at every boundary from committed records with a per-trial lock and register flock; the protected-root
inventory (asmh-protected-roots/1) is bound into qualification, authorization and finish; a trial that ends before
any verified product is signed as unsuccessful with its cost. Limitations: failure injection is in-process; the
owner's real protected-roots.json is not on the runner yet.

## CP18-07 exact verification-attempt evidence (D, EXIT)

EXIT consumes D's evidence_attempt_problems and the exact candidate; DONE needs a QUALIFIED manifest.

## CP18-08 traceability evidence completeness (all)

The consolidated finding register above; per-owner production-path evidence is still being filled.

## Not claimed

No qualified benchmark execution, no superiority claim, no phase 1 completion. The base policy bundle and protocol v3
are not signed. Development runs never use held-out material.
