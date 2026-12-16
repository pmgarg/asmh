# Handoff: A / EXIT corrections for the checkpoint 18 re-review (main 869f81d, CHANGES REQUIRED 8.9/10)

Builder evidence, not acceptance. Nothing here closes a finding; the reviewer does. No story changes to ACCEPTED.
Every finding, its correction, negative tests, production evidence and remaining limitations are in the consolidated
register `candidates/integration/phase1-finding-register.md` (built by `tools/finding_register.py` from one file per
owner under `candidates/integration/findings/`). The equivalent-defect search across every agent stage is
`candidates/integration/cp18-equivalent-defect-search.md`. This handoff only summarises A's and EXIT's part.

## CP17-01 / CP18-01: real-model SDLC run and the agent correction lifecycle (A, C, D; P0)

Not closed: no real-model run has yet reached a verified increment (evidence class FUNCTIONAL_SDLC). Every run is
provider-backed through the budgeted gateway, every agent run in a Firecracker microVM, and classified honestly by
`tests/dev/kvm_real_model_trial.py`. Runs 10-28 use Sonnet 5.5. Run 21 was cancelled (USD 0.30 upper bound recorded).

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

CR-0017 (owner cards 2026-12-15 09:03 and 09:04 UTC) made the development QA stand-in able to verify this product:
installer file writes are product state (cli journey step + file expectation) and spec prohibitions are checked by a
human review of the source (D's HumanJudgedReview, composed as ProductValidation's judge). The stand-in is
DEVELOPMENT evidence and never qualified.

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
