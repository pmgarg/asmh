# Handoff: A / EXIT corrections for the checkpoint 18 re-review (main 869f81d, CHANGES REQUIRED 8.9/10)

Builder evidence, not acceptance. Nothing here closes a finding; the reviewer does. No story changes to ACCEPTED.
Every finding, its correction, negative tests, production evidence and remaining limitations are in the consolidated
register `candidates/integration/phase1-finding-register.md` (built by `tools/finding_register.py` from one file per
owner under `candidates/integration/findings/`). The equivalent-defect search across every agent stage is
`candidates/integration/cp18-equivalent-defect-search.md`. This handoff only summarises A's and EXIT's part.

## CP17-01 / CP18-01: real-model SDLC run and the agent correction lifecycle (A, C, D; P0)

Not closed: no real-model run has yet reached a verified increment (evidence class FUNCTIONAL_SDLC). Every run is
provider-backed through the budgeted gateway, every agent run in a Firecracker microVM, and classified honestly by
`tests/dev/kvm_real_model_trial.py`. Runs 10-14 use Sonnet 5.5.

| Run | Furthest point | Root cause of the stop | Class fix |
|---|---|---|---|
| 9 49449469976 (Haiku) | DESIGN | run refused at the run-token cap with no checkpoint; task stayed RUNNING to the wall limit | budget suspension checkpoints first (ws-a-cp18i), periodic lease reaper (cp18j), conductor runs maintenance |
| 10 49459259955 | DESIGN | 400K run-token cap too low for a real design | development trial caps 4M task / 40M project tokens (USD caps unchanged) |
| 11 49481603027 | TEST_AUTHORING | agents wrote tests to /tmp and typed digests; the stage had neither its obligations nor the output hand-back rule | C cp16j (obligation/interface context, in-run output field check), D cp29 (stale jobs superseded, actionable refusals) |
| 11 | idle | an open escalation held an unattended run ~75 minutes | development trials end AWAITING_HUMAN after 300 s (0c0f6e7) |
| 12 49504066819 | P07 (all pre-build stages, 9 protected tests accepted and reviewed) | ADRs SR-04 could never accept (phase 1 has no claim producer) stayed PROPOSED with no feedback | in-run SR-04 findings for adr.draft (ws-a-cp18m), ADR rule in the instructions (C cp16k) |
| 13 49510943881 | DESIGN | budget suspend/resume loop: the resume guard asked only for the first-call floor while the gateway reserves a full call (101 runs, 105 escalations) | T07 records the refused reservation; T11/T22 need headroom for it (ws-a-cp18n) |
| 14 49532711231 | IMPLEMENTATION lease (every stage through PLANNING, 3 build tasks admitted) | the first build task was never leased; the planner was offered a static policy list including one the Pi runtime does not serve, admission accepted it and the stall report did not dry-run T03 | admission check 9 (ws-a-cp18o), served policies only (C cp16l), T03 in the stall report |
| 15 49542550040 | (in progress) | | |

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
