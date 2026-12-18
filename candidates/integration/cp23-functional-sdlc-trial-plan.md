# Checkpoint 23: plan for one owner-authorized real-model DEVELOPMENT functional SDLC run (PLAN ONLY, NOT DISPATCHED)

Source: checkpoint 23 correction prompt section E ("Before any future paid trial (separate owner decision)") and the
owner's direction of 2026-12-18 13:56 UTC ("Functional core now, benchmarks via CR"; `cp23-CR-DRAFT-phase1-scope.md`,
text not yet approved). This is a plan, not a request and not an authorization. Nothing here is dispatched, reserved or
signed. No paid trial is authorized today.

What this run is: one DEVELOPMENT run (CR-0024 labelling) of the full phase 1 SDLC with a real provider model, on the
exact commit the independent checkpoint 23 re-review accepts, to produce CP17-01 / CP18-01 evidence. What it is not: not
a qualified trial, not an A-E arm comparison, no comparative or superiority claim, not protocol v3 approval, not Phase 1
acceptance or exit. Runs 45 and 46 are not resumed and not reinterpreted.

## 1. Product intent and task

Unchanged from the checkpoint 22 plan: the public development task `TRIAL_REQUEST` in
`tests/dev/test_integration_flow.py` (driver default variant "full"): a Python standard-library HTTP service,
`server.py` on 8080 or `$PORT`, `GET /add?a=&b=` -> 200 `{"sum": a+b}`, 400 on a missing or non-integer parameter,
`GET /health` 200 once ready; `build.sh` -> `dist/product.tar.gz`, `install.sh ARTIFACT TARGET`; nothing else. Public
content, not held-out. Intended outcome: an independently verified, merged, system-verified, product-validated running
service, with the requirement review and the human gates decided by a real person, and the project at DONE.

## 2. Strict USD 0 preflight (run for this plan)

Command (as specified; run with the venv interpreter because `tools/scale_preflight.py` has no shebang):

```
ASMH_MODEL_ID=claude-sonnet-5-5 ASMH_MODEL_BUDGET_USD=6 PYTHONPATH=. /tmp/cp7/.venv/bin/python tools/scale_preflight.py \
  --report /tmp/w23-preflight/scale-preflight.json --strict
```

Isolation used: `env -i` (only PATH incl. /usr/sbin, LANG, the two ASMH variables and PYTHONPATH; no tokens, no provider
base URL), `HOME` an empty temporary directory (so `~/.config/asmh` cannot be read and was not), and
`strace -f -e trace=connect` over the whole process tree. Every traced connect was AF_UNIX (Docker socket, nscd, the
scripted model's and the control channels' Unix sockets); there was no AF_INET/AF_INET6 connect, so no provider call
and no network call from the preflight's processes. The Pi runtime containers run under the Docker daemon and reach
only the scripted model's Unix socket.

| Tree | Result |
|---|---|
| Code candidate ef0d549 (unchanged) | **FAIL, rc 1, 28.1 s.** 6 passed, 12 errors: the module fixture `build_project` stops at the first SPEC grant, `A01: guard failed`, `binds_digest_current: no independent requirement-quality review (REQUIREMENT_REVIEW) of req_... (C06.7)`. The preflight's project builder was not updated when F-runtime-02 made the human REQUIREMENT_REVIEW mandatory before SPEC approval (blocker TB-1). The boundaries that do not need the project passed (gateway request size refused at 2,085,624 > 2,000,000 bytes with 403; model channel 413 at 8 MB; Pi context window 400,000 tokens vs gateway limit). |
| Branch cp23-h commit 2c59559 (TB-1 fix: `F.quality_review(p)` before the SPEC grants, the review and map asserted DEVELOPMENT-labelled; test setup only). Run under `env -i` (PATH, HOME an empty temp dir, the two ASMH variables, PYTHONPATH, ASMH_RUN_STATE_ROOT) with `strace -f -e trace=connect,openat,stat,newfstatat,access` | **PASS, rc 0, 60.3 s (wall 60 s), 18 passed, 0 findings**, 7 stages and 12 boundaries in the report (model claude-sonnet-5-5, budget USD 6). No AF_INET/AF_INET6 connect; no access to any `.config/asmh` path; the temp HOME stayed empty (only ENOENT probes for `.docker/config.json`, `.gitconfig`, `.editrc`); the only sockets were the Docker socket and the scripted model's Unix sockets under the basetemp. |
| Scratch copy of ef0d549 plus one setup line (`F.quality_review(p)` before the SPEC grants, as `test_integration_flow.approved_requirement` does); not committed | **PASS, rc 0, 64.1 s, 18 passed, 0 findings.** Sonnet first-call reservation USD 1.5001 at most (minimum budget at this scale USD 2.5; dispatch USD 6; task budget USD 3.6); largest first request 339,934 bytes (IMPLEMENTATION, headroom 5.88x under the gateway limit), max_tokens 64,000, context window 400,000, 0 context items cut. |

The preflight must be re-run, strict, on the exact reviewed commit on the paid runner by the workflow before the paid
step (`.github/workflows/real-model-trial.yml` does this with the dispatch's model and allowance). A PASS here is not a
paid run and not readiness.

## 3. Blockers found while planning (must be corrected and reviewed before any dispatch)

- **TB-1** (corrected on branch cp23-h, 2c59559; review pending): the preflight's `build_project` records the stakeholder
  map and the requirement review of the whole submitted set through C's real in-process path (`F.quality_review`,
  labelled DEVELOPMENT, asserted) before the SPEC grants; strict preflight PASS (section 2). The same class was found in
  two more tests (`test_requirements.py`, `test_spec_approval_stale_composed.py`), corrected in 3f31d74; every other
  test file that builds a project to SPEC approval (31 files) passes.
- **TB-2** (corrected on branch cp23-h; review pending): the real-model driver now composes the owner's requirement
  review channel (`asmh.evals.requirement_review.RequirementReviewChannel`, `kvm_real_model_trial._requirement_review`):
  `ControlPlane.requirement_review_dir` = `<run state dir>/requirement-review` on the runner (carried across
  generations with the state; outside every sandbox root) and `ControlPlane.reviewer_trust` = the governance ref's
  reviewer register (`$ASMH_REVIEWER_REGISTER`, never the run's files or the checkout); the register's ACTIVE
  OWNER_APPROVER identities are the owners of the trial directory; no DEVELOPMENT stand-in decides the map or the
  review. The plane's `signed_requirement_review` maintenance job writes the packets and ingests the signed files; the
  trial ends AWAITING_HUMAN (record SUSPENDED_AWAITING_HUMAN, resumable) while a packet waits; the report's
  `requirement_review.owner_steps` (printed by the workflow's "Trial report" step) and
  `<state>/requirement-review/OWNER-STEPS.txt` give the exact commands. $0 test:
  `tests/dev/test_cp23_trial_requirement_review.py` (pause, sign, resume through the real driver; synthetic key).

## 4. Preconditions (all at USD 0, in this order; any failure stops)

1. Independent re-review of checkpoint 23 accepts the candidate; TB-1 and TB-2 (corrected on cp23-h) reviewed; the exact
   reviewed commit and tree are named (PR head and tree in `checkpoint-23-re-review-prompt.md`; code candidate 53f26c2) with green exact-head CI and KVM (https://github.com/pmgarg/asmh/actions/runs/50376639648,
   https://github.com/pmgarg/asmh/actions/runs/50376701794, https://github.com/pmgarg/asmh/actions/runs/50376639736). No later change.
2. Owner governance steps done (checkpoint report section 6): OWNER_APPROVER key in the governance register; separate
   OS identity and `$HOME` for the paid runner; `~/.asmh-free-runner` marker on pmgarg; interpreter pin entry for the
   paid runner on the governance ref; branch protection on `main` and `governance/phase1-controls`.
3. Archive chain checkpoint: on the paid runner `tools/replay_checks.py --checkpoint-request <root>`, the owner signs it
   with `tools/reviewer_cli.py archive-checkpoint --generation N --reason ... --ref ...` (`max_tail` 0) and adds it to
   `governance/archive-chain-checkpoints.json` on the governance ref. Without it the replay gate fails closed.
   Owner step, exactly (checkpoint 23 pass 3, Info 4 and P3-ER-01):
   1. The FIRST dispatch on a new runner (the `first_bootstrap` input with the owner-signed authorization) always ends
      at the replay gate with `NO_CHECKPOINT` (rc 1): the bootstrap wrote the genesis, and no checkpoint of it exists
      yet. The same happens later when the chain grew past the last signed head (`CHECKPOINT_STALE`; with `max_tail`
      0 that is after every paid run) or the checkpoint expired (`CHECKPOINT_EXPIRED`, 7 days at most). With the
      workflow patch `cp23/cp23-workflows-B-flag.patch` applied, the next step of that job ("Archive chain checkpoint
      request for the owner") runs `replay_checks.py --checkpoint-request --out ...` on the paid runner, prints the
      request in the log and uploads it as the artifact `archive-chain-checkpoint-request-<run>-<attempt>[-trial|
      -baseline]`. (Without the patch: run that command on the runner by hand.)
   2. On your own machine, from a checkout of `governance/phase1-controls`:
      `tools/reviewer_cli.py archive-checkpoint --request REQUEST.json --generation N --reason "<why>" --ref "<run>"
      --checkpoints governance/archive-chain-checkpoints.json --register governance/reviewer-register.json
      --credential-file <your OWNER_APPROVER credential> --out signed.json` (N: the next generation of this runner and
      root; the CLI refuses any other). The CLI checks ITSELF, from your governance list and the hash chain in the
      request, that the head extends EVERY earlier checkpoint of this runner and root since your last re-root, and
      refuses otherwise; it never shows or trusts the request's runner-written `extends`. Read the summary and type
      the phrase only for a head a replay of a dispatched job printed.
   3. If the CLI refuses with `CHECKPOINT_MISMATCH`, do NOT sign: the runner's chain was rebuilt, cut or rolled back.
      Investigate. `--reroot` exists only for a key retirement or archive migration you made yourself; the summary
      shows RE-ROOT and the gate then stops requiring the older checkpoints. A runner-side rebuild looks the same.
   4. Append `signed.json` to the `checkpoints` list of `governance/archive-chain-checkpoints.json` on
      `governance/phase1-controls` (protected), then dispatch again. The gate passes only when the chain extends
      every checkpoint since your last re-root and the newest one by at most its `max_tail`.
4. Replay gate: the workflow's replay step passes over every archive root of the runner's inventory with the
   governance-ref checkpoints (CP22-04, FEVALS-05: any NEW_CHECK_REFUSES_BOUND_POSITIVE blocks; only an owner-signed
   exact-case invalidation releases it); a gate pass bound to the commit, run and time is recorded.
5. Workflow identity steps (governance f9c4059): interpreter pin before `uv sync`, `uv sync --frozen`, pin again on the
   venv, hash-pinned wheels fetched and verified, execution gate `-I -S`, paid step under `tools/trusted_run.py`.
6. Strict scale preflight on the paid runner with `claude-sonnet-5-5` and this generation's allowance: PASS, 0
   findings.
7. Reservation: the owner adds a numbered reservation on the governance ref (proposal:
   `reservation:exit-cp23-functional-sdlc-trial-47`, purpose `trial`, workstream A, USD 6.00) and continuations
   `...-47-resume-N` consumed once each by a distinct process; cumulative spend never above what the base trial has
   left; the gate `tools/model_budget.py check --reservation --purpose trial` and every gateway apply the same rules,
   and incomplete usage books the full maximum (CP22-01).
8. The owner's explicit written authorization naming commit, tree, purpose, budget (USD 6 cap), model
   (`claude-sonnet-5-5`), runner and reservation number. Only then the dispatch.

Budget facts (governance ref f9c4059; facts, not an allowance): cap USD 69.70, committed USD 60.342171, nominal
remaining USD 9.357829, no open reservation. USD 6 fits; it is not authorized.

## 5. Human decisions during the run (real person, signed; nothing signed by the builder)

| Gate | Channel | Signed with |
|---|---|---|
| Stakeholder map (C06.7, discovery) | packet staged by the run's `signed_requirement_review` job at `<state>/requirement-review/<project>/stakeholder-map-packet.json` | `tools/reviewer_cli.py stakeholder-map` (owner; exact command below) |
| REQUIREMENT_REVIEW of the current set (8 C06.7 characteristics per requirement + set completeness/consistency) | packet for the open ask at `<state>/requirement-review/<project>/<review id>/packet.json` | `tools/reviewer_cli.py requirement-review` (owner; exact command below); optionally checked with `requirement-review-verify --register <governance ref copy>` |
| SPEC approvals, design review, source review, TEST_REVIEW | existing human gates of the conductor | as in checkpoint 22 (source review port; signed decisions) |
| Escalations (bounded waits, capability gaps, NFR) | owner ESCALATION approvals | owner decision; a DENY is durable |

Each human wait ends the process orderly (SUSPENDED_AWAITING_HUMAN, state kept with its keyed identity); the next
generation is a new dispatch on the next numbered continuation and passes every precondition of section 4 again.

### 5.1 Owner steps for the requirement review (TB-2), exactly

The owner's own OWNER_APPROVER key must be ACTIVE in the governance ref's `governance/reviewers/register.json` (the
copy the workflow fetches as `$ASMH_REVIEWER_REGISTER`); a key anywhere else signs nothing. Two signing rounds are
needed, because the review binds the set AND the recorded map: the map first, then the review of the set.

1. Generation 0 reaches REQUIREMENTS (requirements drafted and submitted) and ends AWAITING_HUMAN. The "Trial report"
   step of the job log shows `requirement_review.dir` (the runner path `<state>/requirement-review`, where `<state>` is
   `asmh.evals.trial_resume.state_dir_of(<reservation>)`) and `requirement_review.owner_steps`, one entry with the
   exact command, e.g.:
   `python tools/reviewer_cli.py stakeholder-map --packet <state>/requirement-review/<project>/stakeholder-map-packet.json --out <state>/requirement-review/<project>/stakeholder-map.json --credential-file "$ASMH_REVIEWER_CREDENTIAL_FILE"`
   The same lines are in `<state>/requirement-review/OWNER-STEPS.txt` on the runner.
2. On the runner, as the runner user, from a checkout of the reviewed commit: `export
   ASMH_REVIEWER_CREDENTIAL_FILE=<path of your own OWNER_APPROVER credential>` and run the printed command. Check the
   map shown (proposed from the discovery report: every stakeholder class CONSULTED, SIMULATED or NOT_APPLICABLE with a
   reason; correct the packet's `map` before signing if it is wrong: the signed map is what is recorded, and C refuses
   a malformed one), type the confirmation phrase. The signed file is written atomically
   next to the packet.
3. Dispatch generation 1 on `<reservation>-resume-1` (all section 4 preconditions again). Its maintenance job verifies
   the signature against the governance register and committed state, records the map as HUMAN (signer = you), opens
   the REQUIREMENT_REVIEW and writes its packet; the run ends AWAITING_HUMAN again with one `requirement-review` step:
   `python tools/reviewer_cli.py requirement-review --packet <state>/requirement-review/<project>/<review id>/packet.json --out <state>/requirement-review/<project>/<review id>/decision.json --credential-file "$ASMH_REVIEWER_CREDENTIAL_FILE"`
4. Run it: for every item (each requirement x the eight 29148 characteristics, plus SET:complete and SET:consistent)
   give PASS, FAIL or UNVERIFIABLE with evidence (or pass `--verdict ITEM=VERDICT:EVIDENCE` per item), type the
   confirmation phrase. FAIL/UNVERIFIABLE sends the defective requirements back for revision (a new set, a new packet,
   a new signing round).
5. Dispatch generation 2 on `<reservation>-resume-2`. The job records the review as HUMAN, B grants the REVIEW, the
   SPEC approvals follow and the project leaves REQUIREMENTS; both signed files are moved aside as `*.ingested-*`
   (consumed once: an old copy answers no later ask).

If the owner signs while a generation is still waiting (within its human-wait limit), that generation's job takes
the file at its next heartbeat without a new dispatch. A refused file is moved aside with `refused.txt` beside it
(reason: bad or unregistered signature, another review or ask, stale set, malformed); nothing is recorded and the step
stays open.

## 6. Expected stages and how CP17-01 / CP18-01 would be observed

| Step | Expected observation | Evidence kept |
|---|---|---|
| DISCOVERY, ELICITATION | real-model deliverables; stakeholder map signed by the owner | event log, packets, signed files |
| REQUIREMENTS | the owner's signed REQUIREMENT_REVIEW; a FAIL item sends the set back for revision (bounded), PASS lets SPEC be granted | review record (HUMAN, signature re-verified), SPEC approvals |
| RESEARCH, DESIGN | compilation accepted; P07 routes every obligation. Risk: if the model writes an NFR, every NFR is a capability gap in phase 1 (NEED_NFR_ACCEPTANCE) and the run escalates to the owner at DESIGN (the prompts state this since dd45665); any unresolved timing or overlap need escalates too, never routed | design record, routes, escalations |
| TEST_AUTHORING / TEST_REVIEW | protected tests authored and reviewed; a denial produces bounded reauthoring | approvals with attribution |
| IMPLEMENTATION / REPAIR | microVM verification, bounded repair, evidence bound to the live verification environment | jobs, attempts, evidence |
| Merge, system verification, product validation | merged product verified; `/add` and `/health` exercised on the installed, running service | merge, system and product-validation records |
| DONE | complete product qualification over every covered criterion | final state, trace report |
| Archive and spend | sealed archive committed to the inventory; spend per generation recorded by the owner | inventory head, ledger entries, account file (charged, uncertain, exposure) |

CP17-01: DONE with real-model outputs, independently verified, merged, system-verified, product-validated. CP18-01:
real stage outputs (gateway log), bounded correction/rework counts, denied-test reauthoring, human wait and signed
resume in a distinct process, infrastructure/lease disposition if it occurs. A criterion not observed is reported NOT
OBSERVED, never inferred from scripted runs. One development run is not a qualified comparison or Phase 1 acceptance.

## 7. Stop conditions

Stop and report, no retry without a new owner authorization: any gate refusal (pin, identity, replay, reservation,
preflight); reservation account exhausted (incomplete usage counts at the maximum); NO_PROGRESS; a bounded wait
escalated and not decided; any security refusal. A partial run is DIAGNOSTIC, not success.

## 8. Placeholders left for the coordinator

The exact reviewed commit and tree are in the re-review prompt; the code candidate 53f26c2 runs are named in section 4. The
reservation number and the authorization are the owner's.
