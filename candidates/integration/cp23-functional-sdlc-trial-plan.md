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
| Scratch copy of ef0d549 plus one setup line (`F.quality_review(p)` before the SPEC grants, as `test_integration_flow.approved_requirement` does); not committed | **PASS, rc 0, 64.1 s, 18 passed, 0 findings.** Sonnet first-call reservation USD 1.5001 at most (minimum budget at this scale USD 2.5; dispatch USD 6; task budget USD 3.6); largest first request 339,934 bytes (IMPLEMENTATION, headroom 5.88x under the gateway limit), max_tokens 64,000, context window 400,000, 0 context items cut. |

The preflight must be re-run, strict, on the exact reviewed commit on the paid runner by the workflow before the paid
step (`.github/workflows/real-model-trial.yml` does this with the dispatch's model and allowance). A PASS here is not a
paid run and not readiness.

## 3. Blockers found while planning (must be corrected and reviewed before any dispatch)

- **TB-1**: the strict preflight fails at ef0d549 (section 2). Fix the preflight fixture (setup only, assertion
  unchanged) and re-run CI; the CI shard that runs `tests/dev/test_cp21_scale_preflight.py` is expected red until then.
- **TB-2**: no signed requirement-review channel in the real-model run. `tests/dev/kvm_real_model_trial.py` and
  `test_integration_flow.trial` never set `ControlPlane.requirement_review_dir`, so no `SignedRequirementReview`
  maintenance job stages the stakeholder-map and review packets or ingests the person's signed files. For a real-model
  run the DEVELOPMENT stand-in is (correctly) not composed, so the run would wait at REQUIREMENTS for a person with no
  channel and then escalate. The driver must compose the channel (packet directory carried across generations like
  the source-review directory) and the report must list the packets waiting for the person. Read from source, not
  executed.

## 4. Preconditions (all at USD 0, in this order; any failure stops)

1. Independent re-review of checkpoint 23 accepts the candidate; TB-1 and TB-2 corrected and reviewed; the exact
   reviewed commit and tree are named (`<<HEAD>>`, `<<TREE>>`) with green exact-head CI and KVM (`<<CI_RUN>>`,
   `<<KVM_RUN>>`). No later change.
2. Owner governance steps done (checkpoint report section 6): OWNER_APPROVER key in the governance register; separate
   OS identity and `$HOME` for the paid runner; `~/.asmh-free-runner` marker on pmgarg; interpreter pin entry for the
   paid runner on the governance ref; branch protection on `main` and `governance/phase1-controls`.
3. Archive chain checkpoint: on the paid runner `tools/replay_checks.py --checkpoint-request <root>`, the owner signs it
   with `tools/reviewer_cli.py archive-checkpoint --generation N --reason ... --ref ...` (`max_tail` 0) and adds it to
   `governance/archive-chain-checkpoints.json` on the governance ref. Without it the replay gate fails closed.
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
| Stakeholder map (C06.7, discovery) | packet staged by the run (after TB-2) | `tools/reviewer_cli.py stakeholder-map --packet ... --out ...` (owner) |
| REQUIREMENT_REVIEW of the current set (8 C06.7 characteristics per requirement + set completeness/consistency) | packet for the open ask | `tools/reviewer_cli.py requirement-review --packet ... --verdict ... --out ...`; checked with `requirement-review-verify` against the governance register |
| SPEC approvals, design review, source review, TEST_REVIEW | existing human gates of the conductor | as in checkpoint 22 (source review port; signed decisions) |
| Escalations (bounded waits, capability gaps, NFR) | owner ESCALATION approvals | owner decision; a DENY is durable |

Each human wait ends the process orderly (SUSPENDED_AWAITING_HUMAN, state kept with its keyed identity); the next
generation is a new dispatch on the next numbered continuation and passes every precondition of section 4 again.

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

`<<HEAD>>`, `<<TREE>>` (exact reviewed commit and tree), `<<CI_RUN>>`, `<<KVM_RUN>>` (exact-head runs). The
reservation number and the authorization are the owner's.
