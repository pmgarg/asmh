# Checkpoint 23: plan for one owner-authorized real-model DEVELOPMENT functional SDLC run (PLAN ONLY, NOT DISPATCHED)

Source: checkpoint 23 correction prompt section E ("Before any future paid trial (separate owner decision)") and the
owner's direction of 2026-12-18 13:56 UTC ("Functional core now, benchmarks via CR"; `cp23-CR-DRAFT-phase1-scope.md`,
text not yet approved). This is a plan, not a request and not an authorization. Nothing here is dispatched, reserved or
signed. No paid trial is authorized today.

**Status (checkpoint 24, CP23-05 revision): NOT DISPATCHED. No paid run is authorized. No model call, no reservation, no
owner key generated, nothing signed by the builder.** Section 5.1 is replaced: the owner's key never comes to the
builder machine or any runner (section 5.1, 5.2, 5.3).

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
2. Owner governance steps done (checkpoint report section 6, and every item of section 5.2 below): OWNER_APPROVER key
   (SSH-ED25519, made and kept on the owner's own signing machine) in the governance register; separate OS UID and
   `$HOME` for the paid runner; `~/.asmh-free-runner` marker on the free runner's account; interpreter pin entry for
   the paid runner on the governance ref; branch protection on `main` and `governance/phase1-controls`; the protected
   workflow patches applied by the owner; the free-runner separation canary passing (section 5.3).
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
| Stakeholder map (C06.7, discovery) | packet staged by the run's `signed_requirement_review` job at `<state>/requirement-review/<project>/stakeholder-map-packet.json` | runner `export-request`; owner's own machine `verify-request` + `sign-offline` (stakeholder-map signing inside); runner `import-decision` (section 5.1) |
| REQUIREMENT_REVIEW of the current set (8 C06.7 characteristics per requirement + set completeness/consistency) | packet for the open ask at `<state>/requirement-review/<project>/<review id>/packet.json` | same three steps (requirement-review signing inside `sign-offline`; section 5.1) |
| SPEC approvals, design review, source review, TEST_REVIEW | existing human gates of the conductor | as in checkpoint 22 (source review port; signed decisions) |
| Escalations (bounded waits, capability gaps, NFR) | owner ESCALATION approvals | owner decision; a DENY is durable |

Each human wait ends the process orderly (SUSPENDED_AWAITING_HUMAN, state kept with its keyed identity); the next
generation is a new dispatch on the next numbered continuation and passes every precondition of section 4 again.

### 5.1 Owner decisions are signed OFF the runner (CP23-05; replaces the checkpoint 23 text)

Checkpoint 23 told the owner to run `reviewer_cli.py stakeholder-map|requirement-review` ON the paid runner, as the
runner user, with `ASMH_REVIEWER_CREDENTIAL_FILE` pointing at the OWNER_APPROVER credential. That put the highest-trust
key inside the account that controls the archive and gate state it signs (CP23-05, P0). Withdrawn. The rule now:

* The OWNER_APPROVER private key exists only on an **independently controlled owner signing machine/account** (not the
  builder machine, not the paid runner, not the free runner, no CI secret). It is an SSH-ED25519 key: the register
  holds only its public key, so the runner verifies with the register alone. `sign-offline` refuses an HMAC owner key
  (an HMAC key would have to be on the runner to verify).
* Only two files cross the boundary: the runner's exported REQUEST (out) and the owner's signed DECISION (back).
  Nothing of the runner's state, no checkout state and no register is needed on the owner's machine beyond the CLI
  (`tools/reviewer_cli.py` from a checkout of the reviewed commit, which the owner obtains independently, e.g. from
  GitHub, not from the runner).

**The request (exported on the runner, no key).** `python tools/reviewer_cli.py export-request --kind
stakeholder-map|requirement-review --packet <packet> --runner "$RUNNER_NAME" --out <request>` writes an
`asmh-owner-decision-request/1` with: `kind`; `request_id` (`odr-` + 128 random bits); `runner`; `packet` (the exact
packet the trial wrote); `packet_digest` = sha256 over the RFC 8785 canonical JSON of the packet; `scope` (map:
project id and map digest; review: project id, review id, set digest, binding, the open ask, digest of the checklist
items); `issued_at`, `expires_at` (at most 24 h later). It prints `request_id`, `request_digest` (sha256 over the
canonical JSON of the whole request) and `expires_at` into the job log / terminal. The runner KEEPS its copy: every
import is checked against it, never against the transferred copy. The exact commands for each open packet are in the
"Trial report" step (`requirement_review.owner_steps`: `export`, `transfer_out`, `sign_offline`, `transfer_back`,
`import`) and in `<state>/requirement-review/OWNER-STEPS.txt`.

**Transfer out.** The owner, from the owner machine, pulls the request file (e.g. `scp` as the paid runner's OS user
with a login key that is NOT the signing key, or a workflow artifact the owner downloads), and separately notes the
`request_digest` from the job log (a second channel). No key or credential travels to the runner.

**Verify and sign on the owner machine (no runner state).**
1. `python tools/reviewer_cli.py verify-request --request <request> --expect-digest <request_digest>`: standalone; needs
   only the file and the CLI (no `$HOME` state, no `ASMH_*` variable, no register, no key). Refuses a changed packet
   (packet digest), a scope not derived from the packet, a validity window over 24 h, an expired request, or any
   request whose digest is not the one the runner printed (a packet altered together with its own digests and scope).
2. `python tools/reviewer_cli.py sign-offline --request <request> --expect-digest <request_digest> --credential-file
   <your SSH-ED25519 OWNER_APPROVER credential> --out <decision>`: runs the same verification, shows the request
   (id, runner, scope, digests, validity) and then the packet exactly as before (the map, or every requirement and
   item with PASS/FAIL/UNVERIFIABLE and evidence; `--verdict ITEM=VERDICT:EVIDENCE` per item is accepted), asks for the
   confirmation phrase on the terminal, signs the per-kind decision (`asmh-stakeholder-map/1` /
   `asmh-requirement-review/1`, unchanged code) and seals it in an `asmh-owner-decision/1` envelope signed with the
   same key over: kind, request id, request digest, packet digest, runner, scope, expiry, the inner decision's digest,
   signer, signing time. Map: OWNER_APPROVER only. Review: OWNER_APPROVER or INDEPENDENT_VERIFIER (as before).
   Tested to run with a temporary empty `$HOME`, no `ASMH_*` environment and the runner's state unreachable
   (`tests/dev/test_cp24_offline_signing.py`).

**Transfer back.** Only `<decision>` goes back, to the `transfer_back` path on the runner.

**Import on the runner (no key).** `python tools/reviewer_cli.py import-decision --request <the runner's own request>
--decision <decision> --runner "$RUNNER_NAME" --register "$ASMH_REVIEWER_REGISTER" --ledger
<state>/requirement-review/owner-decisions-used --out <decision path the channel reads>` applies it only when:
the runner's own request is well formed and NOT expired (runner clock); it names this runner; every bound field of the
envelope equals the runner's copy (request id, request digest, packet digest, kind, scope, expiry); the signer's role is
allowed for the kind; the signature verifies against an ACTIVE entry (identity, role, key id) of the PROTECTED
governance ref's register (`$ASMH_REVIEWER_REGISTER`; absent, empty or revoked -> refused); the enclosed decision is
the one sealed (digest) and verifies with the per-kind verifier for exactly the runner's packet (same signer); and the
request id is not yet used in the single-use ledger. Checkpoint 25 (CP24-03): the output path is checked before
anything is recorded (an existing file or `.partial` there is refused and consumes nothing); the ledger entry
`<request id>.used` is then a durable journal bound to the request digest, the exact decision file's digest and the
output path, advanced RECORDED -> PUBLISHED (complete output staged, fsynced) -> CONSUMED (renamed into place, directory
fsynced). If the import fails or the runner is killed before CONSUMED, run the SAME command with the SAME decision file
again: it completes the delivery idempotently. Another decision file or another `--out` for that request is refused;
after CONSUMED anything for that request is refused (replay). The channel then ingests the placed file as before
(verified again against the register and committed state, recorded HUMAN, moved aside as `*.ingested-*`).

**Rounds.** Two rounds, as before: the map first (generation 0 ends AWAITING_HUMAN with a `stakeholder-map` step),
dispatch `<reservation>-resume-1` (all section 4 preconditions again), which records the map and writes the review
packet; then the review round, dispatch `<reservation>-resume-2`. A FAIL/UNVERIFIABLE item sends the set back for
revision (new packet, new request, new round). If the owner imports while a generation is still waiting, it takes the
file at its next heartbeat. A refused file is moved aside with `refused.txt`; an expired request needs a new export.

**Same rule for every other owner signature.** `archive-checkpoint`, `archive-op` and `replay-invalidation` already
sign on the owner's machine from a request/report file and the owner's own governance-ref copies (section 4 item 3);
they must never be run on a runner. `reconcile` currently reads the runner's trial-state record with the runner's
trial-state key, so it cannot yet be signed off the runner: until an export/import split exists for it, a
reconciliation is NOT part of this plan (a refused resume stops the run; residual R-05-3). The `source-review` and
`test-review` commands (packets on the runner) must likewise only be run on the owner machine against transferred
copies; they have no request/expiry/single-use envelope yet (residual R-05-2).

### 5.2 Owner-only steps before any paid trial (the builder cannot do these; none is done)

1. **Owner signing machine/account**: create the SSH-ED25519 OWNER_APPROVER key there (`reviewer_cli.py provision
   --algorithm SSH-ED25519` on that machine), add only the public entry to `governance/reviewers/register.json` on
   `governance/phase1-controls`, and confirm no OWNER_APPROVER credential (HMAC or SSH) exists on the builder machine,
   the paid runner or the free runner (revoke any that ever did).
2. **Protected workflow/ref/environment/runner group**: paid workflows run only from the trusted workflow file on the
   protected ref, in a GitHub environment with required reviewers (the owner) that authorizes the exact commit;
   the paid runner is in a runner group restricted to those workflows on that ref. Labels and `main` branch
   protection alone do not protect untrusted dispatch refs.
3. **Separate OS UID and `$HOME` for the paid runner** (different from the free runner's UID; no shared groups), its
   service started as that user.
4. **State permissions**: the paid `$HOME`, `~/.config/asmh` (provider key, trial-state key, seal key, gate pass,
   consumed reservations), the trial state root, every archive root and the witness owned by the paid UID, mode
   0700/0600; the free runner's account has the `~/.asmh-free-runner` marker.
5. **Interpreter pin** entry for the paid runner on the governance ref.
6. **Archive witness** outside the config directory, under the paid UID (section 4 item 3 for the checkpoint).
7. **Apply the protected workflow patches** (the builder does not edit `.github/`):
   `phase1-ws-a/cp24/cp24-v7-free-runner-canary.patch` (this change), `phase1-ws-a/cp24/
   cp24-v4-CP23-06-paid-step-governance-env.patch`, `phase1-ws-a/cp24/ci-bundle-digest-no-skip.patch`,
   `phase1-ws-a/cp24/ci-browser-image.patch`, and the checkpoint 22 patches still outstanding in `phase1-ws-a/cp22/`
   (`FEVALS-04-workflows.patch`, `c1-02-bench-identity-workflow.patch`, `c1-05-bootstrap-workflow.patch`,
   `cp21-04-execution-identity-workflows.patch`) and in `phase1-ws-a/cp23/` (`cp23-all-workflows-v2.patch`,
   `cp23-workflows-B-flag.patch` for section 4 item 3, `CP22-02-trusted-manifest-workflows.patch`,
   `CP22-04-workflows.patch`, `F-EVALS-02-interpreter-pin.patch`), in the order and with the supersessions the
   coordinator's patch list gives, after reviewing each against the current workflows. Which of these are already
   applied is the owner's to confirm; the builder has applied none.
8. **Set the protected variable `ASMH_PAID_STATE_PATHS`** (section 5.3) and **confirm the environment**: a free-runner
   job with the canary step passes (exit 0), and the owner states in writing that items 1-7 are done.

### 5.3 Free runner cannot read or write the paid state (canary)

`tools/runner_separation_canary.py` (standard library only, `python3 -I`) takes the paid paths from
`$ASMH_PAID_STATE_PATHS` and only attempts `lstat`, `scandir`, an `O_CREAT|O_EXCL` create of a random name (removed at
once if it ever succeeds) and `open` for read and for write without truncation, expecting PermissionError or absence;
it never reads or prints content. Exit 0 only when every path is denied/protected/absent, at least one existing path is
proven, and no path belongs to the job's own UID; exit 1 when anything is reachable or owned by the job's UID; exit 3
(fail closed) when no paths are set, when run as root, or when nothing could be checked. The protected patch
`cp24-v7-free-runner-canary.patch` adds it as a step right after checkout in the four free-runner workflows
(`kvm-dep-mediation`, `kvm-eval-trial`, `kvm-role-sandbox`, `kvm-verify-executor`).
`tests/dev/test_cp24_runner_separation_canary.py` proves the canary with synthetic paths (another UID's 0700/0600 tree
probed by a process dropped to UID 65534: protected; readable file, writable directory, same UID, symlink, root,
nothing configured and all-absent: each refused; the synthetic secret never appears in output).

**The canary proves nothing until the owner has separated the OS users (section 5.2 items 3-4).** Under one shared
UID it fails by design (same owner); as root it refuses; and it is evidence only for a job that ran the protected
workflow file from the trusted ref (a branch could change its own copy of the workflow or the script).

**Residuals (CP23-05), named, not corrected:**
- R-05-1: the single-use ledger and the runner's own request copy live in the paid state directory; whoever can write
  as the paid UID can roll the ledger back. Bounded by the 24 h expiry and the channel's one-ask-once rule (a review
  decision answers one ask; a recorded map is never asked again). Fixed only by the owner's UID separation (5.2).
- R-05-2: `source-review` / `test-review` decisions have no request/expiry/single-use envelope yet (their packets bind
  the candidate and run); the owner signs them only on the owner machine against transferred copies.
- R-05-3: `reconcile` needs the runner's trial-state key to read the record it binds, so it cannot be signed off the
  runner; excluded from this plan until an export/import split exists (CR need if the record format changes).
- R-05-4: a rolled-back register copy on the runner (an older governance ref where a since-revoked key was ACTIVE) is
  the governance ref's integrity problem (protected ref, workflow fetch), not checked by the import itself.
- R-05-5: the canary step uses the runner's system `python3`; a free runner without it fails the step (fail closed).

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
