# Checkpoint 22 full phase 1 review: area `evals` (workstream EXIT)

Reviewer: independent area reviewer (cold read). Worktree `/tmp/w22-full` (read-only, detached at the checkpoint 22 candidate `078be72`). Probes: `/tmp/w22-full-probe/evals/`, all USD 0, no network, no model calls, no keys read.

Run all probes:
`cd /tmp/w22-full && PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp7/.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp=/tmp/w22-full-bt-evals /tmp/w22-full-probe/evals/ -s` → `5 passed in 2.24s` (each probe passes by showing the defect).

Scope: `asmh/evals/` (operator, trial runtime/resume/identity, qualification and source review packets, run archive and replay, arms, protocol and statistics, production runner), the tools that drive paid or qualified work (`model_budget.py`, `trial_allowance.py`, `replay_checks.py`, `qualify_slice.py`, `pi_smoke.py`, `bench_env.py`, `pipeline_baseline.py`, `scale_preflight.py`, `execution_gate.py`, `reviewer_cli.py`), `tests/dev/kvm_real_model_trial.py`, and the workflows `real-model-trial`, `pi-smoke`, `qualify-slice`, `kvm-bench-env` and `ci`.

I did not re-report these known open items: CP16-02/03, CP17-01/03/06, CP18-01/03/08, CP19-07, MICROVM_SESSION_GAP, ARM_TRIAL_PATH_GAP, N2-06, no OWNER_APPROVER key, the unprotected governance branch, C1-04 residual, and label-only second-runner detection. FEVALS-04 is related to N2-06 and to second-runner detection, but its angle is new; see that finding.

## 1. Requirements and stories checked

| Item | Verdict | One line |
|---|---|---|
| S1.15.1 (FR-EV-01, FR-EV-07): mandatory-control suites plus core-loop comparison, exit report with both check sections | CANNOT TELL / partly OK | `exit_report.check_exit_report` and `phase_exit_decision` are structurally sound (any rejected evidence ref fails; no resolver gives UNVERIFIABLE). No qualified comparison has run (CP17-06 and ARM_TRIAL_PATH_GAP are known). |
| S1.15.2 (FR-EV-01): baselines re-measured under full controls, same control set and environment digest | NOT IMPLEMENTED (known) | Covered by CP18-03 and ARM_TRIAL_PATH_GAP. Comparison arms are refused on the production runner (`production.py:233-246`). |
| S1.17.9 (FR-EV-17): vertical slice 1, paired results with uncertainty for every pre-registered endpoint | DEFECT | Ablation comparisons are not corrected for multiple comparisons (FEVALS-02). Everything else is known (no qualified trial). |
| FR-EV-03 / FR-EV-13 / LLD C17.3: bootstrap over tasks, Holm-corrected sign-flip, MMI rule | DEFECT | The main F vs A-E family is corrected. Each F- ablation is judged alone at an uncorrected 95% level (FEVALS-02). |
| CR-0017 part 2: the person's source review of a run with prohibitions (`source_review.py`, `reviewer_cli.py source-review`) | DEFECT | The packet's `source.tar` is `git archive` of the candidate commit, which applies the candidate's own `.gitattributes` (`export-ignore`, `export-subst`) (FEVALS-01). |
| CP21-04 execution identity (`execution_identity.py`, `execution_gate.py`, the driver's first act) | OK | Checked: the tree is recomputed from the working tree, the commit object is hashed, untracked and ignored files are walked, bytecode is checked by code equality, RECORD-verified site dirs, `.pth`, loader variables and `isolate_bytecode`. I found no bypass at USD 0. |
| CP21-05 / CP20-06 reservation-bound budget (`model_budget.py`, `reservation_rules.py`, `trial_allowance.py`, the workflow gate) | OK | Same rule set in the gate and the gateway. The allowance comes from the kept record. Continuations are single use and ordered. The ledger comes from the governance ref. The runtime account is in B's registry. |
| CP20-05 trial identity, resume, finalize (`trial_resume.py`, `kvm_real_model_trial.py`) | OK with one hardening item | MAC'd record, ordered continuations, lost-process charge, store spend floor, signed reconciliation verified against the governance-ref register. State-root ownership is not checked (FEVALS-03). |
| CP21-03 / C1-05 archive inventory, witness, explicit first bootstrap (`run_archive.py`, `replay_checks.py`) | OK; design concern | Missing or renamed archives, rollbacks and unconfirmed bootstraps fail as claimed. The gate cannot block the run-44 class for a newly added check (FEVALS-05). |
| CP19-04 / CP20-04 replay authority (bound positives) | OK | Positives are bound per test, digest, requirement version, candidate, attempt and D's binding. |
| CR-0012 evaluation operator (`operator.py`), RuleCheck | OK (not re-probed) | The rule digest, approved protocol and independence checks are present. Covered by earlier closed findings (CP12-E*, N0x). |
| CP20-01 / CR-0024 C7 qualification test-review packet (`test_review_packet.py`) | CANNOT TELL | Heavily hardened (PartialBatch, generations). Not re-probed at depth. |
| Production runner (`production.py`): eligibility before the start line, re-authorisation on resume, signed execution once, protected-root exposure | OK (within known CP17-06) | Resume eligibility is rechecked by the Conductor at every round. A run with no isolation record is not in `exposure`, but the MIXED/UNAUTHENTICATED isolation label it gets keeps it from resolving. |
| Workflows: real-model-trial, pi-smoke, qualify-slice, kvm-bench-env, ci | DEFECT | Push-triggered jobs can run builder-branch code on the asmh-paid runner, with no owner dispatch (FEVALS-04). `ci.yml` runs only on GitHub-hosted runners (OK). |

## 2. Findings

### FEVALS-01 (P1): the human source review packet hides candidate files and rewrites content through the candidate's own `.gitattributes`

- **Requirement:** CR-0017 part 2 / FR-VR judged review (every specification prohibition is a critical checklist item decided by a person who reads the source). Evidence binding: the packet names `commit`/`tree`.
- **Where:** `asmh/evals/source_review.py:299` (`RunnerSourceReviewer._packet`: `git -C <product repo> archive --format=tar -o source.tar <commit>`). `tools/reviewer_cli.py:233-255` (`await_packet` unpacks only `source.tar` and tells the person "Source to read: <dir>").
- **What is wrong:** `git archive` reads `.gitattributes` from the archived tree. The candidate is written by an untrusted agent. Its committed `.gitattributes` can:
  - `export-ignore` any file, including the `.gitattributes` file itself;
  - `export-subst` a file, which rewrites its content.

  The packet still names the full commit and tree, and the person signs `items` for that `snapshot_digest`. A prohibited behaviour (for example persistence) placed in an export-ignored module is never shown to the reviewer. The decision then counts as a HUMAN judged-review PASS for the whole tree.
- **Probe:** `/tmp/w22-full-probe/evals/test_probe_source_review_export_ignore.py::test_agent_gitattributes_hide_files_from_the_human_source_review`
  ```
  tracked in the reviewed commit: ['.gitattributes', 'server.py', 'store.py']
  in source.tar the person reviews: ['server.py']
  server.py as shown: print('cf976a01b3739205c9f48998193726bfe4fea717')   # $Format:%H$ substituted
  packet names commit/tree: cf976a01b373 637a1614075e
  ```
- **Same defect elsewhere (D/B area, for routing):** `asmh/sched/integration/githost.py:158` `GitHost.export_tree` is the directory B's dependency merge check reads (`integration/controller.py:327-334`). An export-ignored `requirements.txt` is listed by `tree_paths` but is not in the export. Probe `...::test_equivalent_defect_outside_evals_the_merge_tree_dependency_export_drops_a_manifest`: `tree_paths: ['.gitattributes', 'app.py', 'requirements.txt'] exported: ['.gitattributes', 'app.py']`. `undeclared_dependencies` may still catch the import; I did not probe that.
- **Fix:**
  - Export without attributes: `git -c core.attributesFile=/dev/null archive --worktree-attributes` from an empty worktree, or write the files from `git ls-tree -r` plus `git cat-file blob`.
  - Have the CLI verify the unpacked source against the packet's `tree` (recompute the tree hash, as `execution_identity._work_tree` does).
  - Show the person the full tracked path list from the tree.

### FEVALS-02 (P2): F- ablations are judged without multiple-comparison correction

- **Requirement:** FR-EV-13 ("better only when ... the lower bound of its 95% interval is above zero after multiple-comparison correction"). LLD C17.3 (Holm). Protocol `vertical-slice-protocol.yaml:117-126`: `comparisons: [A..E] # F against each baseline; F- ablations against F`, `interval: ... Bonferroni-corrected over the comparisons`, `correction: holm`, `ablation_comparisons: true`.
- **Where:** `asmh/evals/protocol.py:1112-1121` (`analyse`). The main comparisons call `compare_paired` with the 5 baselines (m = 5). Each ablation gets its own `compare_paired(..., {ab_id: ...})` call, so m = 1: the interval level is 95% uncorrected and Holm over one p-value is the raw p. An ablation can be qualified ACCEPTANCE (`q` from `_qualification`), so a BETTER or WORSE claim about an ablation is made at an uncorrected α. With three slices there are three ablations, each uncorrected.
- **Probe:** `/tmp/w22-full-probe/evals/test_probe_ablation_correction.py`. Same per-task differences, 12 tasks:
  ```
  alone : BETTER 0.0117 0.0667        # as analyse() calls it (verdict, p_holm, corrected lower bound)
  family: INCONCLUSIVE 0.0703 0.05    # counted in the registered family (5 main + this ablation)
  ```
- **Fix:** Correct over the whole registered family (main comparisons plus every ablation in the analysed slices), or pre-register a separate family with its own correction and state it in the protocol. Pass `m` explicitly to `compare_paired`.

### FEVALS-03 (P3, hardening): trial state root in world-writable `/var/tmp`, with no ownership or mode check; planted `keys` adopted for a new trial

- **Requirement:** CP20-05 / P2-1. The runner-held state of a persistent trial must be attributable and the runner's own.
- **Where:**
  - `asmh/evals/trial_resume.py:913` (`DEFAULT_STATE_ROOT = "/var/tmp/asmh-rs"`).
  - `:560` (`lock_state` uses `mkdir(..., exist_ok=True)` and never checks owner or mode).
  - `tests/dev/kvm_real_model_trial.py:498` (`run_state` mkdir with `exist_ok`).
  - `:474` (`KEPT_BEFORE_BEGIN = ("keys",)`, accepted by `check_owner` for a NEW trial).
  - `tests/dev/conftest.py:82-89` (`_kept_key` loads `cosign.key` if present, with fixed passwords).
- **What is wrong:** The directory name is a 6-hex digest of a public ledger reservation id. A pre-created, group- or world-writable directory (or one owned by another account) is adopted. Its `keys/` subtree (the development policy and evidence signing keys) is loaded rather than generated. The trial store, evidence and carry then live in a directory that someone else can rename or replace entries in. The MAC'd record and the carry sha256 prevent silent substitution of those two files only.
- **Probe:** `/tmp/w22-full-probe/evals/test_probe_state_root_ownership.py` → `state dir mode 0o777 root mode 0o777 allowance 5.0`. `lock_state`, `check_owner(resume=False, preexisting=("keys",))` and `generation_allowance` all accept it.
- **Fix:** Default the root under the runner user's home (or check that `/var/tmp/asmh-rs` and each state directory are owned by the euid with mode 0700 and are not links; refuse otherwise). For a new trial, refuse a pre-existing `keys` entry unless it is younger than this process's lock.

### FEVALS-04 (P1, workflows; new angle related to N2-06 and second-runner detection): push-triggered builder branches run on the asmh-paid runner with no owner dispatch, next to the runner-held authorities

- **Requirement:** Budget and protocol rules (paid and stateful work only through the owner's dispatch on the asmh-paid runner). CP20-05 / CP21-03 / CP21-05 rest on runner-held secrets:
  - trial-state MAC key;
  - archive seal key, inventory and witness;
  - consumed-reservation registry;
  - provider key `~/.config/asmh/anthropic-api-key`.
- **Where:**
  - `.github/workflows/kvm-bench-env.yml:21` (push on `phase0/s0.3.7*`, `runs-on [self-hosted, linux, kvm, asmh-paid]`). Its `check-key` step (`:95`, `tools/bench_env.py:463-483`) reads the provider key and calls the provider on every push. `require_paid_identity` only proves the pushed commit is clean, not that the owner authorised it.
  - `kvm-eval-trial.yml`, `kvm-verify-executor.yml`, `kvm-dep-mediation.yml` and `kvm-role-sandbox.yml` run on push to builder branches (`phase1/ws-exit-*`, `ws-d-*`, `ws-b-*`) with `runs-on [self-hosted, linux, kvm]`. That is a subset of the paid runner's labels, so GitHub may schedule them on the asmh-paid runner as the same OS user.
- **What is wrong:** The comment "only the runner labelled asmh-paid runs paid or stateful work" holds only in one direction. Non-dispatched branch code (pushed by builder agents) can run on that runner. It can read or replace the provider key, the seal key and inventory (that would hide a replay regression), the trial-state key and the reservation registry, without the owner's dispatch. N2-06 covers code of a ref the OWNER dispatched; this path needs no dispatch at all.
- **Probe (static):** `/tmp/w22-full-probe/evals/test_probe_push_jobs_on_paid_runner.py`
  ```
  ('kvm-bench-env.yml', 'microvm-boot', ['asmh-paid','kvm','linux','self-hosted'], ['phase0/s0.3.7','phase0/s0.3.7-*'])
  ('kvm-dep-mediation.yml', 'dep-mediation', ['kvm','linux','self-hosted'], ['phase1/ws-b-*'])
  ('kvm-eval-trial.yml', 'eval-trial', ['kvm','linux','self-hosted'], ['phase1/ws-exit-*','!phase1/ws-exit-realmodel'])
  ('kvm-role-sandbox.yml', 'role-sandbox', ['kvm','linux','self-hosted'], ['phase1/ws-b-*'])
  ('kvm-verify-executor.yml', 'verify-executor', ['kvm','linux','self-hosted'], ['phase1/ws-d-*','phase1/ws-exit-*','!phase1/ws-exit-realmodel'])
  ```
  Whether a second runner exists to absorb these jobs is not observable from the repository (label-based only, known). It does not stop GitHub choosing the paid runner.
- **Fix:**
  - Remove the push trigger from `kvm-bench-env.yml`, or gate `check-key` to dispatch.
  - Give non-paid KVM jobs a label the paid runner does not carry (for example `asmh-unpaid`).
  - Keep the paid runner's secrets under a separate OS account that only dispatch-gated jobs use.
  - Or move the runner-held keys behind an owner-approved environment.

### FEVALS-05 (P3, design concern; demonstrated by the repository's own test): the replay gate cannot block run 44's class when the refusing check is new

- **Requirement:** The owner's 2026-12-17 instruction behind `replay_checks.py`: validate current checks on real agent output before spending credit (RM-49: run 44 lost USD 3.29 to analysis refusals of valid tests). The register claims "stops on a REGRESSION (... run 44's class)".
- **Where:** `asmh/evals/run_archive.py:1781`. A bound positive (PASS authority: signed, current, D-bound evidence that the test passed on the verified candidate) refused only by checks the archived analysis did not have is classified STRENGTHENED and is non-blocking.
- **Evidence:** `tests/dev/test_cp20_replay_authority.py:257-266` asserts exactly this (`evidence_authority == "PASS" and classification == "STRENGTHENED"` for `a_new_check` refusing). Run 44's refusals came from new CR-0024 analysis checks, so the gate as built would have printed them as STRENGTHENED and let the paid run proceed.
- **Suggested fix:** Treat a bound positive refused by a check absent at archive time as blocking (NEW_CHECK_REFUSES_BOUND_POSITIVE) unless the owner's invalidation list marks the test defective. Alternatively, have the paid workflow require explicit acknowledgement of STRENGTHENED bound positives.

## 3. Checked and holding (no finding)

- **Execution identity:** I tried index tricks, planted bytecode, out-of-place permitted outputs, `.pth`, loader variables and modules outside the checkout. The design covers each.
  - Minor: `PERMITTED_OUTPUTS` `validator*.json` matches whole top-level directories through `fnmatch` (`validatorX/any.json`). They are data only, so this is not reported.
- **Reservation rules:**
  - Gate and gateway share one implementation.
  - The resume allowance takes the lost process's whole allowance into account.
  - Generation 0 allowance equals the dispatch budget and is checked against the ledger by the gate.
- **Trial resume:** the reconciliation needs an OWNER_APPROVER key from the governance-ref register; there is a lost-process charge, a store spend floor, and a carry digest bound in the MAC'd record.
- **Archive inventory:** BOOTSTRAP_UNCONFIRMED fails; the witness detects config-dir loss.
  - Not reported (speculative): a consistent restore of `$HOME` (config dir, archive root and the default witness under `~/.local/state`) from one older backup would roll back all three together. The witness only helps if it lives elsewhere.
- **Production runner:** comparison arms are refused (known), the model-inventory gate runs before the start line, and resume re-authorisation checks the digest.

Speculation, not demonstrated: `replay_checks.py` reads its invalidation list from the dispatched checkout (`evals/replay/invalidated.json`), so a dispatched branch can mark a regression's test defective. This belongs to N2-06 (dispatched-ref code) and is not reported separately.

## 4. Memory

Nothing new learned about the user. No memory content was used.
