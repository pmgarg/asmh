# Checkpoint 24 finding evidence pack: CP23-01..06 and the 27 carried rows (builder evidence, NOT closure)

Answers handoff item 2 of the checkpoint 23 independent review (owner relay 2026-12-19 03:26 UTC; summary in
`/mnt/project-files/sdlc-harness/impl/phase1-review/checkpoint-23-re-review-result.md`). Written by builder worker v9.
I wrote no production code for this pack. The one tool change is the register's deferral check (section 0.3). The carried-row files were run at b81a855; most ran while the tree was clean. `test_qualify_slice.py` was rerun on 4b8f157, which is b81a855 plus this pack, the register data and `tools/finding_register.py`.

**Status words.** The builder uses only OPEN, PARTIAL or PROPOSED_CORRECTED. CLOSED and ACCEPTED belong to the
independent reviewer and the owner. A row with no new work since checkpoint 23, or no independent evidence, is OPEN
or PARTIAL. A green CI run is never treated as closure. PROPOSED_CORRECTED means only this: the builder thinks the
narrow defect the reviewer named is fixed at the boundary, the tests that fail without the fix are named, and the
residual is stated. It does not mean the parent risk is gone.

## 0. Candidate, environment, what was run

| Item | Value |
|---|---|
| Candidate examined | `b81a855bd2219cfdfb7ebdb2735c94c91e1b14a5` (tree `7b1b1cf18d77034a5912725f7a77bfc3f52bc81d`), checkpoint 24 integration head with every CP23 fix branch merged (`git log 469654d..b81a855`) |
| Base | checkpoint 23 head `1d081dd` (PR 60); round 1-4 per-AT work `1d081dd..469654d` (52 commits) |
| Environment | builder container, `/tmp/cp24venv` (Python 3.12), Docker available, **no KVM**, no provider credentials, no OWNER_APPROVER key, no network to model providers |
| Test command | `PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp24venv/bin/python -m pytest -q -p no:cacheprovider --basetemp=/tmp/v9-<x> <file>`, each file run on its own (results in 0.1) |
| Failing-before method | `git archive <fix>^` into `/tmp/v9-pre-<id>` with the fix's NEW test file copied in, then the same command. CP23-06 also needed a throwaway `git init` there, because the gate reads the checkout commit. An import, collection or API-signature error is recorded as **proves nothing**, never as a semantic failure. |

### 0.1 Results at b81a855 (this pack's runs; local builder runs, not CI, not independent)

| Test file | Result | Rows it serves |
|---|---|---|
| tests/dev/test_cp24_requirement_map.py | 40 passed | CP23-01, CP18-08 |
| tests/dev/test_requirement_checklist.py | 4 passed | CP23-01 |
| tests/dev/test_cp24_identity_closure.py | 22 passed | CP23-02, CP22-02 |
| tests/dev/test_cp24_gateway_protocol.py | 100 passed | CP23-03, CP22-01 |
| tests/dev/test_cp24_requirement_review_crash.py | 19 passed | CP23-04, CP18-01, CP20-01 |
| tests/dev/test_cp24_offline_signing.py | 15 passed | CP23-05 |
| tests/dev/test_cp24_runner_separation_canary.py | 4 passed (synthetic uid 4242/65534 fixture; the real-runner test took its unconfigured fail-closed branch) | CP23-05, CP20-06 |
| tests/dev/test_cp24_replay_authority.py | 13 passed | CP23-06, CP22-04 |
| tests/dev/test_cp24_changed_test_audit.py | 16 passed | changed-test audit |
| tests/dev/test_cp24_role_probe_budget.py | 3 passed | (KVM role probe budget) |
| tests/dev/test_cp24_microvm_cancel_scan.py | 12 passed | (FR-RT-06, NFR-SE-03 components) |
| tests/dev/test_cp24_finding_register_deferral.py | 12 passed (9 failed before the fix: 0.3) | register deferral |
| tests/dev/test_finding_register.py | 6 passed | register |
| tests/dev/test_cp22_approval_atomicity.py | 36 passed in 205.07s (0:03:25) | carried rows (see sections) |
| tests/dev/test_cp22_route_all_needs.py | 53 passed in 6.49s | carried rows (see sections) |
| tests/dev/test_cp23_route_completeness.py | 41 passed in 14.09s | carried rows (see sections) |
| tests/dev/test_cp22_archive_inventory.py | 23 passed in 89.81s (0:01:29) | carried rows (see sections) |
| tests/dev/test_cp23_archive_roots.py | 18 passed in 12.17s | carried rows (see sections) |
| tests/dev/test_cp22_execution_identity.py | 41 passed in 381.49s (0:06:21) | carried rows (see sections) |
| tests/dev/test_cp23_trusted_manifest.py | 34 passed in 10.75s | carried rows (see sections) |
| tests/dev/test_cp22_aggregate_budget.py | 38 passed in 3.89s | carried rows (see sections) |
| tests/dev/test_cp23_usage_completeness.py | 179 passed in 4.38s | carried rows (see sections) |
| tests/dev/test_cp23_anchor_inventory.py | 30 passed in 176.64s (0:02:56) | carried rows (see sections) |
| tests/dev/test_trial_results.py | 104 passed in 95.08s (0:01:35) | carried rows (see sections) |
| tests/dev/test_production_runner.py | 53 passed in 15.42s | carried rows (see sections) |
| tests/dev/test_vertical_slice_protocol.py | 126 passed in 11.68s | carried rows (see sections) |
| tests/dev/test_qualify_slice.py | 13 passed on the clean commit 4b8f157 (203 s); the first run, with this pack's uncommitted edits in the tree, gave 8 failed / 5 passed, every failure the harness refusing a dirty checkout (`stand-in: the checkout is not clean`): fail-closed, not a defect | carried rows (see sections) |
| tests/dev/test_cp21_arms_negative.py | 48 passed in 46.68s | carried rows (see sections) |
| tests/dev/test_cp21_arms_mechanisms.py | 11 passed in 7.49s | carried rows (see sections) |
| tests/dev/test_test_review_rework.py | 7 passed in 2.87s | carried rows (see sections) |
| tests/dev/test_test_review_rework_context.py | 1 passed in 1.97s | carried rows (see sections) |
| tests/dev/test_stage_obligations.py | 48 passed in 2.07s | carried rows (see sections) |
| tests/dev/test_cp20_qualification_recovery.py | 7 passed in 535.30s (0:08:55) | carried rows (see sections) |
| tests/dev/test_cp20_capability_routes_complete.py | 32 passed in 0.48s | carried rows (see sections) |
| tests/dev/test_cp21_criteria_texts_routing.py | 10 passed in 14.04s | carried rows (see sections) |
| tests/dev/test_model_routes.py | 17 passed in 0.53s | carried rows (see sections) |
| tests/dev/test_verification_plane.py | 34 passed in 17.54s | carried rows (see sections) |
| tests/dev/test_cp19_s196_levels.py | 8 passed in 149.98s (0:02:29) | carried rows (see sections) |
| tests/dev/test_qualification_evidence.py | 5 passed in 1.63s | carried rows (see sections) |
| tests/dev/test_cp19_03_side_effect_routing.py | 19 passed in 1.91s | carried rows (see sections) |
| tests/dev/test_cp20_replay_authority.py | 14 passed in 7.86s | carried rows (see sections) |
| tests/dev/test_cp22d_replay_gate.py | 10 passed in 7.84s | carried rows (see sections) |
| tests/dev/test_cp23_trial_requirement_review.py | 5 passed in 98.42s (0:01:38) | carried rows (see sections) |
| tests/dev/test_traceability_register.py | 6 passed in 0.42s | carried rows (see sections) |
| tests/dev/test_finding_register.py | 6 passed in 11.89s | carried rows (see sections) |
| tests/dev/test_cp21_composed_multi_task_qualification.py | 1 passed in 270.80s (0:04:30) | carried rows (see sections) |
| tests/dev/test_cp20_trial_identity.py | 49 passed in 134.99s (0:02:14) | carried rows (see sections) |
| tests/dev/test_cp21_trial_reconciliation.py | 12 passed in 2.12s | carried rows (see sections) |
| tests/dev/test_cp20_budget_reservation.py | 12 passed in 1.83s | carried rows (see sections) |
| tests/dev/test_cp21_reservation_authority.py | 80 passed in 6.16s | carried rows (see sections) |
| tests/dev/test_cp21_paid_routes.py | 7 passed in 1.71s | carried rows (see sections) |
| tests/dev/test_at_observed_controls_composed.py | 3 passed in 7.61s | carried rows (see sections) |
| tests/dev/test_at_production_root.py | 7 passed in 5.14s | carried rows (see sections) |

### 0.2 Facts about the governance trust anchors at b81a855 (read-only)

* `governance/reviewers/register.json` has two ACTIVE entries: `chatgpt-relevance-reviewer` (RELEVANCE_REVIEWER,
  HMAC) and `owner-independent-verifier` (INDEPENDENT_VERIFIER, SSH-ED25519). **There is no OWNER_APPROVER entry.**
* `governance/archive-chain-checkpoints.json` is `{"checkpoints": []}`: no owner-signed archive chain checkpoint.
* `governance/reviewers/qa-signers.json` has `entries: []`: no QUALIFIED QA signer.
* The approved CRs are `governance/change-requests/CR-0001..0014, 0016..0024`. Every CR draft (`candidates/integration/cp23-CR-DRAFT-*`,
  `cp24-CR-DRAFT-DT-01.md`, `/mnt/.../cp24/CR-DRAFT-cp24-CP23-06-replay-authority.md`) is NOT approved.
* Who writes these: only the owner, because `/governance/` is a CODEOWNERS path (`.github/CODEOWNERS`). CODEOWNERS is
  enforced only when branch protection requires it, and `tools/check_repo_controls.py` (IR07) reports the actual state.
  Owner confirmation of branch protection is still pending.

### 0.3 Register deferral: fail-open fixed (in this commit)

*Defect.* `tools/finding_register.py` `entry_problems` accepted `builder_status: DEFERRED` with any non-empty
`carried_by`: a story id, free text or a draft. A builder could take a finding out of its open set by naming anything.
*Fix.* `tools/finding_register.py` `deferral_problems` / `approved_cr_problem`. DEFERRED now needs `carried_by` to
name a `CR-NNNN` that passes four checks:
1. It is a regular file `governance/change-requests/CR-NNNN.md` inside that directory (a symlink or another path
   is refused).
2. Its heading is `# CR-NNNN ` with no DRAFT.
3. The first `Status:` in its first 15 lines reads APPROVED (bold or plain, so CR-0002/0003 parse too).
4. Its text names the finding id.

The check reads governance/ and never writes it. All 23 existing approved CRs parse as APPROVED. None of them names a
finding, so nothing can be DEFERRED today. The committed register has no DEFERRED row.
*Test written first.* `tests/dev/test_cp24_finding_register_deferral.py` failed 9 of 12 on the unchanged tool. The 3
that passed then were the old empty-`carried_by` refusal, the positive control and the committed-register check.
After the fix all 12 pass, and `tests/dev/test_finding_register.py` still passes 6/6.
*Five probes.*

| Probe | Test |
|---|---|
| ABSENT | `test_absent_change_request_does_not_defer` |
| EMPTY | `test_empty_change_request_does_not_defer`, `test_empty_carried_by_does_not_defer` |
| OLDER COPY | `test_the_older_proposed_revision_does_not_defer` |
| ALTERED WITH ITS OWN METADATA | `test_a_draft_heading_with_an_approved_line_does_not_defer`, `test_an_approved_change_request_for_another_finding_does_not_defer` |
| ALTERNATE PATH/ROOT | `test_an_approved_looking_file_outside_governance_does_not_defer`, `test_a_symlink_into_governance_does_not_defer` |
| Positive control | `test_positive_control_an_approved_change_request_naming_the_finding_defers` |

*Equivalent defect.* `tools/requirement_checklist.py` `deferral_check` already needed an exact APPROVED CR (CP23-01).
Its status pattern needs the bold form `**APPROVED`, which fails closed on the unbolded CR-0002/0003. That direction
is safe, so it was left as it is.
*Residual.* The tool reads the CR text in the checkout. Anyone who can commit to governance/ on the checked branch can
write an "approved" CR. The anchor is therefore owner-only commit rights on governance/, which the tool cannot verify.

---

## CP23-01: requirement checklist confused AT mentions with proof (P1, Phase 1 exit)

* **Original root.** `tools/requirement_checklist.py` (checkpoint 23 head, lines 33 and 44-82) grepped AT ids from
  tests, code and registers, comments included. An unknown story was left out of `open_` and could still reach DONE.
  `DEFERRED_STORIES` hard-coded S1.15.2. These are the reviewer's synthetic probes X, Y and Z.
* **Normative anchor.** RTM `design/baseline/07-rtm.csv`, AT catalogue `09-acceptance-tests.md`, backlog; owner
  standing rule 2026-12-18 19:04 UTC; the review's CP23-01 items 1-5.
* **Touched (b81a855).**
  * `tools/requirement_map.py` (new, 353 lines): seed from test functions plus `validate`.
  * `tools/requirement_execution.py` (new): JUnit provenance and records. Porcelain parsing fixed in 1bf8c5f.
  * `tools/requirement_checklist.py`: tiers at lines 16-31, `deferral_check` at 70-100, `_story_state` at 103-118,
    `checklist` from line 121.
  * `tools/run_tests.py`; `candidates/integration/phase1-requirement-map.json` (asmh-requirement-map/1, 152 rows);
    `phase1-requirement-execution.json` plus 13 JUnit files.
  * Commits 0240381, 7f50738, 1bf8c5f, cf88f5d.
* **Correction.** An explicit versioned map runs from requirement and clause to AT, test node, level, positive and
  negative cases, builder verdict and reasoning. Tiers are NOT_IMPLEMENTED, IMPLEMENTED, TEST_MAPPED, EXECUTED and
  VALIDATED, plus BLOCKED and DEFERRED, and DONE equals VALIDATED. The checker fails closed on an unknown, ambiguous or
  missing story. DEFERRED needs an exact APPROVED CR. ACCEPTED is never set.
* **Trust anchor and writer.**
  * Frozen RTM, catalogue and backlog: protected baseline, `design/baseline.lock.json`.
  * The map and the builder verdicts: the builder.
  * Execution records: JUnit XML written by `tools/run_tests.py` on a **builder machine** (source LOCAL), bound to
    commit, tree, dirty flag and sha256.
  * Deferral: governance/change-requests (owner).
* **Five probes** (`tests/dev/test_cp24_requirement_map.py`, all passed at b81a855).

  | Probe | Execution records (`test_execution_trust_anchor_probes`) | Mapping, CRs, other tests |
  |---|---|---|
  | ABSENT | JUnit absent | `test_empty_or_absent_mapping_fails_closed_for_every_row[None]`; CR absent (`test_cr_trust_anchor_probes`) |
  | EMPTY | JUnit empty | empty mapping; `test_row_with_an_empty_acceptance_test_list_fails_closed` |
  | OLDER COPY | JUnit of a previous commit is stale | `test_stale_execution_record_of_another_commit_does_not_count`, `test_uncommitted_code_change_makes_every_record_stale` |
  | ALTERED WITH ITS OWN METADATA | **NOT refused** (see below) | record lies about its JUnit: `test_a_record_that_claims_passes_its_junit_does_not_show_does_not_count`; JUnit edited after ingest: `test_fabricated_execution_records_do_not_count` |
  | ALTERNATE PATH | JUnit outside the evidence directory is refused | — |

  **ALTERED WITH ITS OWN METADATA is not refused.** A JUnit file written by hand, with correct provenance properties
  and then ingested, counts as EXECUTED. The test's own fixture (`junit()` at
  tests/dev/test_cp24_requirement_map.py:160-181) builds exactly that file without running pytest, and it validates.
  LOCAL execution evidence is attested only by the builder.
* **Positive control.** `test_positive_exact_mapped_executed_test_is_validated_and_counted_done` and
  `test_approved_narrowly_scoped_cr_defers_only_what_it_names` (passed).
* **Failing-before/passing-after.**
  * The new tests on 067e738 (the fix's parent): 40/40 failed with `ModuleNotFoundError: requirement_map`. That
    **proves nothing**.
  * The semantic failing-before evidence is the reviewer's own probes X, Y and Z against the old `checklist()`.
  * Passing after: 40/40 and 4/4 at b81a855.
* **Equivalent-defect audit.**
  * `tools/traceability_register.py` still classifies from the protected ledger. It is reconciled, not replaced
    (`register_drift: []`).
  * `tools/finding_register.py` DEFERRED was fail-open. It is fixed in this commit (0.3).
* **Check made for this pack.** I regenerated the checklist at b81a855 into `/tmp/v9-checklist.*`, without committing
  it. The records bind `1bf8c5f`, and b81a855 adds code after it (f2a892d CP23-05, d111524 role probe). The tool
  therefore marks every record stale.

  | Scope | EXECUTED | VALIDATED (DONE) |
  |---|---|---|
  | All 152, at b81a855 | 0 | 0 |
  | Mandatory 94, at b81a855 | 0 | 0 |
  | All 152, as committed (`phase1-requirement-checklist.json`, candidate 1bf8c5f) | 49 | 31 |

  At b81a855 all 152 are TEST_MAPPED 80, IMPLEMENTED 27 and BLOCKED 45. Failing closed here is the correct behaviour.
  But the committed checklist is **not** the state of the integration head. Its "VALIDATED 31" is valid only for
  1bf8c5f.
* **Residual.**
  1. Re-execute the mapped nodes on the final exact candidate, preferably as CI JUnit with `ci_run`, and regenerate.
  2. Execution evidence attestation is a class residual. An independent rerun or CI-signed JUnit is needed.
  3. Verdicts and required levels are builder judgements; independent review is still needed.
  4. 72-ish AT ids are not named by any test (`unmapped_acceptance_tests`).
  5. The reviewer's six sampled rows are not DONE: NFR-PF-02, FR-RT-09 and NFR-SE-09 are BLOCKED OWNER; NFR-SE-02,
     NFR-SE-05 and FR-GT-01 are EXECUTED with PARTIAL verdict.
* **Independent cold review.** None at checkpoint 24.
* **Status: PARTIAL.** The mechanism is in place. Its output is stale at the head, and execution attestation is
  self-reported.

## CP23-02: a whole pinned distribution removed with its dist-info was not detected (P1 before paid)

* **Original root.** `trusted_manifest`/`execution_identity.environment_problems` enumerated only distributions
  PRESENT in the site directories. Deleting the package and its dist-info gave `[]`. An absent site directory was
  skipped.
* **Normative anchor.** NFR-SE-* execution identity; the CP22-02 correction; the review's CP23-02.
* **Touched.**
  * `asmh/evals/trusted_manifest.py`: `selected_closure` at 425, `_site_dir_problems` at 818, `_closure_problems` at
    837, `venv_problems` at 704, plus `sync_selection` and `evaluate_marker`.
  * `asmh/evals/execution_identity.py`: `environment_problems` at 554-605, calling `TM.venv_problems(... markers,
    selection)` at 596.
  * Commit 12605ae. Fixture-only edits to `tests/dev/test_cp22_execution_identity.py` and
    `test_cp23_trusted_manifest.py`.
* **Correction.** The expected installed set is derived from the tracked `uv.lock` plus `pyproject.toml` only. It is
  the `uv sync --frozen` closure: project editable, default groups, no extras, markers evaluated for the pinned
  interpreter. The checker refuses:
  * a selected distribution that is missing or at another version;
  * a distribution outside the closure;
  * a site directory that is absent, foreign or empty;
  * a lock stale against pyproject or not admitting this interpreter;
  * any marker it cannot evaluate.
  It runs in the post-sync gate and in every `require_trusted` paid entry.
* **Trust anchor and writer.**
  * `uv.lock` and `pyproject.toml` at the checked-out commit: written by whoever can commit to the dispatched ref, so
    **not owner-protected**.
  * The wheel store: verify-on-read by the lock's sha256.
  * `governance/interpreter-pin.txt`: owner path.
* **Five probes** (`tests/dev/test_cp24_identity_closure.py`, 22 passed).

  | Probe | Tests |
  |---|---|
  | ABSENT | `test_removed_distribution_with_its_dist_info_is_refused[alpha/beta/gamma]`, `test_removed_editable_project_is_refused`, `test_absent_or_empty_anchor_is_refused` |
  | EMPTY | `test_absent_or_empty_site_directory_is_refused`, `test_absent_or_empty_anchor_is_refused` |
  | OLDER COPY | `test_environment_synced_from_an_older_lock_is_refused`, `test_lock_stale_against_pyproject_is_refused` |
  | ALTERED WITH ITS OWN METADATA | `test_forged_distribution_outside_the_closure_with_self_consistent_metadata_is_refused`, `test_forged_record_is_still_refused` |
  | ALTERNATE PATH/ROOT | `test_alternate_venv_is_refused`, `test_inconsistent_platform_or_group_is_refused` |
  | Composed | `test_the_gate_after_sync_refuses_a_whole_removed_distribution_and_an_absent_site_directory`, `test_the_paid_entry_refuses_a_removed_distribution_before_any_key_or_reservation_is_touched` |

* **Positive control.** `test_exact_selected_closure_passes`,
  `test_optional_dependency_not_selected_is_legitimately_absent` and
  `test_the_real_lock_closure_on_this_platform_is_the_synced_environment`.
* **Failing-before/passing-after.** On 469654d with the new test file, 19 failed, 2 errored and 1 passed.
  * **Semantic** failure: `test_removed_distribution_with_its_dist_info_is_refused[alpha]` failed with
    `AssertionError: the environment was accepted` (`assert []`, test line 253). This is the reviewer's attack.
  * `test_forged_record_is_still_refused` passed before, as expected from the CP22-02 protection.
  * Several others failed with AttributeError for the new API, which proves nothing.
  * After: 22/22 pass.
* **Equivalent-defect audit.** These callers reach `environment_problems` through `require_trusted`, and all are
  covered: `asmh/evals/production.py:87`, `tools/pi_smoke.py:103`, `tools/qualify_slice.py:319`,
  `tools/execution_gate.py:127`, `tools/trusted_run.py:59`, `tools/bench_env.py:236`, `asmh/evals/trial_resume.py:544`
  (begin and resume). `test_every_workflow_syncs_exactly_the_selection_the_identity_derives` ties the workflows'
  `uv sync` to the selection.
* **Residual.** If a dispatched ref rewrites `uv.lock`, `pyproject.toml` and the environment together, the closure
  check passes. Only binding the paid run to a reviewed commit and pin source stops that, which is CP22-02's open
  "protected pin source". The KVM and paid-runner composition was not exercised (no KVM here).
* **Independent cold review.** None.
* **Status: PROPOSED_CORRECTED** for the missing-distribution defect. The parent CP22-02 stays PARTIAL.

## CP23-03: incomplete or malformed provider protocol accepted as COMPLETE (P1 before paid)

* **Original root.** `gateway._assess_sse` and `_assess_json` checked only partial order and a non-empty stop
  reason. An orphan `content_block_delta`, an unknown event type and an invented `stop_reason` each gave COMPLETE, so
  the call settled low and released the reserve.
* **Normative anchor.** NFR-CO budget controls, the reservation contract (CR history around CP20-06/CP21-05), and the
  review's CP23-03.
* **Touched.**
  * `asmh/security/gateway.py`: `ProviderProtocol`/`PROTOCOL` at 304-330, `_assess_sse` at 522, `_assess_json` at
    628, `check_protocol_headers` at 657, `assess_usage` at 666, `handle` at 958 (header check at 976),
    `_settle_authority` at 1040-1058.
  * `asmh/security/model_routes.py`; `asmh/adapters/scripted_agent.py` (3192daa); `tests/dev/scripted_model.py`.
  * Commits eeede2c and 3192daa.
* **Correction.** The pinned protocol `anthropic-messages/2023-06-01/asmh-cp24` checks:
  * lifecycle: sequential, non-interleaved blocks;
  * pinned block and delta types, and a pinned stop set that never changes once set;
  * priced usage fields only, with monotone cumulative usage;
  * an output-plausibility bound of 64 bytes per token.

  Anything else books the reserved MAXIMUM with basis MAXIMUM. Another `anthropic-version` is refused before
  reserving. Any failure to record a settlement keeps the call held at its maximum and is recorded.
* **Trust anchor and writer.**
  * The `PROTOCOL` table in code: reviewed commits.
  * The provider answer: untrusted input. Only a COMPLETE answer may settle below the maximum.
  * The aggregate registry: runner-local file.
* **Five probes** (`tests/dev/test_cp24_gateway_protocol.py`, 100 passed).

  | Probe | Tests |
  |---|---|
  | ABSENT | start-only stream, `test_the_original_start_only_two_call_probe_forwards_once`; a disconnect after each event, `test_a_disconnect_after_any_event_of_a_rich_stream_books_the_maximum` |
  | EMPTY | transport timeout or empty answer, `test_a_timeout_or_disconnect_in_the_transport_books_the_maximum` |
  | OLDER COPY | replayed settlement refused, `test_the_maximum_is_settled_once_and_a_replayed_settlement_is_refused`; restart gets no credit back, `test_a_rebuilt_gateway_after_a_restart_sees_the_maximum_booked_and_gets_no_credit_back` |
  | ALTERED WITH ITS OWN METADATA | invented stop reason, orphan delta, low reported usage against the bound: `test_reviewer_probes_on_the_parser`, `test_a_protocol_violating_stream_books_the_maximum`, `test_a_protocol_violating_json_answer_books_the_maximum` |
  | ALTERNATE PATH | every paid client, `test_every_paid_client_books_the_maximum_on_a_protocol_violation`; the served HTTP gateway; the run budget ledger; a bare gateway without an account; another protocol version, `test_a_request_for_another_protocol_version_is_refused_before_anything_is_reserved` |

* **Positive control.** `test_a_complete_rich_answer_settles_measured_through_the_gateway`,
  `test_every_pinned_stop_reason_is_complete_and_the_table_is_explicit`, and the valid fixture in
  `test_reviewer_probes_on_the_parser`.
* **Failing-before/passing-after.**
  * The new test file on 469654d gives a collection ImportError (`PROTOCOL`). **That proves nothing.**
  * Independent probe for this pack: `/tmp/v9-probes/gw_probe.py` calls the real `assess_usage` with no test harness.

    | Probe | 469654d | b81a855 |
    |---|---|---|
    | valid stream | COMPLETE | COMPLETE |
    | orphan delta | COMPLETE | INVALID |
    | unknown event | COMPLETE | UNSUPPORTED |
    | invented stop | COMPLETE | UNSUPPORTED |

    This reproduces the reviewer's three counterexamples before the fix and their refusal after it.
* **Equivalent-defect audit.**
  * `parse_usage` goes through `assess_usage`.
  * The paid clients (RoutedGateway, bench, arm runner, direct gateway) are tested through the gateway.
  * The scripted offline models were adjusted to stay plausible (3192daa). Their constant is tied to
    `PROTOCOL.output_bytes_per_token` by a test.
* **Residual.**
  1. Provider-reported usage is still trusted when the protocol is complete and the output fits the 64 bytes/token
     bound, so under-reporting within the bound settles low.
  2. The fixtures are builder-authored from documentation; no real provider capture (no paid calls).
  3. A legitimate protocol evolution books the maximum until a reviewed code change.
  4. Owner reconciliation of a reservation exhausted at the maximum needs an owner ledger entry.
* **Independent cold review.** None.
* **Status: PROPOSED_CORRECTED.**

## CP23-04: signed requirement review consumed before approval settlement (P1)

* **Original root.**
  * `asmh/evals/requirement_review.py:107-132` at 1d081dd moved the decision file to `ingested` and then settled
    REVIEW. A crash in between, or a settlement error, left a DECIDED review with a REQUESTED approval. Nothing replayed
    it.
  * On DEFECTS, a crash between SPEC denials left the set inconsistent.
* **Normative anchor.** K2 approval transitions (no new transition), the B2 owner decision (F-runtime-02), CR-0016,
  and the review's CP23-04.
* **Touched.**
  * `asmh/req/service.py`: `SETTLEMENT_RECORD` at 23, `_settlement_row` at 716, `reconcile_quality_reviews` at 811,
    `_settlement_problem` at 872, settlement at 949-1000, call at 545.
  * `asmh/evals/requirement_review.py`: `step` at 70, `reconcile_quality_reviews` call at 138, ingest at 130, voided
    at 136-152.
  * `asmh/evals/conductor.py:799`; `asmh/core/claims.py`; `asmh/security/data_protection.py`.
  * Commit 095faf1.
* **Correction.** The DECIDED record and a `record:requirement_review_settlement` row (RECORDED) commit in one
  transaction. Effects are applied idempotently: quality pointers, REVIEW grant or deny, every SPEC denial. The row
  becomes SETTLED only when all of them are applied. The conductor, the review job and the file job reconcile it
  before asking anyone. Before the first effect, the checker re-verifies the ask, the set and map digest, the
  reviewer role and the kept signature against the register. A lapsed or superseded decision becomes VOID. A signature
  that no longer verifies becomes VOID, escalates to the owner and is re-listed. A failing effect becomes a bounded
  WaitBounds wait, then an owner escalation. No K2 state or transition was added.
* **Trust anchor and writer.**
  * The kept signed decision, verified against `governance/reviewers/register.json` (owner path).
  * The settlement row in the state store, written by the control plane in the decision transaction.
  * The test keys are synthetic (olivia, rita, mallory).
* **Five probes** (`tests/dev/test_cp24_requirement_review_crash.py`, 19 passed).

  | Probe | Tests |
  |---|---|
  | ABSENT | settlement row absent: `test_absent_row_and_older_copy`; legacy record without a row, settled from its own signature: `test_absent_row_legacy_record_is_settled_from_its_own_signature` |
  | EMPTY | `test_settlement_row_probes` (empty or altered row) |
  | OLDER COPY | older row in `test_absent_row_and_older_copy`; duplicate delivery: `test_duplicate_delivery_before_and_after_settlement` |
  | ALTERED WITH ITS OWN METADATA | `test_settlement_row_probes`; signer revoked before settlement: `test_a_signer_revoked_before_settlement_grants_nothing_and_is_escalated`; wrong signer: `test_a_wrong_signer_records_and_settles_nothing` |
  | ALTERNATE PATH | set changed, other stakeholder map, expired ask: `test_a_set_changed_before_settlement_grants_nothing`, `test_a_different_stakeholder_map_before_settlement_grants_nothing`, `test_an_ask_expired_before_settlement_needs_a_new_signature` |
  | Crash boundaries | after signature verified, after the review record, during pointer writes, after the file was consumed (file channel and ensure job), after the grant, between SPEC denials twice, UNVERIFIABLE after the denial |

* **Positive control.** The crash tests end with the REVIEW granted by the signer (for example
  `('apr_…', 'GRANTED', 'olivia')`). Also `test_the_conductor_settles_a_recorded_decision_before_asking_anyone`.
* **Failing-before/passing-after.** On 469654d with the new file, 18 failed and 1 passed.
  * **Semantic** failure: `test_crash_after_the_decision_file_is_consumed_before_the_review_is_settled` gave
    `[('apr_…', 'REQUESTED', None)]` where `('…', 'GRANTED', 'olivia')` was expected (test line 124). This is exactly
    the reviewer's static finding.
  * `test_a_settlement_error_is_retried_then_escalated_never_silent` failed on a missing escalation.
  * After: 19/19 pass.
* **Equivalent-defect audit.**
  * Every consumer of a signed decision file in `requirement_review.step` was checked: the stakeholder map at line 95
    moves first, but it records in the same transaction.
  * The test-review packet (`test_review_packet.py`) and source review use the CP22 atomic decision commit
    (`approvals.decision_binding` and `data_patch`, CP21-01).
* **Residual.**
  1. No real human has signed a requirement review. There is no OWNER_APPROVER and the K4 operations are not composed.
  2. The owner-versus-independent-reviewer role question (B2) is open.
  3. Phase-wide K2 escalation gaps (T07/T10/T15/T21/I06/I09/L15) were not swept.
  4. Real-driver re-runs of the checkpoint 23 map/review/resume tests: `test_cp23_trial_requirement_review.py`
     (5 passed in 98.42s (0:01:38)).
* **Independent cold review.** None.
* **Status: PROPOSED_CORRECTED** for the settlement crash window. The human, owner and K4 parts are tracked under
  CP18-01, CP20-01 and B2.

## CP23-05: owner key shared the paid runner trust boundary (P0 governance, pre-paid)

* **Original root.** Trial plan §5.1 and `owner_steps` told the owner to run `reviewer_cli` with the OWNER_APPROVER
  credential **on the paid runner**.
* **Normative anchor.** Owner key custody (AGENTS.md role separation), the review's CP23-05, B5 and B6.
* **Touched.**
  * `asmh/evals/owner_decision.py` (new): `build_request` at 85, `check_request` at 100, `seal` at 143,
    `import_decision` at 188.
  * `tools/reviewer_cli.py` (export-request, verify-request, sign-offline, import-decision).
  * `asmh/evals/requirement_review.py` `_offline_steps` at 200 and `owner_steps` at 218;
    `asmh/evals/source_review.py`; `asmh/evals/test_review_packet.py`.
  * `tools/runner_separation_canary.py` (new); `candidates/integration/cp23-functional-sdlc-trial-plan.md` §5.1-5.3.
  * Protected patch `/mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp24/cp24-v7-free-runner-canary.patch`, **not
    applied**.
  * Commit f2a892d.
* **Correction.** The runner exports a digest-bound request: kind, packet digest, scope, runner, random id, expiry of
  24 h or less. The owner verifies and signs on an independent machine, SSH-ED25519 only. The runner imports only
  after checking all of the following:
  * its own request copy, exact scope and expiry;
  * an ACTIVE register key with the right role;
  * the inner per-kind verification;
  * an O_EXCL single-use ledger.
* **Trust anchor and writer.**
  * The signer's public key in `governance/reviewers/register.json` (owner). **It has no OWNER_APPROVER entry today.**
  * The runner's request copy and single-use ledger (runner-written).
  * The OS separation of free and paid runners: owner-configured, not done.
* **Five probes** (`tests/dev/test_cp24_offline_signing.py`, 15 passed).

  | Probe | Tests |
  |---|---|
  | ABSENT/EMPTY | `test_empty_or_absent_decision_and_ledger_fail_closed`, `test_revoked_key_and_absent_or_empty_register_are_refused` |
  | OLDER COPY | `test_replayed_decision_is_refused_single_use`, `test_expired_request_is_refused_by_signer_and_import` |
  | ALTERED WITH ITS OWN METADATA | `test_signed_decision_altered_on_the_way_back_is_refused`, `test_tampered_packet_is_refused_by_the_standalone_verifier_the_signer_and_the_import`, `test_wrong_key_signature_over_the_registered_signers_body_is_refused` |
  | ALTERNATE PATH | `test_scope_mismatch_another_review_another_runner_another_kind_is_refused`, `test_unregistered_key_is_refused`, `test_hmac_owner_credential_is_refused_for_offline_signing`, `test_independent_verifier_key_cannot_sign_the_owners_stakeholder_map` |
  | Separation canary | `tests/dev/test_cp24_runner_separation_canary.py`: synthetic uid 4242 vs 65534, with non-vacuity negative controls |

* **Positive control.** `test_round_trip_stakeholder_map_export_verify_sign_offline_import`,
  `test_round_trip_requirement_review`, and
  `test_signing_runs_with_no_runner_state_a_temp_home_and_no_asmh_environment`.
* **Failing-before/passing-after.** On 067e738 (the fix's parent), 15/15 failed. 13 failed with argparse
  `invalid choice: 'export-request'` (missing API, **proves nothing**). `test_owner_steps_never_put_the_owner_key_on_the_runner`
  failed **semantically**: the old step had only the on-runner `command` key, with no export/sign_offline/import.
  After: 15/15 pass.
* **Equivalent-defect audit.**
  * Every owner-signing instruction was updated: `owner_steps` for the stakeholder map and the requirement review,
    source review and test review packets, `kvm_real_model_trial` OWNER-STEPS, and the trial plan.
  * Retire-key and archive owner-ops in `tools/replay_checks.py` are still documented as owner commands and were not
    re-audited for on-runner execution in this pack.
* **Residual.**
  1. The separation is demonstrated only on a synthetic fixture. On the real free runner the canary has not run: the
     protected patch is not applied, and the paid runner has no separate OS user or HOME yet.
  2. Replay protection is a runner-local ledger. Deleting it re-admits a decision inside its expiry of 24 h or less.
  3. There is no owner key and no signed decision.
  4. Branch protection and the trusted workflow/ref are not confirmed.
* **Independent cold review.** None.
* **Status: PARTIAL.** P0 governance: the owner steps are outstanding.

## CP23-06: replay authority not bound to the run attempt, reservation or current governance (P2)

* **Original root.** `asmh/evals/replay_gate.py:774-826` at 1d081dd bound the run id, commit, time and checkpoint id,
  but not the attempt, reservation/generation, runner, governance digest, check version or archive roots.
  `require_gate_pass` did not re-derive current governance. A same-named changed check could inherit an invalidation.
* **Normative anchor.** K9, F-EVALS-06/07, B5 (FEVALS-05), and the review's CP23-06.
* **Touched.**
  * `asmh/evals/replay_gate.py`: `GATE_PASS_FORMAT` `asmh-replay-gate-pass/2` at 69, `check_implementation` at 107,
    `invalidation_problems` at 214, `current_authority` at 913, `require_gate_pass` at 1060-1120.
  * `asmh/evals/run_archive.py`; `tools/replay_checks.py`, `pi_smoke.py`, `bench_env.py`, `pipeline_baseline.py`;
    `tests/dev/kvm_real_model_trial.py:695`; `tests/dev/test_integration_flow.py` (the PiRuntime paid composition).
  * Protected patch `cp24/cp24-v4-CP23-06-paid-step-governance-env.patch` and
    `cp24/CR-DRAFT-cp24-CP23-06-replay-authority.md` are **not applied and not approved**.
  * Commit 9ce0c87.
* **Correction.** The gate pass authority includes:
  * commit, run id and attempt;
  * reservation and generation;
  * runner;
  * governance register and checkpoint-list digests;
  * check implementation digest;
  * archive roots and the inventory head;
  * the re-derived owner checkpoint.

  `require_gate_pass` recomputes every one of them, and the trial's paid composition calls it again. Signed
  invalidations (/3) bind `check_implementation`.
* **Trust anchor and writer.**
  * The runner seal key: a runner-local MAC. The runner account can write it.
  * `governance/` register and checkpoints: owner, but **both are empty of owner authority** (0.2).
  * Invalidations: owner-signed. No owner key exists.
* **Five probes** (`tests/dev/test_cp24_replay_authority.py`, 13 passed).

  | Probe | Tests |
  |---|---|
  | ABSENT | `test_a_changed_revoked_or_absent_checkpoint_set_is_refused`; no pass at paid composition: `test_the_trial_paid_composition_refuses_without_a_current_pass` |
  | EMPTY | (same, empty checkpoint set) |
  | OLDER COPY | `test_an_older_valid_copy_of_the_record_is_refused_after_the_chain_moved_on`, `test_a_rerun_attempt_never_reuses_the_pass_of_attempt_1` |
  | ALTERED WITH ITS OWN METADATA | `test_a_record_altered_and_re_maced_with_the_runner_key_cannot_claim_other_governance`, `test_a_same_named_but_changed_check_does_not_inherit_an_old_invalidation` |
  | ALTERNATE PATH/ROOT | `test_an_alternate_archive_path_or_root_is_refused`, `test_another_runner_is_refused`, `test_another_reservation_or_generation_is_refused` |

* **Positive control.** `test_a_valid_current_pass_is_accepted_and_binds_the_whole_authority`.
* **Failing-before/passing-after.** On 469654d, in a scratch git repo, 13/13 failed.
  * 12 failed on the API or record shape (TypeError on the `reservation=` keyword, KeyError on `authority` or
    `check_implementation`). **They prove nothing.**
  * 1 is semantic: `test_the_trial_paid_composition_refuses_without_a_current_pass`, `DID NOT RAISE ReplayGateError`.
  * After: 13/13 pass.
  * No semantic pre-fix probe exists for "governance changed after the pass". It is named as a gap in the evidence,
    not in the code.
* **Equivalent-defect audit.** Each paid entry calls `require_gate_pass`:

  | Entry | Reservation |
  |---|---|
  | `tools/pi_smoke.py:113` | its own |
  | `tests/dev/kvm_real_model_trial.py:696` | `ASMH_LEDGER_RUN` |
  | `tools/qualify_slice.py:328` | none passed, so the dispatch's is used (`dispatch_reservation`). A disagreement is a problem, an absence is not |
  | bench_env, pipeline_baseline | changed in 9ce0c87 |

* **Residual.**
  1. The gate format changed (/2, /3) without an approved CR.
  2. The workflow env patch is not applied.
  3. No owner checkpoint exists, so the gate cannot pass on a real runner. It fails closed.
  4. The seal key and the record share the runner account (K2/K9 same-account writers).
* **Independent cold review.** None.
* **Status: PARTIAL.** The code is in, but the CR and the protected patch are unapproved or unapplied.

---

## Carried rows

The common facts for all carried rows are in 0.2. "No new work" means no production change to the row's code since
checkpoint 23 (`git diff 1d081dd b81a855`). Test runs are from 0.1.

### CP16-02: item-specific qualification evidence at the production boundary
* **Root.** RC2: a property was asserted, not observed.
* **Anchor.** Qualification protocol (S1.15/S1.17); review closure condition: observed per-item evidence on protected
  roots and the actual evaluator.
* **Touched.** `tools/qualify_slice.py` (gate at 315-330), `asmh/evals/protocol.py`, `asmh/evals/protected_roots.py`
  (`problems` at 28, `digest` at 69). No change since checkpoint 23.
* **Trust anchor.** The owner's `protected-roots.json` (owner; **absent**), protocol v3 (owner; **not approved**), and
  the evaluator deployment (owner).
* **Five probes.** Component only: `test_vertical_slice_protocol.py` (126 passed in 11.68s) and
  `test_qualify_slice.py` (13 passed on the clean commit 4b8f157 (203 s); the first run, with this pack's uncommitted edits in the tree, gave 8 failed / 5 passed, every failure the harness refusing a dirty checkout (`stand-in: the checkout is not clean`): fail-closed, not a defect). ABSENT, EMPTY and OLDER COPY are not probed on a real deployment,
  which does not exist. ALTERED WITH ITS OWN METADATA: the predicate re-runs on the stored report
  (`test_resolution_reruns_the_predicate_on_the_stored_report`). ALTERNATE ROOT:
  `test_an_agent_run_that_mounts_any_protected_root_fails_hidden_variants_frozen`.
* **Positive control.** None on real roots.
* **Before/after.** No new work.
* **Equivalent audit.** As at checkpoint 23 (CP17-03, CP18-05).
* **Residual.** No observed signed per-item evidence on real roots. The scope CR draft is not approved.
* **Status: OPEN.**

### CP16-03: current qualification authority before execution
* **Root.** RC1. **Anchor.** Closure condition: real qualified authority start, withdrawal and resume refusal.
* **Touched.** `asmh/evals/results.py` (`recheck` at 324, `authorize_qualified_trial` at 393, withdrawal at 666),
  `asmh/evals/production.py`. No change for this row since checkpoint 23. b2b624f added a QA-signer gate at start, but
  not to authority recheck.
* **Trust anchor.** The governance register and protocol approval (owner); no qualified authority exists.
* **Probes.** Component tests: `test_trial_results.py` (104 passed in 95.08s (0:01:35)) and `test_production_runner.py`
  (53 passed in 15.42s). They cover a revoked key (ALTERED), a superseded protocol (OLDER COPY), withdrawal
  mid-trial, and resume under withdrawn authority (ALTERNATE PATH). ABSENT/EMPTY authority refuses. None runs under
  real authority.
* **Positive control.** Development keys only.
* **Before/after.** No new work.
* **Residual.** No qualified trial is authorized.
* **Status: OPEN.**

### CP17-01: successful real-model SDLC run
* **Root.** Stages lacked enforced deliverables and bounded rework (see CP18-01).
* **Anchor.** Closure condition: the exact candidate's real-model functional SDLC reaches DONE, with the product
  executed independently.
* **Touched.** No paid run since run 46 (USD 0.502733, NO_PROGRESS). The $0 changes at checkpoint 24 (CP23-02/03/04/05/06)
  are prerequisites only.
* **Trust anchor.** A real provider run on the exact candidate under an owner-approved reservation. **Not authorized.**
* **Probes.** Not applicable without a run. The zero-cost composed trial (`test_cp23_trial_requirement_review.py`
  (5 passed in 98.42s (0:01:38))) is a scripted model, not evidence.
* **Positive control.** None.
* **Before/after.** None.
* **Residual.** Everything.
* **Status: OPEN.**

### CP17-03: qualification of actual configured and observed properties
* **Root.** RC2. **Anchor.** MICROVM_SESSION_GAP, ARM_TRIAL_PATH_GAP.
* **Touched.** `asmh/evals/arm_runner.py:134` (`MICROVM_SESSION_GAP`), `asmh/evals/production.py:59`
  (`ARM_TRIAL_PATH_GAP`), refused at 268-270. No change.
* **Trust anchor.** A microVM session runtime with QUALIFIED isolation. It does not exist.
* **Probes.** `test_trial_results.py`, `test_production_runner.py` (component).
* **Residual.** Both gaps remain and are stated in code.
* **Status: OPEN.**

### CP17-06: complete production evaluation runner
* **Root.** Runner pieces were composed only in tests.
* **Anchor.** Closure condition: a complete production qualification runner.
* **Touched.** `asmh/evals/production.py`, `arm_mechanisms.py`, `arm_runner.py`. Checkpoint 24 work: b2b624f
  (QA-signer register gate, data protection composed into the production root), fad3f06 (observed controls from real
  records).
* **Trust anchor.** QA signer register (owner; **empty**), protected roots (owner; absent).
* **Probes.** `test_cp21_arms_negative.py` (48 passed in 46.68s) (relabelling = ALTERED, paid route without
  isolation = ALTERNATE PATH, provider error), `test_cp21_arms_mechanisms.py` (11 passed in 7.49s)
  (positive), `test_at_production_root.py` 7 passed (QA register absent or without QUALIFIED refuses = ABSENT/EMPTY).
* **Residual.** The comparison arms are still refused (both gaps). No owner evaluator deployment.
* **Status: OPEN.**

### CP18-01: agent correction lifecycle across every stage
* **Root.** Deliverables, validation and rework were defined per stage, ad hoc.
* **Anchor.** CR-0016 rev 2 (APPROVED); closure condition: real-model bounded corrective loops, signed review and
  crash recovery, plus CP23-04.
* **Touched.** `asmh/sched/design_stage.py` (`REWORK_RECORD`/`MAX_REWORK` at 764-765, rework at 941-976),
  `asmh/verify/test_jobs.py` (D). Checkpoint 24: CP23-04 (above) for the signed-review crash.
* **Trust anchor.** Committed `record:stage_rework` slots (control plane).
* **Probes.**
  * `test_test_review_rework.py` (7 passed in 2.87s): the bound survives restart (OLDER COPY);
    concurrent events give one slot (ALTERED).
  * `test_test_review_rework_context.py` (1 passed in 1.97s).
  * `test_stage_obligations.py` (48 passed in 2.07s): a kind without a row is refused (ABSENT).
  * CP23-04's 19.
* **Positive control.** A denied review orders one rework.
* **Residual.** No real-model loop has run. The K2 escalation sweep is not done.
* **Status: PARTIAL.** The CP23-04 piece is PROPOSED_CORRECTED; the real-model part is OPEN.

### CP18-03: actual benchmark mechanism and mandatory-control enforcement
* **Root.** The configuration identity was a registered digest, not derived from what ran.
* **Anchor.** Closure condition: actual benchmark control and mechanism equivalence, not just declared.
* **Touched.** `asmh/evals/arms.py:126-134` (`ArmMechanism.identity`), `production.py:557` (`_observed_controls`,
  fad3f06 at checkpoint 24).
* **Trust anchor.** Committed enforcement records in the trial's store (control plane) and a signed bundle.
* **Probes.** `test_at_observed_controls_composed.py` 3 passed (ABSENT record and forged decision lose policy_floor:
  ABSENT and ALTERED). `test_cp21_arms_negative.py` (relabel, changed mechanism withdraws authority = OLDER
  COPY/ALTERED). No probe on a real benchmark.
* **Positive control.** `test_at_fr_pol_01_signed_controls_are_observed_from_the_trials_own_real_run_records`.
* **Residual.** Development namespace isolation only. No arm runs qualified. No superiority is claimed.
* **Status: OPEN.** New component evidence, but the closure condition, an actual benchmark, is unmet.

### CP18-08: traceability evidence completeness
* **Root.** Register classes did not show evidence readiness.
* **Anchor.** Closure condition: full requirement-level evidence, owner ledger correction, plus CP23-01.
* **Touched.** `tools/traceability_register.py`, `tools/requirement_checklist.py` (CP23-01),
  `tools/finding_register.py` (this commit: DEFERRED needs an approved CR).
* **Trust anchor.** `governance/implementation-ledger.json` (owner). The proposed `ledger-cp24.patch` in
  `/mnt/.../cp24/` is **not applied**.
* **Probes.** As CP23-01. Also the register deferral probes in 0.3 (12 passed). `test_traceability_register.py`
  (6 passed in 0.42s).
* **Residual.** As CP23-01 (the checklist is stale at head). The ledger correction is owner-only.
* **Status: PARTIAL.**

### CP19-03, CP20-03, CP21-02 (= CP22-05): verification routing covers every need and every consumer
* **Root.** Routing chose by any HTTP interface, and needs were detected by text heuristics.
* **Anchor.** Closure condition: CP22-05 for every need and consumer; the typed-needs K5 CR.
* **Touched.** `asmh/verify/capabilities.py` (`register_limit` at 482, `coverage_problem` at 630, `route_needs` at
  754, NEED_CLARIFICATION at 791-931), `asmh/sched/design_stage.py`, `asmh/sched/composition.py`,
  `asmh/verify/build_jobs.py`, `flow.py`, `system.py`. **No change since checkpoint 23.**
* **Trust anchor.** Criterion text written by the requirement author (an agent, and human-approved) with heuristic
  recognition. Untrusted as a type.
* **Probes.**

  | Probe | Evidence |
  |---|---|
  | ABSENT | empty criteria map routes nothing (`test_absent_criteria_texts_route_nothing_and_keep_every_contract_need`) |
  | EMPTY | partial map refused (`test_the_criterion_mapping_must_be_complete_and_current`) |
  | OLDER COPY | stale mapping refused (same test) |
  | ALTERED WITH ITS OWN METADATA | **not probed.** The class residual is an agent that mislabels the need type consistently, which the reviewer named. |
  | ALTERNATE PATH | every caller passes criteria texts (`test_no_production_caller_of_capability_routing_omits_criteria_texts`) |

  Files run: `test_cp22_route_all_needs.py` 53 passed, `test_cp23_route_completeness.py` 41 passed,
  `test_cp20_capability_routes_complete.py` (32 passed in 0.48s),
  `test_cp21_criteria_texts_routing.py` (10 passed in 14.04s),
  `test_cp19_03_side_effect_routing.py` (19 passed in 1.91s).
* **Residual.** Free-text recognition is a heuristic. Typed, independently reviewed needs need a CR
  (`cp23-CR-DRAFT-typed-verification-needs.md`, not decided). This is a class residual, so it is never reported as
  corrected.
* **Status: PARTIAL** for each of CP19-03, CP20-03, CP21-02 and CP22-05.

### CP19-04, CP20-04, CP21-03 (= CP22-04): authentic current archive and replay coverage
* **Root.** Replay judged only archives present in the requested root.
* **Anchor.** Closure condition: CP22-04, authentic current archive/replay coverage.
* **Touched.** `asmh/evals/run_archive.py` (ROOT_UNKNOWN at 213/1475, BLOCKING at 238), `asmh/evals/replay_gate.py`
  (CP23-06 above), `tools/replay_checks.py`.
* **Trust anchor.** Runner inventory MAC (runner key; same account), the owner-signed archive op and chain
  checkpoints in `governance/archive-chain-checkpoints.json` (**empty**), and OWNER_APPROVER (**absent**).
* **Probes.**

  | Probe | Evidence |
  |---|---|
  | ABSENT | deleted archive or root fails closed (`test_cp22_archive_inventory.py` 23 passed) |
  | EMPTY | first bootstrap is NO_HISTORY, never coverage |
  | OLDER COPY | older sealed copy refused |
  | ALTERED WITH ITS OWN METADATA | re-MACed with the runner key cannot claim other governance (CP23-06) |
  | ALTERNATE ROOT | root B selection never drops root A (`test_cp23_archive_roots.py` 18 passed) |

  Also run: `test_cp20_replay_authority.py` (14 passed in 7.86s), `test_cp22d_replay_gate.py`
  (10 passed in 7.84s).
* **Residual.**
  1. Whoever can write the config dir holds the key.
  2. No owner checkpoint exists, so the gate cannot pass. That is fail-closed, not coverage.
  3. Runs 45/46 are legacy UNCONFIRMED.
  4. Runner isolation is not in place.
* **Status: PARTIAL** for each of CP19-04, CP20-04, CP21-03 and CP22-04. CP22-04's attempt/generation part is
  proposed by CP23-06.

### CP19-05: qualified human TEST_REVIEW path
* **Root.** No trial path requested, waited for or gated on the human review.
* **Anchor.** Closure condition: an actual independent human TEST_REVIEW and signed attribution.
* **Touched.** `asmh/evals/test_review_packet.py:433` (`QualificationTestReview`), `step` at 924, `decide` at 1014.
  f2a892d changed the signing instructions to offline.
* **Trust anchor.** Registered human reviewer keys (owner register); none is registered for TEST_REVIEW
  qualification.
* **Probes.** `test_cp20_qualification_recovery.py` (7 passed in 535.30s (0:08:55)),
  `test_qualification_evidence.py` (5 passed in 1.63s),
  `test_cp21_composed_multi_task_qualification.py` (1 passed in 270.80s (0:04:30)). They cover a
  foreign, stale or revoked packet (ALTERED/OLDER) and a decision for another candidate (ALTERNATE). Development keys
  only.
* **Residual.** No person has signed.
* **Status: PARTIAL.**

### CP19-07: open-integration stories reconciled
* **Root.** Ledger integration items were not re-checked against the production path.
* **Anchor.** Closure condition: the open integration stories, unresolved gate CRs and K7; S1.15.2 and S1.17.9.
* **Touched.** Checkpoint 24 round 1-4 composed several items:
  * b2b624f: production root data protection, QA signer gate, PV-in-MERGE;
  * 065316c: configuration baselines;
  * 23d28f6: role-sandbox run endpoints;
  * 971d045: model inventory gate.

  These are in `asmh/evals/deployment.py`, `asmh/sched/composition.py` and `asmh/sched/integration/plane.py:79`.
* **Trust anchor.** The owner's data-protection file (**absent**: the gap is recorded for development, fail-closed
  for qualified runs); the protected ledger (owner).
* **Probes.** `test_at_production_root.py` 7 passed (ABSENT data-protection file and QA register),
  `test_verification_plane.py` (34 passed in 17.54s) (missing port = ABSENT), `test_cp19_s196_levels.py`
  (8 passed in 149.98s (0:02:29)).
* **Residual.**
  1. Release-bound CRs (S1.9.8, S1.11.3, S1.17.4, S1.17.6, S1.18.4) are undecided.
  2. K7 has no production data, anchor or K4 composition.
  3. S1.15.2 and S1.17.9 are not started.
  4. The ws-d CP19-07 limitation "A still has to call verification_plane from the production runner" is **stale**:
     S1.9.6 composes it (`production.py`; `test_the_runner_cannot_be_composed_without_the_plane_or_with_stand_in_*`).
* **Status: PARTIAL.**

### CP20-01, CP21-01: recoverable, attributable approval decision
* **Root.** The decision and its attribution were committed separately. A crash left GRANTED with no reviewer.
* **Anchor.** Closure condition: recoverable attribution, CP23-04, and real owner evidence.
* **Touched.** `asmh/core/transitions.py:84-92` (`data_patch` in the event), `asmh/policy/approvals.py:193`
  (`decision_binding`) and 937-945. Transitions and approvals also changed in round 1-4 for FR-DT-01 (K5 validation)
  and FR-GT-05. CP23-04 extends settlement to requirement review.
* **Trust anchor.** The signed decision, verified against the reviewer register (owner); the committed decision
  event.
* **Probes.** `test_cp22_approval_atomicity.py`: **36 passed at b81a855** in 205 s. This is the exact-head local
  composed regression the reviewer asked for. It is local, not CI.

  | Probe | Test |
  |---|---|
  | ABSENT | crash at the decision commit |
  | OLDER COPY | a stale decision |
  | ALTERED WITH ITS OWN METADATA | `test_a_transition_data_patch_cannot_overwrite_what_the_record_holds`, unauthorised binding |
  | ALTERNATE PATH | concurrent processes |

  Also run: `test_cp20_qualification_recovery.py` (7 passed in 535.30s (0:08:55)).
* **Residual.** No authentic owner or human signature. A pre-fix unattributed approval stays revoked and re-asked.
* **Status: PARTIAL** for both.

### CP20-05, CP21-04 (with CP22-02): persistent execution identity and authentic resume
* **Root.** Resume did not bind the harness, environment or interpreter, and the environment was trusted on its own
  RECORD.
* **Anchor.** Closure condition: CP22-02, plus authentic resume and reconciliation.
* **Touched.** `asmh/evals/trial_resume.py` (`FORMAT` at 82, `begin` at 610, `resume` at 857, `_require_trusted` at
  544/636/887), `asmh/evals/execution_identity.py` (`checkout_identity` at 379, `interpreter_identity` at 669,
  `require_trusted` at 877), `asmh/evals/trusted_manifest.py` (CP23-02).
* **Trust anchor.** A runner-held HMAC key outside the state dir (runner account), `uv.lock` at the commit (dispatched
  ref), and `governance/interpreter-pin.txt` (owner).
* **Probes.** `test_cp22_execution_identity.py` (41 passed in 381.49s (0:06:21)), `test_cp23_trusted_manifest.py`
  (34 passed in 10.75s), `test_cp24_identity_closure.py` 22 passed, `test_cp20_trial_identity.py`
  (49 passed in 134.99s (0:02:14)), `test_cp21_trial_reconciliation.py` (12 passed in 2.12s).

  | Probe | Evidence |
  |---|---|
  | ABSENT | missing metadata or distribution |
  | EMPTY | empty site directory |
  | OLDER COPY | older lock, another reservation with the same short id |
  | ALTERED WITH ITS OWN METADATA | package+RECORD, forged dist-info |
  | ALTERNATE PATH | alternate venv, foreign sys.path |

* **Residual.**
  1. The pin source is the dispatched ref, not owner-protected.
  2. The runner privilege boundary is not separated (CP23-05).
  3. No authentic resume has run.
  4. Reconciliation is unsignable without OWNER_APPROVER.
* **Status: PARTIAL** for CP20-05, CP21-04 and CP22-02. The CP23-02 piece is PROPOSED_CORRECTED.

### CP20-06, CP21-05 (with CP22-01): aggregate budget and runner separation
* **Root.** The per-gateway budget gave each new gateway a fresh allowance, and incomplete usage settled low.
* **Anchor.** Closure condition: CP22-01, aggregate budget and runner separation.
* **Touched.** `asmh/security/reservation_registry.py` (`reserve` at 472, `settle` at 517, `account` at 559),
  `asmh/security/reservation_rules.py:257` (`allowance`), `asmh/security/gateway.py` (CP23-03),
  `asmh/security/model_routes.py`.
* **Trust anchor.** One registry file per reservation on the paid runner (runner account), and
  `governance/budget/model-spend.json` (owner).
* **Probes.** `test_cp22_aggregate_budget.py` (38 passed in 3.89s), `test_cp23_usage_completeness.py`
  (179 passed in 4.38s), `test_cp24_gateway_protocol.py` 100 passed, `test_model_routes.py`
  (17 passed in 0.53s), `test_cp20_budget_reservation.py` (12 passed in 1.83s),
  `test_cp21_reservation_authority.py` (80 passed in 6.16s), `test_cp21_paid_routes.py`
  (7 passed in 1.71s).

  | Probe | Evidence |
  |---|---|
  | ABSENT | unreadable ledger |
  | EMPTY | start-only answer |
  | OLDER COPY | closed or replayed reservation, replayed settlement |
  | ALTERED WITH ITS OWN METADATA | protocol-violating answers |
  | ALTERNATE PATH | second gateway, other clients, arm sessions |

* **Residual.**
  1. Cross-process protection depends on the single registry on the asmh-paid runner.
  2. The free/paid OS separation is not in place (CP23-05).
  3. Owner reconciliation of a reservation exhausted at its maximum is not possible.
  4. The ledger is read from the dispatched ref (N2-06).
* **Status: PARTIAL** for CP20-06, CP21-05 and CP22-01. The CP23-03 piece is PROPOSED_CORRECTED.

### CP22-03: the signed event-log checkpoint inventory could be stripped or rolled back
* **Root.** `log_anchor.checkpoints()` verified only the entries presented.
* **Anchor.** K1, Fcore-01; closure needs external monotonic authority (owner CR).
* **Touched.** `asmh/core/log_anchor.py` (`LogAnchor` at 159, `_check_anchor_doc` at 232, witness at 287-417,
  `open_for_start` at 583). **No change since checkpoint 23.**
* **Trust anchor.** The anchor MAC and the witness MAC share one key on the same account. No external monotonic
  authority.
* **Probes.** `test_cp23_anchor_inventory.py` (30 passed in 176.64s (0:02:56)).

  | Probe | Evidence |
  |---|---|
  | ABSENT | witness missing |
  | EMPTY | list emptied |
  | OLDER COPY | older snapshot is a rollback |
  | ALTERED WITH ITS OWN METADATA | entry removed with the MAC recomputed **cannot** be detected by whoever holds the key. A whole-state rollback of anchor, witness and store together is K1 and is not detectable. |
  | ALTERNATE PATH | wrong store |

* **Residual.** Whole-state rollback, an unanchored tail, and no production data protection plus anchor plus K4
  composition (K7).
* **Status: PARTIAL.**

### CP22-05 and CP22-04
See the grouped sections above (CP19-03 group, CP19-04 group). Both are **PARTIAL**.

---

## Status count (33 rows)

| Status | Count | Rows |
|---|---|---|
| PROPOSED_CORRECTED | 3 | CP23-02, CP23-03, CP23-04 |
| PARTIAL | 24 | CP23-01, CP23-05, CP23-06, CP18-01, CP18-08, CP19-03, CP19-04, CP19-05, CP19-07, CP20-01, CP20-03, CP20-04, CP20-05, CP20-06, CP21-01, CP21-02, CP21-03, CP21-04, CP21-05, CP22-01, CP22-02, CP22-03, CP22-04, CP22-05 |
| OPEN | 6 | CP16-02, CP16-03, CP17-01, CP17-03, CP17-06, CP18-03 |
| CLOSED / ACCEPTED | 0 | never set by the builder |

3 + 24 + 6 = 33 = 6 CP23 findings + 27 carried rows. Register mapping, since `tools/finding_register.py` has no
OPEN/PARTIAL/PROPOSED_CORRECTED vocabulary: PROPOSED_CORRECTED is CORRECTED ("awaiting review"), and PARTIAL and
OPEN are IN_PROGRESS. The pack's word is recorded in each entry's limitations.

## Earlier claims this pack did not find supported at b81a855

1. **Committed checklist counts.** `phase1-requirement-checklist.json` reports VALIDATED 31 (mandatory 20). At
   b81a855 the same tool reports DONE 0, EXECUTED 0, because every record binds 1bf8c5f and code changed after it. The
   committed counts are not the head's.
2. **Register builder status CORRECTED** for CP19-04, CP19-05, CP20-01, CP20-04, CP20-05, CP20-06, CP21-01, CP21-03,
   CP21-04, CP21-05, CP22-01, CP22-02 and CP22-04 (ws-exit), and CP18-01, CP19-03, CP19-05, CP19-07 (ws-d). The
   reviewer holds all of them PARTIAL with named remaining risks. The ws-exit entries are set to IN_PROGRESS in this
   commit, with a CP24 limitation line. The ws-d entries belong to D and are listed here for D, not edited.
3. **ws-d CP19-07 limitation** "A still has to call verification_plane from the production runner" is stale (S1.9.6).
4. **CP23-06 "every paid entry passes its reservation".** `tools/qualify_slice.py:328` passes none and relies on the
   dispatch's reservation. That is safe because the dispatch is checked, but the statement is broader than the code.
5. **Pre-fix evidence.** The CP23-01, CP23-03 and most CP23-06 new tests fail on the parent only from missing modules
   or APIs. Semantic failing-before for CP23-01 is the reviewer's probes, for CP23-03 this pack's `gw_probe.py`, and
   for CP23-06 one test only.
6. **CP23-01 execution evidence.** "Fabricated records do not count" holds only for a JUnit edited after ingest. A
   hand-written JUnit with correct provenance counts (the probe matrix above).
