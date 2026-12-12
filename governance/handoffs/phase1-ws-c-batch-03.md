# Phase 1, workstream C, batch 3: context manager (S1.8.1, S1.8.2, S1.8.3, S1.17.8)

Status: CANDIDATE_READY (builder handoff, no self-acceptance). Branch `phase1/ws-c-context`, stacked on
`phase1/ws-c-conformance`. Changes only `asmh/context/` plus shared `tests/` and `governance/`.

## Stories

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.8.1 Digest-addressed bundle builder with data-class filtering (FR-CX-01) | No tier 2/3 material, secrets or disallowed data classes in builder bundles. | `asmh/context/bundle.py` | `tests/dev/test_context_manager.py` (bundle tests, 27 parametrised exclusions, 200-example property) |
| S1.8.2 Continue, compact, reset; offloading; handoff template (FR-CX-02) | Strategy recorded per run; offloaded outputs referenced by path. | `asmh/context/strategy.py`; offloading in `asmh/adapters/shim.py` (batch 1) | strategy, guard, compaction and handoff tests; `tests/dev/test_k1_shim.py::test_output_above_the_cap_is_offloaded_with_a_preview` |
| S1.8.3 Loop detector and stuck caps (FR-CX-03) | Seeded loop detected and suspended. | `asmh/context/loop.py` | `test_seeded_loop_warns_on_the_third_repeat_and_suspends_on_the_fourth` and 4 more |
| S1.17.8 Artifact warm-start from the verified baseline (FR-CX-05) | New increment starts from baseline with empty conversation. | `asmh/context/warmstart.py` | `test_new_increment_starts_from_the_verified_baseline_with_an_empty_conversation`, `test_unverified_or_evidence_free_baseline_is_refused` |

## Behaviour

* **Bundle.** For builder, planner and research roles, the builder excludes: tier 2 and tier 3 tests, protected-suite
  content, the SECRET data class, text matching credential formats, private keys or registered canaries, data
  classes outside the routed model profile's `data_class_permissions`, and data classes the gateway policy refuses.
  The verifier role also never gets secrets. If a pinned item (objective, criteria, rules) would be excluded, the
  build fails, so a worker never silently loses its objective. Items are ordered as in C12.1. The bundle digest is
  the SHA-256 of the exact bytes served, so the K1 start check verifies the whole content (tested end to end with
  `BundleStore.resolve` as the adapter's bundle resolver). Every exclusion is returned with its reason. The default
  gateway policy refuses everything, so a caller must supply the real one.
* **Strategy.** The strategy comes from `context.strategy` (a name, or default / per_task_kind / per_model, with
  per_model taking priority), and a record with a digest is returned for the run. `ContextGuard` reads the
  provider-reported prompt tokens and falls back to a local estimate. Compaction is staged at 70, 80, 90 and 99 %,
  and a full compaction runs on a provider overflow error. Compaction itself is deterministic: system and verbatim
  items and the last 2 human messages stay as they are. Earlier stages collapse older tool observations to one
  line. The full stage archives the whole history to `.asmh/history/<n>.jsonl`, records the artifacts touched and
  drops the older unpinned turns; a summariser is optional, and without one nothing is invented. The reset handoff
  is the fixed template, filled from structured state with no model call.
* **Loop detector.** Fingerprint is sha256(tool, canonical args) over 20 calls. The third repeat queues a warning
  for the start of the next turn (delivered once); the fourth gives SUSPEND with LOOP_DETECTED. Three malformed
  responses in a row give MALFORMED_RESPONSES, and exceeding the wall-clock cap gives WALL_CLOCK_CAP.
* **Warm-start.** A new increment starts from a verified baseline. A baseline without evidence, or with evidence
  that fails to verify, is refused. The conversation is always empty; continuation is a separate optimisable
  strategy that stays off (phase 7 evaluation).

Research fidelity: P04 §2.3.2, §3.1 and App K.4 (staged compaction, offload with preview, handoff template), P26 R7
and A-P26-1 (reactive overflow), A-P04-1 (provider counts first, archive on full compaction), P22 App C (reminders
go at the start of the next turn), P26 R18 (stuck caps), P01 §4.3 (artifact warm-start separated from continuation).
Nothing is dropped. The dual memory, hints and reminders of FR-CX-04 are phase 5 (S5.1.5).

## Checks (local, 2026-12-12)

* `pytest tests/dev/test_context_manager.py`: 47 passed. lint-imports kept; pyflakes clean.
* Full regression `tools/run_tests.py`: 4,869 passed, 0 failed, 0 skipped (6 min 51 s, Docker grader image built). The
  run was on this commit plus the batch 4 work in progress in the tree (router and usage modules, which batch 3
  does not import); batch 4 repeats the full run on its own head.

## Integration points and limits

* The detector returns a verdict. Turning SUSPEND into the K2 suspension (T07/R05) and showing the preamble to the
  model is the job of the run loop in the shim and the first production adapter (S1.6.2, batch C6).
* The gateway per-data-class policy is workstream B (S1.5.4). Candidate items, with their tiers and protected flags,
  come from the digital thread and protected store (workstreams D and B); their tier labels are trusted inputs here.
* Nested repository context files (A-P26-2) are added when a tool first touches their subtree. That is a run-time
  concern of the adapter loop (C6); the bundle accepts them as PROJECT_RULES items.
* Secret detection matches known formats and canaries (precision over recall). The broker keeps real secrets out of
  the sandbox anyway (NFR-SE-01).
