# Checkpoint 24: changed-test audit (answer to the checkpoint 23 independent review)

Worker v5, branch `cp24-v5` (base 469654d). The review asked for this audit: every removed assertion/raises/skip/xfail line of the actual test diff, each classified with its reason; mutation evidence that the replaced or strengthened negatives fail on unfixed code and pass on the corrected code; old/new equivalence with real positive controls; and a check that protected tests did not change. Nothing here made a paid call or read a key, and no governance/ or .github/ file was edited.

## 1. Diff facts (reproduced)

| range | test files added | modified | deleted/renamed | removed lines matching `assert\|raises\|skip\|xfail` | new explicit skip/xfail in added lines |
|---|---|---|---|---|---|
| 36d7e25..1d081dd (checkpoint 23) | 31 | 59 | 0 | **74** (the reviewer's count) | 0 |
| 1d081dd..469654d (checkpoint 24 work) | 27 | 101 | 0 | **16** | 0 |

Commands:
- `git diff 36d7e25 1d081dd -U0 -- tests/ | grep '^-' | grep -v '^---' | grep -cE 'assert|raises|skip|xfail'` gives 74 (16 for the second range).
- `git diff --name-status <a> <b> -- tests/` gives A/M only.
- The skip/xfail scan was `grep -E 'pytest\.(skip|xfail|importorskip)|mark\.(skip|skipif|xfail)'` over the added lines, and it found nothing.

## 2. Classification summary

| class | 36d7e25..1d081dd | 1d081dd..469654d |
|---|---|---|
| MOVED (only relocated) | 0 | 0 (B14/B15 are partly moved, counted as WEAKENED) |
| STRENGTHENED | 22 | 6 |
| REPLACED-EQUIVALENT | 46 | 5 |
| OBSOLETE-WITH-REASON (approved finding / decision named) | 6 | 1 |
| **WEAKENED** | **0** | **4 (B2, B12, B14, B15), all restored** |
| total | 74 | 16 |

There are 4 WEAKENED items. Each one is restored with an equal or stronger assertion, and each restored negative sits next to a positive control, in the new file `tests/dev/test_cp24_changed_test_audit.py` (16 tests, all passing on 469654d + this commit):

- **W1** (B14, B15) `test_w1_positive_control_each_well_formed_shape_is_authorized` [impl, ops, job] and `test_w1_the_scheduler_guard_still_refuses_each_shape_the_k5_schema_now_refuses_first`.
  - Covers 9 shapes: no criteria, no criteria key, a legacy `req@2` ref, OPERATIONS on PROJECT_REQUEST, INCIDENT without an item, a bare-id job creator, a human principal, the wrong role, the wrong basis.
  - Each must be refused by `SchedulerGuards.task_authorized` with its AUTH-2/3/4 reason. That guard is the T01 guard that kept these tasks BLOCKED before checkpoint 24.
  - Why this was needed: the K5 write-time refusal (FR-DT-01) is stronger at the boundary, but a pre-K5 row, or a path that skips validation, reaches only the guard.
- **W2** (B2) `test_w2_a_released_hold_is_off_keeps_its_last_k5_class_and_no_longer_holds_the_scheduler` [memory, sqlite].
  - After release: `on_hold is False`, `hold_reason == "BUDGET"` (documented in asmh/sched/project.py `_set_hold`), and the value is a K5 enum value.
  - `project_not_on_hold` lets the project be scheduled again. A new hold replaces the class (INCIDENT), and the guard then holds (positive control).
- **W3** (B12) `test_w3_the_report_never_says_complete_in_any_form` restores `"complete" not in text.lower()` unchanged. Positive control: the report has DONE and PARTIAL rows.
- **W4** (gap found while auditing A26-A28) `test_w4_an_unsigned_retire_key_writes_nothing_and_the_owner_signed_one_replaces_the_lost_key`.
  - An unsigned `--retire-key --yes` exits rc 2 and names `--authorization`. The seal key stays absent, and `RA.retire_key(write=True)` without authorization raises `OWNER_AUTHORIZATION refused`.
  - Positive control: the owner-signed step gives rc 0 and the key is HELD.
  - The removed lines were positives that are kept with a signature, so this is not a weakening. The unsigned negative was asserted only for the other owner steps (test_cp23_archive_roots.py), so it was added here.

## 3. Every removed line, 36d7e25..1d081dd (74)

"replacement" is the file and start line of the hunk that replaces it at 1d081dd.

| # | old file:line | removed line | replacement | class | why legitimate / what replaces it |
|---|---|---|---|---|---|
| A1 | test_benchmark_env.py:411 | `assert parse_usage("application/json", json.dumps({"usage": u}).encode()) == want` | test_benchmark_env.py:419 | REPLACED-EQUIVALENT | Same `want`; the body is now a protocol-complete Messages answer because CP22-01 (cp23) books the full reserved maximum for incomplete usage. The removed input is now a negative in test_cp23_usage_completeness.py (mutation M2). |
| A2 | test_capability_register_limits.py:33 | `assert obligation_route(ob(), comp(), criteria_texts={}) == (BLACK_BOX_TEST, None)` | test_capability_register_limits.py:34 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A3 | test_capability_register_limits.py:34 | `assert obligation_route(ob(tier=1, ifs=("IF-LIB",)), comp(), criteria_texts={}) == (IN_PROCESS_TEST, None)` | test_capability_register_limits.py:34 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A4 | test_capability_register_limits.py:36 | `assert obligation_route(ob(), comp(py), criteria_texts={}) == (BLACK_BOX_TEST, None)` | test_capability_register_limits.py:37 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A5 | test_capability_register_limits.py:38 | `assert obligation_route(ob(fixtures=["an empty SQLite database file"]), comp(), criteria_texts={})[0] == BL...` | test_capability_register_limits.py:39 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A6 | test_capability_register_limits.py:61 | `assert unroutable(c, criteria_texts={}) == [why]` | test_capability_register_limits.py:62 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A7 | test_capability_register_limits.py:63 | `assert "no verification route" in route_problem_for_test({"mode": mode}, o, c, criteria_texts={})` | test_capability_register_limits.py:64 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A8 | test_cp19_03_side_effect_routing.py:35 | `assert obligation_route(ob(side=(text,)), comp(), criteria_texts={}) == (BLACK_BOX_TEST, None)` | test_cp19_03_side_effect_routing.py:36 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A9 | test_cp19_03_side_effect_routing.py:44 | `assert any(cls in w for w in unroutable({"interfaces": comp()["interfaces"], "test_obligations": [ob(side=(...` | test_cp19_03_side_effect_routing.py:45 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A10 | test_cp19_03_side_effect_routing.py:57 | `assert obligation_route(o, comp(), criteria_texts={}) == (BLACK_BOX_TEST, None)` | test_cp19_03_side_effect_routing.py:58 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A11 | test_cp19_03_side_effect_routing.py:58 | `assert "needs a BLACK_BOX test" in route_problem_for_test({"mode": "IN_PROCESS"}, o, comp(), criteria_texts...` | test_cp19_03_side_effect_routing.py:58 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A12 | test_cp19_03_side_effect_routing.py:64 | `assert obligation_route(dict(ob(side=()), tier=1), unserved, criteria_texts={})[0] is not None   # no side ...` | test_cp19_03_side_effect_routing.py:65 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A13 | test_cp19_convergence_cycles.py:45 | `assert len(esc) == 1 and esc[0].state == "REQUESTED"` | test_cp19_convergence_cycles.py:47 | STRENGTHENED | Same conjuncts plus `esc[0].data['project_id'] == p.prj`. The STALLED escalation is now a bounded persistent wait (cp23 pass 3, asmh/sched/convergence.py STALL_WAIT_KEY), so the subject filter names the wait record. |
| A14 | test_cp20_capability_routes_complete.py:44 | `assert obligation_route(cli(), comp(), criteria_texts={}) == (PRODUCT_JOURNEY, None)` | test_cp20_capability_routes_complete.py:45 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A15 | test_cp20_capability_routes_complete.py:45 | `assert obligation_route(cli(expected={"side_effects": [WD]}), comp(), criteria_texts={}) == (PRODUCT_JOURNE...` | test_cp20_capability_routes_complete.py:45 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A16 | test_cp20_capability_routes_complete.py:50 | `assert obligation_route(ob(tier=1, expected={"side_effects": [WD]}), comp(), criteria_texts={}) == (BLACK_B...` | test_cp20_capability_routes_complete.py:50 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A17 | test_cp20_capability_routes_complete.py:55 | `assert obligation_route(ob(tier=1, ifs=("IF-ADD",)), comp(), criteria_texts={}) == (IN_PROCESS_TEST, None)` | test_cp20_capability_routes_complete.py:55 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A18 | test_cp20_capability_routes_complete.py:91 | `assert unroutable(c, criteria_texts={}) == [why]` | test_cp20_capability_routes_complete.py:92 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A19 | test_cp20_capability_routes_complete.py:93 | `assert "no verification route" in route_problem_for_test({"mode": mode}, o, comp(), criteria_texts={})` | test_cp20_capability_routes_complete.py:94 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A20 | test_cp20_replay_authority.py:266 | `assert c["evidence_authority"] == "PASS" and c["classification"] == "STRENGTHENED"` | test_cp20_replay_authority.py:274 | STRENGTHENED | A bound positive refused by a new check is now NEW_CHECK_REFUSES_BOUND_POSITIVE. A second case asserts that legacy (no verified PASS) is still STRENGTHENED/UNCONFIRMED (FEVALS-05). |
| A21 | test_cp20_replay_authority.py:269 | `assert c["classification"] == "CORRECT_REJECTION" and c["evidence_authority"] == "EXCLUDED"` | test_cp20_replay_authority.py:281 | STRENGTHENED | FEVALS-05: an unsigned `defective_test` entry no longer turns the refusal into CORRECT_REJECTION. EXCLUDED is kept and the refusal blocks. Owner-signed release is in test_cp22d_replay_gate.py. |
| A22 | test_cp20_replay_authority.py:321 | `assert c["evidence_authority"] == "EXCLUDED" and c["classification"] == "UNCONFIRMED" and r["ok"]` | test_cp20_replay_authority.py:333 | STRENGTHENED | Inverted to fail-closed: `not r['ok']`, REGRESSION, `bound_positives == 0`, `gate_bound_positive` (FEVALS-05). Mutation M3. |
| A23 | test_cp21_cold_review_2_d.py:28 | `assert obligation_route(cli(expected={"side_effects": [effect]}), comp(), criteria_texts={}) == (PRODUCT_JO...` | test_cp21_cold_review_2_d.py:29 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A24 | test_cp21_cold_review_2_d.py:54 | `assert obligation_route(o, comp(), criteria_texts={})[0] == "BLACK_BOX_TEST"` | test_cp21_cold_review_2_d.py:55 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A25 | test_cp21_criteria_texts_routing.py:69 | `assert DS.capability_gaps(comp, criteria_texts={}) == []` | test_cp21_criteria_texts_routing.py:71 | REPLACED-EQUIVALENT | As above, using `NeutralTexts.bound(comp)` because a schema-valid compilation pins requirement versions (Fverify-01). Same `== []` / truthy expectations. |
| A26 | test_cp21_replay_seal.py:593 | `assert _replay_checks().main(["--retire-key", "--yes", str(root)]) == 0   # the owner replaces the lost key` | test_cp21_replay_seal.py:600 | REPLACED-EQUIVALENT | rc 0 kept. The owner's signed `--authorization` is now required (CP22-04). The unsigned negative was missing for retire_key, so it was added as W4 (mutation M7). |
| A27 | test_cp21_replay_seal.py:665 | `assert rc.main(["--retire-key", "--yes", str(root)]) == 0` | test_cp21_replay_seal.py:674 | REPLACED-EQUIVALENT | rc 0 kept. The owner's signed `--authorization` is now required (CP22-04). The unsigned negative was missing for retire_key, so it was added as W4 (mutation M7). |
| A28 | test_cp21_replay_seal.py:722 | `assert rc.main(["--retire-key", "--yes", str(root)]) == 0` | test_cp21_replay_seal.py:734 | REPLACED-EQUIVALENT | rc 0 kept. The owner's signed `--authorization` is now required (CP22-04). The unsigned negative was missing for retire_key, so it was added as W4 (mutation M7). |
| A29 | test_cp21_replay_seal.py:808 | `assert _replay_checks().main([str(run.tmp / "none")]) == 0` | test_cp21_replay_seal.py:825 | STRENGTHENED | CP22-04: a root the inventory never named was a vacuous pass and is now ROOT_UNKNOWN, rc 1, REPLAY: FAIL. Mutation M4. |
| A30 | test_cp21_replay_seal.py:809 | `assert "REPLAY GATE VACUOUS: 0 bound positives" in capsys.readouterr().out` | test_cp21_replay_seal.py:825 | STRENGTHENED | CP22-04: a root the inventory never named was a vacuous pass and is now ROOT_UNKNOWN, rc 1, REPLAY: FAIL. Mutation M4. |
| A31 | test_cp22_archive_inventory.py:500 | `assert rc == 0 and "FIRST_BOOTSTRAP" in out and "REPLAY: PASS (VACUOUS)" in out and seal_key.exists()` | test_cp22_archive_inventory.py:512 | STRENGTHENED | F-EVALS-01 R1-R3: the signed first bootstrap is recorded, but the gate stays rc 1 (NO_CHECKPOINT) until the owner checkpoints the chain head. Then it passes VACUOUS. Mutation M6. |
| A32 | test_cp22_archive_inventory.py:544 | `assert _main(capsys, "--record-inventory", "--yes", root)[0] == 2              # never over committed history` | test_cp22_archive_inventory.py:566 | STRENGTHENED | rc 2 kept, the specific refusal message is now asserted, and the call is owner-signed (CP22-04). |
| A33 | test_cp22_archive_inventory.py:568 | `assert _main(capsys, "--retire-archive", "nope", "--yes", root)[0] == 2         # only a committed archive` | test_cp22_archive_inventory.py:594 | STRENGTHENED | rc 2 kept, the specific refusal message is now asserted, and the call is owner-signed (CP22-04). |
| A34 | test_cp22_cold_review_archive_approvals.py:100 | `assert rc == 0 and "FIRST_BOOTSTRAP" in out and RA.VACUOUS in out, out` | test_cp22_cold_review_archive_approvals.py:106 | STRENGTHENED | F-EVALS-01 R1-R3: the signed first bootstrap is recorded, but the gate stays rc 1 (NO_CHECKPOINT) until the owner checkpoints the chain head. Then it passes VACUOUS. Mutation M6. |
| A35 | test_cp22_cold_review_archive_approvals.py:112 | `assert rc == 2 and "FIRST_BOOTSTRAP REFUSED" in out` | test_cp22_cold_review_archive_approvals.py:122 | STRENGTHENED | rc 2 + FIRST_BOOTSTRAP REFUSED kept and `not a new runner` added, even with the owner's signature. Mutation M5. |
| A36 | test_cp22_cold_review_archive_approvals.py:134 | `assert rc == 2 and "FIRST_BOOTSTRAP REFUSED" in out, out` | test_cp22_cold_review_archive_approvals.py:145 | STRENGTHENED | rc 2 + FIRST_BOOTSTRAP REFUSED kept and `not a new runner` added, even with the owner's signature. Mutation M5. |
| A37 | test_cp22_cold_review_identity.py:316 | `assert marker.exists()                                   # it did run: the gate must not pass it` | test_cp22_cold_review_identity.py:344 | OBSOLETE-WITH-REASON | CP22-02 (cp23): the gate starts `-I -S`, so the planted .pth no longer runs before the check. `marker.exists()` described the pre-fix behaviour and is inverted. The production negative (rc 1 + `zz_evil.pth` named in stderr, line 347) is unchanged. Note: `not marker.exists()` depends on the test's own `-I -S` invocation, which mirrors the workflow. |
| A38 | test_cp22_pass2.py:38 | `assert apath.exists() and LogAnchor(apath, KEY).checkpoints() == []` | test_cp22_pass2.py:47 | OBSOLETE-WITH-REASON | F-core-01 (cp23): the first start writes and anchors the store genesis. The expected checkpoints changed from `[]` to exactly `[1]`, which is an exact assertion. |
| A39 | test_cp22_route_all_needs.py:198 | `assert obligation_route(o, comp, criteria_texts={}) == (route, None), oid` | test_cp22_route_all_needs.py:208 | OBSOLETE-WITH-REASON | CP22-05 (cp22 independent review: an empty criteria map routed everything). The old positive was the defect. It is now `r is None and why.code == 'NEED_CRITERION_TEXT'`. Mutation M1. |
| A40 | test_cp22_route_all_needs.py:203 | `assert obligation_route(_ob(comp, "TO-CRIT-NO-TEXT"), comp, criteria_texts={}) == (BLACK_BOX_TEST, None)` | test_cp22_route_all_needs.py:212 | OBSOLETE-WITH-REASON | CP22-05 (cp22 independent review: an empty criteria map routed everything). The old positive was the defect. It is now `r is None and why.code == 'NEED_CRITERION_TEXT'`. Mutation M1. |
| A41 | test_cp22_route_all_needs.py:388 | `assert rec["outcome"] == "PASS", rec["problems"]` | test_cp22_route_all_needs.py:398 | OBSOLETE-WITH-REASON | CP22-05: system verification re-routes the expected obligations, so a hardware need is UNVERIFIABLE (named CP22-05 + hardware), never PASS. Mutation M17. |
| A42 | test_cr0022_capability_gap.py:68 | `assert DS.capability_gaps(c, criteria_texts={}) == []` | test_cr0022_capability_gap.py:74 | REPLACED-EQUIVALENT | As above, using `NeutralTexts.bound(comp)` because a schema-valid compilation pins requirement versions (Fverify-01). Same `== []` / truthy expectations. |
| A43 | test_cr0022_capability_gap.py:69 | `assert DS.capability_gaps(unroutable(w), criteria_texts={}) and DS.capability_gaps(w.compilation(), criteri...` | test_cr0022_capability_gap.py:74 | REPLACED-EQUIVALENT | As above, using `NeutralTexts.bound(comp)` because a schema-valid compilation pins requirement versions (Fverify-01). Same `== []` / truthy expectations. |
| A44 | test_cr0022_capability_gap.py:70 | `assert DS.capability_gaps(None, criteria_texts={}) == []` | test_cr0022_capability_gap.py:74 | REPLACED-EQUIVALENT | As above, using `NeutralTexts.bound(comp)` because a schema-valid compilation pins requirement versions (Fverify-01). Same `== []` / truthy expectations. |
| A45 | test_cr0022_disk_view.py:66 | `assert obligation_route(ob(), comp(), criteria_texts={}) == (BLACK_BOX_TEST, None)` | test_cr0022_disk_view.py:67 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A46 | test_cr0022_disk_view.py:67 | `assert "disk expectation" in route_problem_for_test({"mode": "BLACK_BOX"}, ob(), comp(), criteria_texts={})` | test_cr0022_disk_view.py:67 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A47 | test_cr0022_disk_view.py:68 | `assert route_problem_for_test({"mode": "BLACK_BOX", "disk": NONE_NEW}, ob(), comp(), criteria_texts={}) is ...` | test_cr0022_disk_view.py:67 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A48 | test_cr0022_disk_view.py:69 | `assert route_problem_for_test({"mode": "BLACK_BOX"}, ob(side=()), comp(), criteria_texts={}) is None` | test_cr0022_disk_view.py:67 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A49 | test_evidence.py:293 | `assert s.put(b"hello") == d and s.get(d) == b"hello"` | test_evidence.py:292 | REPLACED-EQUIVALENT | cp22d Fpolicy-05: every artifact write carries its data_class. The same write-once equalities are asserted. |
| A50 | test_integration_flow.py:1149 | `assert len(esc) == 1 and esc[0].state == "REQUESTED"                        # B's approval for the owner` | test_integration_flow.py:1181 | STRENGTHENED | Same conjuncts plus `esc[0].data['project_id'] == p.prj`. The STALLED escalation is now a bounded persistent wait (cp23 pass 3, asmh/sched/convergence.py STALL_WAIT_KEY), so the subject filter names the wait record. |
| A51 | test_integration_flow.py:1674 | `assert len([a for a in p.listing("approval") if a.data["kind"] == "REVIEW"]) == 1` | test_integration_flow.py:1708 | REPLACED-EQUIVALENT | Count still exactly 1 for design reviews (subject type artifact). The C06.7 requirement review is a separate REVIEW approval added in cp23. |
| A52 | test_production_runner.py:764 | `assert seen["qualification"] == w.test_review.problems` | test_production_runner.py:804 | STRENGTHENED | Fcold-04: the gate is the runner's own `_qualification`. The test now proves it includes the test-review problems AND the requirement-review re-verification. Mutation M8. |
| A53 | test_run31_requirement_versions.py:85 | `assert other not in job["plan"].criteria and rid2 not in job["requirement_versions"]` | test_run31_requirement_versions.py:85 | STRENGTHENED | CP22-05: the job used to drop the draft criterion silently and verify the rest. Now the whole job is refused (`PolicyDenied` matching `CP22-05.*<criterion>`), and the draft criterion is still never run. Mutation M10. |
| A54 | test_run_archive_replay.py:142 | `assert r["ok"] and {x["classification"] for x in r["refusals"]} == {"UNCONFIRMED"}` | test_run_archive_replay.py:143 | STRENGTHENED | FEVALS-05: unsigned invalidation entries release nothing. `r['ok']` became `not r['ok']` (REGRESSION / NEW_CHECK_REFUSES_BOUND_POSITIVE), which fails closed. |
| A55 | test_run_archive_replay.py:145 | `assert {x["classification"] for x in replay(root, invalidations=inv)["refusals"]} == {"CORRECT_REJECTION"}` | test_run_archive_replay.py:146 | STRENGTHENED | FEVALS-05: unsigned invalidation entries release nothing. `r['ok']` became `not r['ok']` (REGRESSION / NEW_CHECK_REFUSES_BOUND_POSITIVE), which fails closed. |
| A56 | test_run_archive_replay.py:153 | `assert r["ok"] and r["refusals"] and {x["classification"] for x in r["refusals"]} == {"STRENGTHENED"}` | test_run_archive_replay.py:156 | STRENGTHENED | FEVALS-05: unsigned invalidation entries release nothing. `r['ok']` became `not r['ok']` (REGRESSION / NEW_CHECK_REFUSES_BOUND_POSITIVE), which fails closed. |
| A57 | test_run_archive_replay.py:212 | `assert replay_checks.main(["--first-bootstrap", str(tmp_path / "archive")]) == 0` | test_run_archive_replay.py:218 | STRENGTHENED | CP22-04 + F-EVALS-01: a signed bootstrap needs an owner checkpoint before a pass, and an unknown root is ROOT_UNKNOWN / FAIL and creates nothing (was rc 0, NO_ARCHIVE). |
| A58 | test_run_archive_replay.py:214 | `assert replay_checks.main([str(tmp_path / "none")]) == 0      # an archive root this runner never committed to` | test_run_archive_replay.py:218 | STRENGTHENED | CP22-04 + F-EVALS-01: a signed bootstrap needs an owner checkpoint before a pass, and an unknown root is ROOT_UNKNOWN / FAIL and creates nothing (was rc 0, NO_ARCHIVE). |
| A59 | test_run_archive_replay.py:216 | `assert "NO_ARCHIVE" in out and "nothing to replay" in out` | test_run_archive_replay.py:231 | STRENGTHENED | CP22-04 + F-EVALS-01: a signed bootstrap needs an owner checkpoint before a pass, and an unknown root is ROOT_UNKNOWN / FAIL and creates nothing (was rc 0, NO_ARCHIVE). |
| A60 | test_structural_conformance.py:236 | `assert resp.status == 400 and _only_output_invalid(store, r, seen, resp)` | test_structural_conformance.py:324 | STRENGTHENED | `only_output_invalid` checks status 400 + OUTPUT_INVALID, exactly 3 events (R13 with issues, coupled task transition, one rejection log), only the run+task projections changed, and only their outbox items. Stricter than `_only_output_invalid`. |
| A61 | test_structural_conformance.py:242 | `assert resp.status == 400 and state_digest(store) == before` | test_structural_conformance.py:327 | REPLACED-EQUIVALENT | Same comparison (`before` is now a Snapshot; `.digest` is the old tuple). |
| A62 | test_structural_conformance.py:266 | `assert resp.status in (400, 409) and state_digest(store) == before, resp.status` | test_structural_conformance.py:351 | REPLACED-EQUIVALENT | LLD C03.3 + owner decision 2026-12-18 (F-runtime-03): a 409 lease refusal (STALE_FENCING_TOKEN / LEASE_EXPIRED / LEASE_REVOKED) appends exactly one `request.rejected` event for this run/endpoint/status/reason and nothing else. Every other refusal must still leave `state_digest` identical (`refused_with_only_its_log`). Mutation M12. |
| A63 | test_structural_conformance.py:311 | `assert resp.status in (401, 409) and state_digest(store) == before, (endpoint, resp.status)` | test_structural_conformance.py:432 | REPLACED-EQUIVALENT | LLD C03.3 + owner decision 2026-12-18 (F-runtime-03): a 409 lease refusal (STALE_FENCING_TOKEN / LEASE_EXPIRED / LEASE_REVOKED) appends exactly one `request.rejected` event for this run/endpoint/status/reason and nothing else. Every other refusal must still leave `state_digest` identical (`refused_with_only_its_log`). Mutation M12. |
| A64 | test_structural_conformance.py:591 | `assert state_digest(s) == before, ("refusal had an effect", endpoint, tok, resp.status)` | test_structural_conformance.py:714 | REPLACED-EQUIVALENT | LLD C03.3 + owner decision 2026-12-18 (F-runtime-03): a 409 lease refusal (STALE_FENCING_TOKEN / LEASE_EXPIRED / LEASE_REVOKED) appends exactly one `request.rejected` event for this run/endpoint/status/reason and nothing else. Every other refusal must still leave `state_digest` identical (`refused_with_only_its_log`). Mutation M12. |
| A65 | test_verifier_capabilities.py:39 | `assert obligation_route(ob(), comp(), criteria_texts={}) == (BLACK_BOX_TEST, None)` | test_verifier_capabilities.py:40 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A66 | test_verifier_capabilities.py:44 | `assert obligation_route(o, comp(), criteria_texts={}) == (PRODUCT_JOURNEY, None)` | test_verifier_capabilities.py:45 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A67 | test_verifier_capabilities.py:48 | `assert obligation_route(ob("TO-LIB", tier=1, ifs=("IF-LIB",), crit=(f"{R}.AC4",)), comp(), criteria_texts={...` | test_verifier_capabilities.py:49 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A68 | test_verifier_capabilities.py:80 | `assert route_problem_for_test({"mode": "BLACK_BOX"}, ob(), c, criteria_texts={}) is None` | test_verifier_capabilities.py:81 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A69 | test_verifier_capabilities.py:81 | `assert "BLACK_BOX" in route_problem_for_test({"mode": "IN_PROCESS"}, ob(), c, criteria_texts={})` | test_verifier_capabilities.py:81 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A70 | test_verifier_capabilities.py:84 | `assert "no verification route" in route_problem_for_test({"mode": "BLACK_BOX"}, ob(trigger="EVENT"), c, cri...` | test_verifier_capabilities.py:84 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A71 | test_verifier_capabilities.py:99 | `assert route_problem_for_test({"mode": "BLACK_BOX"}, o, comp(), criteria_texts={}) is None` | test_verifier_capabilities.py:100 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A72 | test_verifier_capabilities.py:103 | `assert obligation_route(ob(ifs=("GET /add",)), comp(), criteria_texts={}) == (BLACK_BOX_TEST, None)` | test_verifier_capabilities.py:104 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A73 | test_verifier_capabilities.py:108 | `assert obligation_route(ob(ops=("RAISES",)), comp(), criteria_texts={}) == (BLACK_BOX_TEST, None)` | test_verifier_capabilities.py:109 | REPLACED-EQUIVALENT | `criteria_texts={}` -> `NEUTRAL_TEXTS` (tests/dev/cp23_neutral_texts.py: every criterion approved, given/when/then adds no need). Same expected route or same refusal text. CP22-05 makes `{}` a refusal (NEED_CRITERION_TEXT). Equivalence run: the new files pass on pre-fix code 36d7e25 (149/149), and the old files fail on 469654d only on the positive routes, with NEED_CRITERION_TEXT (22 failed / 127 passed). Mutation M1. |
| A74 | test_verify_build_jobs.py:120 | `assert cur.source_commit is None and cur.artifact_digests == frozenset() and cur.environment_digest is None` | test_verify_build_jobs.py:165 | OBSOLETE-WITH-REASON | Fverify-03: the environment digest is the live one (required port) and never a job record's. The old `None` came from the removed record fallback. Now `== b.versions_env()`. Mutation M9. |

## 4. Every removed line, 1d081dd..469654d (16)

| # | old file:line | removed line | replacement (469654d) | class | why legitimate / what replaces it |
|---|---|---|---|---|---|
| B1 | test_api_cli.py:163 | `assert code == 0 and p["on_hold"] is True and p["hold_reason"] == "budget review"` | test_api_cli.py:165 | STRENGTHENED | hold_reason is the K5 class (`BUDGET`) and the text moved to hold_detail (FR-DT-01). Both are asserted. |
| B2 | test_api_cli.py:174 | `assert p["on_hold"] is False and p["hold_reason"] is None` | test_api_cli.py:177 | WEAKENED -> RESTORED | WEAKENED: `hold_reason is None` after release was dropped with no replacement. Restored as W2: release keeps the last K5 class exactly (`BUDGET`, a K5 enum value), and the hold guard reads on_hold only. A new hold replaces the class. Mutations M16, M16b. |
| B3 | test_cp21_product_qualification_packet.py:260 | `assert {a.entity_id for a in mt.approvals("GRANTED")} == granted1` | test_cp21_product_qualification_packet.py:259 | STRENGTHENED | AT-FR-GT-05 (cp24 r3): earlier grants are now STALE in the evidence transaction. The test asserts GRANTED == [] and STALE >= granted1, which is stronger than 'stay GRANTED but do not qualify'. Mutation M21. |
| B4 | test_cp21_product_qualification_packet.py:262 | `assert len(probs) == 2 and all("was not shown candidate evidence" in x or "superseded" in x for x in probs)...` | test_cp21_product_qualification_packet.py:263 | REPLACED-EQUIVALENT | Same count of problems (2) and the same subject. The message changed because the cause is now 'no qualifying human TEST_REVIEW' (grants STALE, B3). B6 also gains `approvals('GRANTED') == []`. |
| B5 | test_cp21_product_qualification_packet.py:264 | `assert mt.port.problems(mt.p.prj) == [] and len(mt.approvals("GRANTED")) == 4` | test_cp21_product_qualification_packet.py:265 | REPLACED-EQUIVALENT | `problems == []` kept. GRANTED is 2 because the 2 earlier grants are STALE (B3), not 4. |
| B6 | test_cp21_product_qualification_packet.py:295 | `assert len(probs) == 2 and all("was not shown candidate evidence" in x or "superseded" in x for x in probs)...` | test_cp21_product_qualification_packet.py:297 | REPLACED-EQUIVALENT | Same count of problems (2) and the same subject. The message changed because the cause is now 'no qualifying human TEST_REVIEW' (grants STALE, B3). B6 also gains `approvals('GRANTED') == []`. |
| B7 | test_integration_flow.py:1550 | `assert impl.data["created_by"] == tid and [i["action"]["type"] for i in decide.inputs] == ["proposal.commit"]` | test_integration_flow.py:1554 | STRENGTHENED | created_by is a K5 principal: exact `{id, kind}` instead of a bare id (FR-DT-01). |
| B8 | test_integration_flow.py:3837 | `assert edges == ["implements", "realises", "verifies"], edges` | test_integration_flow.py:3859 | STRENGTHENED | FR-DT-02 (cp24 r2): the exact edge list now also has approves + derives. |
| B9 | test_planner_admission.py:133 | `assert thaw(b.data["depends_on"]) == [a.entity_id] and a.data["created_by"] == w.planner` | test_planner_admission.py:137 | STRENGTHENED | created_by is a K5 principal: exact `{id, kind}` instead of a bare id (FR-DT-01). |
| B10 | test_project_lifecycle.py:136 | `assert c.state == "PENDING" and c.data["created_by"] == "asmh-control-plane"` | test_project_lifecycle.py:144 | STRENGTHENED | created_by is a K5 principal: exact `{id, kind}` instead of a bare id (FR-DT-01). |
| B11 | test_requirement_checklist.py:21 | `assert r["status"] != "DONE" and "not mapped" in r["open_reasons"][0], r` | test_requirement_checklist.py:21 | REPLACED-EQUIVALENT | Same requirement (status != DONE and a 'not mapped' reason). The per-AT hold reason now comes first (test_a_row_the_per_at_pass_holds_is_never_done_and_says_what_blocks_it). |
| B12 | test_requirement_checklist.py:26 | `assert "DONE" in text and "PARTIAL" in text and "complete" not in text.lower()` | test_requirement_checklist.py:49 | WEAKENED -> RESTORED | WEAKENED: relaxed to a regex that lets 'completed'/'completion'/'_complete' through, although the strict line still holds on 469654d. Restored unchanged as W3 (mutation M20). |
| B13 | test_role_sandbox.py:283 | `assert seen["run_api:own_run_admitted"] == "503" and seen["run_api:stale_fencing"] == "409"` | test_role_sandbox.py:285 | OBSOLETE-WITH-REASON | S1.4.4: the 503 was the stub stage (no handler composed). The real run endpoint answers 200, with stale 409 unchanged. New tests: test_at_fr_pol_07_... (lease renewed, wrong lease 409 renews nothing), the TLS 1.3-only test, and the wrong-status cell (`expect: 503` must fail). |
| B14 | test_scheduler.py:111 | `assert {w.state("task", t) for t in (old_version, no_criteria, missing_criterion, unreferenced_req,` | test_scheduler.py:120 | WEAKENED -> RESTORED | WEAKENED (scheduler coverage): 6 shapes were MOVED to `pytest.raises(EntitySchemaViolation)` at write (test_scheduler.py:113-117, 200-207, mutation M13), but the scheduler guard that kept them BLOCKED still carries those checks and was no longer tested. Restored as W1 (9 shapes + 3 positive controls; mutations M14, M15, M18, M19). |
| B15 | test_scheduler.py:197 | `assert {w.state("task", t) for t in (ops_bad, job_bad, job_bare_id, job_human, job_wrong_role,` | test_scheduler.py:210 | WEAKENED -> RESTORED | WEAKENED (scheduler coverage): 6 shapes were MOVED to `pytest.raises(EntitySchemaViolation)` at write (test_scheduler.py:113-117, 200-207, mutation M13), but the scheduler guard that kept them BLOCKED still carries those checks and was no longer tested. Restored as W1 (9 shapes + 3 positive controls; mutations M14, M15, M18, M19). |
| B16 | test_transitions.py:163 | `assert eng.create("task", t, project_id=PRJ, actor=ACTOR, idempotency_key="create").replayed` | test_transitions.py:167 | REPLACED-EQUIVALENT | Same `.replayed`. The create carries K5 task data (FR-DT-01 schema at write). |

## 5. Mutation / fault-injection evidence (22 mutations)

Method:
- Scratch worktree `git worktree add --detach /tmp/w24-v5-mut 469654d`, plus the new test file.
- For each row: apply ONE production edit (the reverted or broken fix, listed in Appendix A), then run `PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp24venv/bin/python -m pytest -q -x -p no:cacheprovider --basetemp=/tmp/v5mut-<id>m <test>`.
- Then `git checkout -- <file>` and run the same command again on clean 469654d.
- Docker was started as the brief says (the verify_build_jobs and product-qualification fixtures need the executor image).
- The scratch worktree was removed afterwards (`git worktree remove --force /tmp/w24-v5-mut`).

Results:
- Every mutated run failed on an assertion or an expected-raise.
- None failed on an ImportError or ModuleNotFoundError (the script checked every E line).
- Every clean run passed.

| id | production file | broken fix | test | mutated: failing assertion | import error | clean 469654d |
|---|---|---|---|---|---|---|
| M1 | asmh/verify/capabilities.py | CP22-05: empty criteria_texts routes again (pre-fix) | test_cp22_route_all_needs.py::test_absent_criteria_texts_route_nothing_and_keep_every_contract_need | rc 1: `AssertionError: ('TO-API-BY-OPERATION', None); assert ('BLACK_BOX_TEST' is None)` | no | rc 0: 1 passed in 2.21s |
| M2 | asmh/security/gateway.py | CP22-01: a JSON answer without stop_reason settles below the maximum | test_cp23_usage_completeness.py::test_incomplete_invalid_or_unsupported_json_books_the_maximum | rc 1: `AssertionError: booked 8e-05 below the maximum 0.03524875; assert 8e-05 >= (0.03524875 - 1e-12)` | no | rc 0: 41 passed in 0.98s |
| M3 | asmh/evals/run_archive.py | FEVALS-05: an unsigned invalidation entry releases the refusal | test_cp20_replay_authority.py::test_invalidated_evidence_is_excluded | rc 1: `AssertionError: assert ('EXCLUDED' == 'EXCLUDED'; ` | no | rc 0: 1 passed in 3.49s |
| M4 | asmh/evals/run_archive.py | CP22-04: an archive root the inventory never named is read as no history | test_cp21_replay_seal.py::test_a_replay_with_no_bound_positive_says_the_gate_is_vacuous | rc 1: `AssertionError: assert ('ROOT_UNKNOWN (blocking)' in 'REPLAY ROOT: none (sha256:00eab1d4c3f363c5) [given]: inventory VALID, 0 committed, 0 replayed archive(s), 0 case(s), ... then add it to governance/archive-chain-checkpoints.json on governance/phase1-cont...` | no | rc 0: 1 passed in 3.29s |
| M5 | asmh/evals/run_archive.py | C1-05/CP22-04: a first bootstrap is recorded over existing archive authority | test_cp22_cold_review_archive_approvals.py::test_a_genuinely_new_runner_bootstraps_only_through_the_explicit_owner_step | rc 1: `assert (2 == 2 and 'FIRST_BOOTSTRAP REFUSED' in "REPLAY: FIRST_BOOTSTRAP REFUSED: OWNER_AUTHORIZATION refused for first_bootstrap: bound to another inventory (the run...on); bound to another witness (the runner's witness changed since the dry run, or anothe...` | no | rc 0: 1 passed in 3.61s |
| M6 | asmh/evals/replay_gate.py | F-EVALS-01 R1-R3: gate pass recorded without an owner-signed chain checkpoint | test_cp22_archive_inventory.py::test_a_first_bootstrap_is_permitted_and_reported_vacuous | rc 1: `assert (0 == 1)` | no | rc 0: 1 passed in 3.44s |
| M7 | asmh/evals/run_archive.py | CP22-04: owner archive steps accepted with no signed authorization | test_cp24_changed_test_audit.py::test_w4_an_unsigned_retire_key_writes_nothing_and_the_owner_signed_one_replaces_the_lost_key | rc 1: `Failed: DID NOT RAISE InventoryError` | no | rc 0: 1 passed in 3.40s |
| M8 | asmh/evals/production.py | Fcold-04: the runner's gate is only the test review (requirement review not re-verified) | test_production_runner.py::test_the_runner_composes_the_qualification_port_as_human_worker_and_gate | rc 1: `AssertionError: assert ('test review open' in ['test review open'] and False); +  where False = any(<generator object test_the_runner_composes_the_qualification_port_as_human_worker_and_gate.<locals>.<genexpr> at 0x7f5f8c10d970>)` | no | rc 0: 1 passed in 2.02s |
| M9 | asmh/verify/build_jobs.py | Fverify-03: environment currency from the job record (pre-fix fallback) | test_verify_build_jobs.py::test_versions_name_no_candidate_for_a_job_of_another_run | rc 1: `AssertionError: assert (None == 'sha256:8f4ac86368775c738142f01af3011e4d97a9c9552ceb993248009faff25646b3'); +  where None = CurrentVersions(requirements={'req_01MA666KN6J4XSSQECMSDAP13X': 1}, source_commit=None, artifact_digests=frozenset(), ... policy_bund...` | no | rc 0: 1 passed in 3.97s |
| M10 | asmh/verify/build_jobs.py | CP22-05: a job whose obligation maps a draft criterion is built (criterion silently dropped) | test_run31_requirement_versions.py::test_a_criterion_of_a_requirement_that_is_not_approved_is_never_run | rc 1: `Failed: DID NOT RAISE PolicyDenied` | no | rc 0: 1 passed in 3.43s |
| M11 | asmh/adapters/endpoints.py | F-runtime-03: a malformed result behind a bad token/lease fails the run | test_structural_conformance.py::test_str03_a_malformed_result_behind_a_bad_token_or_lease_changes_nothing | rc 1: `AssertionError: refusal 400 had an effect; assert 'refusal 400 had an effect' is None` | no | rc 0: 16 passed in 6.56s |
| M12 | asmh/adapters/runflow.py | LLD C03.3 / owner 2026-12-18: a lease refusal has an effect beyond its one rejection log | test_structural_conformance.py::test_str03_every_runtime_endpoint_refuses_a_bad_fencing_token | rc 1: `AssertionError: refusal 409 STALE_FENCING_TOKEN must log exactly one rejection: [('request.rejected', 'run_01MA667CYZ6048VR30PYDJ4EW7'), ('request.rejected', 'run_01MA667CYZ6048VR30PYDJ4EW7')]; assert "refusal 409 STALE_FENCING_TOKEN must log exactly one re...` | no | rc 0: 60 passed in 17.92s |
| M13 | asmh/core/entities.py | FR-DT-01: a non-K5 task is written (schema check off for task) | test_scheduler.py::test_specification_bound_task_needs_the_approved_current_version_and_its_criteria | rc 1: `Failed: DID NOT RAISE EntitySchemaViolation` | no | rc 0: 1 passed in 1.43s |
| M14 | asmh/sched/scheduler.py | AUTH-4 role check removed from the scheduler guard | test_cp24_changed_test_audit.py::test_w1_the_scheduler_guard_still_refuses_each_shape_the_k5_schema_now_refuses_first | rc 1: `AssertionError: ('job_wrong_role', ''); assert (True is False)` | no | rc 0: 9 passed in 2.12s |
| M15 | asmh/sched/scheduler.py | AUTH-2 empty-criteria check removed from the scheduler guard | test_cp24_changed_test_audit.py::test_w1_the_scheduler_guard_still_refuses_each_shape_the_k5_schema_now_refuses_first | rc 1: `AssertionError: ('no_criteria', ''); assert (True is False)` | no | rc 0: 9 passed in 1.94s |
| M16 | asmh/sched/project.py | release clears the K5 hold class to null (not a K5 enum value) | test_cp24_changed_test_audit.py::test_w2_a_released_hold_is_off_keeps_its_last_k5_class_and_no_longer_holds_the_scheduler | rc 1: `assert (1 == 0)` | no | rc 0: 2 passed in 3.83s |
| M17 | asmh/verify/system.py | CP22-05: system verification PASSes an obligation with no current route | test_cp22_route_all_needs.py::test_qualification_keeps_the_supported_route_and_never_qualifies_a_hardware_need | rc 1: `AssertionError: {'project_id': 'prj_01MA668PZCF07YS0ECVJ2PVZRY', 'request_id': 'art_01MA668RDHSYTWDW1YT8C4R6B5', 'by': 'asmh-verification-controller', 'candidate': 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', ...}; assert ('PASS' == 'UNVERIFIABLE'` | no | rc 0: 1 passed in 6.56s |
| M18 | asmh/sched/scheduler.py | AUTH-3 item check weakened in the scheduler guard | test_cp24_changed_test_audit.py::test_w1_the_scheduler_guard_still_refuses_each_shape_the_k5_schema_now_refuses_first | rc 1: `AssertionError: ('ops_incident_without_item', ''); assert (True is False)` | no | rc 0: 9 passed in 2.25s |
| M19 | asmh/sched/scheduler.py | AUTH-4 accepts a bare-id creator or a human principal (pre-K5 principal check) | test_cp24_changed_test_audit.py::test_w1_the_scheduler_guard_still_refuses_each_shape_the_k5_schema_now_refuses_first | rc 1: `AssertionError: ('job_bare_id', ''); assert (True is False)` | no | rc 0: 9 passed in 2.08s |
| M16b | asmh/sched/project.py | release rewrites the hold class (K5-valid but not the hold's class) | test_cp24_changed_test_audit.py::test_w2_a_released_hold_is_off_keeps_its_last_k5_class_and_no_longer_holds_the_scheduler | rc 1: `AssertionError: {'created_at': '2026-12-19T03:42:19.352Z', 'created_by': {'id': 'ada', 'kind': 'human'}, 'data_class': 'SPEC', 'hold_detail': 'budget review', ...}; assert (False is False and 'HUMAN' == 'BUDGET'` | no | rc 0: 2 passed in 3.40s |
| M20 | tools/requirement_checklist.py | report says completed | test_cp24_changed_test_audit.py::test_w3_the_report_never_says_complete_in_any_form | rc 1: `AssertionError: assert 'complete' not in '# phase 1 r...done \| - \|\n'; ` | no | rc 0: 1 passed in 1.94s |
| M21 | asmh/sched/composition.py | AT-FR-GT-05: a live approval is not marked STALE when its subject is re-recorded | test_cp21_product_qualification_packet.py::test_a_later_repair_needs_a_new_generation_and_earlier_grants_stop_qualifying | rc 1: `AssertionError: assert ([Projection(e... last_seq=89)] == []; ` | no | rc 0: 1 passed in 22.95s |

Reading the table:
- **M16** shows that a release writing `hold_reason: null` is refused by the K5 project schema, so the CLI returns code 1 at the release step (`assert code == 0`). **M16b** shows the K5-valid but wrong class is caught by the exact `== "BUDGET"` assertion.
- **M5** and **M4** show defence in depth. With the "not a new runner" check removed (M5), the signed authorization's inventory/witness binding still refuses the bootstrap. With ROOT_UNKNOWN removed (M4), the missing owner checkpoint still blocks the gate pass. In both cases the test fails on its specific message assertion, so neither layer can be removed silently.
- **M7**: the CLI path refuses unsigned retire-key itself (rc 2 still holds). The API-level bypass is caught by the `pytest.raises(InventoryError)` in W4.

Mutation coverage of the checkpoint 22/23 finding tests:
- CP22-01: M2
- CP22-04: M4, M5, M7
- CP22-05: M1, M10, M17
- F-EVALS-01: M6
- FEVALS-05: M3
- Fcold-04: M8
- Fverify-03: M9
- F-runtime-03 / LLD C03.3: M11, M12
- FR-DT-01: M13
- AT-FR-GT-05: M21
- The restored W1-W3: M14, M15, M16, M16b, M18, M19, M20

Not mutated (named, not hidden):
- **A37 (CP22-02 `-I -S`)**: the flag is in the workflow and the test harness, not in an `asmh/` function, and the fixture builds a full venv.
- **A38 (F-core-01 genesis)**: skipping `_write_genesis` makes the bootstrap raise Conflict before the assertion, so the failure would not be for the intended reason.
- **A13/A50 (persistent-wait subject)**: the change is a re-keying, not a guard.

## 6. Old/new equivalence with positive controls (the `criteria_texts={}` -> `NEUTRAL_TEXTS` substitution, 46 of the 74 lines)

- **New tests on OLD production.** Scratch worktree at 36d7e25 plus `tests/dev/cp23_neutral_texts.py`, with the 1d081dd versions of test_capability_register_limits, test_cp19_03_side_effect_routing, test_cp20_capability_routes_complete, test_cp21_cold_review_2_d, test_cr0022_disk_view and test_verifier_capabilities.
  - Result: **149 passed, 0 failed.**
  - On the pre-fix router, NEUTRAL_TEXTS gives exactly the routes and refusals the old `{}` gave. This is the positive control: the substitution changed no expectation.
- **Old tests on NEW production.** The 36d7e25 versions of the same six files run on 469654d.
  - Result: **22 failed, 127 passed.**
  - Every failure is a positive route now refused with NEED_CRITERION_TEXT (`assert (None, "TO-...: criteria [...] are not current APPROVED criteria ...") == ('BLACK_BOX_TEST', None)` and similar).
  - Every negative (`unroutable == [why]`, `"no verification route" in ...`) still passes. So the substitution is required by CP22-05 and kept every negative.
- Both scratch worktrees were removed.

## 7. Protected tests unchanged (36d7e25..469654d)

- `python3 tools/check_protected_paths.py <a> <b>` printed `protected paths: unchanged` for 36d7e25..1d081dd, 1d081dd..469654d and 36d7e25..469654d.
- The PROTECTED list it checks is design/baseline/, design/baseline.lock.json, implementation/, acceptance/, evidence/, governance/approvals/ and governance/verdicts/.
- `git diff --stat 36d7e25 469654d -- design/ evals/ acceptance/ implementation/ evidence/` is empty. That covers the frozen AT catalogue in design/baseline, the sealed eval corpus, and the protected acceptance tests (`acceptance/` does not exist in the tree).
- No test file was deleted or renamed in either range.
- Outside tests, for the owner's attention: 8 `.github/workflows/*.yml` files (CODEOWNERS `/.github/`, not in check_protected_paths' list) changed in 36d7e25..1d081dd, all in commit f9c4059 ("Checkpoint 23: runner separation ... owner added the label 2026-12-18 15:18 UTC"). They are not tests and are out of scope here. They went through the owner path recorded in that commit message, and this audit did not verify that.

## 8. Verification of this commit

- `PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp24venv/bin/python -m pytest -q -p no:cacheprovider tests/dev/test_cp24_changed_test_audit.py tests/dev/test_scheduler.py tests/dev/test_api_cli.py tests/dev/test_requirement_checklist.py` gave 48 passed.
- `/tmp/cp7/.venv/bin/lint-imports` exited 0 (1 contract kept).
- No production file was changed by this audit.

## Appendix A: the exact mutations

- **M1** `asmh/verify/capabilities.py`: CP22-05: empty criteria_texts routes again (pre-fix)
  - replace:
    ```
    unknown = sorted({c for c in crit if c not in criteria_texts})
    ```
  - with:
    ```
    unknown = sorted({c for c in crit if criteria_texts and c not in criteria_texts})
        if not criteria_texts: return None
    ```
- **M2** `asmh/security/gateway.py`: CP22-01: a JSON answer without stop_reason settles below the maximum
  - replace:
    ```
        if not isinstance(stop, str) or not stop:
            raise _Bad(INCOMPLETE, "the message has no stop_reason (not a final message)")
    ```
  - with:
    ```
        pass
    ```
- **M3** `asmh/evals/run_archive.py`: FEVALS-05: an unsigned invalidation entry releases the refusal
  - replace:
    ```
                    probs = invalidation_problems(h, case, refused_by, trust)
    ```
  - with:
    ```
                    probs = []
    ```
- **M4** `asmh/evals/run_archive.py`: CP22-04: an archive root the inventory never named is read as no history
  - replace:
    ```
            if known and st["root"] not in known:
                root_problems.append
    ```
  - with:
    ```
            if False:
                root_problems.append
    ```
- **M5** `asmh/evals/run_archive.py`: C1-05/CP22-04: a first bootstrap is recorded over existing archive authority
  - replace:
    ```
            if st["status"] != INV_BOOTSTRAP:
                raise InventoryError(f"this runner is not a new runner
    ```
  - with:
    ```
            if False:
                raise InventoryError(f"this runner is not a new runner
    ```
- **M6** `asmh/evals/replay_gate.py`: F-EVALS-01 R1-R3: gate pass recorded without an owner-signed chain checkpoint
  - replace:
    ```
        if not cp.get("ok") or not cp.get("id"):
    ```
  - with:
    ```
        if False:
    ```
- **M7** `asmh/evals/run_archive.py`: CP22-04: owner archive steps accepted with no signed authorization
  - replace:
    ```
        from asmh.evals import replay_gate as RG
        probs = RG.archive_op_problems(authorization, request, trust)
    ```
  - with:
    ```
        from asmh.evals import replay_gate as RG
        if authorization is None:
            return {}
        probs = RG.archive_op_problems(authorization, request, trust)
    ```
- **M8** `asmh/evals/production.py`: Fcold-04: the runner's gate is only the test review (requirement review not re-verified)
  - replace:
    ```
                out += qualified_review_problems(ReadView(u), project_id, self.trust_of())
    ```
  - with:
    ```
                pass
    ```
- **M9** `asmh/verify/build_jobs.py`: Fverify-03: environment currency from the job record (pre-fix fallback)
  - replace:
    ```
            env = environment_digest_of() if environment_digest_of is not None else None      # Fverify-03: never the job's
    ```
  - with:
    ```
            env = job.get("environment_digest") if mine else None
    ```
- **M10** `asmh/verify/build_jobs.py`: CP22-05: a job whose obligation maps a draft criterion is built (criterion silently dropped)
  - replace:
    ```
            if unrouted:
                # deterministic: the controller's bounded refusal
    ```
  - with:
    ```
            if False:
                # deterministic: the controller's bounded refusal
    ```
- **M11** `asmh/adapters/endpoints.py`: F-runtime-03: a malformed result behind a bad token/lease fails the run
  - replace:
    ```
                if endpoint == "result" and self._lease_problem(run, body) is None:
    ```
  - with:
    ```
                if endpoint == "result":
    ```
- **M12** `asmh/adapters/runflow.py`: LLD C03.3 / owner 2026-12-18: a lease refusal has an effect beyond its one rejection log
  - replace:
    ```
            self._rejected(uow, run, endpoint, {"status": 409, "reason": reason, "presented": dict(presented)})
    ```
  - with:
    ```
            self._rejected(uow, run, endpoint, {"status": 409, "reason": reason, "presented": dict(presented)})
            self._rejected(uow, run, endpoint, {"status": 409, "reason": reason, "presented": dict(presented)})
    ```
- **M13** `asmh/core/entities.py`: FR-DT-01: a non-K5 task is written (schema check off for task)
  - replace:
    ```
        if not is_core_entity(entity_type):
            return
        rec = k5_record
    ```
  - with:
    ```
        if entity_type == "task" or not is_core_entity(entity_type):
            return
        rec = k5_record
    ```
- **M14** `asmh/sched/scheduler.py`: AUTH-4 role check removed from the scheduler guard
  - replace:
    ```
                if d.get("role") != "verifier":
    ```
  - with:
    ```
                if False:
    ```
- **M15** `asmh/sched/scheduler.py`: AUTH-2 empty-criteria check removed from the scheduler guard
  - replace:
    ```
                    if not crit:
                        return False, "AUTH-2: acceptance_criteria_refs empty"
    ```
  - with:
    ```
                    pass
    ```
- **M16** `asmh/sched/project.py`: release clears the K5 hold class to null (not a K5 enum value)
  - replace:
    ```
    hold_fields(reason) if on else {"on_hold": False}
    ```
  - with:
    ```
    hold_fields(reason) if on else {"on_hold": False, "hold_reason": None}
    ```
- **M17** `asmh/verify/system.py`: CP22-05: system verification PASSes an obligation with no current route
  - replace:
    ```
            if tuple(unrouted):
                # CP22-05: an expected obligation with no route
    ```
  - with:
    ```
            if False:
                # CP22-05: an expected obligation with no route
    ```
- **M18** `asmh/sched/scheduler.py`: AUTH-3 item check weakened in the scheduler guard
  - replace:
    ```
                if item is None or not basis.get(item):
    ```
  - with:
    ```
                if item is None:
    ```
- **M19** `asmh/sched/scheduler.py`: AUTH-4 accepts a bare-id creator or a human principal (pre-K5 principal check)
  - replace:
    ```
                if (not isinstance(by, Mapping) or by.get("id") != VERIFICATION_CONTROLLER or by.get("kind") != "service"
    ```
  - with:
    ```
                if (by not in (VERIFICATION_CONTROLLER,) and not isinstance(by, Mapping) or isinstance(by, Mapping) and by.get("id") != VERIFICATION_CONTROLLER
    ```
- **M16b** `asmh/sched/project.py`: release rewrites the hold class (K5-valid but not the hold's class)
  - replace:
    ```
    hold_fields(reason) if on else {"on_hold": False}
    ```
  - with:
    ```
    hold_fields(reason) if on else {"on_hold": False, "hold_reason": "HUMAN"}
    ```
- **M20** `tools/requirement_checklist.py`: report says completed
  - replace:
    ```
    f"MISSING {c['MISSING']}, DEFERRED {c['DEFERRED']}.",
    ```
  - with:
    ```
    f"MISSING {c['MISSING']}, DEFERRED {c['DEFERRED']}; rows completed.",
    ```
- **M21** `asmh/sched/composition.py`: AT-FR-GT-05: a live approval is not marked STALE when its subject is re-recorded
  - replace:
    ```
        id is `rid`, inside the transaction of `ctx` (an EffectContext)."""
        pid = ctx.command.project_id
    ```
  - with:
    ```
        id is `rid`, inside the transaction of `ctx` (an EffectContext)."""
        return
        pid = ctx.command.project_id
    ```
