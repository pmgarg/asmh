# Checkpoint 21: equivalent-defect search (CR-0016 revision 2)

Owner rule (CR-0016 rev 2): for each defect class a review finds, search the rest of the code for the same class
and record where it was searched and what was found. This addendum covers the classes behind the checkpoint 20
review (CP20-01..06) and the three internal cold reviews of checkpoint 21 (`cp21-internal-review-register.md`).
It is modelled on `cp18-equivalent-defect-search.md`. Builder evidence only: the reviewer decides closure.

Tree: the checkpoint 21 integration branch (062b07f plus the register commit). Every command below was run from
the repository root. "Found, open" rows are real defects that this search found and that are **not** fixed on this
tree. They are listed in the checkpoint note.

## Summary

| # | Class (source finding) | Where searched | Result |
|---|---|---|---|
| 1 | Crash windows at durable writes (CP20-01, CP20-04, CP20-05; P2-3, P2-5, P2-9) | every file write in `asmh/` | three decision/authority writers corrected; **found, then corrected:** `asmh/evals/source_review.py` (d805240, below) |
| 2 | Single-task-only assumptions (CP20-02; P2-10) | every "latest SUCCEEDED build task" reader | qualification and P10 corrected; one development-only fallback left (D) |
| 3 | Early-return branches skipping checks (CP20-01, CP20-03) | route choosers, `step()` of every human-review port | corrected; none other found |
| 4 | Records not bound to the exact candidate / reservation / generation (CP20-01, CP20-06; N3-02) | every signed body or packet a person or the gate signs | corrected; source-review packet binds its record id, commit and tree (decided once) |
| 5 | Stale, foreign or replayed inputs (N2-03, N2-07, N2-08, N3-02, N3-03) | every JSON file read as a decision, seal, reconciliation or ledger | corrected; none other found that grants authority |
| 6 | Shared per-plane / per-runner state across projects (N2-15, N3-05; P2-10) | attributes assigned on the control plane from outside it; per-runner files | corrected; one last-writer port noted (no cross-project effect today) |
| 7 | Duplicated rules (P1-2, N2-17) | budget caps, reservation-id parsing, restart/removal word lists, "paid" rule | corrected; one dead constant in D's `capabilities.py` |
| 8 | Dispatcher-controlled inputs (P1-1, N2-06, N3-04) | governance files read from the checkout; workflows run on `workflow_dispatch` | ledger and register moved to the governance ref; **found, then corrected:** `qualify-slice.yml` / `tools/qualify_slice.py` (d805240, governance 1b5b034); N2-06 itself is a recorded limitation |
| 9 | Thread-unsafe shared stores (self-found b63790e) | every store reached from a thread other than the conductor's | corrected for the protected store; the others are locked or not reached from threads |

## 1. Crash windows at durable writes

Class: a file that later decides something (a decision, a packet, a record, an archive, a claim) is written in a way
that a crash can tear, or is named from in-memory state that a restart loses.

Search: `grep -rn "\.write_text(\|open([^)]*['\"]w" asmh --include=*.py` (75 hits in 37 files), then
`grep -rn "os.replace\|\.rename(\|fsync" asmh --include=*.py` for the atomic writers. Each hit was classified by
whether the file is later read as an authority.

| Writer | Kind | Result |
|---|---|---|
| `asmh/evals/test_review_packet.py` (packets, refusal file, moved-aside decisions) | authority | corrected (38d48f4, 91a9501): unique tmp + fsync + rename + dir fsync; unique durable names |
| `asmh/evals/trial_resume.py` (identity record, carried state, reconciliation) | authority | corrected (f203e00, 48c8294): atomic, durable, keyed |
| `asmh/evals/run_archive.py` (archive files, seal, legacy manifest, retired keys) | authority | corrected (b2510eb, c7d0929, f76b452): staging dir, sealed last |
| `asmh/security/reservation_registry.py` (consumed reservations) | authority | atomic, fsynced, flocked (B 6283fc0) |
| `asmh/evals/reviewers.py:197,220`, `asmh/thread/stores.py:59`, `asmh/evals/trials.py:226`, `asmh/evals/z6.py:211-213` | authority | already atomic (fd + fsync / rename) |
| `asmh/evals/source_review.py:210-212, 232` (the CP19-01 human source-review port) | authority | **found; corrected in d805240** (atomic files and digest-named refused files through `asmh.evals.review_files`; tests test_cp21_source_review_files). Same shape as cold review 1 P2-9 in the qualification review: the refusal file and the packet are plain `write_text` (non-atomic), and a refused decision is renamed to `decision.json.refused-{len(self.refused)}`, a counter that restarts at 0 in a new process, so a later refusal can replace an earlier refused file. The packet is re-derived from the committed record and the decision is applied once (`status == DECIDED` returns), so a torn packet is rebuilt and nothing is granted twice; the loss is the audit trail of refused files. Fix: reuse test_review_packet's atomic writer and digest-named moved-aside files |
| `asmh/security/restore.py:79` (backup manifest) | authority | written last, digest-checked on restore; a torn manifest fails to parse and the drill is refused (fails closed) |
| `asmh/policy/bundle.py:139,146`, `asmh/verify/qa_signers.py:200-265`, `asmh/verify/qualification.py:337`, `asmh/evals/reviewers.py:129-130` | CLI output or temp files for `ssh-keygen` | not read back as authority by a running plane; no defect |
| `asmh/verify/service.py:939,953`, `asmh/evals/validity.py:103`, `asmh/adapters/*`, `asmh/context/strategy.py:136` | workspace, report or run-context files | rebuilt per run; no defect |

## 2. Single-task-only assumptions

Class: a reader treats the latest SUCCEEDED build task as the product (CP20-02), so a multi-task increment is judged
by one slice.

Search: `grep -rn "SUCCEEDED" asmh/evals asmh/sched asmh/verify --include=*.py | grep -i "latest\|max(\|\[-1\]\|last"`
and `grep -rn "qualification_candidate\|latest_build\|latest_task" asmh tools tests/dev/kvm_real_model_trial.py`.

| Reader | Result |
|---|---|
| `qualification_candidate` (EXIT, test_review_packet) | removed (1f8cd3c); the review reads D's `product_qualification` (whole merged baseline, complete inventory) |
| P10 trace evidence versions, `asmh/sched/composition.py:455-500` | corrected (3f397db): versions per criterion from the build task that verifies that criterion, not the project's latest task |
| P10 `increment_tasks_succeeded`, `asmh/sched/project.py` | corrected (f8da054): every SUCCEEDED build task MERGED or excluded by an owner record |
| `asmh/verify/system.py:63-75` `integrated_baseline` (D) | residual, development only: without a verified baseline (merges=False compositions) it falls back to the latest SUCCEEDED build task's candidate. Product qualification refuses a product with no baseline (`test_cp20_product_qualification_scope.py::test_no_baseline_or_no_system_verification_of_it_never_qualifies`), and production composes merges, so no qualifying path reaches the fallback. Left to D |

## 3. Early-return branches skipping checks

Class: a branch returns a verdict before the checks that follow it run (CP20-03's CLI-only and tier-1 disk shortcuts;
CP20-01's "any approval exists" return).

Search: every `return <ROUTE>` in `asmh/verify/capabilities.py` (`grep -n "return PRODUCT_JOURNEY\|return BLACK_BOX"`)
and every `def step` of a human-review or stage port (`grep -rn "def step" asmh/evals asmh/sched`: `design_stage.py:897`,
`test_review_packet.py:836`), plus `SourceReviewPort.decide`.

Result: the route chooser `_choose` (`capabilities.py:248-274`) still returns early, but only to select a candidate
route; `obligation_route` (`:277-286`) then runs `route_needs` on every route ("no route returns early", D a2ad57f)
and the restart and removal needs read the whole contract and the covered criteria texts (D dca5d0a, 3941b65; A
67aa94e). `QualificationTestReview.step` reconciles every critical test on every step (91a9501). The source-review
port returns early only for an undecided record whose decision file is absent or still being written, or for a record
already DECIDED: no check is skipped for a decision it applies. No other instance found.

## 4. Records not bound to the exact candidate, reservation or generation

Class: a signed body or record that does not name the exact thing it authorises, so it can be applied to another
(N3-02: same packet digest in two generations; CP20-06: a dispatch not bound to its reservation).

Search: `grep -rn "def make_packet\|def sign_decision\|def decision_body\|def reconciliation_body\|def verify_decision\|def build_packet\|def packet_digest" asmh tools`.

| Signed body | Binds | Result |
|---|---|---|
| qualification packet / decision (`test_review_packet.py:88, 227`) | project, candidate, suite, product digest, tests, generation number, basis, random nonce | corrected (f88759c); project-wide spent-decision set |
| trial reconciliation (`trial_resume.py:551`) | reservation, project, generation, previous status, lost-process allowance, record MAC | corrected (c7d0929, aba6fe9) |
| source review packet / decision (`source_review.py:45, 71`) | project, judged-review record id, commit, tree, snapshot and checklist digests, source archive digest | bound; each record is decided once (DECIDED), a new review is a new record id. No defect |
| protocol review (`asmh/evals/protocol.py:388-396`) | protocol digest and version | bound. No defect |
| reservation gate and gateway (`asmh/security/reservation_rules.py`) | run id, purpose, amount, continuation number; one process claim (registry) | corrected (749f5d3, B 7d3956a, 6283fc0) |

## 5. Stale, foreign or replayed inputs

Class: an input read from disk is accepted because it parses, not because it is current, ours and unused.

Search: `grep -rn "json.loads(.*read_text\|json.load(open" asmh/evals asmh/security asmh/verify asmh/sched tools/model_budget.py tools/replay_checks.py tools/trial_allowance.py tests/dev/kvm_real_model_trial.py`
(51 hits). Classified by whether the file can grant, lower a charge or hide a failure.

Result: the files that do are the qualification decision (N2-03, N3-02: per-test `answered`, spent set), the source
review decision (verified against the record's packet and the reviewer register; decided once), the archive seal and
legacy manifest (N2-07, N3-03: MAC checked before key_id; KEY_LOST and FOREIGN_KEY block), the trial reconciliation
(N2-08, N3-04: owner-signed, applied once) and the model-spend ledger (governance ref copy, re-read before every
paid call). The other hits read contracts packaged with the code (`resources.files(...)`), the run's own outputs,
or registers whose content is itself signed or key-material only. No other instance found.

## 6. Shared per-plane or per-runner state across projects

Class: one attribute of a shared object serves every project, so the last project composed wins (N2-15 vacuity
port, N3-05 review executor, P2-10 product reader).

Search: `grep -rnE "\bcp\.[a-z_]+ = |self\.cp\.[a-z_]+ = |plane\.[a-z_]+ = " asmh --include=*.py`, and
`grep -rn "vacuity_executor\|vacuity_port" asmh`.

Result: the vacuity ports are per project (`composition.py` `vacuity_ports[project_id]`, `register_vacuity`,
`vacuity_of`; f8da054, D 74c9397); the qualification review holds none (f88759c); the production runner binds each
trial project's own product reader (3f397db). `plane.*` assignments in `asmh/sched/integration/plane.py` are on the
per-project VerificationPlane object. One last-writer port remains: `asmh/adapters/trial.py:341` sets
`cp.run_checkpoint` from the runtime adapter (C). Every composition has one runtime adapter per control plane and
the checkpointer looks runs up by run id, so there is no cross-project effect today; a second adapter on one plane
would replace it. Per-runner state that is shared by design (not per project): the consumed-reservation registry,
the archive seal key and the trial state key, each one per runner; a second `kvm` runner keeps its own (recorded
as a limitation of CP20-06).

## 7. Duplicated rules

Class: the same rule implemented twice, so the copies drift (P1-2 tool vs gateway, N2-17 id parsers, three cover
rules).

Search: `grep -rn "MAX_RUN_USD\s*=\|-resume\|re.compile(.*resume" asmh tools tests/dev/kvm_real_model_trial.py`,
`grep -rn "def removal_effect\|def restart_need\|RESTART_WORDS\|_REMOVAL_WORDS\|RESTART_NEEDS" asmh`,
`grep -rln "transport_paid(" asmh tools`.

Result: `MAX_RUN_USD` has one definition (`reservation_rules.py:69`); `tools/model_budget.py:41` and
`tools/bench_env.py:201` import it. Continuation ids are parsed only by `reservation_rules`; `trial_resume` calls it
(`test_cp21_cold_review_2_trial.py::test_the_trial_module_has_no_parser_of_its_own`). "Paid" has one rule
(`transport_paid`, used by `model_routes.py` and `arm_runner.py`). Restart and removal needs have one rule each
(`restart_need`, `removal_effect`). One leftover: `RESTART_WORDS` (`capabilities.py:91`) has no reader after D's
3941b65 (dead constant, D's file); no behaviour depends on it.

## 8. Dispatcher-controlled inputs

Class: something that authorises spend or a qualified act is read from the ref the dispatcher chose (P1-1 ledger,
N3-04 reviewer register, N2-06 the workflow and gate code themselves).

Search: `grep -rn "reviewers/register.json\|budget/model-spend.json\|protected-roots.json" asmh tools tests/dev/kvm_*.py`,
`grep -rn "ReviewerRegister.load\|ReviewerTrust(" asmh tools tests/dev/kvm_real_model_trial.py`, and the
`workflow_dispatch` workflows in `.github/workflows/`.

| Reader | Result |
|---|---|
| real-model trial ledger and reviewer register | from the governance ref (governance 8936e34, 7d28b01; aba6fe9); a checkout path is refused |
| pi-smoke ledger, kvm-bench-env ledger | from the governance ref (8936e34, a273f96; aba6fe9 removed pi_smoke's checkout fallback) |
| `tools/model_budget.py:40` default `LEDGER` (checkout) | used only by the unbound lint and status commands; `check --reservation` needs `--ledger` (test_cp21_reservation_authority.py::test_the_tool_reservation_check_needs_an_explicit_ledger) |
| `tools/reviewer_cli.py:395,406` default `--register` (checkout) | an owner-run CLI on the owner's machine; not on a dispatched path |
| `tools/qualify_slice.py:58` `DEFAULT_REGISTER` (checkout) run by `.github/workflows/qualify-slice.yml` (`workflow_dispatch`, self-hosted kvm) | **found; corrected in d805240 and governance 1b5b034** (the workflow fetches the register from the governance ref; the tool refuses a checkout register; tests test_cp21_qualify_slice_register). The qualification producer verifies the owner's signed preregistration against the dispatched checkout's reviewer register, the N3-04 shape. No qualified execution is approved yet (protocol v3 not approved), so nothing depends on it today. Fix: fetch the register from the governance ref in the workflow (protected path, governance patch) and refuse a checkout path in the tool, as the trial does |
| the workflow, `tools/model_budget.py`, `reservation_rules.py`, the gateway and the `test` file of every dispatched run | **N2-06, recorded limitation.** Owner decision 2026-12-17 20:10 UTC: no GitHub environment is added because push is passkey-protected. governance/phase1-controls is not branch-protected |

## 9. Thread-unsafe shared stores

Class: a store shared between the conductor thread and the control channel's request threads without a lock
(self-found: the plane's persistent protected store, b63790e).

Search: `grep -rln "ThreadingHTTPServer\|threading.Thread(\|ThreadPoolExecutor" asmh` (19 files) for the threads, and
`grep -rn "threading.Lock\|RLock" asmh` for the stores they reach.

| Store reached from a channel thread | Result |
|---|---|
| D's persistent protected test store (via `cp.protected_store_of`) | corrected (b63790e): `SerializedStore`, one re-entrant lock per store; loading under `_persistent_lock` |
| state store (`asmh/core/store.py:377, 670`) | `RLock` around every transaction |
| B's evidence store (`asmh/thread/stores.py:133`) | `threading.Lock`; SQLite `check_same_thread=False`, WAL |
| context bundle store (`asmh/context/bundle.py:157`) | locked |
| product evidence store (`asmh/verify/product_store.py`) | in-memory, used only by product validation on the conductor's worker; no channel handler reaches it |

## Self-found while doing this search

The two rows above (`source_review.py` write/rename, `qualify-slice.yml` register) were new when the search ran. Both
are corrected on this tree (d805240; governance 1b5b034) and have not been re-read by a reviewer.
