# Checkpoint 22 cold review 1 (internal, independent)

Candidate: worktree `/tmp/w22-rev` at `84caf1c4d9c8e0971041a9c4515d50a7abb55bd6` (tree `5ef91508446ba21de65a1ee87e4374b6c6aef627`), scope `git diff 6d28b6e HEAD`.
I read the source and tests cold and did not rely on commit messages or builder reports. Every probe is zero-network and zero-spend, and every probe file is under `/tmp/w22-rev-probe/`.
Test runs: `PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp7/.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp=/tmp/w22-rev-bt <file>`, run from `/tmp/w22-rev`, one file at a time.

Builder tests I ran:

| Test file | Result |
|---|---|
| `test_cp22_aggregate_budget.py` | 38 passed |
| `test_cp22_route_all_needs.py` | 52 passed |
| `test_cp22_execution_identity.py` | 41 passed |

Two tests in `test_cp22_execution_identity.py` failed only when `PYTHONPYCACHEPREFIX` was set in the parent environment. The test helper then plants its bytecode in the prefix, not in the checkout. Both pass with `PYTHONDONTWRITEBYTECODE=1`. This comes from my environment, not from a product defect.

Scope check for CP21-01: `data_patch` is applied to the primary entity's after-state inside the single `_run` transaction (`asmh/core/transitions.py:512-520`). The change is therefore in the event's `projection` payload, and `rebuild()` replays it.
I found no other caller of `A01`/`A02`/`W01`/`W02` that bypasses `ApprovalService.grant`/`deny`. The API endpoints, the conductor, judged review and the qualification packet all go through them. No defect was demonstrated in the atomic decision path itself. The CP21-01 items below are about liveness.

---

## C1-01 (P1): CP21-05: the aggregate account is a runner-local file, so a second runner, another registry location or a lost registry file opens a fresh full account

**Where**
- `asmh/security/reservation_registry.py:61-67` (`default_path`: `$ASMH_RESERVATION_REGISTRY`, else `XDG_STATE_HOME`, else `~/.config`)
- `:106-107` (`_read`: a missing file reads as `{"claims": {}}`)
- `:15-25`: the docstring states "a second runner would have its own registry … the single-runner assumption". The code does not enforce this.
- `:154-165`: `_check_bound` binds the location only within one pid.

**What is wrong.** The single-use claim and the new aggregate account exist only in whichever registry file the process resolves. The following processes each get the reservation's whole allowance:
- a process on another runner that carries the `asmh-paid` label;
- a process with a different `HOME`, `XDG_STATE_HOME` or `ASMH_RESERVATION_REGISTRY`;
- any process after the registry file has been deleted or the runner reprovisioned.

A missing registry is read as "nothing claimed", which fails open. The CP21-01 inventory work uses the opposite rule ("a missing inventory is never read as an empty one"). The correction prompt requires that a second process or consumer creates no allowance, and that the single-runner assumption is enforced or explicitly blocked.

**Probe.** `/tmp/w22-rev-probe/p05_registry.sh` (driver `/tmp/w22-rev-probe/p05_child.py`). It uses a USD 0.05 reservation and the builder's provider-shaped zero-network `Provider`, which costs USD 0.030003 per call. Output is in `/tmp/w22-rev-probe/p05_registry.out`:

| Process | Registry | Result |
|---|---|---|
| 1 | A | codes `[200, 429, 429]`, 1 provider call, charged 0.030003 |
| 2 | A | `[CONSUMED]` (correct) |
| 3 | B | codes `[200, 429, 429]`, 1 provider call, charged 0.030003 |
| 4 | A, after its file was deleted | codes `[200, 429, 429]`, 1 provider call, charged 0.030003 |

Total forwarded spend is USD 0.090009 against a USD 0.05 reservation (+80%).

**Fix.**
1. Fail closed when the registry file is absent for a reservation the ledger shows as dispatched. For example, the ledger entry or the dispatch records a claim nonce, and the gateway requires the registry to hold it.
2. Pin the registry location: refuse it unless it equals a value bound into the reservation or workflow.
3. Bind the runner identity (machine-id/runner name) into the reservation and check it at the gateway, or block paid runs until the label is exclusive (N2-06).

## C1-02 (P1): CP21-04: the benchmark paid entry points and their workflow never check execution identity

**Where**
- `.github/workflows/kvm-bench-env.yml:127` (`bench_env.py trial`, "spends money")
- `.github/workflows/kvm-bench-env.yml:185` (`pipeline_baseline.py "$MODE"`, "spends money")
- `tools/bench_env.py:281` (`trial`)
- `tools/pipeline_baseline.py:293` (`benchmark_gateway`)

**What is wrong.** The identity gate was added to `real-model-trial.yml`, `pi-smoke.yml` and `qualify-slice.yml` only. `kvm-bench-env.yml` was not changed in this diff. Neither `bench_env.py` nor `pipeline_baseline.py` calls `require_trusted`/`isolate_bytecode`, and neither runs with `-I`. The correction prompt says: "Check every actual paid driver/entry point and workflow, not only helper."

**Probe.** `/tmp/w22-rev-probe/p04_bench.py`. It uses a fresh clone at the candidate commit, plants an untracked `asmh/zz_untracked_probe.py` and imports it. Output is in `/tmp/w22-rev-probe/p04_bench.out`:
- `require_trusted` would refuse: "asmh/zz_untracked_probe.py: untracked or ignored input".
- `bench_env.benchmark_gateway(...)` on a benchmark reservation still composes the paid gateway. Result: "benchmark paid gateway status: 200 | provider calls: 1".

**Fix.**
1. Call `require_trusted(ROOT)` and then `isolate_bytecode()` at the start of `bench_env.py trial` and of `pipeline_baseline.py calibrate|run` (and in `arm_runner` if it is driven directly).
2. Add the two `execution_gate.py` steps to `kvm-bench-env.yml`, with the paid steps run under `python -I -X pycache_prefix=…`.

## C1-03 (P1): CP21-04: the qualification producer binds a candidate while foreign code runs, and the workflow's `-I` gate cannot see it

**Where**
- `asmh/evals/production.py:77-90` (`harness_candidate`: checkout identity only, with no interpreter identity)
- `tools/qualify_slice.py:246-254`
- `.github/workflows/qualify-slice.yml:67` (producer run without `-I`, and no second gate before it)
- `asmh/evals/execution_identity.py:68` (`LOADER_ENV` omits `PYTHONPATH`)

**What is wrong.**
- The gate runs with `-I`, which ignores `PYTHONPATH`. `PYTHONPATH` is also not in `LOADER_ENV`, so the gate passes while `PYTHONPATH` is set (from the runner `.env` or `$GITHUB_ENV`).
- The producer step then runs without `-I`, so `PYTHONPATH` code (for example a `sitecustomize.py`) executes.
- `harness_candidate` checks only the on-disk checkout, so the qualification report is bound to the clean commit/tree.
- The intermediate steps (`bench_env.py fetch`, the rootfs build and the image build) also run between the single gate and the producer.

**Probe.** `/tmp/w22-rev-probe/p04_pythonpath.sh`. Output is in `/tmp/w22-rev-probe/p04_pythonpath.out`:
- The gate with `PYTHONPATH=/tmp/w22-rev-probe/evilpath` gives `gate_exit=0`.
- The producer-style process prints "EVIL sitecustomize from PYTHONPATH ran before the identity check", then `harness_candidate -> {'commit': '84caf1c…', 'tree': '5ef9150…'}` with `exit=0`.

**Fix.**
1. Make `harness_candidate` use `require_trusted` (checkout plus interpreter).
2. Add `PYTHONPATH`, `PYTHONSAFEPATH`, `PYTHONPYCACHEPREFIX` and `PYTHONBREAKPOINT` to `LOADER_ENV`, because a gate run under `-I` must still refuse variables that later non-`-I` steps will honour.
3. Run `qualify_slice.py` with `-I -X pycache_prefix=…` behind a second gate step.

## C1-04 (P1): CP21-02: needs written only in criterion text are found by a fixed word list, and ordinary phrasings still route to BLACK_BOX_TEST

**Where.** `asmh/verify/capabilities.py:107-131` (`CONCURRENCY_WORDS`, `DEPENDENCY_WORDS`, `_EVENT_RE`, `_TIMING_RE`) and `:156-174` (`register_limit`).

**What is wrong.** CP21-02 asks that criterion-only concurrency, dependency and timing needs fail closed. The detection is a lexicon match, so any phrasing outside the list keeps a route that has `concurrency=False`, `dependency_services=False` and uncalibrated timing. That is the same "misleading PASS" the finding describes.

**Probe.** `/tmp/w22-rev-probe/tests/test_p02_lexicon.py`. It uses a schema-valid composed design (the builder's `design()`/`ob()`, validated with `validate_design_compilation`) and the production `obligation_route`. Output is in `/tmp/w22-rev-probe/p02_lexicon.out`: 8/8 cases return `route=BLACK_BOX_TEST why=None`:
- "100 clients send POST /readings at once"
- "two overlapping … requests"
- "both in flight together"
- "a DynamoDB table"
- "the upstream weather service at https://…"
- "put on the SQS queue"
- "within two seconds"
- "in under a second"

**Fix.** A word list cannot be complete, so derive needs from structure:
- Require the design or criterion to declare its verification needs explicitly (for example per-criterion `needs: [concurrency, dependency:<svc>, latency]`) and validate them.
- Fail closed (UNVERIFIABLE, or route to HUMAN classification at TEST_REVIEW) for any criterion whose needs are undeclared.
- At a minimum, widen the lists and also match numbers written as words.

## C1-05 (P2): CP21-03: the inventory sits beside the seal key, so losing that one directory plus the archive root reads as a first bootstrap

**Where.** `asmh/evals/run_archive.py:703` (`inventory_path() = seal_key_path().parent / …`) and `:914` (BOOTSTRAP when there is no key, no inventory and no sealed history in the root).

**What is wrong.** The only anchors for prior authority are runner-local and co-located. These are the key, the inventory and the lock in one config directory, plus the head copy inside the archive root. If both are lost (a reprovisioned runner, or `~/.config/asmh` and `~/asmh-run-archive` removed), nothing says committed archives ever existed. The gate then reports a legitimate first bootstrap and exits 0.
This is visible as VACUOUS, but it is not fail-closed. The correction prompt asked for "trustworthy anchoring" and that "missing historical authority must not look like first bootstrap".

**Probe.** `/tmp/w22-rev-probe/tests/test_p03_dual_loss.py`. Output is in `/tmp/w22-rev-probe/p03_dual_loss.out`:
- A sealed format-4 archive is committed and the inventory is VALID.
- `rmtree(seal_key.parent)` and `rmtree(root)` are run.
- `replay_checks.main` returns `rc 0`, prints "NO_ARCHIVE … inventory BOOTSTRAP / REPLAY GATE VACUOUS", and `inventory_state` reports `BOOTSTRAP`. An empty recreated root gives `replay ok=True BOOTSTRAP`.

**Fix.**
1. Anchor the inventory head off the runner, for example the governance ref or ledger records the latest inventory head (seq/hash) after each committed archive.
2. Make replay require that head, or an explicit owner bootstrap record, before it may report BOOTSTRAP.
3. At a minimum, keep the inventory head witness in a location separate from both the key directory and the archive root.

## C1-06 (P2): CP21-05: whether a transport is paid is self-declared, so a transport relabelled `paid = False` reaches the provider with no ledger, claim or account

**Where.**
- `asmh/security/model_routes.py:168-174` (`transport_paid`: anything with `paid is False` is unpaid)
- `asmh/security/gateway.py:324` (the bare-gateway refusal recognises only `isinstance(transport, PinnedHTTPS)`)

**What is wrong.** Any wrapper that forwards to the provider's `PinnedHTTPS`, such as a recorder, retry shim or proxy, and that declares `paid = False` makes `RoutedGateway.paid()` False. Then no ledger path is needed, no claim is taken and no authority is bound. `ModelGateway` forwards because the transport object is not itself a `PinnedHTTPS`. This again relies on the caller declaring correctly, which CP21-05 says not to do.

**Probe.** `/tmp/w22-rev-probe/p05_unpaid_wrapper.py`. `PinnedHTTPS.__call__` is replaced by a recorder, so there is no network. Output is in `/tmp/w22-rev-probe/p05_unpaid_wrapper.out`: `paid(): False | codes: [200, 200, 200, 200, 200] | PinnedHTTPS provider calls: 5 | charged: 0.150015 | registry claims: None`.

**Fix.**
1. Enforce the authority inside `PinnedHTTPS.__call__`: refuse unless a reservation ticket is bound to the current call, for example via a context variable set by `ModelGateway.handle`.
2. Make "unpaid" a closed allowlist of test-double classes (`ScriptedTransport`), not an attribute.

## C1-07 (P2): CP21-04: the in-checkout `.venv` is exempt from the checkout scan and only digested, never compared at start, so a planted `.pth` runs and the gate passes

**Where.** `asmh/evals/execution_identity.py:297-298` (the runtime prefix inside the checkout is skipped) and `:452-454` (`environment_sha256` is only recorded). The workflows use uv's in-checkout `.venv`.

**What is wrong.** At begin, the gate and `pi_smoke` have no trusted reference for the environment digest. Any extra file in `.venv` (a `.pth`, `sitecustomize`, or a modified installed module) executes at interpreter start-up, before the in-process check runs, and the identity is reported trusted. On resume a change is detected; on the first run nothing is detected.

**Probe.** Command recorded in this report; the gate JSON is `/tmp/w22-rev-probe/p04b_gate.json`. Steps:
1. Fresh clone of the candidate at `/tmp/w22-rev-probe/clone`.
2. `python3.13 -m venv --without-pip .venv`.
3. `echo 'import sys; sys.stderr.write("EVIL .pth …")' > .venv/lib/python3.13/site-packages/zz_evil.pth`.
4. `.venv/bin/python -I -X pycache_prefix=… tools/execution_gate.py`.

Output: "EVIL .pth in the in-checkout .venv ran before the gate", then `gate_exit=0`.

**Fix.**
1. Create the environment outside the checkout and fresh per job (`UV_PROJECT_ENVIRONMENT=$RUNNER_TEMP/...`).
2. Verify every installed distribution's RECORD hashes against `uv.lock`.
3. Refuse any file in site-packages not owned by a locked distribution (stray `.pth`, `sitecustomize`/`usercustomize`).

## C1-08 (P3): CP21-02: "unresolved design defect" is decided by substring, and the new reasons embed design-authored text

**Where.** `asmh/verify/capabilities.py:515` (`route_problem_for_test`: `UNRESOLVED in why`, giving `None`, so the test is admitted) and `asmh/sched/design_stage.py:779` (`capability_gaps` drops such reasons). `coverage_problem` puts the trigger `ref` into its reason.

**Probe.** `/tmp/w22-rev-probe/tests/test_p02_unresolved_substring.py`. Output is in `/tmp/w22-rev-probe/p02_unresolved.out`. With the trigger ref "the sensor names no interface of the design", `obligation_route` returns `None`. Then `route_problem_for_test` returns `None` (the test is admitted) and `capability_gaps` returns `[]` (the gap is never escalated). `product_qualification` still blocks later.

**Fix.** Return a structured reason code (for example `(route, why, kind)`) and test `kind == UNRESOLVED`, never a substring.

## C1-09 (P3): CP21-05: the account settles above its limit and keeps admitting calls after an overrun

**Where.** `asmh/security/reservation_registry.py:296-301` (`settle` charges the measured cost even above the held maximum) and `reserve` (no refusal once `overruns > 0` or `settled > limit`).

**Probe.** `/tmp/w22-rev-probe/p05_overrun.py`. The provider reports 6000 output tokens for `max_tokens=100`. Output is in `/tmp/w22-rev-probe/p05_overrun.out`: `codes [200, 200, 429] provider calls 2 account settled 0.060006 limit 0.05 overruns 2`.

**Note.** A real provider should not exceed `max_tokens`, so this needs the provider to misreport. The cap is still only as hard as the byte/token bound.

**Fix.** Refuse every further call once an overrun is recorded, or once `settled ≥ limit`, and flag the reservation for owner reconciliation.

## C1-10 (P3, shown from code, not probed): CP21-01: a judged or source review half-decided before its approval expired or went stale is wedged forever

**Where.** `asmh/verify/judged_review.py:119-129`, `asmh/evals/source_review.py:203-204,238-247`.

**What is wrong.** The new finish path requires the record's approval to still be REQUESTED. Suppose a process is lost after `put_record(DECIDED)` and the approval then expires (A03) or goes stale (A04) before the restart. Then:
1. `__call__` finds no live request and opens a new one.
2. `decide` refuses with "decided already (approval …)", because the DECIDED branch uses the old approval id.
3. `source_review._unfinished` looks only at the old approval and returns `None`.

The new request is never answered, and the person cannot decide again ("never decided again or otherwise"). The gate stays closed, but the review cannot finish. This is a liveness defect.

**Fix.** When the record is DECIDED and its approval is no longer REQUESTED or decided by that person, either reopen the record (status back to OPEN with the old verdict archived), or let the same verified signer's decision finish the current live request.

## C1-11 (P3, shown from code, not probed): CP21-01: an unattributed pre-correction decision whose signed decision file is gone is never asked again, and blocks any fresh decision

**Where.** `asmh/evals/test_review_packet.py:555-573` (`_awaiting_recovery`: `_still_answers` returns True forever) and `:1080-1090` (recovery runs only for the decision digest bound in `answered`).

**What is wrong.** If the original decision file has been refused or moved aside (for example its batch was refused as spent), nothing re-requests the test. A fresh decision from the same reviewer then hits `conflict` ("already GRANTED, … approver None"), so the generation cannot complete until the product changes. This affects pre-correction stores only, and runs 45/46 cannot resume, so the practical impact is low.

**Fix.** Bound `_awaiting_recovery` by the presence of the bound decision file (or by an expiry). When recovery is impossible, revoke or mark-stale the unattributed approval through a K2 transition so the test is asked again.

---

## Not findings, recorded for the next reviewer

- **CP21-01.** The new tests use a real `os._exit` child at the internal commit boundary on a persistent SQLite store (`tests/dev/test_cp22_approval_atomicity.py:218-268`). I did not find them mocking around the production path.
- **CP21-05.** The builder's reviewer-probe test reproduces the two-gateway case on the real `RoutedGateway`/`ModelGateway`. The gaps above are the cases outside one registry file and one process's honest transport labelling.
- **Test hygiene.** `python -I` subprocesses in the CP22 tests write `__pycache__` into the repository checkout. I removed the ones my runs created, so the worktree is clean again. The resulting `.pyc` files match their sources, so the identity check accepts them; this is noise, not a defect.
