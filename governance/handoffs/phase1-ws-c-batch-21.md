# Workstream C, batch 21: checkpoint 16 corrections (CP16-06, greenfield flake, section 7 sweep)

Base: main af97e7a (PR 51). Branch phase1/ws-c-batch-21, frozen ref phase1/ws-c-cp14v. Builder disposition for each
item is given below; nothing is marked ACCEPTED.

## Register (review section 8)

### CP16-06 protected-input declaration authority (P1, RC21, class 1)
- Root cause: `declare_protected_inputs` recorded the count and digest of whatever collections the caller passed
  (an empty one too), and an evaluation scan (`require_declaration`) accepted that record. Nothing tied the material
  to the protocol, the preregistered grading, the QA attestation or the protected store, and nothing froze it.
- Normative references:
  - FR-VR-04 and SR-15 (protected tests are never exposed to builders).
  - CR-0012 amendment 3 (the QA-attested manifest per slice) and K07 (only a human QA attests).
  - M03 (frozen grader and hidden suites in the owner-signed preregistration).
  - LLD C12.1 (context port).
  - Review CP16-06 required implementation and negative tests.
- Implementation:
  - New `asmh/context/protected_inputs.py`:
    - `resolve_protected_inputs` (:78) checks the sources in order:
      - the project's immutable evaluation data (protocol digest, slice, arm);
      - protocol_digest(protocol) is the project's;
      - the owner-signed preregistration (asmh.evals verify_preregistration with the owner trust): same protocol, the
        slice, and a frozen suite per task;
      - the held-out corpus: every task's files hash to the preregistered suite digest (`hidden_suite_digest`) and
        its criterion ids to the criteria digest; an empty corpus is refused;
      - the human QA's signed pre-attestation (asmh.verify verify_attestation against the QA signer register): this
        protocol, slice and EVALUATION scope, exactly the template and obligations the protocol registers, and
        non-empty reference criterion content;
      - D's protected store inventory (as the controller).
    - The declaration holds digests only, and its own `declaration_digest`.
    - `declare_protected_inputs_from_records` (:160): only the trial conductor or runner service may declare.
      Re-declaring the same declaration is a no-op. A different one is refused once the project has an execution
      run or a record:trial_authorization.
    - `context_scan_problems` (:183): finds every started worker run (not VERIFICATION_JOB) without scan evidence,
      or whose scan names another declaration digest or inventory.
  - `asmh/context/task_context.py`:
    - :178: an evaluation scan accepts only a FORMAT asmh-protected-inputs/2 declaration, and the material it reads
      must equal the declared per-source digests (as before).
    - :193: the scan record's binding names the declaration digest.
  - Exported from `asmh/context/api.py`.
- Production call path: A's conductor calls `declare_protected_inputs_from_records(engine, project, actor=CONDUCTOR,
  protocol=, preregistration=, owner_trust=, qa_attestation=, qa_register=, held_out=, protected_store=,
  controller=)`, which replaces conductor.py:240-261. The material it returns (`res.qa_reference`,
  `res.grader_material`) feeds PiTrial.bind(qa_reference_of=, grader_material_of=), and PiTrial(evaluation=True)
  scans with require_declaration. Then `trial_state` (or the trial authorization) calls `context_scan_problems`.
  The trial authorization should record `res.digest`.
- Positive tests: tests/dev/test_protected_inputs.py
  - `test_the_declaration_is_resolved_from_the_authenticated_records_and_bound_to_protocol_and_project`
  - the scan part of `test_an_evaluation_scan_refuses_a_caller_supplied_collection_and_replaced_material`
- Negative tests (review section 5), memory and SQLite:
  - empty corpus substituted; substituted hidden suite; missing protected criterion;
  - wrong protocol; QA attestation for another protocol or slice, or edited after signing; preregistration signature
    not the owner's; no protected store; a non-evaluation project;
  - `test_the_declaration_cannot_be_replaced_once_the_trial_has_started`;
  - `test_only_the_trial_conductor_declares_and_a_builder_never_reads_protected_material` (builder actor refused;
    builder reads of D's inventory and manifest refused);
  - replaced grader material at scan time;
  - `test_missing_or_inconsistent_scan_evidence_is_found_for_every_started_worker_run` (missing, other digest,
    other inventory).
- Detects the original defect: tests/dev/test_protected_inputs_defect.py uses only APIs that exist on af97e7a. It
  FAILS on af97e7a (2 failed: "DID NOT RAISE PolicyDenied", the caller's empty collection was accepted) and passes
  here.
- Recovery: re-declaring after a restart with the same records is a no-op (version stays 1). The freeze holds across
  processes (it reads committed runs and authorizations).
- Limitations:
  - The held-out corpus loader (`held_out`) is A's: Z6Ingestor.load with the evaluation credential, mapped to
    {files, criteria}.
  - A must preregister suite_digest = hidden_suite_digest(files) and criteria_digest = hidden_criteria_digest(ids).
    The latter equals asmh.evals criteria_digest.
  - The freeze relies on record:trial_authorization, which A is adding, or on the first run.
  - The old `declare_protected_inputs` stays for non-evaluation development only: an evaluation scan refuses its
    output.
- Builder disposition: correction submitted. A composes it in the conductor.

### Greenfield flake (CI 49234285788 attempt 1, `test_pi_greenfield` "research workdir")
- Root cause: the research run's only tool call (shell `pwd; ls -A`) needs a K6 permission. The shim asks with the K1
  250 ms budget and 3 attempts. On the CI runner the in-process control plane answered after that whole window (the
  BrokenPipe on channel.py:92 in the captured stderr is the plane writing to a shim that had already gone), so the
  shim refused fail closed (NO_DECISION_FAIL_CLOSED) and the model went on without the listing. The refusal is
  correct behaviour, so the test was timing-dependent.
- Reproduction: stall the plane's permission handling for 1 s on its first request. The old test then fails with
  exactly "research workdir" plus BrokenPipe on channel.py. Without the stall it passed every time locally, also
  under CPU, disk-fsync, slow-commit (100-200 ms per commit) and large-heap stress. So the stall on CI is a host
  scheduling or GC pause of the shared pytest process. Its exact source is not visible in the CI log.
- Fix (test side; the product refusal is unchanged):
  - `tests/dev/scripted_model.py`: a `{"retry": call, "on": text, "max": k}` script entry re-issues a tool call while
    the last result shows `on` (here only NO_DECISION_FAIL_CLOSED, never a policy DENY), as a real model would.
  - The research feed uses it (max 2). The assertion now prints the last tool results and the retries.
  - New test `test_a_host_stall_past_the_permission_window_is_refused_then_retried_by_the_model`: the stall is
    injected; the first answer is NO_DECISION_FAIL_CLOSED, then the listing arrives. The old feed fails under the
    same stall.
- Builder disposition: correction submitted.

## Section 7 sweep of C's lane (asmh/adapters, req, context, api, router, arch, knowledge)
1. Caller data as authority:
   - Fixed: CP16-06 above.
   - Residual: PiTrial.bind's qa_reference_of/grader_material_of are now only scan material checked against the
     authenticated declaration.
   - RequestBuilder ports (workspace, model, credentials) come from the composition root, not from requests.
   - The run-reported commit, changed files and claims are verified by D, not trusted by C.
2. Projection instead of history:
   - ProbeLedger keeps every probe (runtime-probes.jsonl); `latest` is used only for negotiation (K1 s3: the latest
     probe within 7 days).
   - Open C-SW-01: the probe ledger and runtime-qualification.json are local files, not engine records.
3. Mutable authenticated records: open C-SW-01 (same). The qualification report is a file the trial writes.
   Proposed fix in the next batch: record:runtime_qualification (immutable versions) written by the plane and read
   by the catalogue.
4. Signatures without semantics: C verifies none itself except the QA attestation (scope, protocol and template are
   checked here) and the preregistration (via asmh.evals).
5. Missing context = ALLOW:
   - Open C-SW-02: RuntimeCatalogue(qualification_of=None) and AdapterManager(qualification_of=None) apply no
     qualification gate. PiTrial and A's runtime_path set both. Proposed: make the argument required in the
     production composition (A's ControlPlane), keeping None only in unit fixtures.
   - EngineRunSink(pipeline=None) rejects proposals (fail closed).
   - TaskContext without protected_of refuses.
6. Alternate paths:
   - R01 only via RunLauncher. runtime.start and runtime.resume are gated at the AdapterManager (cp14q).
   - The API's phase refusals are in asmh/api/server.py.
7. Crash windows:
   - The context scan is recorded before the start request is answered, and a failed record refuses the start.
   - The R01 runtime choice and the record are in the same command.
   - The qualification report is written after the probes (C-SW-01).
8. Declared vs observed: negotiation uses probe-filtered capabilities, and qualification uses composed probe runs.
9. Fixtures in qualified paths:
   - PiTrial(evaluation=True) refuses require_qualification=False, the container runtime and a caller protected_of.
   - Scripted runs record TEST_DOUBLE model provenance, and pi_smoke requires PROVIDER.
10. Traceability: C stories are in the ledger with tests and handoffs. S1.6.3 is CANDIDATE_READY at 199e11f.

## Checks
lint-imports kept; check_phase_plan PASS. Test results are listed in the commit report to A.
