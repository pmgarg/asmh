# Phase 1 workstream C, batch 24: CP17-05, protected inputs bound to the exact authorized trial

Branch `phase1/ws-c-batch-24` = frozen ref `phase1/ws-c-cp14y` (main `06ae286` + batch 23 `0b3bde4`) plus this
batch. Checkpoint 17 re-review CP17-05 (P0 before qualified execution; CP16-06 stays OPEN until re-reviewed). S1.8.1 /
S1.16.x evidence only; no story changes state. Synthetic keys and synthetic held-out material only.

## Root cause

The declaration (`record:protected_inputs`, format `/2`) was bound to the protocol and slice only. Any owner-signed
preregistration of the same protocol was therefore accepted, and so was its matching corpus. A second batch's
preregistration could stand in for the trial's own. The checks also read only the latest projection: a declaration
or scan rewritten by another writer, or an earlier stale scan version, went unseen. Equivalent-defect search: the
legacy `declare_protected_inputs` (caller collection) wrote the same record type for evaluation projects, and the
scan checker trusted the latest `record:context_scan` version, whatever its writer.

## Changes (asmh/context/protected_inputs.py, task_context.py; exported in asmh.context.api)

* `FORMAT = "asmh-protected-inputs/3"` (`asmh.context.api.PROTECTED_INPUTS_FORMAT`).
* `resolve_protected_inputs(..., authorization=None)` / `declare_protected_inputs_from_records(..., authorization=)`:
  with the trial's verified `TrialAuthorization`, the following are refused:
  * an unverified or altered authorization;
  * another trial or arm than the project's evaluation data;
  * another protocol or slice;
  * a preregistration whose digest or batch is not `authorization.preregistration_digest` / `batch_id` ("never
    mixed");
  * a trial that is not that task, arm and index in the preregistered inventory;
  * an authorized hidden suite or grader that is not the declared one;
  * a QA manifest that is not the slice's.

  The declaration records `batch_id` and `authorization` {digest, trial_id, batch_id, task, index,
  preregistration_digest, grading, qa_manifest}. Without an authorization it records `authorization: None`, which
  every registered check refuses.
* Immutable lifecycle: a declaration is written once (`expected_version=0`). The same declaration again is a no-op.
  A different one is always refused, and so is an existing record that is not authoritative ("never replaced").
* `declaration_problems(store, project_id, *, authorization=None)`, from the event history:
  * exactly one version;
  * written by the trial conductor or runner;
  * format /3, and the digest recomputes;
  * for this project's protocol, slice and arm, bound to the project's trial;
  * with `authorization`: bound to exactly that authorization, preregistration, batch and task.
* `context_scan_problems(store, project_id, *, authorization=None)` first applies `declaration_problems`. It then
  checks EVERY version of every `record:context_scan`, from the event history:
  * the writer is `SCAN_WRITER` (asmh-context-builder) only;
  * the scan names its own run, the declaration digest and the declaration's authorization digest;
  * its inventory is the declared one.

  A scan of a run that is not a worker run of the project is a problem (foreign or substituted), and so is a started
  worker run without a scan. A bad version stays a problem after a correct later one.
* `ProtectedSources(require_declaration=True)` refuses a declaration with `declaration_problems`. Each scan's binding
  carries `authorization`. The legacy `declare_protected_inputs` refuses evaluation projects.
* `asmh.adapters.trial.SCAN_ACTOR` is `asmh.context.api.SCAN_WRITER`.

## For A (EXIT side: conductor.py:286-328, results.py:746-751)

* `Conductor._declare_protected_inputs`: pass `authorization=self.authorization` for a registered trial (it is
  required for a qualified result: an unbound declaration fails `declaration_problems(..., authorization=a)`).
* `results.py`: replace `PROTECTED_INPUTS_FORMAT = "asmh-protected-inputs/2"` with
  `asmh.context.api.PROTECTED_INPUTS_FORMAT`. Call `context_scan_problems(cp.store, pid, authorization=a)` with the
  trial's authorization; it includes `declaration_problems`.
* A's tests that need the change are test_conductor_protected_inputs.py (format constant; the frozen test now passes
  the new preregistration's own authorization, as test_protected_inputs does) and test_trial_results.py (format
  constant).

## Tests (tests/dev/test_protected_inputs.py, test_protected_inputs_defect.py, test_task_context.py)

* Two separately authorized batches (batch-7, batch-8) of one protocol and slice with different registered corpora:
  every cross-combination of preregistration, corpus and authorization is refused. Each project declares with its
  own, and `declaration_problems` refuses the other batch's authorization.
* An unverified (altered) authorization or another trial's authorization is refused.
* An unbound declaration is refused for a registered execution and can't be replaced by the bound one.
* A second version, or one by another writer, is not authoritative, and the conductor never replaces it.
* Historical scans: a stale declaration, a wrong inventory, an unauthorized writer, another authorization or a
  substituted run each stay a problem after a correct later version. A foreign scan is refused.
* Squatting declaration by another writer: refused by the scan and never replaced.

## CP17-01 (asked by A): a pre-spec run that ends without its deliverable

The frozen answer is `mw.completion_gate` (middleware-baseline.yaml; K1 middleware section; LLD C11.7 / line 1360;
FR-RT-16): a mandatory, BLOCKING, control-plane hook at `before_completion`. "A run may only report completion with
a run result that names its obligations." C implements it today only as result schema validation
(`run_result_valid`). The task's deliverable proposal is not checked, so a DISCOVERY run without a settled
`discovery_report.submit` reaches T06 and settles with nothing delivered.

Proposed C implementation (next batch, not in this one):
1. The gate, at the B2 result endpoint: refuse a COMPLETED result of a pre-spec task unless the run has an ACCEPTED
   ack of its deliverable kind (DELIVERABLES / the task's completion_check). The answer names what is missing.
2. The Pi runtime feeds that answer back to the model as a new turn and continues.
3. After the bounded number of refusals, the run reports FAILED, so T09/T14 retry it up to max_attempts and T15
   escalates.

The frozen design fixes the gate, its BLOCKING mode and the retry bound (max_attempts). It does not fix how many
in-run corrections a refused completion gets, or the failure class used. Those two need a focused CR.
