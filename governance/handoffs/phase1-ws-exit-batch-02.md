# Handoff: phase 1 EXIT batch 02 (S1.15.1), 2026-12-13

Branch `phase1/ws-exit-integration` (checkpoint 12). Builder evidence, not acceptance.

## What changed

* `asmh/evals/conductor.py`: the trial conductor drives an evaluation project from the request to a verified
  increment (P12 dry run: CURRENT all-PASS system evidence) with nothing fired by hand. Progress is committed events,
  dispatched effects, launched runs, answered approvals, and a worker report that differs from its previous round
  (an owner's store outside the event log changed, e.g. D's protected test store binding a review).
* `asmh/evals/operator.py` + `contracts/eval-operator-rule.yaml` v3 (sha256:bfe41c0c…): CR-0012 operator with
  amendments 1-3; act REGISTER_MANIFEST registers the slice's QA pre-attested manifest through D's
  `register_preattested` (registrar only, never an attester); exact bidirectional criterion match, else left for a
  human QA; once per project and requirements digest.
* `asmh/evals/contracts/vertical-slice-protocol.yaml` v3 + `asmh/evals/protocol.py`: `human_steps.qa_manifest`, a
  per-slice `qa_manifest` binding (AWAITING_QA_ATTESTATION until a protocol revision binds QA-attested digests;
  `run_authorised` refuses until then), OI-6.
* `asmh/sched/composition.py` (integration only): `run_permissions(confinement_of=)` (B's floor roots from the
  runtime, never from tool params), `sandboxes()` defaults C's `k1_workspace_of` and D's mount-plan check, the run
  execution profile for verification jobs (A batch 40 port).

## Tests

* `tests/dev/test_integration_flow.py::test_trial_conductor_runs_the_whole_loop_to_a_verified_increment`: B2-scripted
  agents; only C's three runtime guards are stood in (asserted).
* `tests/dev/test_trial_runtime.py`: the same loop on C's real Pi runtime; no stand-ins; research and test author
  get only their own input store (CR-0014); every tool call decided ALLOW by B's engine on the signed base bundle,
  the test author's output write under its outputs root.
* Operator negative tests (production project, unauthorised kinds and roles, stale or unapproved protocol digest,
  separation of duties, forged attestation, modified template, cross-project, inexact criterion match) and the
  protocol binding tests.

## Open

* Owner: approve the protocol v3 digest; SLICE-1 assets and QA pre-attested template; signed base policy bundle.
* Exit runs R1-R3 and S1.15.2.
