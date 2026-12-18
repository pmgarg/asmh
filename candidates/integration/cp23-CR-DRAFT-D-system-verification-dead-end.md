# CR draft (workstream D, raised with A): a project stuck in VERIFICATION after a non-repairable system result

Status: DRAFT for the owner. Found by A's second cold review of checkpoint 21 (CP20-02 residual).

## Conflict

K2 gives a project in VERIFICATION two exits driven by system verification: P12 (system evidence current, onward) and
P11 `verification.failed` (back to IMPLEMENTATION with a PLANNING task), guarded by `system_verification_failed`, which
only accepts a REPAIR-class failure. LLD C13.10 diagnosis also produces non-repairable classes (UNKNOWN, ENVIRONMENT,
POLICY, VERIFIER_DEFECT ...) and system verification can end UNVERIFIABLE (gap, no evidence, uncovered criterion,
missing product validation). For those, K2 has no transition: the project stays in VERIFICATION with only a worker note,
nothing escalates, and nobody is told. That contradicts the standing rule that a mandatory stop is escalated, never left
silent (C03 escalation, FR-CP recovery requirements).

## Options

**A (recommended).** No new transition. Use the existing project hold/escalation path: when the latest system record
for the current request is FAIL with a non-repairable class, or UNVERIFIABLE twice for the same candidate (one automatic
re-run, bounded like MAX_REVERIFY), the control plane opens an ESCALATION record (VERIFICATION_LIMITATION or the diagnosed
class) and holds the project (A's existing hold, service-only). The owner decides (re-run, fix the environment, change the
design). P11 stays REPAIR-only; P12 stays unchanged.

**B.** Add a K2 project transition VERIFICATION -> HELD for these cases. Needs a contract change to K2 and the formal model.

## Conditions with option A

1. Nothing is marked PASS or skipped; P12 still needs current PASS evidence.
2. The escalation names the system record, candidate, failure classes and diagnosis; no protected test text.
3. Bounded: one automatic re-run of UNVERIFIABLE per candidate, then escalation.
4. Tests: non-repairable FAIL escalates and holds; UNVERIFIABLE re-runs once then escalates; REPAIR FAIL still routes P11.

D supplies the reader (`system_failure` already returns the diagnosis and `failure_class=None` for non-repairable); A
owns the hold/escalation route.

---

## Checkpoint 23 implementation record (B7 a and b; branch cp23-d7)

Status of this CR: still a DRAFT for the owner (no owner decision recorded on it). The reviewer's checkpoint 23 item B7
asked to remove the dead end WITHOUT a new K2 transition and to raise a CR only if one is needed. Option A was
implemented; **no K2 transition, guard or effect was added or changed** (K2 contracts and `design/baseline/**` are
untouched). P11 stays REPAIR-only and P12 still needs PASS and CURRENT system evidence. No new K-contract was needed: the
hold is the existing project attribute (K2: "Hold is an attribute (on_hold, hold_reason), not a state"; LLD C03: "A hold
(human, convergence stall, budget or incident) leases nothing new") and the ask is the existing ESCALATION approval
(K2 approval machine; decided by a human owner). The owner is asked to approve option A as implemented, or choose B.

What is implemented (production path):

* `asmh/sched/waits.py` (new, A): `WaitBounds` — one controller record `record:persistent_wait` per (project, wait key),
  deterministic id, durable counts (rounds + plane-clock time since the wait's first round; bounds `MAX_WAIT_ROUNDS` 200,
  `MAX_WAIT_S` 4 h, TBC, owner-tunable). ESCALATED is ONE optimistic-concurrency write whose same transaction sets
  `on_hold` (an existing hold and its reason are kept) and creates the owner's ESCALATION approval (subject: the wait
  record; binds: the digest of the escalation details). Held = not driven until the owner decides the ask AND the hold is
  released; an ask that EXPIRED while still held, or a record that names an approval that is not its own, is asked again
  (never silent). Concurrency: the loser of the race re-reads and gets HELD (exactly one ask).
* `asmh/policy/approvals.py` `escalation_in_transaction` (new, exported by `asmh.policy.api`): the same ESCALATION record
  shape and K5 check as `escalation.create`, created inside the caller's transaction.
* `asmh/verify/system.py` (D): `system_limitation` (latest UNVERIFIABLE of the current request, with `rerun_of`),
  `request_system_rerun` (a P10-shaped system request, deterministic id per record and generation, created once);
  `SystemVerification.on_limitation` and `.waits` (a request whose inputs stay missing is a bounded wait; held requests
  are not run).
* `asmh/sched/composition.py` (A): `route_system_failure` — a FAIL with no repairable class now holds the project and
  raises ONE escalation naming the system record, request, candidate, failure classes and diagnosis labels (no protected
  test text); a P11 that keeps being refused is a counted wait. New `route_system_limitation`: UNVERIFIABLE -> ONE
  automatic re-run; an UNVERIFIABLE re-run -> hold + ONE escalation. After the owner GRANTS the escalation and releases
  the hold, the system verification runs again (one new request per release). `escalate_parked_effects` + dispatcher
  alert + `parked_effects` maintenance job: a deferred (outbox) effect parked after its bounded retries (C02.8,
  `MAX_OUTBOX_ATTEMPTS`) is a terminal disposition that holds its project and raises ONE escalation, also when the alert
  was lost in a crash.
* `asmh/sched/integration/worker.py` (D): `IntegrationWorker(waits=)` — every silent WAITING of a merge request (a
  WAIT-class `MergeNotReady` refusal, missing inputs, an intent that does not settle, a task that ended without
  SUCCEEDED) is counted; at the bound the project is held and escalated once and the request is not driven any more (no
  merge when the condition clears by itself) until released. Not counted: a wait on an open human review ask (an owner
  ask exists) and a task still in its own K2 lifecycle (bounded by its attempts/leases/T15). `ESCALATION_NEEDED` (the
  integration-return bound spent) now raises the owner escalation it only reported before.
* `asmh/verify/flow.py` (D, equivalent-defect audit): `VerificationController.waits` — a task verification that keeps
  WAITING (environment changed and not re-pinned, no job inputs, an unavailable dependency) is the same bounded wait;
  a held task verification is not run.
* `asmh/sched/integration/plane.py`: composes all of the above on the verification plane.
* `asmh/core/claims.py` GRANTED_USES: `asmh/sched/waits.py::owner_granted` registered as an AUTHORITY use (it compares
  the approval's binds with the escalation digest).

Tests: `tests/dev/test_cp23_bounded_waits.py` (18 tests; 17 fail on the unfixed tree, the P11 regression passes on both).

Residuals (open):

* The wait record is a controller record (hash-chained, versioned), not signed; an in-process writer holding the engine
  is inside the trust boundary, as for every controller record.
* `ESCALATION_NEEDED` is escalated at the round that reaches it; a crash between the REFUSED write and the escalation is
  not swept (the parked-effect sweep covers outbox rows only).
* The bounds are TBC constants; the owner may set other values.
* A held project still lets the K2 trigger router fire condition transitions (hold is an attribute; K2 unchanged). The
  dead-end paths fire none (P12 needs PASS evidence; P11 needs a repairable FAIL).
