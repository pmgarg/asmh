# CR draft Fverify-07: verification environment currency is self-referential (checkpoint 22 full review, area verify)

Status: OWNER DECIDED 2026-12-18: option B REJECTED; owner conditions implemented (branch cp22d-ev). Automatic task
re-verification is left for a later CR. No story is marked ACCEPTED or CANDIDATE_READY by this change.

(Original status: DRAFT (fix worker cp22-f-verify). Behaviour left as it is; a P3 that needed an owner/design decision.)

## Problem
K3 binds verification evidence to its environment (`environment_digest`). The composed readers
(`asmh/sched/integration/plane.py` -> `verification_versions`, `system_evidence`, `product_qualification`) pass no
`environment_digest_of`, so "current environment" is the digest the job or system record itself recorded. A change of
the verifier image or executor never makes evidence STALE.

## Why it is not fixed in code here
Composing `environment_digest_of = record_digest(executor.identity())` is a one-line change, but its consequences are a
design question the frozen documents do not answer:
1. Nothing re-verifies a SUCCEEDED task whose evidence goes STALE for an environment change: the merge check then
   waits for ever on NO_EVIDENCE (WAIT), and P12 refuses until a new system request. A verifier image rebuild between
   T12 and the merge would silently stall every open merge of the project.
2. `DockerExecutor.identity()` runs `docker image inspect` (60 s timeout) and raises `ExecutorUnavailable` (not an
   AsmhError) when Docker is down; it would run inside guard evaluation on every currency read. Fail closed there makes a
   Docker hiccup look like stale evidence everywhere (T12 refusals then route to REVERIFY/T10).

## Options
A. Compose the executor identity, cached per plane (identity at composition time), and add a re-verification trigger:
   a SUCCEEDED, unmerged task whose evidence is STALE only for the environment gets a new verification request
   (bounded), like run 29's REVERIFY. Needs a design addition (who orders the re-verification; K2 has no transition
   that re-verifies a SUCCEEDED task without T20).
B. Compose the executor identity for P12 and product qualification only (system level and EXIT), where a new system
   request already re-verifies, and leave task-level evidence bound to its recorded environment until phase 4.
C. Keep the recorded environment (status quo) and document that phase 1 evidence is bound to the environment it ran in,
   with the executor identity recorded per attempt (it already is) for audit.

## Recommendation
B for phase 1 (closes the release-scope gap where re-verification already exists, no stall), A before phase 4, with the
identity read cached and its failure mapped to an AsmhError (Unavailable) so guards fail closed without crashing.

## Decision record (owner 2026-12-18)

Owner decision, verbatim: "Do not approve Option B as written. K3 Section 3 explicitly requires evidence to become STALE
when any bound version changes, including the verification environment. Stale task evidence must never authorize a
merge. Please implement the following: Bind evidence to the actual verifier image digest, executor identity, dependency
lockfile and verification configuration. Pin the approved verification environment during project execution. Determine
evidence currency independently from the historical evidence record. Check currency at task, merge, system and release
gates. If the environment changes, block the affected decisions and require fresh verification. Cache trusted
environment identity appropriately without concealing subsequent changes. If the executor becomes unavailable, fail
closed without crashing the entire control plane. The sophisticated automatic task re-verification mechanism may be
developed later through a CR, provided a safe, bounded manual or existing recovery mechanism is available now. I do not
approve postponing task-level evidence staleness detection until Phase 4."

Option B: REJECTED. Options A (automatic re-verification) and C (status quo): not taken; A's automatic re-verification
trigger is left for a later CR.

### What was implemented
1. **Environment identity, read live** (`asmh/verify/env_currency.py`, `environment_identity`, `EnvironmentCurrency`):
   the executor's identity (verifier image `image_id` digest, isolation flags, boot, isolation class) plus
   `dependency_lockfile` (sha256 of the verifier runner image's hash-pinned lockfile, default
   `evals/runner-image/requirements.txt`, plane port `dependency_lockfile`) and `verification_config` (digest of the
   verifier configuration in force: isolation/in-process/black-box profiles, readiness, boot, verification policy
   thresholds and version, harness version; plane port `verification_config_of`). It is computed from the composition,
   never from an evidence, job or system record.
2. **Evidence binds it**: `VerifierService.identity_of` (new optional port) supplies the identity every run records, so
   `environment_digest` of every new evidence record = record_digest(that identity) (K3 section 1 unchanged in shape).
3. **Pinned per project** at the first verification: `record:verification_environment_pin` (one record per project,
   version 1 by the verification controller; digest checked against its identity on every read). A verification in any
   other environment is refused (`Unavailable` ENVIRONMENT_CHANGED); no attempt is started while it differs.
4. **Currency independent of the record**: `plane.py` passes `environment_digest_of=EnvironmentCurrency.current_digest`
   to `verification_versions` (T12 guards, B's evidence_current_signed, the merge checks and I01's recheck),
   `system_evidence` (P12) and `product_qualification` (the release-scope qualification). `current_digest()` is the live
   digest when it equals the pin, None otherwise (every record reads STALE). `system_versions` no longer falls back to
   the record's own environment when the composed reader returns None (`RECORDED` sentinel only when nothing is composed).
5. **Gates refuse STALE-by-environment evidence**: T12 refused (evidence_current_signed STALE); merge: evidence rows not
   current -> NO_EVIDENCE / OBLIGATIONS_INCOMPLETE (WAIT: the request is blocked, not refused into planning), and the I01
   MERGE recheck refuses for the same reason; P12 and product qualification read STALE. A T12 refused while the
   environment is not the pinned one is never routed to a defect report or T10 (`VerificationController._route_or_wait`):
   the task waits.
6. **Cache**: the live identity is reused for at most `ttl_s` (default 5 s, at most 60 s, refused above); a failure is
   cached as a failure for the same time (no 60 s `docker image inspect` per guard); every verification re-reads it fresh
   (`verification_identity`), so a change is seen at the next verification at once and at a gate within the TTL.
7. **Executor unavailable**: the readers raise `Unavailable` (an AsmhError): the engine records the guard as failed
   (refusal), the integration worker answers WAITING for that request only, the verification controller waits instead of
   routing, the conductor goes on. On the verification path the executor outage still propagates as
   `ExecutorUnavailable` (Fe2e-04 infrastructure accounting unchanged).
8. **Bounded manual recovery now** (`recover_environment`): a human principal holding the `owner` role, with a reason,
   re-pins the project to the live environment (at most MAX_REPINS = 3 per project, then a CR; a re-pin to the same
   environment is a no-op and is not counted). Then, with existing mechanisms only: VERIFYING build tasks whose obligation
   set was produced in another environment have it set aside (as run 29's REVERIFY, `superseded_obligation_sets`, marked
   `environment_changed`) so the pending request is verified again on the same frozen candidate; SUCCEEDED, unmerged
   build tasks with evidence of another environment go back to planning by K2 T20 (dependency.new_version, the
   verification environment as the changed dependency: its existing effects lease.revoke, evidence.mark_stale,
   planning_task.create); a project in VERIFICATION whose latest system verification ran elsewhere gets a new
   project-subject verification request (served by the existing system worker). Nothing is ever marked current by hand:
   only fresh evidence in the pinned environment passes.

### Contract delta (minimal; for the owner's record, no baseline file amended)
- K3 section 1 `environment_digest`: unchanged field; its preimage is now the identity
  {executor identity..., `dependency_lockfile`, `verification_config`} (the K3 text already names image, lockfile and
  configuration).
- New controller record `record:verification_environment_pin` {digest, identity, pinned_at, by, repins, history[],
  reason?} (no K2 machine; written by the verification controller at the first verification and by a human owner's
  re-pin).
- K2: no new transition. T20's trigger fact `changed` names the task itself with `dependency: verification_environment`
  (FR-SM-07 reading: the verification environment is a bound version per K3 section 3).

### Left open
- Automatic re-verification of a SUCCEEDED task whose evidence went STALE for the environment (option A's trigger,
  without a rebuild): later CR. Until then the recovery is the owner's re-pin plus T20 (a rebuild through planning).
- Release machine guards (L03..L14 product_evidence_current, approval binding to evidence) are disabled in phase 1;
  when enabled they must read evidence through the same composed `environment_digest_of`.
- A gate can use an identity up to `ttl_s` (5 s) old; verification itself always reads fresh.

### Checkpoint 23 fix wave (full review area verify, Fverify-03 and Fverify-04), within the owner decision above
- Fverify-03: `environment_digest_of` is now a REQUIRED argument of `verification_versions`, `system_evidence` and
  `product_qualification`, and `system_versions(environment_digest)` is required (the `RECORDED` fallback to the
  record's own environment is removed). None means no live environment is known: nothing is current. The verification
  plane registers its env-bound readers on the control plane per project (`ControlPlane.register_currency`; T12, T22,
  P10 trace versions and P12 read them before any free constructor kwarg), and `QualifiedTrialRunner` refuses a trial
  project whose registered readers are not the plane's readers bound to the plane's own `EnvironmentCurrency`
  (`asmh.sched.api.currency_problem`).
- Fverify-04: the product-validation environment identity (`ProductValidation.environment`, the preimage of
  `suite_environments[PRODUCT_SUITE_ID]` and of merge-session environments) now includes the content id of the PV
  runner image and of the browser image (`docker image inspect {{.Id}}`, read live, reused <= 5 s). A rebuilt image
  under the same tag is another environment: CLI-only criterion evidence and merge sessions of the old one read
  STALE. An image that cannot be inspected: `product_suite` is None (STALE), the merge check WAITs
  (`PV_ENVIRONMENT_UNAVAILABLE`).
- Contract delta: K3 section 1 unchanged in shape; the PV environment preimage adds `image_id` and
  `browser_image_id`. New integration reason code `PV_ENVIRONMENT_UNAVAILABLE` (WAIT). No K2 change.
- Left open: the PV session still runs the image by tag, so a rebuild in the seconds between the inspection and
  `docker run` is not detected (TOCTOU, the same class as the verifier executor's identity check).
