# Phase 1, workstream B, batch 3: approval and waiver service with separation of duties and scoped grants (S1.4.3)

Status: CANDIDATE_READY (builder handoff; no self-acceptance). Branch `phase1/ws-b-policy`, on top of batches 1 and 2
(`phase1-ws-b-batch-01.md`, `phase1-ws-b-batch-02.md`) and workstream A's core (`phase1/ws-a-core`).

## Story

| Story | Acceptance (backlog) | Delivered | Evidence |
|---|---|---|---|
| S1.4.3 Approval and waiver service with separation of duties and scoped grants (FR-POL-05, FR-POL-06, FR-POL-08, FR-GT-04) | Self-approval, agent approval, scope widening and retry-after-deny refused. | `asmh/policy/approvals.py` (`ApprovalGuards`, `make_effects`, `ApprovalService`, `Directory`, `dispatch_by_machine`), ASK flow and rejection limit in `asmh/policy/pep.py`, `PolicyEngine.recheck` | `tests/dev/test_approvals.py` (175 cases, memory and SQLite stores) |

| AT | Test |
|---|---|
| AT-FR-POL-05 ask flow: grant, deny, expiry; expiry denies | `test_at_fr_pol_05_ask_flow_grant`, `test_at_fr_pol_05_ask_flow_deny_and_expiry_deny`, `test_at_fr_pol_05_deny_and_expiry_and_expired_cannot_be_granted`, `test_granted_approval_past_expiry_is_not_current` |
| AT-FR-POL-06 self-approval and agent approval denied for every approval type | `test_at_fr_pol_06_self_approval_refused_for_every_kind` (11 kinds), `..._author_approval_refused_for_every_kind` (11), `..._agent_and_service_approval_refused_for_every_kind` (11 kinds x 3 identities incl. an agent claiming `kind: human`), `test_guard_inputs_cannot_impersonate_a_human`, `test_reviewer_rule_applies_to_release_records`, `test_release_approvals_cannot_be_requested_while_releases_are_off` |
| AT-FR-POL-08 scope widening and retry-after-deny denied; third denial suspends the run | `test_at_fr_pol_08_grant_covers_only_its_scope`, `test_at_fr_pol_08_third_denial_suspends_the_run`, `test_at_fr_pol_05_ask_flow_deny_and_expiry_deny` (retry after a denied approval), batch 1 `test_caller_cannot_hide_prior_denials_and_retry_after_deny` |
| AT-FR-GT-04 waiver records approver, authority, reason, risk, controls, expiry; at expiry the gate returns to FAIL | `test_at_fr_gt_04_enabled_waiver_records_everything_and_expires` (W03 records `gate.evaluate` in the outbox; the gate's return to FAIL is WS-D's evaluator), `test_non_waivable_or_unknown_items_are_denied_by_rule`, `test_waivers_are_unauthorised_until_c14` |

## What the code does

* **Records.** One table, two K2 machines (`approval` A01-A05, `waiver` W01-W05) on workstream A's transition
  engine; every request and decision is an event, so `rebuild` reproduces them (tested). The K5 view
  (`entities/approval.schema.json`) is validated at request and at decision; controller-internal keys (`subject`,
  `authors`, `reviewers`, `required_acknowledgements`, `origin_event`) are stored beside it and stripped from the view.
* **Guards (owner C04, evaluated inside the committing transaction, INV-16).**
  `approver_authorised`: the approver is a human in the `Directory` holding the record's `required_role`, which must be
  one of the kind's roles (`role_from_record`, K4). `separation_of_duties`: the approver is a known human, IS the
  authenticated actor of the command (guard inputs cannot name someone else), is not the requester or any author, and
  for RELEASE not a reviewer. `binds_digest_current`: expected digest = stored digest = digest of the stored binds =
  digest of the subject's CURRENT binds. `items_waivable`, `deny_authorised_or_rule`, `approval_current(KIND)` (GRANTED,
  unexpired, subject = the transitioning entity, bound to its current digest), `policy_allow_current` and
  `intent_authorization_current` for I01, and the approval/waiver branch of `dependency_new_version`.
* **Current binds.** Each subject type has a binds provider registered by its owner (requirements, releases, tasks,
  intents; `policy_scope` for ASK grants = the active policy bundle digest). A subject type without a provider fails
  closed in every guard and refuses the effect's transaction.
* **Effects.** `approval.request(KIND)` (Q01 SPEC, L08 RELEASE) and `escalation.create` (T07, T10, T15, T21, I06, I09,
  L15) create a REQUESTED approval bound to the transitioning entity and patch `pending_<kind>_approval` onto it.
  Tested end to end: Q01 -> grant -> Q02, and T15 -> ESCALATION grant -> T17. The transition's command payload may
  carry `approval: {kind, subject, must_acknowledge, required_role, authors, reviewers}` (integration checkpoint 1
  with C's Q01): `must_acknowledge` becomes the SPEC grant's required acknowledgements (FR-RQ-08), `required_role`
  may narrow to any role of the kind (for example product_owner for SPEC; default owner), and a payload naming
  another kind or subject, an unknown key or a role that cannot decide the kind refuses the whole transition.
* **Service.** `grant` returns 409 (`Conflict`, with `current_binds_digest`) when `expected_binds_digest` differs,
  refuses expired requests and SPEC grants that do not acknowledge every listed UNVALIDATED assumption (FR-RQ-08);
  `expire_due` runs A03 / W03 (expiry = deny); `mark_stale` runs A04 / W05 only when the binding really changed.
  Waiver requests with a non-waivable or unknown gate item are denied at once through W02's rule branch.
* **ASK flow in the PEP (FR-POL-05/08).** ASK -> a covering grant for exactly (action type, target, params digest)
  under the current bundle executes; otherwise one ASK approval per scope is requested for the role the decision names
  and `ApprovalRequired(approval_id)` is raised; a DENIED or EXPIRED request for that scope makes the action denied. On
  DENY, once the run has 3 denials (configurable) the PEP raises `RejectionLimitReached(suspend_run=True)`.
* **`PolicyEngine.recheck`.** I01's `policy_allow_current` re-decides inside the claim transaction, where the store
  refuses nested transactions, so `recheck` runs the same pipeline without its own log write; the I01 event (or the
  `request.rejected` event with the guard reasons) records the outcome. `decide` is unchanged and still logs first.

## Decisions a reviewer should check

* **Role vocabulary.** Approver roles use K4's vocabulary. Mapping from the reference kernel: product -> product_owner,
  qa/expert/architect -> reviewer, security -> security_approver. ASK admits owner or security_approver (policy ASKs are
  security decisions). Waivers: `waiver_authority` or `security_approver` (K4 `waivers/{id}:grant`); the reference
  kernel used the RELEASE roles.
* **Waivers stay unauthorised until C14** (owner decision 2026-12-11): W01 fails unless the composition root passes
  `waivers_enabled=True`, which needs a recorded owner decision. Deny and revoke stay available.
* **Release paths stay off at runtime** (risk R31; owner review item 5): I01 refuses every intent that
  `asmh.core.enablement.refusal` refuses (DEPLOY_*, ROLLBACK, PUBLISH; one list owned by workstream A), and
  STAGING_DEPLOY / RELEASE approvals cannot be requested until the release capability is enabled (phase 4). MERGE needs a controller
  merge-binding check to be wired (fail closed until then).
* **Base bundle 1.0.0-phase1.2:** the high-risk dependency ASK now requests an `ASK` approval for `security_approver`
  (was `ESCALATION`, which only owners decide, so no one could have granted it). Serial unchanged (unsigned dev bundle;
  no owner key exists yet).
* **Expiry of a GRANTED approval** has no K2 transition (A03 is from REQUESTED only); `approval_current` and the PEP
  treat a grant past `expires_at` as not current. LLD C04.3 says "STALE for RELEASE"; the K2 table wins (frozen).

## Integration owed (composition root, workstream A)

* Register `ApprovalGuards.guards()` and `make_effects(...)`; compose `dependency_new_version` with
  `dispatch_by_machine` from each machine's owner (approval/waiver here; task and gate elsewhere), so no shared
  predicate has one owner's semantics applied to another machine.
* Provide binds providers per subject type, the `Directory` from the identity provider (S1.4.5 / S1.5.2), the policy
  engine and decision context for I01, and the controller's merge-binding check.
* Run `ApprovalService.expire_due` from the scheduler; suspend the run (T07) on `ApprovalRequired` when it cannot
  continue and on `RejectionLimitReached`.

## Checks run (local, 2026-12-12)

* `tests/dev/test_approvals.py` 175 passed; policy engine, floor and bundle tests 126 passed (real OPA 1.4.2).
* Full suite, pyflakes, lint-imports, check_phase_plan, check_inventory: see the batch commit message.

## Research fidelity

P04 App K.2.3 (approval persistence keyed by the approved operation) is realised as scope-exact grants; P26 section
10 (rejection limit) as the PEP's per-run limit. No research card changes.
