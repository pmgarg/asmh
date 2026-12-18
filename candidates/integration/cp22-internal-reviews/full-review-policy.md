# Checkpoint 22 full phase 1 review: area `policy` (workstream B: asmh/policy, asmh/security, asmh/thread)

Reviewer: independent area reviewer (cold read). Worktree `/tmp/w22-full` (detached at 078be72). I did not edit it.
Probes are in `/tmp/w22-full-probe/policy/`. All 8 probe tests pass, and each one demonstrates a defect:

```
cd /tmp/w22-full && PYTHONPATH=. ASMH_REQUIRE_GRADER=1 /tmp/cp7/.venv/bin/python -m pytest -q -p no:cacheprovider \
  --basetemp=/tmp/w22-full-bt-policy /tmp/w22-full-probe/policy/        # 8 passed in ~10 s
```

How I worked: I took each claim from the SRS, LLD or the module's own docstring and followed it through the
composition (`asmh/sched/composition.py` ControlPlane, `run_permissions`, `dependency_controller`,
`model_gateway_for`, `maintenance`). I checked whether the composed plane actually reaches the module, then wrote a
probe that breaks the claim. I left out items that are already known or open (CP21-01/05, CP20-06, MICROVM_SESSION_GAP,
N2-06 and the rest of the brief's list).

## 1. Stories and requirements checked

| Story | Requirement(s) | Verdict | One line |
|---|---|---|---|
| S1.4.1 | FR-POL-01/02/03 | OK (with F-03) | The engine fails closed, logs before it answers, and takes one bundle snapshot per decision. The no-retry/rejection index is per engine object (F-03). |
| S1.4.2 | FR-POL-04/09 | OK (not re-probed) | The signed registry, mandatory cases, high-water mark and deny floor were reviewed before (CP12-P04/P05/P06). I found no new angle. |
| S1.4.3 | FR-POL-05/06/08, FR-GT-04 | **DEFECT** | On the composed plane no policy ASK can ever be granted (F-01). A pending ASK ends as a permanent DENY after a bundle update (F-02). Human-denied ASKs never count toward the rejection limit (F-03). |
| S1.4.4 | FR-POL-07 | CANNOT TELL | The role matrix and sandbox profiles exist (roles.py, sandbox.py). The microVM session gap is already known. |
| S1.4.5 | FR-POL-10 | OK | `ApiAuthorizer` takes roles from the per-project token, `role_from_record`, run tokens only on their own run, and fencing. The approval guard's `Directory` roles are global, not per project (see F-09 note). |
| S1.4.6 | FR-POL-11 | OK | ALLOW rows are refused at profile load and again at bundle load. |
| S1.5.1 | NFR-SE-01, FR-RT-10 | CANNOT TELL | Known MICROVM_SESSION_GAP. Not re-probed. |
| S1.5.2 | NFR-SE-01/03 | OK (code read) | The broker checks handle, project, role and host. The egress proxy registers the injected secret with the telemetry redactor. |
| S1.5.3 | NFR-SE-02/03 | OK with P3 note | Tokens are lease-bound, at most 15 minutes, HS256 only. The issuer does not bind the `project_id`/`task_id` claims to the run's record, and `EngineRunLeases` defaults `current_run_id` (F-09). |
| S1.5.4 | NFR-SE-05, NFR-PR-06, FR-MR-01 | **DEFECT** | Prompt redaction skips tool_use inputs and thinking blocks, and uses narrower patterns than telemetry (F-06). Data classes and risk class come from the caller, not from committed state (F-07). |
| S1.5.5 | NFR-SE-04 | OK (code read) | Admission needs a pinned digest. MCP tool lists are pinned. |
| S1.5.6 / S1.5.7 | FR-RL-05, NFR-SE-08 | OK | Closed earlier (CP16-05, CP17-04). Accepted identities and record-type authorisation re-read. Nothing new. |
| S1.10.1 | FR-VR-10/11 | OK | The verifier recomputes the JCS form and checks predicate/identity, subject binding and project key. |
| S1.10.2 | FR-VR-11 | OK | The store checks revocations against the project key. Status is derived, and approvals check revoked evidence at use. |
| S1.12.1 | FR-DT-01/02 | OK with P3 note | Edge rules and validator-only VALIDATED are enforced. `propose` checks only that an endpoint exists, not "at the stated version" as its docstring says (the link then reads STALE). |
| S1.12.2 | FR-DT-03 | OK | Artifacts are write-once and re-hashed on read. The evidence table is append-only through triggers. |
| S1.12.3 | FR-KN-01 | OK | Writes are proposal-only, provenance is the token's own run, and reads are project-scoped. |
| S1.13.1 | NFR-PR-01/02/04 | **NOT IMPLEMENTED on the production path** | `ProtectedStore`/`LifecycleJob`/`Kms` are composed nowhere. The plane's stores (state, evidence, artifact) carry no data-class tag and no per-project at-rest encryption (F-05). |
| S1.13.2 | NFR-PR-03 | **DEFECT** | The "crypto-shredded" content is recoverable (F-04a). Deletion is committed before its proof, so a signer failure leaves deleted records with no proof, ever (F-04b). |
| S1.13.3 | NFR-PR-05 | OK (telemetry) / see F-06 | The telemetry redactor is good. The model gateway does not use it (F-06). |
| S1.13.4 | NFR-PR-07 | **NOT IMPLEMENTED on the production path** | `BackupSchedule` is never built. `maintenance()` registers no backup job, and the drill runs only if a caller passes `restore=`. No production caller does (F-05). |
| S1.13.5 | FR-RL-01 | DEFECT (via F-01) | The dependency path works for ALLOW. Its ASK ("security_approver review of the exact view") can never be granted on the plane (F-01). |
| S1.14.3 | NFR-SE-06 | OK (unit) / not composed | `deploy_harness` verifies signature, subject and SR-23 promotion, but nothing composes it. The trust policy is taken as given, not run through `verified_trust_policy`. |
| S1.17.3 | FR-POL-12 | Partial | Inventory enforcement is optional on `RoutedGateway` and only gated for qualified trials. `risk_class` defaults to `LOW` in the plane's builder (F-07). |
| S1.17.5 | FR-POL-13 | CANNOT TELL | risk.py was not probed in the time available. |
| S1.17.10 | NFR-SE-09 | OK (code read) | The guard refuses a merge without a provenance record written by the controller, and refuses non-fast-forward. Branch protection is a known open item. |
| FR-GT-05 (approvals) | FR-GT-05 | **DEFECT** | `Replanner.new_version` has no production caller, so A04/W05 never fire for decision, commit, policy or test versions. Only requirement transitions fan out (F-02). |

## 2. Findings

### Fpolicy-01 (P1). No policy ASK can be granted on the composed control plane (FR-POL-05, S1.4.3, S1.13.5)

- **Where:**
  - `asmh/sched/composition.py:597-610`: `ControlPlane.subject_binds` has no `"policy_scope"` provider.
  - `asmh/policy/pep.py:127-131` (K1 run path) and `asmh/security/dep_controller.py:349-353` (dependency admission)
    request ASK approvals with subject `("policy_scope", ...)`.
  - `asmh/policy/approvals.py:470-480`: `binds_digest_current` returns "subject unknown or has no binds provider
    (fail closed)".
- **What is wrong:** On the composed plane, every ASK from a policy is a REQUESTED approval that the authorised human
  cannot grant. This covers autonomy-matrix ASK rows, `dependency_on_high_risk_project`, POLICY_CHANGE and the
  dependency controller's "review of the exact view". The action waits until the request expires, and expiry then
  counts as a permanent DENY (F-02). `policy_scope_binds` exists in pep.py, but only the unit-test `World`
  (tests/dev/test_approvals.py:113) composes it. The composed dependency test stops before the grant.
- **Probe:** `/tmp/w22-full-probe/policy/test_probe_ask_grant_composed.py`. It builds the real `Platform`/ControlPlane
  with a human `security_approver`, gets a dep.add ASK through `cp.dependency_controller`, then the human grants with
  the record's own binds digest:
  ```
  ASK approval: apr_... ASK security_approver subject providers: ['artifact', 'judged_review', 'project', 'protected_test', ...]
  rejection reasons: [... 'failed': ('binds_digest_current: subject unknown or has no binds provider (fail closed)',)]
  dependency request after the human's approval: APPROVAL_REQUIRED
  ```
- **Fix:** Register `"policy_scope": policy_scope_binds(<the plane's PolicyBundleRegistry>)` in
  `ControlPlane.subject_binds` whenever `policy_engine` is set, for example `policy_scope_binds(self.policy_engine.registry)`.
  Then add a composed test that grants a run ASK and a dep.add ASK end to end.

### Fpolicy-02 (P2). A pending ASK never goes STALE. After a bundle update it can only end as a permanent DENY (FR-GT-05, FR-POL-05/08)

- **Where:**
  - `asmh/sched/replanner.py:147` `Replanner.new_version` has no caller anywhere in `asmh/` or `tools/`. So no
    decision, commit, policy or test version is ever announced, and A04/W05 never fire for them.
  - `asmh/policy/pep.py:118-125`: `scope_outcome` keeps returning the old REQUESTED record ("waiting").
  - `asmh/policy/approvals.py:470-480`: the grant is refused as superseded.
- **What is wrong:** An ASK binds the bundle digest (`ask_binds`). Once a new bundle is active:
  1. The old request stays REQUESTED (it is not STALE).
  2. The human's grant is refused at A01.
  3. No new request is made, because `scope_outcome` finds the REQUESTED one.
  4. After `expires_in_s` the request is EXPIRED, and from then on `scope_outcome` answers DENY for that exact scope
     forever ("expiry counts as deny").

  A routine policy update therefore converts every pending ASK into a permanent denial, and the K5 records never
  show STALE as FR-GT-05 requires. Use-time digest checks keep this fail-closed, so it is not a bypass. Approval
  records bound to artifacts or evidence likewise stay GRANTED in state after the bound item changes.
- **Probe:** `/tmp/w22-full-probe/policy/test_probe_ask_after_bundle_update.py`. It uses production guards, PEP and
  RunPermissionDecider, with two signed bundles of the same rules (serial 1, then 2):
  ```
  after bundle update: [('apr_...', 'REQUESTED')]
  human grant refused: PreconditionFailed A01: guard failed
  after expiry: [('DENY', ['test_ask', 'ask_approval_denied_or_expired']), ('DENY', [...])]
  approvals: [('apr_...', 'EXPIRED')]          # never asked again under v2
  ```
- **Fix:**
  1. On bundle activation (and on new commit, decision or test-suite versions), call `Replanner.new_version` for each
     project, so that A04 fires through the existing guard.
  2. In `PEP._ask`/`scope_outcome`, treat a REQUESTED or EXPIRED record whose binds digest is not the current one as
     absent: mark it stale and request again.

### Fpolicy-03 (P2). Human-denied ASKs never count toward the per-run rejection limit, and the no-retry index is per engine object (FR-POL-08)

- **Where:**
  - `asmh/policy/run_permissions.py:72-85`: a DENY produced from a DENIED or EXPIRED approval is returned
    ("ask_approval_denied_or_expired") but is never logged as a DENY. The engine logged ASK, and `_note` counts only
    logged DENYs.
  - `asmh/policy/engine.py:83-98`: `_denied` is an in-process dict, rebuilt from the log only when the engine is
    constructed.
- **What is wrong:**
  - (a) A run can retry a human-denied action any number of times. Each retry answers DENY, but `run_denials` stays
    0, so the run never reaches `rejection_limit_reached` and is never suspended. FR-POL-08 says "repeated denials
    shall count toward a per-run rejection limit".
  - (b) Two `PolicyEngine` objects over the same durable log, such as two processes on one SqliteStateStore or a
    second composition, do not see each other's denials. The same run can retry the same parameters on the other one
    (no `retry_after_deny`), and its rejection count restarts. This is the same instance-local-authority class as
    CP21-05.
- **Probe:** `/tmp/w22-full-probe/policy/test_probe_rejection_limit.py`
  ```
  decisions: ['DENY' x10]  last reasons: ['test_ask', 'ask_approval_denied_or_expired']  engine run_denials: 0
  log holds 5 DENYs for the run; e2.run_denials = 2
  engine 2 answers for the SAME params: [['tool_unregistered'], ['tool_unregistered']]   # no retry_after_deny
  ```
- **Fix:**
  - Log the approval-derived DENY as its own `policy.decided` event (or `_note` it) and apply the limit check to it.
  - Derive `prior_denials` and `run_denials` from the durable log inside the logging transaction, for example with an
    indexed query or a per-run counter record, not from a per-object dict.

### Fpolicy-04 (P2). The data lifecycle does not do what NFR-PR-02/03 claim: shredded content is recoverable, and deletion proofs can be lost permanently (S1.13.2)

- **Where:**
  - `asmh/security/privacy.py:96-98`: `Kms.destroy` is a plain SQLite `DELETE`. There is no `secure_delete`, WAL mode
    is on, and the KEKs sit in the same file.
  - `asmh/security/privacy.py:205-237`: `delete` destroys keys and updates rows first, and signs and inserts the
    proof afterwards.
- **(a) Crypto-shredding does not shred.** The wrapped DEK stays in the free pages and WAL of kms.sqlite, next to the
  KEK. A data backup taken before deletion, which the module docstring says "hold[s] ciphertext without keys", plus
  the KMS file give back the plaintext after `delete` reported DELETED.

  Probe `test_probe_privacy.py::test_crypto_shredded_record_is_recoverable_from_kms_file_and_data_backup`:
  ```
  RECOVERED AFTER SHRED: b'customer: Jane Roe, card 4111-1111-1111-1111'
  ```
- **(b) Deletion is committed before its proof.** If `signer.sign` fails (the signer zone is down, or the process
  dies after the UPDATEs), the records are already DELETED or SHREDDED with no proof row. The next
  `retention_job` only selects ACTIVE rows, so the proof is never produced.

  Probe `test_retention_deletes_before_the_proof_and_a_signer_failure_leaves_no_proof_ever`:
  ```
  after failed job: status DELETED proofs 0
  next job returned [] proofs 0
  ```

  `LifecycleJob.run` has the same window between the store's proof row and `record:deletion_proof`.
- **Fix:**
  - Set `PRAGMA secure_delete=ON` and checkpoint/truncate the WAL after a destroy, keep KEKs in a separate key
    service, or (simplest) make the DEK a key derived through the KMS so that destroying it is real.
  - Write a durable PENDING deletion intent (record ids and reason) before any destroy, and complete it with the
    signed proof. On restart, finish pending intents.

### Fpolicy-05 (P2). The data-class, encryption, retention and backup/restore stories are not on the production path (S1.13.1, S1.13.4; NFR-PR-01/02/04/07)

- **Where:** `asmh/security/api.py:43-48` exports `ProtectedStore`, `Kms`, `LifecycleJob` and `BackupSchedule`.
  `grep` finds no constructor of any of them in `asmh/` or `tools/`. `ControlPlane.maintenance`
  (`asmh/sched/composition.py:1401-1417`) registers no backup job, and registers the restore drill only when a
  caller passes `restore=`. The conductor calls `cp.maintenance(project_id)` without it
  (`asmh/evals/conductor.py:177`). The plane's real stores have no data-class tag on write and no per-project at-rest
  encryption: the state store, `EvidenceStore` (asmh/thread/stores.py) and `ArtifactStore`, which writes plaintext
  bytes.
- **What is wrong:** These are AT-NFR-PR-01/02/04/07 behaviours. The modules work in unit tests, but no composed
  plane tags, encrypts, retains, backs up or drills anything. The `BackupSchedule` docstring says it is "the production
  job pair the control plane's maintenance jobs run (CP19-07)". That is not true of the code.
- **Evidence:** code search only (a "nothing composes it" claim needs no probe):
  `grep -rn "BackupSchedule(\|ProtectedStore(\|LifecycleJob(" asmh tools` finds only the definitions.
- **Fix:** Compose these in the ControlPlane or deployment root: a data-classed protected store for project content,
  `LifecycleJob` daily, `BackupSchedule.backup` daily and `drill` monthly. Add a composed test that `maintenance()`
  holds both jobs.

### Fpolicy-06 (P2). Model-gateway prompt redaction misses tool_use inputs and thinking blocks, and is narrower than the telemetry redactor (S1.5.4, NFR-SE-05, NFR-PR-05/06)

- **Where:** `asmh/security/model_routes.py:121-149`. `redact_request` recurses into a dict only under the keys
  `text/content/system/input/messages`. Under `input` it reaches a dict whose keys (`command`, `file_text`, ...) are not
  in that list, so the values are forwarded as they are. `thinking` is never visited. The patterns at lines 59-63 lack
  `github_pat_`, `Bearer <token>`, cards, SSN, phone and IBAN, which `asmh/security/telemetry.py` handles.
- **What is wrong:** A secret the agent echoed into a shell command, or reasoned about in a thinking block, reaches the
  provider on every later turn of the conversation.
- **Probe:** `/tmp/w22-full-probe/policy/test_probe_gateway_redaction.py`
  ```
  forwarded: ... "thinking":"the token is ghp_aaaa..." ... "input":{"command":"aws configure set aws_access_key_id AKIAABCDEFGHIJKLMNOP"}
  gateway: github_pat_BBBB... / Authorization: Bearer Zz9Zz9... / card 4111 1111 1111 1111   (0 redactions)
  telemetry: [REDACTED_SECRET] / Authorization: [REDACTED_SECRET] / card [REDACTED_CARD]
  ```
- **Fix:** Walk every string value in `system` and `messages`, including tool_use `input` and thinking and redacted
  blocks, and redact with the shared telemetry `Redactor`, including registered secrets. Keep a signature-safe
  exception for `thinking.signature` if needed.

### Fpolicy-07 (P3, shown from code). The plane's model-gateway builder takes the run's data classes and risk class from its caller (NFR-PR-06, FR-MR-01, FR-POL-12)

- **Where:** `asmh/sched/composition.py:938-980`. `model_gateway_for(requirements_of=..., risk_class="LOW")` builds
  `RoutedGateway(..., requirements_of(start_request), ..., risk_class=risk_class)`.
- **What is wrong:** The `model_routes` docstring says the control plane builds the gateway "with the run's data
  classes, taken from the task's context bundle". In fact the plane never reads them: they come from whatever callable
  the caller supplied. Every caller in the repo passes a constant `SOURCE_CODE`. The risk class defaults to LOW, not
  the project's committed `risk_class`. A run whose context bundle holds CUSTOMER_DATA, or a HIGH-risk project, is
  routed and inventory-checked as SOURCE_CODE/LOW unless the composition root happens to pass the right values. This
  is the "caller-supplied authority" class. It is not probed because no production caller exists yet.
- **Fix:** Derive the run's classes from the task's recorded context bundle (`asmh/context/bundle.py` writes
  `data_classes`) and the risk class from the project projection, inside the builder. Refuse when either is missing.

### Fpolicy-08 (P3, shown from code). The restore drill proves only the state store

- **Where:** `asmh/security/restore.py:89-113`. Evidence and data stores are only row-counted. Signatures are not
  re-verified, nothing is decrypted, and the KMS is not part of `backup_all`.
- **What is wrong:** A backup set that cannot decrypt anything, because the KMS was lost or never backed up, still
  PASSes the drill.
- **Fix:** Include the KMS, or note its separate backup, in the manifest. Have the drill open the restored evidence
  store with the verifier, and decrypt a sample of the restored protected records.

### Fpolicy-09 (P3, shown from code). Identity issuer and approval-role hardening (NFR-SE-02/03, FR-POL-06)

- `asmh/security/identity.py:84-104`: `issue` binds the token to the run's lease (fencing token and expiry). Its
  `project_id` and `task_id` claims come from the caller and are never compared with the run's committed record.
  `require_project`/`ProjectScoped` then trust that claim.
- `asmh/security/identity.py:159`: `task.data.get("current_run_id", run_id)` defaults to the asked run, so a task
  without `current_run_id` lends its lease to any run id that names it. This is a fail-open default. Today
  `lease.grant` and `run.create_or_resume` commit together, so I found no reachable path.
- `asmh/policy/approvals.py:282-299, 407-424`: `Directory.human_roles` is global, not per project. The API path
  scopes roles through the token. The non-API grant paths (conductor, `test_review_packet`, `judged_review`) are
  checked only against the global role.
- `ApprovalsPort.request` (`composition.py:170-175`) sends no `authors`, and SPEC requests carry none either
  (`asmh/req/records.py:249-255`). So separation of duties for SPEC, DISCOVERY and REVIEW only excludes the
  requester (a service or task id), not the human who authored the content.
- **Fix:**
  - Re-read run, task and project from the store in `issue` and `verify_claims`, and drop the `current_run_id` default.
  - Make `Directory` roles per project, or pass the project into `human_roles`.
  - Record content authors (for example `spec_submitted_by` and the human editors of a requirement) as approval
    `authors`.

## 3. Not findings, noted for the next reviewer

- `EvidenceStore`: verify-on-read, project-key binding and the append-only triggers held under the reads I tried.
  `revoked_ids()` raising when a key is later REVOKED is fail-closed by design.
- The signer zone (`signer.py`, `signer_deploy.py`, `project_signer.py`) authorises by the ACTIVE trust policy and
  the per-project keys. Nothing new beyond CP16-05/CP17-04.
- Probe hygiene: the probes live under `/tmp/w22-full-probe/policy/` and run with `--basetemp=/tmp/w22-full-bt-policy`.
  `git status` in the worktree is clean after the runs.
