# Reviewer register and signing (review 04)

`register.json` is the PUBLIC list of authenticated signers: identity, role, key id (fingerprint), algorithm and
status. It holds no secrets. It is empty: no credential has been provisioned yet, so every task stays
DESCRIPTIVE_ONLY.

Roles (separate credentials, never the same identity):

| Role | Signs | Used by |
|---|---|---|
| RELEVANCE_REVIEWER | owner-confirmed relevance review records (`ReviewAttestation`) | `AdmissionAuthority.issue` (ACCEPTANCE_ELIGIBLE) |
| HELDOUT_TASK_AUTHOR | held-out task package manifests | `Z6Ingestor` (`ReviewerTrust.author_keys()`) |
| EVALUATION_SERVICE | SR-23 evaluation evidence (report digest, candidate, config digests) | `promotion.sr23_promotion` (review 05 IR20) |
| INDEPENDENT_VERIFIER | owner-confirmed phase exit evidence bound to `git:<commit>:<tree>` | `SignedEvidenceResolver` / `phase_exit_decision` (review 05 IR21) |
| OWNER_APPROVER | the owner's benchmark decisions: protocol approvals (`asmh-protocol-review/2`) and audit-disagreement resolutions (`asmh-audit-resolution/1`) | `verify_protocol_review` / `run_authorised`, `audit_clearance` (checkpoint 12 review E07, E04) |

Separation enforced by `ReviewerRegister`: an identity may not hold RELEVANCE_REVIEWER and HELDOUT_TASK_AUTHOR, nor
INDEPENDENT_VERIFIER together with HELDOUT_TASK_AUTHOR, EVALUATION_SERVICE or OWNER_APPROVER (decision H of 2026-12-27; names are
compared without regard to capitals, spaces, width and characters that cannot be seen; a name that mixes the letters of two scripts is refused); the builder identities listed in `BUILDER_IDENTITIES`
are refused for every role (a register name check, not proof of who holds a key: that rests on the owner provisioning keys on the separate account).

The technical review author (ChatGPT) is named in each record as `review_author`; the signer is the owner-controlled
credential. Two key names do not show that two people reviewed: the independent review is the named author's, not the key's. A held-out task author cannot attest relevance of its own package.

An entry here and in `qa-signers.json` may name its `person`: the human who holds the key, in the owner's words, written the same way in
both files. It is needed wherever an author must not approve (CR-0083, CR-0091): two keys of one person are one person there, and a key whose
entry names nobody approves no replacement. The register's own rule goes by identity: it does not refuse two identities of one `person` for
OWNER_APPROVER and INDEPENDENT_VERIFIER, so that arrangement stays the owner's to state and to change. `python3
tools/reviewer_cli.py person --register FILE --person NAME --identity ID` writes it (also `provision --person`), run in a checkout of the
phase 1 version; the older tool on this branch does not know the command. The owner puts the changed file on the branch in a request of
their own, and it counts from its merge.

Owner procedure, on the separate evaluation account (the builder never runs these):

1. `python3 tools/reviewer_cli.py provision --role RELEVANCE_REVIEWER --identity <id> --credential-file <private path>`
   (and again with `--role HELDOUT_TASK_AUTHOR` and a different identity). Paste only the printed public entry into
   `register.json` through a PR.
2. `prepare` a record per task from `evals/registry/registry.json`, with the reviewer's verdict and a reference to
   the review text.
3. `sign` it: the CLI shows the exact task digest, admitted tests, verdict, author and signer, and signs only after
   you type the confirmation phrase on the terminal.
4. `verify` before use; `revoke` a key that is lost or retired.

Keys are never passed on a command line or in an environment variable value, and are never committed. HMAC-SHA256 is
accepted for the isolated Phase 0 environment; see `ed25519-migration.md`.

## Integration (review 04 follow-up)

* Public corpus: put a signed record at `evals/corpus/<task>/relevance-record.json` (excluded from the task
  digest). The public registry build has no keys, so it reports `SIGNED_UNVERIFIED` (descriptive only).
  `relevance_review(task, trust=ReviewerTrust(...), admitted=...)` on the owner's evaluation account verifies it:
  CONFIRMED for RELEVANT_ALL, REJECTED for other verdicts, INVALID if the task, admitted tests, signer or record
  changed. An unsigned `relevance-review.json` can never confirm (status UNSIGNED); its NOT_RELEVANT verdicts still
  reject.
* Sealed tasks (Z6): `Z6Ingestor(author_keys=trust.author_keys(), ...)` trusts only ACTIVE HELDOUT_TASK_AUTHOR keys;
  `Z6Ingestor.admissions(..., records={task_id: signed_record}, trust=trust)` verifies each record against the task
  as loaded from the Z6 store and the admitted tests of the Z6 validity run, then issues ACCEPTANCE_ELIGIBLE
  admissions; `AdmissionVerifier(issuers, trust)` re-checks revocation when the runner verifies admissions.
* PUBLIC_DEV and TRAINING tasks never become acceptance-eligible, whatever the record says.

## Phase exit verification (review 05 IR21)

Run on the owner's evaluation account after the owner merges the candidate PR, against the exact merged commit:

1. Provision an INDEPENDENT_VERIFIER key (and an EVALUATION_SERVICE key, for SR-23 later) with a different identity
   from any task author; add the public entries to `register.json` by PR.
2. `python3 -I tools/phase0_evidence.py observe --commit <merged sha> --runner-run <id> ... --out obs.json` records
   the commit's tree and every CI check run at that exact commit (nothing judged). The builder may run this too; its
   copy is only a convenience.
3. For each mandatory and functional exit obligation in the Phase 0 exit report, the independent reviewer states the
   outcome; `phase0_evidence.py prepare --obligation <id> --outcome PASS|FAIL --observations obs.json --signer <id>
   --key-id <kid> --rationale <reviewer's text ref> --out rec.json` writes the unsigned record.
4. `phase0_evidence.py sign --credential-file <private path> --record rec.json --out signed/<id>.json`: the owner
   reads the summary and types `SIGN <first 16 hex of the record digest>`. Only owner-confirmed records are signed.
5. `phase0_evidence.py decide --exit-report <report> --observations obs.json --register register.json
   --credential-file <path> --evidence-dir signed/` prints `CRITERIA_MET`, `CRITERIA_NOT_MET` or `UNVERIFIABLE`.
   Evidence for another commit or tree, an unregistered or revoked key, a builder identity or a missing record
   never counts. The result is an input to the owner's acceptance, not the acceptance.
6. `python3 -I tools/z6_demonstration.py` reproduces the Z6 ingestion controls with synthetic fixtures and fresh
   random keys (exit 0 only if every control holds); CI runs it on every push.

## Owner approver and QA signers (checkpoint 12 review E04, E07, D1-D4)

* OWNER_APPROVER: on the owner's machine, `python3 tools/reviewer_cli.py provision --role OWNER_APPROVER
  --identity <owner id> --algorithm SSH-ED25519 --credential-file ~/.config/asmh/owner-approver.cred`; paste only the
  printed public entry into `register.json` through a PR. Then `reviewer_cli.py protocol-review --decision APPROVED
  --decision-ref <ref> --out review.json` signs exactly the protocol digest it shows (typed phrase), and
  `reviewer_cli.py audit-resolution ...` signs one audit-disagreement resolution. The evaluation operator and service
  identities can never hold this role.
* QA signers: `qa-signers.json` (format `asmh-qa-signer-register/1`, asmh.verify.qa_signers) lists the public
  SSH-Ed25519 keys of human QA attesters (the QA human makes the key on their own machine; the owner adds the public
  entry through a PR). `prateek-qa` (use QUALIFIED) is the owner acting as QA with a separate key (owner decision
  2026-12-23): key separation, not two people. A slice stays `AWAITING_QA_ATTESTATION` until that key signs its
  attestation.
