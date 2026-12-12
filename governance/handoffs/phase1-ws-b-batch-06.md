# Handoff: phase 1 workstream B, batch 6a (digital thread: trace graph, project memory; telemetry redaction)

Stories S1.12.1 (FR-DT-01, FR-DT-02), S1.12.3 (FR-KN-01), S1.13.3 (NFR-PR-05), S1.13.5 (FR-RL-01), S1.17.10 (NFR-SE-09), S1.14.3 (NFR-SE-06), S1.13.1 (NFR-PR-01/02/04), S1.13.2 (NFR-PR-03) and
S1.13.4 (NFR-PR-07), IMPLEMENTED (candidate commit and CI recorded in the
ledger once green). Branch phase1/ws-b-policy. No self-acceptance.

## S1.12.1 `asmh/thread/trace.py`

* K5 TraceLink records stored with A's `TransitionEngine.put_record("trace_link", art_<ULID>, ...)`: every write is
  a hash-chained event, links are never overwritten (expected_version 0), validation is a new version.
* (from type, edge, to type) checked against trace-edge-rules.yaml (packaged byte-identical copy, test compares with
  the frozen baseline); endpoints must exist; SR-11: proposals are PROPOSED only, no submitted assurance, origin
  INDEPENDENT_DISCOVERY only from the verification controller, produced_by = submitter.
* `validate`: trace validator service or human only; structural computed by the kernel (endpoints current), other
  levels from the validator; VALIDATED iff every level the edge requires is PASS and evidence exists; ABSTAIN stays
  PROPOSED; FAIL -> REJECTED. Links whose endpoint version is no longer current read STALE and drop out of queries.
* Queries: upstream/downstream, `requirements_for` (backward from a digest to APPROVED requirements: `approves`
  links), `impact`.
* Not in this story: automatic construction (C18.3) and the validator service itself (workstream D / phase 2).

## S1.12.3 `asmh/thread/memory.py`

* Reads only the token's own project; writes only via `propose` (K5 memory.propose, provenance = proposing run of
  the same project, content screen for injection, secrets/PII, markup/tool payloads, foreign project ids, refused
  data classes). Accepted and rejected proposals are both records (rejected ones without the text).
* Retrieval is a lexical filter here; the FTS5 index and the context-builder token budget belong to C's context
  builder. C20.1 lifecycle (VERIFIED, SUPERSEDED) is phase 3.

## S1.13.3 `asmh/security/telemetry.py`

* One redaction pipeline: secret-like keys, secret-shaped values (API keys, GitHub/AWS/Slack tokens, JWTs, private
  keys, bearer values), registered exact secrets (the egress proxy registers every injected credential), e-mail,
  phone (+country code or (NNN) NNN-NNNN), payment cards (13-19 digits, prefix 2-6, Luhn, also inside longer digit
  runs), US SSN, IBAN. `RedactingSink` wraps a log; the egress proxy and broker logs and the policy decision log
  (`asmh.policy.engine.redact` now delegates here) use it.
* Canary test (AT-NFR-PR-05): canary keys, a vault value and synthetic PII seeded into a policy decision, broker and
  proxy log entries and a memory proposal; the whole stored event log and projections contain none of them.
* Not covered here: workstream C's OTel exporter (S1.14.2) and A's core event writers must pass their telemetry
  through `asmh.security.api.telemetry_redact` / `RedactingSink` (told both).

## S1.13.5 `asmh/security/admission.py`

* Implements the owner-approved asmh-dependency-admission-v4 rule ids exactly (11 DENY, 4 ASK; DENY > ASK > ALLOW;
  ASK never authorises). `verified_policy` accepts the policy document only if it is the register's ACTIVE entry
  and its digest matches (v3 and edited copies refused).
* SPDX expressions with AND / OR / WITH / parentheses per the policy (OR best, AND worst; permission-adding
  exceptions keep the base outcome; Commons-Clause restricts; unknown exceptions UNKNOWN). Licence profile from the
  project (OrgContext), never from the agent.
* Unknown facts (None) are ASK UNKNOWN_FACT; NOT_APPLICABLE publisher provenance only for ecosystems listed without
  attestation. `admit_closure` decides every entry of the resolved lockfile closure; worst wins.
* Not here: fetching facts from registries/advisory sources (the controller's fact fetcher, with the egress proxy's
  registry route), the PEP hook for package-manager installs (S1.4.x dep.add already ASKs for HIGH risk), and the
  merge-time import resolution of merge_rules (workstream D integration controller).

## S1.17.10 `asmh/security/source_track.py`

* Source provenance record per protected-branch revision (repo, branch, old, new, tree, parents, merge request,
  intent, gate evidence), written only by `asmh-integration-controller` through `put_record("source_provenance")`
  (hash-chained). `ProtectedBranchGuard.check` refuses: no record, a record not written by the controller (checked
  on the event's actor, not the record's fields), a non-fast-forward update, a record whose tree or parents differ
  from git. `guarded_update` wraps the ref update. Tested on a real git repository.
* Integration: workstream D's `GitHost.update_branch` must call `guarded_update` for protected branches, and the
  integration controller must call `SourceProvenanceLog.record` before moving the ref (told D).
* Owner item: a signed source attestation (VSA) needs a trust-policy amendment (record_signers has no source
  predicate); not needed for L2.

## S1.14.3 `asmh/security/harness_release.py`

* `deploy_harness` installs a harness build only if: DSSE-signed in-toto Statement v1 with SLSA provenance v1,
  verified with the signer key register, by an identity the trust policy accepts for that predicate
  (asmh-build-service); subject sha256 = the artifact bytes; provenance names the candidate; SR-23
  (`asmh.evals` sr23_promotion, supplied as a callable) returns PROMOTE. Unsigned, wrong identity, other artifact,
  tampered payload, unknown key, other candidate and REJECT are all refused before the installer runs.
* This is the harness's own promotion path, not the product release/deploy path (still disabled, R31).

## S1.13.1 / S1.13.2 `asmh/security/privacy.py`, S1.13.4 `asmh/security/restore.py`

* Kms (phase 1: local SQLite, 0600): per-project KEK, per-record data key stored only wrapped in the KMS table (never
  with data); its own backups rotate after a window. ProtectedStore: K5 data-class tag mandatory (SECRET refused),
  AES-256-GCM with record/project/class as associated data, plaintext sha256 kept; project-scoped reads.
* Retention per (project, class) with class defaults (TBC values); retention job and deletion requests reconcile
  with human legal holds (record or class scope; retained, conflict logged) and audit retention (EVIDENCE_AUDIT:
  content crypto-shredded, digest and metadata kept); each run writes a deletion proof signed by
  asmh-lifecycle-manager (trust-policy predicate deletion-proof). After deletion the data backup holds only
  ciphertext and, once the KMS backup window passes, no key copy exists.
* TLS: `tls13_server_context` (TLS 1.3 minimum), `probe_tls` (plaintext refused, TLS 1.2 refused, 1.3 works).
* Restore drill: consistent SQLite backups with a manifest; restore into a clean directory; chain verified,
  projections rebuilt equal, counts and digests checked; RTO and RPO measured against targets.
* Not here: the monthly schedule (scheduler job, A), continuous event-log shipping (A), wiring every service port
  to the TLS context (each service owner), cryptography dependency added by A (4534547).

## Checks

tests/dev/test_trace_graph.py (17), tests/dev/test_project_memory.py (36), tests/dev/test_telemetry_redaction.py (10), tests/dev/test_dependency_admission.py (34), tests/dev/test_source_track.py (7), tests/dev/test_harness_release.py (3), tests/dev/test_privacy.py (11),
tests/dev/test_restore_drill.py (4).
