# Handoff: phase 1 workstream B, batch 6a (digital thread: trace graph, project memory; telemetry redaction)

Stories S1.12.1 (FR-DT-01, FR-DT-02), S1.12.3 (FR-KN-01) and S1.13.3 (NFR-PR-05), IMPLEMENTED (candidate commit and CI recorded in the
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

## Checks

tests/dev/test_trace_graph.py (17), tests/dev/test_project_memory.py (36), tests/dev/test_telemetry.py (10).
