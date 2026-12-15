# Phase 1 workstream D, batch 46: obligation id inside signed verification evidence (CP17-02, with A)

Branch `phase1/ws-d-batch-46` on `phase1/ws-d-cp24d` (e20a546). Frozen ref `phase1/ws-d-cp24e`. Builder evidence, not
acceptance.

| Field | Content |
|---|---|
| Finding | CP17-02 (A's EXIT resolver takes attempt isolation only from committed evidence): D's signed evidence did not name the obligation it verified, so an attempt's evidence could not be tied to an obligation from the evidence itself. |
| Root cause | `EvidencePublisher.records` carried the obligation as a private `_obligation` key and `publish` removed it before signing; only the returned id map (caller side) related evidence to obligations. |
| Fix | `asmh/verify/signed_evidence.py`: each record sets the K5 field `obligation_id` (optional in entities/verification-evidence.schema.json, no CR needed); it is signed with the record and `publish` reads it from the record. |
| Tests | tests/dev/test_evidence_obligation_id.py: records carry the right obligation per criterion and validate against K5; after publish, B's store re-verifies each envelope and the signed `obligation_id` equals the key of the returned map. On cp24d the tests fail (no `obligation_id`). |
| Execution evidence | Local: 2/2; signed_evidence, verify_flow/composed/lifecycle, build_jobs, integration_flow, attempts, merge_path_integrated, B's test_evidence: 303 passed. CI pending. |
| Limitations | Evidence published before this batch has no `obligation_id`; a resolver must treat it as unbound. |
