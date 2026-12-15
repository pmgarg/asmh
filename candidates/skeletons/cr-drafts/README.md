# CR drafts from skeleton workstream S-1 (phases 3 and 4)

DRAFTS for the owner's review, not filed CRs. governance/change-requests is a protected path: once the owner decides,
workstream A files the approved text there on a governance/* branch with its next CR number. Each draft is one real gap
between a frozen requirement and a frozen contract, found while mapping phases 3 and 4 (no redesign, no new component).
Phase 3 and 4 are not authorised: none of these needs a decision before that phase starts, except where a draft says so.

| Draft | Story | Requirement | Mandatory control | Recommendation |
|---|---|---|---|---|
| CR-P3-1 | S3.2.1 | FR-RQ-05, C06.7 | no | add `stakeholder_map[]` to the discovery report by overlay |
| CR-P3-2 | S3.3.2 | FR-RQ-14 | YES | plan in the report; REVIEW approval bound to the increment; FUNCTIONALITY gate item PVP-1 |
| CR-P3-3 | S3.3.1 | FR-KN-03 | no | extend memory.propose kinds; lifecycle fields set by the control plane; freshness in policy |
| CR-P4-1 | S4.5.4 | FR-AD-05 | YES | read SUP-2 as including the per-release NOTICE and copyleft obligations |
| CR-P4-2 | S4.5.3 | FR-OP-08 | YES | lineage on ARTIFACT nodes with `derives` edges; no new node type |
| CR-P4-3 | S4.5.2 | NFR-SE-09 | YES | add a source-attestation signer identity to the trust policy (owner key ceremony) |
