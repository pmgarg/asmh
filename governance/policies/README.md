# Owner-approved policy documents (CR-0004)

`provenance.trust_policy` and `dependencies.admission_policy` must resolve to a document listed in
`asmh/core/contracts/approved-policies.json` with a matching digest (`record_digest`, RFC 8785 JCS + SHA-256).

| Policy | Digest | Status |
|---|---|---|
| asmh-trust-policy-v1.json | sha256:ed7d56ca21d4e1ebbc67f1614f8b1193fe17a67a658e67fa0b6a7b09ff76a578 | SUPERSEDED by v3 (approved 2026-12-11T14:35Z; kept for audit) |
| asmh-dependency-admission-v1.json | sha256:d79abe8b53aed11bbcc87332865ea405c213d2bec1663af85803ec28220184a8 | SUPERSEDED by v3 (approved 2026-12-11T14:35Z; kept for audit) |
| asmh-trust-policy-v2.json | sha256:5c35482f7d44974bbf65db680fba5d367e84a0987bb8808b3e5c0c9d6033917e | REVIEWED DRAFT, approved in principle 2026-12-11 15:28 UTC with amendments; superseded by v3, never registered |
| asmh-dependency-admission-v2.json | sha256:67ad15424dd795dfaa36fe2f646e906c6fc6066588e92686e94c665fdfd8b0c6 | REVIEWED DRAFT, approved in principle 2026-12-11 15:28 UTC with amendments; superseded by v3, never registered |
| asmh-trust-policy-v3.json | sha256:aab8c6b61d18039357c8264d160ad1ae26d9b92d435c0a23a6b4c73b2e6d2675 | ACTIVE (approved 2026-12-11 15:54 UTC for Phase 0 development and configuration validation) |
| asmh-dependency-admission-v3.json | sha256:b6b74c388ffb32e33fd679e943a750cf05d58ab9c801e52fd2466dac38c22ca5 | SUPERSEDED by v4 2026-12-11 16:15 UTC (was ACTIVE from 15:54 UTC with 2 implementation acceptance conditions; kept for audit) |
| asmh-dependency-admission-v4.json | sha256:762fe1aacb56b906f2d5b0999d08e45038f57d74efbae27a498ef784128ad74c | ACTIVE (approved 2026-12-11 16:15 UTC, decision card; writes the 2 v3 acceptance conditions into the text) |
| asmh-dependency-admission-v5.json | sha256:199fd439438d47e00864da40f54228c69bae7584e151edbac5203ae33c46649f | APPROVED for phase 2 (owner decision card 2026-12-25 02:13 UTC, 'Approve all 7 as recommended', answer A1; CR-0057: source archives for the test command only). ACTIVE, and v4 SUPERSEDED, once the phase 2 branch registers it after this file is merged. Phase 1 and `main` keep v4 |

Both are restatements of the frozen draft.6 requirements named in each document's `sources`; they add no new control.
A register entry is added only after the owner approves, recording `approved_by` and `decision_ref`.
Any edit changes the digest and needs a new approval.

v2 drafts: record-specific signer permissions derived from K3 sections 10 and 12 (checked by `tests/dev/test_policy_drafts.py`), minimum SLSA build level and stage-specific deployment checks, explicit DENY rules, UNKNOWN facts that can never authorise installation, manifest-verified unmodelled dependencies. v1 stays registered; production enforcement of any version needs a signed C14 owner approval.

v3: conjunctive record acceptance, signed SBOM and vulnerability reports bound to the artifact digest with freshness, build level from qualified builders only, immutable workflow revisions and exact external parameters, ACTIVE-only policy versions (no downgrade); licence profiles (COMMERCIAL_SAAS default, ENTERPRISE_ON_PREMISE, OPEN_SOURCE, RESEARCH) with identical security controls, full SPDX expressions, lockfile-resolved versions, controlled ingestion, UNKNOWN vs NOT_APPLICABLE. Decision regression tests: `tests/dev/test_policy_v3_decisions.py`. Registering v3 marks v1 SUPERSEDED.

Production enforcement of any version needs an authenticated (C14) owner approval over the ACTIVE digest. No waiver or legal exception can be authorised before trusted C14 records exist.
