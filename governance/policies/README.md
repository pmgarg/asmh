# Owner-approved policy documents (CR-0004)

`provenance.trust_policy` and `dependencies.admission_policy` must resolve to a document listed in
`asmh/core/contracts/approved-policies.json` with a matching digest (`record_digest`, RFC 8785 JCS + SHA-256).

| Policy | Digest | Status |
|---|---|---|
| asmh-trust-policy-v1.json | sha256:ed7d56ca21d4e1ebbc67f1614f8b1193fe17a67a658e67fa0b6a7b09ff76a578 | APPROVED by owner 2026-12-11T14:35Z (decision card) |
| asmh-dependency-admission-v1.json | sha256:d79abe8b53aed11bbcc87332865ea405c213d2bec1663af85803ec28220184a8 | APPROVED by owner 2026-12-11T14:35Z (decision card) |
| asmh-trust-policy-v2.json | sha256:5c35482f7d44974bbf65db680fba5d367e84a0987bb8808b3e5c0c9d6033917e | REVIEWED DRAFT, approved in principle 2026-12-11 15:28 UTC with amendments; superseded by v3, never registered |
| asmh-dependency-admission-v2.json | sha256:67ad15424dd795dfaa36fe2f646e906c6fc6066588e92686e94c665fdfd8b0c6 | REVIEWED DRAFT, approved in principle 2026-12-11 15:28 UTC with amendments; superseded by v3, never registered |
| asmh-trust-policy-v3.json | sha256:aab8c6b61d18039357c8264d160ad1ae26d9b92d435c0a23a6b4c73b2e6d2675 | AMENDED per owner decision 15:28 UTC; awaiting exact-version approval |
| asmh-dependency-admission-v3.json | sha256:b6b74c388ffb32e33fd679e943a750cf05d58ab9c801e52fd2466dac38c22ca5 | AMENDED per owner decision 15:28 UTC; awaiting exact-version approval |

Both are restatements of the frozen draft.6 requirements named in each document's `sources`; they add no new control.
A register entry is added only after the owner approves, recording `approved_by` and `decision_ref`.
Any edit changes the digest and needs a new approval.

v2 drafts: record-specific signer permissions derived from K3 sections 10 and 12 (checked by `tests/dev/test_policy_drafts.py`), minimum SLSA build level and stage-specific deployment checks, explicit DENY rules, UNKNOWN facts that can never authorise installation, manifest-verified unmodelled dependencies. v1 stays registered; production enforcement of any version needs a signed C14 owner approval.

v3: conjunctive record acceptance, signed SBOM and vulnerability reports bound to the artifact digest with freshness, build level from qualified builders only, immutable workflow revisions and exact external parameters, ACTIVE-only policy versions (no downgrade); licence profiles (COMMERCIAL_SAAS default, ENTERPRISE_ON_PREMISE, OPEN_SOURCE, RESEARCH) with identical security controls, full SPDX expressions, lockfile-resolved versions, controlled ingestion, UNKNOWN vs NOT_APPLICABLE. Decision regression tests: `tests/dev/test_policy_v3_decisions.py`. Registering v3 marks v1 SUPERSEDED.
