# Phase 0 owner decisions of 2026-12-12 14:08 UTC: S0.1.4, OI-3, OI-4, verifier key

Builder handoff (candidate evidence, not acceptance). Branch `governance/register-independent-verifier`, base main
0713dac (the commit the independent technical review completed against).

## 1. INDEPENDENT_VERIFIER credential registered
`governance/reviewers/register.json` gains the owner's public entry `owner-independent-verifier` (SSH-ED25519,
key_id `ssh-ed25519:SHA256:UnP3c33whLPLDB1Ps7cXt9KPkj10wl7tTe/pxcVal0M`, provisioned 2026-12-12T14:01:28Z on the
owner's evaluation account). Separate identity and algorithm from the relevance reviewer. `ReviewerRegister.load`
checks the fingerprint against key_id (a tampered key_id is rejected).

## 2. S0.1.4 security architecture: APPROVED with documentation updates (applied)
`governance/security/security-architecture.md` and `compliance-map.yaml`: KVM (S0.3.7) and grader isolation (IR18)
evidence; CR-0004 floors with trust v3 and dependency admission v4 ACTIVE; reviewer credentials and Ed25519 status;
IR18 key rotation kept as a separate owner-confirmed operational activity; R05, R08, R31 and the residual
grader-integrity risk retained; SLSA (PS.2.1, PS.3.1, PS.3.2) and licensed-standard obligations retained; explicit
statement that no operational compliance or certification is claimed. `test_security_architecture.py` still refuses
overstated statuses.

## 3. S0.5.2 protocol v2: OI-3 and OI-4 closed as owner decisions
`asmh/evals/contracts/vertical-slice-protocol.yaml` version 2, status SUBMITTED_FOR_DIGEST_APPROVAL:
* SLICE-2 SELECTED: simdjson v3.9.4, commit 3620e9d151a1a74ee8132af3770f3e28b4b4b66c (the tag resolves to it,
  checked with `git ls-remote`), Apache-2.0; task kinds bug fix, compatible API extension, bounded performance.
* SLICE-3 SELECTED: Al-Mohy and Higham 2009, DOI 10.1137/09074721X; protected test data, reference answers and
  high-precision reference results are evaluator-controlled.
* Ablations F-minus-planning, F-minus-context-strategy, F-minus-research-depth, each with `compares`, an exact
  `configuration_difference` (may change only the ablated optimisable capability) and `preserves_mandatory_controls`.
* Per-slice `qualification_required` items (SLICE-2: pinned offline build, dependency policy, existing test suite,
  C++ API/ABI analyzer; SLICE-3: paper contract, selected experiment, test-matrix sources, reference results,
  tolerances, resource constraints; every slice: benchmark environment, frozen hidden variants, ablation
  mandatory-control equivalence).
* Arms A-F plus F-minus, five trials per task, USD 75/hour with 50/100 sensitivity, five-task protocol descriptive only.
* `open_items: []`.

Code (`asmh/evals/protocol.py`): `check_protocol` enforces the ablation fields, a subject for SELECTED slices and the
required qualification items; new `SliceQualification` (bound to protocol digest and slice, every item PASS with an
evidence reference). `run_authorised` and `analyse(..., qualifications=)` refuse any slice without it, so runtime
qualification cannot be claimed without actual evidence. No slice is qualified. Tests:
`tests/dev/test_vertical_slice_protocol.py` (61 passed).

**Protocol v2 digest for owner approval:** see the PR description (`python3 -c "from asmh.evals.api import
load_protocol, protocol_digest; print(protocol_digest(load_protocol()))"`). Any edit voids it.

## Still open for phase 0 formal closure
Owner: protocol digest approval, IR18 rotation confirmation, per-obligation verdicts, `phase0_evidence.py
prepare|sign|decide` on the exact merged commit and tree, explicit acceptance.
