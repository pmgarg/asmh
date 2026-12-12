# Phase 1, workstream D, batch 13: product threat model (S1.17.4) and risk-based test plan with the Web/SaaS profile (S1.17.6)

Status: S1.17.4 and S1.17.6 IMPLEMENTED (builder handoff; no self-acceptance). Branch `phase1/ws-d-batch-13`, stacked on
`phase1/ws-d-batch-12`. No PR (2026-12-12 process change).

## Stories

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.17.4 Product threat model and ASVS-derived obligations (Web/SaaS) | FR-VR-28 | "SPEC blocked without threat model; obligations in gate." AT-FR-VR-28. | `asmh/verify/threat_model.py` | `tests/dev/test_threat_model.py` (21): a Web/SaaS product (or any profile with the ASVS check) is not SPEC-ready and `spec_binds` refuses without a current threat model, which must be reviewed by a different human with a security, architect, qa or owner role and bound to the current requirement-set digest (a requirement change makes it stale; a newer unreviewed model replaces a reviewed older one; an altered record is not current); incomplete models refused (STRIDE gap per boundary, unreasoned or contradictory exclusion, dangling references, data flow crossing a boundary without data, uncrossed boundary, external interface without abuse case, HIGH asset below ASVS level 2); one obligation per abuse case plus each applicable ASVS 4.0.3 chapter joins the SECURITY gate as a mandatory non-waivable item, so core security evidence alone no longer passes the gate and one failing derived item fails it; records persist |
| S1.17.6 Risk-based test plan and Web/SaaS executable domain profile | FR-VR-29 | "Missing E2E environment fails the gate, never skipped." AT-FR-VR-29 (phase 1 part). | `asmh/verify/test_plan.py` | `tests/dev/test_test_plan.py` (6): priority from likelihood x impact sets levels, techniques (fuzzing for threat-model risks) and exit criteria (mutation for HIGH, risk acceptance for HIGH residual); NFRs need an ISO/IEC 25010 characteristic and metric, comparator, finite target and unit; inputs checked, plan deterministic and stale when risks, NFRs or the profile change; profile checks must equal the executable Web/SaaS profile; a missing browser environment makes browser-e2e and accessibility FAIL (ENVIRONMENT_UNAVAILABLE) and the profile's FUNCTIONALITY gate FAILS, PASS only when every environment ran; unreported environments and results never count (UNVERIFIABLE / FAIL, never skipped) |

## Notes for the reviewer

* No contract change. K5 has no threat-model or test-plan artifact: the threat model is a controller record
  (`record:threat_model`) validated by the module's own schema, like `record:judge_revocation`. If a K5 type is wanted, that
  is a change request.
* SPEC approval itself is guarded by B's `approval_current(SPEC)` (K2 Q02). D supplies `spec_binds` and `SPEC_GUARDS`; the
  composition into B's binds providers is listed in the ledger as `integration_pending` on S1.17.4 (with the C and A parts),
  to be exercised in the integration checkpoint before phase 1 exit. Same for S1.17.6 (B's RiskRegister, C's NFRs, A's gate
  evaluation and runner-reported environments).
* ASVS: only chapter identifiers (4.0.3) and short own titles are in the code; the requirement texts stay in the ASVS.
* The check-to-gate-item mapping for Web/SaaS (`WEB_SAAS_CHECK_ITEMS`) is a controller table: the profile bundle names the
  gate items but not which check feeds which. WEB-ARC-1 is not fed by a profile check.
* All new decision sites are registered (S1.17.14) with STR-13 probes.

## Checks run

* `tests/dev/test_threat_model.py` 21 and `tests/dev/test_test_plan.py` 6 passed; `test_registers.py` 51 passed.
* Full shared suite (`tools/run_tests.py`): 5,491 passed, 0 failures, 0 skipped. pyflakes clean, import contract kept, gate state writers PASS, plan check PASS, protected paths unchanged.
