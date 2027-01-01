"""Public interface of C04 (LLD-C04).

S1.4.1: policy enforcement point, OPA decision point client, decision pipeline with deny floor and decision log.
S1.4.2: signed, versioned policy bundle registry with embedded tests and decision examples.
S1.4.3: approval and waiver service (guards and effects for the transition engine; ASK flow in the PEP).
S1.4.5: per-operation API authorization from the K4 OpenAPI x-asmh-permission.
S1.4.6: autonomy policy matrix per profile (tighten-only), compiled into the signed bundle.
Implementation status is tracked per story in governance/implementation-ledger.json.
"""
from asmh.policy.bundle import (REQUIRED_PACKAGES, BundleRefused, EngineBundleHighWater, LoadedBundle, PolicyBundleRegistry,  # noqa: F401
                                PolicyTrust, SignerEntry, author_sign, bundle_digest, check_bundle_signature,
                                read_bundle_files, review_sign, sign_bundle, signed_statement)
from asmh.policy.engine import (PLATFORM_DENIAL_LIMIT, RELEASE_SCOPE, PolicyEngine, platform_cause,  # noqa: F401
                                redact, release_fact, settled_decision_id, superseding_decision_id, worst_of)
from asmh.policy.floor import Confinement, deny_floor  # noqa: F401
from asmh.policy.shell_text import parse as parse_shell  # noqa: F401
from asmh.policy.pdp import OpaServer, PdpError  # noqa: F401
from asmh.policy.pep import (ASK_SUBJECT, DEFAULT_REJECTION_LIMIT, ApprovalRequired, Deferred,  # noqa: F401
                             PolicyEnforcementPoint, RejectionLimitReached, ask_binds, policy_scope_binds)
from asmh.policy.approvals import (APPROVER_ROLES, REPLAY_ROLE, REPLAY_SUBJECT, SIGNED_ONLY, WAIVER_AUTHORITIES, ApprovalGuards, ApprovalService,  # noqa: F401
                                   Directory, binds_digest, canonical_binds, dispatch_by_machine, find_grant,
                                   escalation_in_transaction, gate_items, k5_view, make_effects, non_waivable,
                                   operator_overlay as approval_operator_overlay)
from asmh.policy.authz import (ApiAuthorizer, Authorized, Forbidden, HumanToken, Operation, known_roles,  # noqa: F401
                               K4_OVERLAYS, RunToken, api_request_schema_files, enforced_openapi, openapi, operations)
from asmh.policy.autonomy import (AutonomyMatrix, MatrixRefused, check_rows, compile_into,  # noqa: F401
                                  load_matrix)
from pathlib import Path as _Path

BASE_BUNDLE = _Path(__file__).resolve().parent / "bundles" / "base"
PROFILES = _Path(__file__).resolve().parent / "profiles"

__all__ = ["REQUIRED_PACKAGES", "BundleRefused", "EngineBundleHighWater", "LoadedBundle", "PolicyBundleRegistry", "PolicyTrust", "SignerEntry",
           "bundle_digest", "read_bundle_files", "sign_bundle", "author_sign", "review_sign", "signed_statement",
           "check_bundle_signature", "PolicyEngine", "PLATFORM_DENIAL_LIMIT", "platform_cause", "redact", "worst_of", "deny_floor", "parse_shell", "Confinement",
           "OpaServer", "PdpError", "ApprovalRequired", "Deferred", "PolicyEnforcementPoint", "BASE_BUNDLE",
           "ASK_SUBJECT", "DEFAULT_REJECTION_LIMIT", "RejectionLimitReached", "ask_binds", "policy_scope_binds", "APPROVER_ROLES",
           "WAIVER_AUTHORITIES", "SIGNED_ONLY", "ApprovalGuards", "ApprovalService", "Directory", "binds_digest", "canonical_binds",
           "dispatch_by_machine", "find_grant", "k5_view", "approval_operator_overlay", "gate_items", "make_effects", "non_waivable", "ApiAuthorizer", "Authorized",
           "Forbidden", "HumanToken", "Operation", "known_roles", "RunToken", "openapi", "operations", "K4_OVERLAYS", "api_request_schema_files",
           "enforced_openapi", "AutonomyMatrix",
           "MatrixRefused", "check_rows", "compile_into", "load_matrix", "PROFILES"]
from asmh.policy.risk import (HIGH_RESIDUAL_CHECK, RISK_SUBJECT, ConfigurationBaselines, RiskRegister,  # noqa: F401,E402
                              SupplierRegister, high_residual_check, risk_binds, select_architecture)

__all__ += ["ConfigurationBaselines", "HIGH_RESIDUAL_CHECK", "RISK_SUBJECT", "RiskRegister", "risk_binds", "SupplierRegister", "high_residual_check",
            "select_architecture"]
from asmh.policy.approvals import asker, compose_binds, merge_binds, signed_approvals  # noqa: F401,E402

__all__ += ["compose_binds", "merge_binds", "signed_approvals", "escalation_in_transaction"]
from asmh.policy.approvals import (EVAL_OPERATOR_ACTOR, EVAL_OPERATOR_GRANTS, EVAL_OPERATOR_ID,  # noqa: F401,E402
                                   EVAL_OPERATOR_KIND, EVAL_OPERATOR_REVIEW_RECORDS)

__all__ += ["EVAL_OPERATOR_ACTOR", "EVAL_OPERATOR_GRANTS", "EVAL_OPERATOR_ID", "EVAL_OPERATOR_KIND",
            "EVAL_OPERATOR_REVIEW_RECORDS"]
from asmh.policy.run_permissions import (DATA_ADMISSION_REFUSED, RunPermissionDecider,  # noqa: F401,E402
                                         permission_input, run_permission_decider)
from asmh.policy.engine import REQUEST_REFUSED  # noqa: F401,E402

__all__ += ["DATA_ADMISSION_REFUSED", "REQUEST_REFUSED", "RunPermissionDecider", "permission_input",
            "run_permission_decider", "settled_decision_id", "RELEASE_SCOPE", "release_fact",
            "superseding_decision_id"]
from asmh.policy.approvals import (OWNER_RESOLUTION_KIND, OWNER_RESOLUTION_ROLE,  # noqa: F401,E402
                                   OWNER_RESOLUTION_SUBJECTS)

__all__ += ["OWNER_RESOLUTION_KIND", "OWNER_RESOLUTION_ROLE", "OWNER_RESOLUTION_SUBJECTS"]

# CR-0024: test review strength for qualification (ApprovalGuards.test_review_semantic / qualifying_test_review)
from asmh.policy.approvals import (TEST_REVIEW_AUTOMATED, TEST_REVIEW_HUMAN,  # noqa: F401,E402
                                   TEST_REVIEW_QUALIFICATION_SUBJECT, TEST_REVIEW_SUBJECT)
__all__ += ["TEST_REVIEW_AUTOMATED", "TEST_REVIEW_HUMAN", "TEST_REVIEW_QUALIFICATION_SUBJECT", "TEST_REVIEW_SUBJECT"]
from asmh.policy.waiver_authority import (ATTESTATIONS, CONSULTATION, KEY_RECOVERY, EVIDENCE_REVOCATION, LOG_ANCHOR_RECOVERY, OWNER_OPERATIONS,  # noqa: F401,E402
                                         LEGAL_HOLD, PLANE_OPERATIONS, PROJECT_KEY_CONTROL, PROTECTED_TEST, QA_REPLACEMENT, REQUIREMENT_CHANGE, RISK_ASSESSMENT, USAGE_RESOLUTION, DATASET, PROJECT_TRUST, RELEASE_APPROVAL, SOURCE_HISTORY, CALIBRATION_LABELS, LABELLER_INDEPENDENCE, REPLAY_DECISION,
                                         data_protection_authorizer, owner_operation_authorizer,
                                         log_anchor_recovery_authorizer, project_key_authorizer,
                                         verify_attestation, verify_owner_authorization, operation_claims, sign_owner_operation)
__all__ += ["RELEASE_APPROVAL", "SOURCE_HISTORY", "REPLAY_ROLE", "REPLAY_SUBJECT", "CALIBRATION_LABELS", "LABELLER_INDEPENDENCE", "REPLAY_DECISION", "DATASET", "PROJECT_TRUST", "PROTECTED_TEST", "asker", "QA_REPLACEMENT", "REQUIREMENT_CHANGE", "RISK_ASSESSMENT", "ATTESTATIONS", "KEY_RECOVERY", "verify_attestation", "CONSULTATION", "LEGAL_HOLD", "PLANE_OPERATIONS", "USAGE_RESOLUTION", "data_protection_authorizer", "EVIDENCE_REVOCATION", "OWNER_OPERATIONS", "owner_operation_authorizer", "LOG_ANCHOR_RECOVERY", "PROJECT_KEY_CONTROL", "log_anchor_recovery_authorizer", "project_key_authorizer",
            "verify_owner_authorization", "operation_claims", "sign_owner_operation"]
# checkpoint 30 (checkpoint 29 review R2b): the shared semantic resolver of the decision log (raw records -> settled)
from asmh.policy.settled import SettledDecision  # noqa: F401,E402
from asmh.policy.settled import authority_refusal as settled_authority_refusal  # noqa: F401,E402
from asmh.policy.settled import final_decisions as final_settled_decisions  # noqa: F401,E402
from asmh.policy.settled import settle as settle_decisions  # noqa: F401,E402
__all__ += ["SettledDecision", "final_settled_decisions", "settle_decisions", "settled_authority_refusal"]
from asmh.policy.waiver_authority import envelope_digest  # noqa: F401,E402

__all__ += ["envelope_digest"]
from asmh.policy.organisation import SUBJECT as ORGANISATION_CHANGE  # noqa: F401,E402
from asmh.policy.organisation import TRANSFER as ORGANISATION_TRANSFER  # noqa: F401,E402
from asmh.policy.organisation import Organisations, change_binds, transfer_binds  # noqa: F401,E402
from asmh.policy.organisation import effective as organisation_rules  # noqa: F401,E402

__all__ += ["ORGANISATION_CHANGE", "Organisations", "change_binds", "organisation_rules", "ORGANISATION_TRANSFER", "transfer_binds"]
