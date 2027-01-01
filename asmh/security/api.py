"""Public interface of C19 (LLD-C19).

Exports the egress deny-floor helpers (C19.2), the pinned tool chain (OPA, cosign) and DSSE signing and verification
(DD-07). Implementation status is tracked per story in governance/implementation-ledger.json.
"""
from asmh.security.egress import canonical_host, is_metadata_host  # noqa: F401
from asmh.security.toolchain import PINS, PinnedTool, tool_path  # noqa: F401
from asmh.security.toolchain import cache_dir as tool_cache, host_platform  # noqa: F401
from asmh.security.dsse import (IN_TOTO_PAYLOAD_TYPE, CosignKeySigner, VerifiedEnvelope, generate_key_pair,  # noqa: F401
                                add_signature, key_id, pae, sign_envelope, verify_envelope, verify_signature)

__all__ = ["canonical_host", "is_metadata_host", "PINS", "PinnedTool", "tool_path", "IN_TOTO_PAYLOAD_TYPE",
           "CosignKeySigner", "VerifiedEnvelope", "add_signature", "generate_key_pair", "key_id", "pae", "sign_envelope",
           "verify_envelope", "verify_signature"]
from asmh.security.signer import (SignatureLogEntry, SignerKeyRegister, SigningService,  # noqa: F401,E402
                                  accepted_identities)

__all__ += ["SignatureLogEntry", "SignerKeyRegister", "SigningService", "accepted_identities"]
from asmh.security.identity import (EngineRunLeases, ProjectScoped, WorkloadIdentityIssuer,  # noqa: F401,E402
                                    api_token_verifier, require_project)
from asmh.security.model_routes import redact_text  # noqa: F401,E402
from asmh.security.broker import CredentialGrant, SecretBroker  # noqa: F401,E402
from asmh.security.egress_proxy import EgressProxy  # noqa: F401,E402
from asmh.security.roles import plan_vm, role_matrix  # noqa: F401,E402

__all__ += ["EngineRunLeases", "api_token_verifier", "ProjectScoped", "WorkloadIdentityIssuer", "require_project",
            "redact_text", "CredentialGrant",
            "SecretBroker", "EgressProxy", "plan_vm", "role_matrix"]
from asmh.security.telemetry import MARK as REDACTION_MARK  # noqa: F401,E402
from asmh.security.telemetry import DEFAULT as TELEMETRY_REDACTOR  # noqa: F401,E402
from asmh.security.telemetry import Redactor, RedactingSink, canary_hits  # noqa: F401,E402
from asmh.security.telemetry import redact as telemetry_redact  # noqa: F401,E402

__all__ += ["REDACTION_MARK", "TELEMETRY_REDACTOR", "Redactor", "RedactingSink", "canary_hits", "telemetry_redact"]
from asmh.security.admission import (Admission, OrgContext, admit, admit_closure, licence_outcome, licence_terms,  # noqa: F401,E402
                                     verified_policy)
from asmh.security.admission import POLICY_KEY as DEPENDENCY_POLICY_KEY  # noqa: F401,E402

__all__ += ["Admission", "OrgContext", "admit", "admit_closure", "licence_outcome", "licence_terms", "verified_policy", "DEPENDENCY_POLICY_KEY"]
from asmh.security.source_track import (INTEGRATION_CONTROLLER, ProtectedBranchGuard,  # noqa: F401,E402
                                        SourceProvenanceLog, guarded_update)

__all__ += ["INTEGRATION_CONTROLLER", "ProtectedBranchGuard", "SourceProvenanceLog", "guarded_update"]
from asmh.security.source_statements import (OPERATION, SETTLED, latest_statement, merge_chain, merge_statement, same_repository, source_evidence,  # noqa: F401,E402
                                             source_statement, source_statements_required)

__all__ += ["OPERATION", "SETTLED", "latest_statement", "merge_chain", "merge_statement", "same_repository", "source_evidence", "source_statement", "source_statements_required"]
from asmh.security.harness_release import deploy_harness, verify_harness_build  # noqa: F401,E402

__all__ += ["deploy_harness", "verify_harness_build"]
from asmh.security.privacy import (DEFAULT_RETENTION_DAYS, Kms, KmsCustody, LifecycleJob, ProtectedStore, probe_tls,  # noqa: F401,E402
                                   restored_sample_problems, tls13_server_context)
from asmh.security.data_protection import (MACHINE_CLASSES, RECORD_CLASSES, SENSITIVE_CLASSES,  # noqa: F401,E402
                                           classify_write, encryption_status, require_data_class, unencrypted_paths)
from asmh.security.retention_scan import RetentionIncomplete, last_events, overdue  # noqa: F401,E402
from asmh.security.retention_scan import Item as ContentItem, items as content_items  # noqa: F401,E402
from asmh.security.event_shipping import logged_projects, shipped_events, shipped_path  # noqa: F401,E402
from asmh.security.restore import BackupSchedule, DrillFailed, backup_all, make_private, restore_backup, restore_drill  # noqa: F401,E402
from asmh.security.privacy import LIFECYCLE, KeyUnavailable  # noqa: F401,E402
from asmh.security.machine_clock import clock_problem, dated_ahead  # noqa: F401,E402  (V-XE-03)
from asmh.security.project_crypto import (ProjectCipher, SealedLog, SealRefused, is_sealed,  # noqa: F401,E402
                                          is_sealed_bytes, list_digest, scope_begins, scope_class, scope_due, undated_due, unsealed_files)

__all__ += ["KeyUnavailable", "ProjectCipher", "SealedLog", "SealRefused", "is_sealed", "is_sealed_bytes",
            "unsealed_files", "ContentItem", "content_items", "last_events", "list_digest", "scope_begins", "scope_class", "scope_due", "undated_due"]
__all__ += ["DEFAULT_RETENTION_DAYS", "logged_projects", "Kms", "LifecycleJob", "ProtectedStore", "probe_tls", "tls13_server_context", "backup_all", "restore_drill",
            "BackupSchedule", "DrillFailed", "RetentionIncomplete", "make_private", "overdue", "restore_backup", "shipped_events", "shipped_path", "restored_sample_problems", "KmsCustody", "MACHINE_CLASSES",
            "RECORD_CLASSES", "SENSITIVE_CLASSES", "classify_write", "encryption_status", "require_data_class",
            "unencrypted_paths"]
from asmh.security.ai_governance import ModelInventory, validate_profile  # noqa: F401,E402

__all__ += ["ModelInventory", "validate_profile"]
from asmh.security.signer_server import (SignerKms, SignerServer, load_key, provision_keys,  # noqa: F401,E402
                                         sign_via_socket)

__all__ += ["SignerKms", "SignerServer", "load_key", "provision_keys", "sign_via_socket"]
from asmh.security.gateway import (Budget, GatewayConfig, ModelGateway, PinnedHTTPS, Price,  # noqa: F401,E402
                                   Transport, UsageRecord)
from asmh.security.model_routes import (DATA_CLASSES, ModelRoute, RoutedGateway, RunRequirements,  # noqa: F401,E402
                                        ScriptedTransport, choose_route, load_ledger, redact_request,
                                        require_paid_composition, reservation_cover, transport_paid)

# checkpoint 27 CP26-04: what a gateway settlement rests on, for the K5 usage producer's exact reconciliation
# (asmh.api.usage): the pinned usage protocol version and the superseded ones, the settlement bases and TTL tiers
from asmh.security.gateway import (CACHE_WRITE_FACTOR, CACHE_WRITE_FACTOR_1H, COMPLETE as USAGE_COMPLETE, TRANSPORT_ERROR as USAGE_TRANSPORT_ERROR,  # noqa: F401,E402
                                   MAXIMUM as SETTLED_AT_MAXIMUM, MEASURED as SETTLED_MEASURED, PROTOCOL as _PROTOCOL,
                                   SPLIT_FIELDS as TTL_SPLIT_FIELDS, SUPERSEDED_PROTOCOLS as SUPERSEDED_USAGE_PROTOCOLS)
USAGE_PROTOCOL_VERSION = _PROTOCOL.version

__all__ += ["CACHE_WRITE_FACTOR", "CACHE_WRITE_FACTOR_1H", "USAGE_COMPLETE", "USAGE_TRANSPORT_ERROR", "SETTLED_AT_MAXIMUM", "SETTLED_MEASURED",
            "TTL_SPLIT_FIELDS", "SUPERSEDED_USAGE_PROTOCOLS", "USAGE_PROTOCOL_VERSION"]
from asmh.security.broker_zone import BrokerTransport  # noqa: F401,E402
__all__ += ["BrokerTransport", "Budget", "GatewayConfig", "ModelGateway", "PinnedHTTPS", "Price", "Transport", "UsageRecord",
            "ModelRoute", "RoutedGateway", "RunRequirements", "ScriptedTransport", "choose_route", "load_ledger",
            "redact_request", "require_paid_composition", "reservation_cover", "transport_paid", "DATA_CLASSES"]
# cold review 2 N2-10: the runner-local consumed-reservation registry (runtime single use, every purpose)
from asmh.security.reservation_registry import claim as claim_reservation  # noqa: F401,E402
# checkpoint 22 CP21-05: the reservation's one aggregate account (read-only view) and the rules' aggregate allowance
from asmh.security.reservation_registry import account as reservation_account  # noqa: F401,E402
from asmh.security.reservation_rules import allowance as reservation_allowance  # noqa: F401,E402

__all__ += ["claim_reservation", "reservation_account", "reservation_allowance"]
# cold review cp21 P1-2: the one implementation of the reservation rules (tool and gateway), purposes per composition
from asmh.security.reservation_rules import (BENCHMARK as RESERVATION_BENCHMARK,  # noqa: F401,E402
                                             SMOKE as RESERVATION_SMOKE, TRIAL as RESERVATION_TRIAL,
                                             Purpose as ReservationPurpose, continuation_of as reservation_continuation_of,
                                             evaluate as evaluate_reservation)

__all__ += ["RESERVATION_BENCHMARK", "RESERVATION_SMOKE", "RESERVATION_TRIAL", "ReservationPurpose",
            "reservation_continuation_of", "evaluate_reservation"]
from asmh.security.run_effects import (RunCredentials, SandboxBackend, SandboxManager,  # noqa: F401,E402
                                       broker_effects, sandbox_effects, sandbox_plan)

__all__ += ["RunCredentials", "SandboxBackend", "SandboxManager", "broker_effects", "sandbox_effects", "sandbox_plan"]
from asmh.security.roles import (CANDIDATE_ISOLATED, PRIMARY_INPUT, host_path_problems,  # noqa: F401,E402
                                 workspace_problems)

__all__ += ["CANDIDATE_ISOLATED", "PRIMARY_INPUT", "host_path_problems", "workspace_problems"]
from asmh.security.dep_install import (ClosureAdmission, EngineDependencyAdmissions, InstallRefused,  # noqa: F401,E402
                                       InstallReport, bind_closure, install_admitted)
from asmh.security.wheel_files import place_wheels  # noqa: F401,E402
from asmh.security.agent_vm import (CONTAINER_ISOLATION_CLASS, FIRECRACKER_SHA256,  # noqa: F401,E402
                                    ISOLATION_CLASS, KERNEL_SHA256, IsolationRecorder, MicrovmRuntime,
                                    MicrovmSandboxBackend, TRIAL_STOPPED, execution_isolation_problems, isolation_problems,
                                    killed_by_the_plane)

__all__ += ["CONTAINER_ISOLATION_CLASS", "FIRECRACKER_SHA256", "ISOLATION_CLASS", "KERNEL_SHA256",
            "IsolationRecorder", "MicrovmRuntime", "MicrovmSandboxBackend", "TRIAL_STOPPED", "execution_isolation_problems",
            "isolation_problems", "killed_by_the_plane"]
from asmh.security.dep_controller import (FOREIGN_MANIFESTS, DependencyController, DependencyOutcome,  # noqa: F401,E402
                                         PypiRegistry, _is_accepted as is_accepted_file, _stated_licence as stated_licence, foreign_manifest)
from asmh.security.dep_install import admitted_wheels, wheel_metadata  # noqa: F401,E402
from asmh.security.source_archives import archive_files  # noqa: F401,E402
from asmh.security.source_archives import (GITHUB, VIEW_RECORD, GithubArchives, SourceArchiveController,  # noqa: F401,E402
                                           folder_tree)

__all__ += ["DependencyController", "DependencyOutcome", "FOREIGN_MANIFESTS", "PypiRegistry", "admitted_wheels", "archive_files", "foreign_manifest", "is_accepted_file", "stated_licence", "wheel_metadata"]
from asmh.security.signer_deploy import SignerDeployment  # noqa: F401,E402

__all__ += ["SignerDeployment"]
from asmh.security.signer import LiveKeyRegister, verified_trust_policy  # noqa: F401,E402
from asmh.security.project_signer import (Principal, ProjectKeyring, ProjectKms, ProjectSigningService,  # noqa: F401,E402
                                          RemoteSigner, retire_project_keys)
from asmh.security.dep_sources import PYPI_ORG, GuardedFetcher, RegistrySource  # noqa: F401,E402
__all__ += ["LiveKeyRegister", "verified_trust_policy", "Principal", "ProjectKeyring", "ProjectKms", "ProjectSigningService", "RemoteSigner",
            "retire_project_keys", "PYPI_ORG", "GuardedFetcher", "RegistrySource"]
from asmh.security.agent_vm import (exposed_host_paths, exposure_problems, probe_store_unreachable,  # noqa: F401,E402
                                    run_exposure)
__all__ += ["exposed_host_paths", "exposure_problems", "probe_store_unreachable", "run_exposure"]
from asmh.security.observed_controls import CONTROLS as OBSERVABLE_CONTROLS  # noqa: F401,E402
from asmh.security.observed_controls import activated_bundles, observed_controls  # noqa: F401,E402
__all__ += ["OBSERVABLE_CONTROLS", "activated_bundles", "observed_controls"]
from asmh.security.dep_proposals import dependency_committers, experiment_dependency_committers, run_subject  # noqa: F401,E402
__all__ += ["dependency_committers", "experiment_dependency_committers", "run_subject"]

# S1.5.5 (NFR-SE-04): the digest-pinned tool registry, for the runtime adapter that loads tools (C's admit_tools)
from asmh.security.tools import ToolRegistry, tool_list_digest  # noqa: F401,E402

__all__ += ["ToolRegistry", "tool_list_digest"]
from asmh.security.arm_sessions import (ArmSession, ArmSessionPolicy, ArmSessions,  # noqa: F401,E402
                                        arm_session_permissions, arm_session_problems)

__all__ += ["ArmSession", "ArmSessionPolicy", "ArmSessions", "arm_session_permissions", "arm_session_problems"]
from asmh.security.secrets import SECRET_LOCATIONS, secret_locations  # noqa: F401,E402

__all__ += ["SECRET_LOCATIONS", "secret_locations"]
from asmh.security.sandbox_scan import container_pids, scan_container, scan_microvm  # noqa: F401,E402

__all__ += ["scan_container", "container_pids", "scan_microvm"]
from asmh.security.research_route import (EXPERIMENT_PROFILE as RESEARCH_EXPERIMENT_PROFILE,  # noqa: F401,E402
                                          ResearchEgress, experiment_plan_check, run_profile_of)
__all__ += ["RESEARCH_EXPERIMENT_PROFILE", "ResearchEgress", "experiment_plan_check", "run_profile_of"]

from asmh.security.outside_code import candidate_outside_code, new_outside_code  # noqa: E402  (review 4 D-8, FR-RL-01)
__all__ += ["candidate_outside_code", "new_outside_code"]
from asmh.security.drive_tree import NoFolder, dump_tree, listing as drive_listing, size_problem as drive_size_problem  # noqa: F401,E402

__all__ += ["NoFolder", "drive_listing", "drive_size_problem", "dump_tree"]
# SEC-09: the owner's recovery copy of the wrapping keys
from asmh.security.key_recovery import key_fingerprint, open_recovery_copy, seal_recovery_copy, signers_copy  # noqa: F401,E402

from asmh.security.restore import copy_database  # noqa: F401,E402
from asmh.security.wrapping import RemoteWrappingKeys, WrappingKeys, key_file_facts, keys_of_files  # noqa: F401,E402
from asmh.security.wrapping import service as wrapping_service, summary as wrapping_summary  # noqa: F401,E402

# the services of zones Z2 and Z3 as processes of their own users, and what a caller holds of them (HLD section 8)
from asmh.security.project_signer import PROJECT_ID  # noqa: F401,E402
from asmh.security.signer_server import SignerCa  # noqa: F401,E402
from asmh.security.broker_zone import kept_books, spent_by_hand  # noqa: F401,E402
from asmh.security.signer_deploy import TRUST_FILE, kept_records, keys_after_a_loss, new_keys_sign, session_keys  # noqa: F401,E402
from asmh.security.zone_calls import CallClient, CallServer  # noqa: F401,E402
from asmh.security.zone_calls import raised as call_raised, refusal as call_refusal  # noqa: F401,E402
from asmh.security.register_source import RegisterNow  # noqa: F401,E402
from asmh.security.zones import (DEPLOYMENT, Credential, ServiceSession, SessionDesk, code_facts, deployment, refuse_foreign_code_as_root, refuse_watched_terminal,  # noqa: F401,E402
                                 RESTORING, lost_limits, own_state, register_now, revocations, withdrawn)

__all__ += ["PROJECT_ID", "SignerCa", "CallClient", "CallServer", "call_raised", "call_refusal", "DEPLOYMENT", "Credential", "refuse_foreign_code_as_root", "refuse_watched_terminal",
            "ServiceSession", "SessionDesk", "session_keys", "code_facts", "deployment", "lost_limits", "own_state", "register_now", "revocations", "withdrawn",
            "RESTORING", "TRUST_FILE", "kept_books", "kept_records", "keys_after_a_loss", "new_keys_sign", "spent_by_hand"]
__all__ += ["RemoteWrappingKeys", "WrappingKeys", "copy_database", "key_file_facts", "key_fingerprint", "keys_of_files",
            "wrapping_service", "wrapping_summary", "open_recovery_copy", "seal_recovery_copy", "signers_copy"]
from asmh.security.personal import LEFT_OUT, has_personal, without_personal  # noqa: F401,E402
__all__ += ["LEFT_OUT", "has_personal", "without_personal", "RegisterNow"]
from asmh.security.egress import EgressPolicy  # noqa: F401,E402  (the optimiser's security suite, C17.6)
__all__ += ["EgressPolicy"]
