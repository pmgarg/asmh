"""Public interface of C18 (LLD-C18).

S1.10.1 / S1.10.2: evidence producer (JCS, in-toto, DSSE through the signing service), verifier, revocation and
derived status. S1.12.2: content-addressed artifact store and append-only evidence store. S1.12.1: typed,
version-bound trace graph with backward and impact queries. S1.12.3: project memory (proposal-only, isolated). Implementation status is
tracked per story in governance/implementation-ledger.json.
"""
from asmh.thread.evidence import (CONTROLLER, EVIDENCE_PREDICATE, LIFECYCLE, REVOCATION_PREDICATE,  # noqa: F401
                                  REVOCATION_REASONS, CurrentVersions, EvidenceProducer, EvidenceRejected,
                                  EvidenceVerifier, VerifiedRecord, evidence_statement, evidence_status,
                                  revocation_record, satisfies_gate, sign_revocation, stale_reasons)
from asmh.thread.stores import ArtifactStore, EvidenceStore, subject_key  # noqa: F401
from asmh.thread.memory import ProjectMemory, context_entries, MEMORY_WINDOW_SHARE, CHARS_PER_TOKEN  # noqa: F401
from asmh.thread.trace import Node, TraceGraph, edge_rules, triple_allowed  # noqa: F401

__all__ = ["CONTROLLER", "EVIDENCE_PREDICATE", "LIFECYCLE", "REVOCATION_PREDICATE", "REVOCATION_REASONS",
           "CurrentVersions", "EvidenceProducer", "EvidenceRejected", "EvidenceVerifier", "VerifiedRecord",
           "evidence_statement", "evidence_status", "revocation_record", "satisfies_gate", "sign_revocation",
           "stale_reasons", "ArtifactStore", "EvidenceStore", "subject_key", "Node", "TraceGraph", "edge_rules",
           "triple_allowed", "ProjectMemory", "context_entries", "MEMORY_WINDOW_SHARE", "CHARS_PER_TOKEN"]
from asmh.thread.guards import evidence_current_signed, evidence_guards, obligation_set_problem  # noqa: F401,E402

__all__ += ["evidence_current_signed", "evidence_guards", "obligation_set_problem"]
from asmh.thread.invalidation import mark_stale, thread_effects, trace_impact  # noqa: F401,E402

__all__ += ["mark_stale", "thread_effects", "trace_impact"]
from asmh.thread.evidence import gate_use_problems  # noqa: F401,E402

__all__ += ["gate_use_problems"]
from asmh.thread.trace_report import (approved_criteria, project_trace_report, trace_guards,  # noqa: F401,E402
                                      trace_report)

__all__ += ["approved_criteria", "project_trace_report", "trace_guards", "trace_report"]
from asmh.thread.proposals import derived_id, proposal_committers, run_principal  # noqa: F401,E402

__all__ += ["derived_id", "proposal_committers", "run_principal"]
from asmh.thread.trace import SEMANTIC_FROM_PHASE, required_levels  # noqa: F401,E402
from asmh.thread.trace_maintainer import (DERIVER, TraceMaintainer, evidence_node_versions,  # noqa: F401,E402
                                          observed_observations)  # noqa: F401,E402

__all__ += ["SEMANTIC_FROM_PHASE", "required_levels", "DERIVER", "TraceMaintainer", "observed_observations", "evidence_node_versions"]
from asmh.thread.signed_path import evidence_path_from_client, project_evidence_path, register_file  # noqa: F401,E402
__all__ += ["evidence_path_from_client", "project_evidence_path", "register_file"]
from asmh.thread.evidence import (DEFAULT_LAUNCH, LAUNCH_FIELD, launch_configuration_digest,  # noqa: F401,E402
                                  launch_problem, named_launch)

__all__ += ["DEFAULT_LAUNCH", "LAUNCH_FIELD", "launch_configuration_digest", "launch_problem", "named_launch"]
from asmh.thread.evidence import launch_coverage_problem  # noqa: F401,E402

__all__ += ["launch_coverage_problem"]

# CR-0022: disk expectation / disk observation binding (controller-observed side effects)
from asmh.thread.evidence import (DISK_EXPECTATION_FIELD, DISK_OBSERVATION_FIELD,  # noqa: F401,E402
                                  disk_coverage_problem, disk_observation_digest, obligation_disk_problem,
                                  side_effect_obligation)
__all__ += ["DISK_EXPECTATION_FIELD", "DISK_OBSERVATION_FIELD", "disk_coverage_problem", "disk_observation_digest",
            "obligation_disk_problem", "side_effect_obligation"]

# Phase 2 (S2.5.1, S2.5.2, S2.7.5, S2.7.7): automatic trace links, the independent validator, the product package
from asmh.thread import product_package, trace_behaviour, trace_builder  # noqa: F401,E402
from asmh.thread.trace_behaviour import OBLIGATION_FOR  # noqa: F401,E402
from asmh.thread.trace_signature import canonical_route  # noqa: F401,E402
from asmh.thread.trace_maintainer import observed_obligations  # noqa: F401,E402
from asmh.thread.trace_validator import (Baseline as TraceBaseline, TraceValidator,  # noqa: F401,E402
                                         apply as apply_trace_decisions, req2 as trace_req2)

__all__ += ["OBLIGATION_FOR", "TraceBaseline", "TraceValidator", "apply_trace_decisions", "observed_obligations",
            "canonical_route", "product_package", "trace_behaviour", "trace_builder", "trace_req2"]
