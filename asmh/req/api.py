"""Public interface of C06 (LLD-C06).

Implemented: criterion linter and IDs (C06.2), requirement drafting with sourcing and assumption checks (C06.5),
derivation with SR-14 and the independent scope review (C10.1, FR-RQ-11), SPEC binding and grant checks, automated
review rounds (FR-RQ-07), consultation (C06.4), the minimal discovery report (C07 minimal path), the independent
29148 review and stakeholder map (C06.7), the C06 guard predicates, and RequirementsService over the transition
engine. Constraints and trajectory constraints (C06.3, C06.6) and the product validation plan (C06.8) are other
stories. Status per story in governance/implementation-ledger.json.
"""
from asmh.req.intake import (accepted_request_problem, answer_consultation, consultation_record, discovery_problems,
                             discovery_submission, request_ref_for, request_ref_of)
from asmh.req.linter import criterion_ids, lint_criteria, lint_criterion, status_only_problem
from asmh.req.constraints import (REFUSED_RECORD, SOURCE_ID as REFUSED_CONSTRAINT_SOURCE_ID, criterion_facets, named_statuses,
                                   output_capacities,
                                   escalations as refused_constraint_escalations,
                                   open_findings as refused_constraint_findings, refused_constraints, rewrites_of,
                                   sent_back as constraints_sent_back,
                                   semantic_findings as constraint_semantic_findings)
from asmh.req.records import (CONSTRAINT_EVALUATORS, CONSTRAINT_REFUSAL, constraint_refusal, REQUIREMENT_GUARDS, REQUIREMENT_RECORDERS, adds_behaviour, blocking_open, check_proposer, clarification,
                              entity_problems, entity_view, new_version, record_scope_review, report_assumptions,
                              requirement_binds, requirement_derive, requirement_draft, spec_approval_request, spec_binding,
                              current_review_set, requirement_review_binds, spec_quality_problem,
                              spec_grant_problems, spec_submit_problems, unvalidated_assumptions)
from asmh.req.review import (CHARACTERISTICS_29148, STAKEHOLDER_CLASSES, apply_quality_review, check_set,
                             quality_items, review_rounds, stakeholder_map_digest, stakeholder_map_problems,
                             MAP_RECORD, QUALITY_RECORD, QUALITY_SUBJECT, simulated_stakeholders,
                             proposed_stakeholder_map, REVIEW_DECIDER_ROLE)
from asmh.req.coverage import (carrier_refs, approved_findings as approved_request_coverage_findings,
                                approved_report as approved_request_coverage_report, REQUEST_COVERAGE, RESOLUTION_RECORD, RESOLUTION_SUBJECT, accepted_request_text,
                                coverage_findings, coverage_report, enabled as request_coverage_enabled,
                                project_findings as request_coverage_findings, project_report as request_coverage_report,
                                pending_changes, report_stale as request_coverage_stale, request_parts, request_resolution_binds,
                                request_statements, statement_values, statements_text)


def compose_resolution_reader(current) -> None:
    """CR-0021: the composition (A) gives B's ApprovalGuards.owner_resolution_current(view, project_id,
    resolution_id) -> (ok, why) as the reader of owner resolutions; until then C's own reading is used."""
    import asmh.req.coverage as _c
    _c.RESOLUTION_CURRENT = current
from asmh.req.service import ApprovalPort, DECISION_ACK_RECORD, DecisionAlreadyApplied, JobPort, RequirementsService, ReviewEscalated, ReviewRevoked, MAX_REVIEW_REASKS
from asmh.req.trajectory import task_trajectory_reasons, trajectory_gate
from asmh.req.owner_change import (pending as pending_owner_changes, propose as propose_owner_change,  # noqa: F401
                                   withdraw as withdraw_owner_change)
from asmh.req.signed_review import (qualified_problems as qualified_review_problems, sign_again, build_packet as review_packet,
                                    decision_body as review_decision_body, sign_decision as sign_review_decision,
                                    verify_decision as verify_review_decision, map_packet as stakeholder_map_packet,
                                    map_body as stakeholder_map_body, sign_map as sign_stakeholder_map,
                                    verify_map as verify_stakeholder_map)
from asmh.req.records import spec_content
from asmh.req.review import requirement_authors
from asmh.req.review import review_binding, verdict_defects, verdict_problems
from asmh.req.signed_review import kept_signatures as kept_review_signatures, packet_problems as review_packet_problems
from asmh.req.signed_review import (MAP_PACKET_FORMAT, MAP_SIGNER_ROLES, REVIEW_SIGNER_ROLES,
                                    PACKET_FORMAT as REVIEW_PACKET_FORMAT)
from asmh.req.security import (PERSON as SECURITY_PERSON, RULE as SECURITY_RULE, answer_in_force as security_answer,  # noqa: F401
                               by_words as security_by_words, certain as security_certain, requirement_text, security_topic, spoken)
from asmh.req.withdrawal import awaits_owner as withdrawals_awaiting_owner
from asmh.req.proposals import (SUBMITTED_STATES, added_findings, draft_review_problems, is_brownfield,
                                proposal_committers, review_sets, revisable_draft)

__all__ = ["requirement_authors", "kept_review_signatures", "review_binding", "review_packet_problems", "spec_content", "verdict_defects", "verdict_problems", "sign_again", "withdrawals_awaiting_owner", "DECISION_ACK_RECORD", "DecisionAlreadyApplied", "MAP_PACKET_FORMAT", "MAP_SIGNER_ROLES", "REVIEW_SIGNER_ROLES", "REVIEW_PACKET_FORMAT", "ReviewEscalated", "ReviewRevoked", "proposed_stakeholder_map", "REVIEW_DECIDER_ROLE", "MAX_REVIEW_REASKS", "qualified_review_problems", "review_packet",
           "review_decision_body", "sign_review_decision", "verify_review_decision", "stakeholder_map_packet",
           "stakeholder_map_body", "sign_stakeholder_map", "verify_stakeholder_map", "current_review_set", "requirement_review_binds", "spec_quality_problem", "MAP_RECORD", "QUALITY_RECORD", "QUALITY_SUBJECT", "pending_changes", "simulated_stakeholders", "carrier_refs", "constraints_sent_back", "REFUSED_RECORD", "REFUSED_CONSTRAINT_SOURCE_ID", "criterion_facets", "refused_constraint_escalations", "refused_constraint_findings", "refused_constraints", "rewrites_of", "constraint_semantic_findings", "CONSTRAINT_EVALUATORS", "CONSTRAINT_REFUSAL", "constraint_refusal", "approved_request_coverage_findings", "approved_request_coverage_report", "REQUEST_COVERAGE", "RESOLUTION_RECORD", "RESOLUTION_SUBJECT", "compose_resolution_reader", "coverage_report", "request_coverage_report", "request_coverage_stale", "request_parts", "request_resolution_binds", "accepted_request_text", "request_coverage_enabled", "coverage_findings", "request_coverage_findings", "request_statements", "statement_values", "statements_text", "SUBMITTED_STATES", "added_findings", "review_sets", "draft_review_problems", "revisable_draft", "accepted_request_problem", "request_ref_for", "request_ref_of", "answer_consultation", "consultation_record", "discovery_problems", "discovery_submission",
           "criterion_ids", "lint_criteria", "lint_criterion", "status_only_problem", "REQUIREMENT_GUARDS", "REQUIREMENT_RECORDERS", "adds_behaviour",
           "blocking_open", "check_proposer", "clarification", "entity_problems", "entity_view", "new_version",
           "record_scope_review", "report_assumptions", "requirement_derive", "requirement_draft",
           "requirement_binds", "spec_approval_request", "spec_binding", "spec_grant_problems", "spec_submit_problems",
           "unvalidated_assumptions", "CHARACTERISTICS_29148", "STAKEHOLDER_CLASSES", "apply_quality_review",
           "check_set", "quality_items", "review_rounds", "stakeholder_map_digest", "stakeholder_map_problems",
           "ApprovalPort", "JobPort", "RequirementsService", "is_brownfield", "proposal_committers",
           "task_trajectory_reasons", "trajectory_gate"]

# Owner decision 7 (FR-VR-21, LLD C03.5): the consultation a requirement misunderstanding needs before T16 replans
from asmh.req import recovery_consultation  # noqa: E402
from asmh.req.service import stable_consultation_id  # noqa: E402

__all__ += ["recovery_consultation", "stable_consultation_id"]

# Owner decision 10 (FR-VR-17): the derivation_scope rubric's four mandatory items, checked deterministically first
from asmh.req import derivation_scope  # noqa: E402

__all__ += ["derivation_scope"]

# Phase 2 (S2.2.1, S2.2.5, S2.7.2): the constraint register and evaluator, and the trajectory results a REVIEW binds
from asmh.req.constraint_graph import (NOT_READ, NOT_SHOWN, CheckEvidence, ConstraintRegister, diff_evidence,  # noqa: E402
                                       evaluation_of as constraint_evaluation, evaluation_record as constraint_evaluation_record)
from asmh.req.constraint_evidence import (UNREADABLE as CONSTRAINT_UNREADABLE, calls_digest as constraint_calls, checked_evidence, commit_message,  # noqa: E402
                                          covers as constraint_covers,
                                          named_by as constraint_names, outside as outside_tree, statement_of as constraint_statement, tree_entries,
                                          tree_texts, verdict_of as constraint_verdict)
from asmh.req.trajectory import controller_events as trajectory_events, norm_host, trajectory_failures  # noqa: E402

__all__ += ["CONSTRAINT_UNREADABLE", "checked_evidence", "commit_message", "constraint_calls", "constraint_covers", "constraint_evaluation", "constraint_names",
            "constraint_statement", "constraint_verdict", "outside_tree", "tree_entries", "tree_texts"]
__all__ += ["NOT_READ", "NOT_SHOWN", "CheckEvidence", "ConstraintRegister", "constraint_evaluation_record", "diff_evidence", "norm_host",
            "trajectory_events", "trajectory_failures"]

# S2.7.2: a run's controller events as an archive, and the trajectory monitor over it
from asmh.req.trajectory_replay import read_log as read_event_log, replay as replay_event_log, write_log  # noqa: E402

__all__ += ["read_event_log", "replay_event_log", "write_log"]

# VER-06 (owner's choice C, CR-0084): each requirement's answer whether it is security-relevant
__all__ += ["SECURITY_PERSON", "SECURITY_RULE", "requirement_text", "security_answer", "security_by_words", "security_certain", "security_topic", "spoken"]
