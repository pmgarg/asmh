"""Public interface of asmh.evals (LLD-0.1)."""
from asmh.evals.capabilities import FR_EV_10, Capability, CapabilityRegistry
from asmh.evals.exit_report import (EvidenceRecord, EvidenceResolver, ExpectedObligations, check_exit_report,
                                    expected_obligations, metric_catalogue, phase_exit_decision, template)
from asmh.evals.protocol import (ArmRecord, ProtocolReview, analyse, check_protocol, endpoint_table, load_protocol, protocol_review_problems, review_problems,
                                 SliceQualification, pipeline_rates, protocol_digest, qualification_problems,
                                 run_authorised, total_tasks)
from asmh.evals.admission import (AdmissionAuthority, AdmissionVerifier, ReviewAttestation, ReviewerCredential,
                                  SignedAdmission, TaskAdmission)
from asmh.evals.runner import (ComparisonSpec, EvalConfiguration, TrialExecutor, TrialResult, preflight,
                               render_markdown, run_comparison, verify_report_digest, UNDIGESTED_KEYS, GRADING, grading_problem)
from asmh.evals.trials import HUMAN_COST_PARTS, QA_PREPARATION_METHOD, TrialRegister
from asmh.evals.results import (Preregistration, ResolvedBatch, TrialAuthorization, authorize_qualified_trial,
                                execution_body, isolation_problems, preregistration_body, register_head_body, resolve_batch, trial_state,
                                verify_preregistration)
from asmh.evals.operator import design_checks, open_test_questions, signed_scope, store_rule_checks
from asmh.evals.promotion import SR23_BASELINES, sr23_promotion
from asmh.evals.replay_gate import ReplayGateError, require_paid_composition
from asmh.evals.approval_review import design_decision, designs_shown, no_defect_decision
from asmh.evals.requirement_review import RequirementReviewChannel, SignedRequirementReview, owner_steps
from asmh.evals.data_admission_channel import DataAdmissionChannel
from asmh.evals.source_review import verify_decision as verify_source_review
from asmh.evals.approval_review import verify_decision as verify_approval_review
from asmh.evals.cross_project import cross_project_report
from asmh.evals.stats import (ACCEPTANCE_MIN_TASKS, DEFAULT_MMI, Interval, PairedComparison, bootstrap_mean_interval,
                              compare_paired, holm, paired_lower_bound_t, qualified_verdict, sign_flip_p, verdict)

__all__ = ["cross_project_report", "verify_approval_review", "verify_source_review", "design_checks", "design_decision", "designs_shown", "no_defect_decision", "open_test_questions", "signed_scope", "store_rule_checks", "protocol_review_problems", "review_problems", "DataAdmissionChannel", "ReplayGateError", "require_paid_composition", "RequirementReviewChannel", "SignedRequirementReview", "owner_steps", "TrialAuthorization", "authorize_qualified_trial", "ArmRecord", "SliceQualification", "qualification_problems", "endpoint_table", "pipeline_rates", "ProtocolReview", "analyse", "check_protocol", "load_protocol", "protocol_digest", "run_authorised",
           "total_tasks", "FR_EV_10", "Capability", "CapabilityRegistry", "EvidenceRecord", "EvidenceResolver",
           "ExpectedObligations", "check_exit_report", "expected_obligations", "metric_catalogue",
           "phase_exit_decision", "template", "ACCEPTANCE_MIN_TASKS", "qualified_verdict", "ComparisonSpec", "EvalConfiguration", "TrialExecutor", "TrialResult",
           "preflight", "render_markdown", "run_comparison", "DEFAULT_MMI", "Interval", "PairedComparison",
           "bootstrap_mean_interval", "compare_paired", "holm", "paired_lower_bound_t", "sign_flip_p", "verdict",
           "AdmissionAuthority", "AdmissionVerifier", "ReviewAttestation", "ReviewerCredential", "SignedAdmission",
           "TaskAdmission", "SR23_BASELINES", "sr23_promotion", "verify_report_digest", "UNDIGESTED_KEYS", "GRADING", "grading_problem",
           "HUMAN_COST_PARTS", "QA_PREPARATION_METHOD", "TrialRegister", "Preregistration", "ResolvedBatch",
           "execution_body", "isolation_problems", "preregistration_body", "register_head_body", "resolve_batch", "trial_state",
           "verify_preregistration"]
from asmh.evals.review_files import (holds, move_aside, placed, refuse_aside, settling, write_json_atomic,  # noqa: E402  (signed owner decisions)
                                     write_text_atomic)
__all__ += ["holds", "move_aside", "placed", "refuse_aside", "settling", "write_json_atomic", "write_text_atomic"]
from asmh.evals.reviewers import OWNER_APPROVER, ReviewerRegister, ReviewerTrust  # noqa: E402  (whose signature counts)
__all__ += ["OWNER_APPROVER", "ReviewerRegister", "ReviewerTrust"]
from asmh.evals.feedback import FeedbackBook  # noqa: E402  (S6.2.1)
__all__ += ["FeedbackBook"]
