"""Public interface of C09 (LLD-C09): risk-based research, phase 2 scope (S2.3.1, S2.3.2, S2.6.1, S2.6.2, S2.7.3,
S2.7.10).

Implemented: the deterministic research semantics (SR-09 plan rules, ready frontier and derived outcome; SR-12 claim
derivation with H03 eligibility; SR-13 synthesis audit; SR-16 spike replay; J05 question-bound answers; the C09.14
resolution table), the C09.1 depth selector with the task-level rule 1, the research broker (FR-RS-04: web only
through the broker, snapshots by digest, content handed to models as data), the independent claim checker, the
store-backed research controller and the research_experiment profile check.

From phase 5 the controller also holds a level 2 or 3 research to `asmh.research.deep`: the reflection gate, the frontier, the six
replanning triggers, the rubrics, rounds and stopping outcomes, the search for superseded and contradicting sources, and what an ADR
that cites such research needs. Level 3 paper-to-code is `asmh.research.paper`. Before phase 5 a level 2 or 3 selection ends at
EXPERT_REVIEW_REQUIRED through the expert route that asmh.sched composes. Other modules may import only this file (LLD-0.1).
Implementation status is tracked per story in governance/implementation-ledger.json.
"""
from asmh.research.semantics import (ELIGIBLE_QUALITY, OUTCOMES, QUALITY_PRIMARY, accepted_subtasks,  # noqa: F401
                                     advance_history, answered_unknowns, claim_answers, derive_claim, derive_outcome,
                                     derive_report_audit, derive_spike, plan_check, plan_history_problems,
                                     ready_frontier, report_version_digest, resolution, sr09_research_plan,
                                     sr12_claims, sr13_report, sr16_spike, subtask_spec_digest)
from asmh.research.semantics import AUTOMATED_LEVEL2_FROM_PHASE  # noqa: F401
from asmh.research.depth import DepthDecision, DepthSignals, apply_override, select_depth  # noqa: F401
from asmh.research.broker import (FETCH_RECORD, CatalogEntry, FetchedSource, ResearchBroker, SourceCatalog,  # noqa: F401
                                  as_model_input, derive_source, fetch_log, snapshot_text)
from asmh.research.shared_hosts import shared_domain, shared_provider  # noqa: F401
from asmh.research.checker import ClaimChecker, Judge, quote_in_snapshot  # noqa: F401
from asmh.research.controller import (CLAIM_CHECK, CONTROLLER, EXPERIMENT_PROFILE, LEVEL1_NODE, RESEARCH_OF,  # noqa: F401
                                      SPIKE, SPIKE_SHOWN, ResearchController, plan_of, plan_record_digest, plan_task,
                                      reporting_run, research_found, subtask_subject)
from asmh.research.deep.rounds import ROUND_OF  # noqa: F401
from asmh.research.depth import NUMERIC_PROFILES, signals_digest  # noqa: F401
from asmh.research.semantics import canon_name, derived_id, url_host  # noqa: F401
from asmh.research.semantics import AUTOMATED_LEVEL1_FROM_PHASE, worst_applicability  # noqa: F401
from asmh.research.proposals import (KINDS as PROPOSAL_KINDS, proposal_committers,  # noqa: F401
                                     research_dependency, research_resolved, research_task_ids, REPEATS, asks_no_more, repeated_by)
from asmh.research.experiment import (ExperimentPlan, check_experiment_plan, needs_experiment_profile,  # noqa: F401
                                      experiment_dependency_scope_ok, iso_problems, required_profile)

__all__ = ["ROUND_OF", "ELIGIBLE_QUALITY", "OUTCOMES", "QUALITY_PRIMARY", "accepted_subtasks", "advance_history",
           "answered_unknowns", "claim_answers", "derive_claim", "derive_outcome", "derive_report_audit", "derive_spike",
           "plan_check", "plan_history_problems", "ready_frontier", "report_version_digest", "resolution",
           "sr09_research_plan", "sr12_claims", "sr13_report", "sr16_spike", "subtask_spec_digest",
           "canon_name", "DepthDecision", "DepthSignals", "apply_override", "select_depth",
           "CatalogEntry", "FetchedSource", "ResearchBroker", "SourceCatalog", "as_model_input", "derive_source",
           "fetch_log", "snapshot_text", "shared_domain", "shared_provider", "ClaimChecker", "Judge", "quote_in_snapshot",
           "CONTROLLER", "EXPERIMENT_PROFILE", "ResearchController", "plan_of", "plan_record_digest", "plan_task", "reporting_run",
           "research_found", "subtask_subject",
           "ExperimentPlan", "check_experiment_plan", "experiment_dependency_scope_ok", "iso_problems",
           "required_profile", "PROPOSAL_KINDS", "proposal_committers", "research_dependency", "research_resolved",
           "research_task_ids", "AUTOMATED_LEVEL2_FROM_PHASE", "AUTOMATED_LEVEL1_FROM_PHASE", "CLAIM_CHECK", "LEVEL1_NODE",
           "RESEARCH_OF", "SPIKE", "derived_id", "url_host", "NUMERIC_PROFILES", "signals_digest", "worst_applicability", "needs_experiment_profile"]

# phase 5 (S5.2.3, S5.3.4, S5.4.2): paper contract, generation and repair; every service refuses below runtime phase 5
from asmh.research.broker import SOURCE_RECORD, snapshot_id  # noqa: E402
from asmh.research.paper import PaperBuilds, PaperContracts, PaperStage, Step, chunk_paper, generate_files, generation_input, validate_and_repair  # noqa: E402
from asmh.research.paper.contract import CONTRACT_SUBJECT, UNIT_SUBJECT  # noqa: E402
from asmh.research.paper.repair import TICKET_SUBJECT  # noqa: E402
from asmh.research.paper.stage import REPLAY_RECORD, texts as paper_texts  # noqa: E402
from asmh.research.proposals import run_actor  # noqa: E402

PAPER_SUBJECTS = (CONTRACT_SUBJECT, UNIT_SUBJECT, TICKET_SUBJECT, REPLAY_RECORD)

__all__ += ["PAPER_SUBJECTS", "paper_texts", "run_actor", "SOURCE_RECORD", "snapshot_id", "PaperBuilds", "PaperContracts", "PaperStage", "Step", "chunk_paper", "generate_files", "generation_input", "validate_and_repair"]
