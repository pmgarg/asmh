"""Agent-claim register and GRANTED-use register of the durable control plane (LLD C02.23 items 3 and 4; FR-SM-15;
S1.17.11 STR-07 and STR-08).

Type 3 (decisions that read a field the agent can write). An agent writes the K1 runtime requests it sends to the
B2 endpoints (heartbeat, telemetry batch, permission request, proposal envelope, run result) and the body of every
proposal kind. `agent_claim_fields()` enumerates, from the packaged K5 schemas, every property of those documents
whose name is status-like or identity-bearing (CLAIM_NAMES, IDENTITY_NAMES: the reference kernel's lists, the oracle
in design/baseline/tools/asmh_ref/structural_tests.py, checked by a test). CLAIM_CONTROLS must name each one with the
control that keeps it from granting authority, so a new field fails the build (STR-07) until it is registered here.

Controls (the reference kernel's kinds, plus NOT_ADMITTED for the durable engine's phase-1 scope):

  RE_DERIVED        the controller recomputes the value and ignores or refuses the agent's
  MUST_EQUAL        refused unless it equals the controller's committed value
  BOUND_APPROVAL    takes effect only with a GRANTED approval bound to exactly this item
  CONTROLLER_HISTORY the decision uses the controller's own history, not the agent's value
  RESTRICTS_ONLY    any value the agent can write can only make the outcome stricter
  ROLE_OUTPUT       the output of an independent assurance job, which is what the field is for
  HUMAN_APPROVED    shown to a human who approves the record (the approval binds its digest)
  CONST             the schema allows one value
  UNUSED            no guard or controller decision reads the field
  NOT_ADMITTED      no committer of the kind is composed in this phase, so the proposal pipeline rejects every
                    proposal of it; its fields must be registered with their real controls before its kind is
                    added to ADMITTED_PROPOSALS (a test holds that list equal to the composed committers' kinds)
  OPEN              no structural control yet (honest gap, not a pass)

Type 4 (approvals not bound to what they authorise). GRANTED_USES lists every function in asmh/ that reads an
approval's GRANTED state. AUTHORITY uses compare the approval's binding with the subject's current digest;
NON_AUTHORITY uses only list, invalidate, expire or report.
"""
from __future__ import annotations

from typing import Any, Iterator

CONTROL_KINDS = frozenset({"OPEN", "UNUSED", "RE_DERIVED", "MUST_EQUAL", "BOUND_APPROVAL", "CONTROLLER_HISTORY",
                           "RESTRICTS_ONLY", "ROLE_OUTPUT", "HUMAN_APPROVED", "CONST", "NOT_ADMITTED"})

CLAIM_NAMES = frozenset({"status", "verdict", "outcome", "result", "decision", "approved", "accepted", "waiver",
                         "frozen", "signed", "verified", "passed", "complete", "valid", "state", "descope_approval",
                         "approval", "expert_review", "tolerances_approved", "materiality", "quality", "fresh",
                         "route", "risk", "risk_class", "channel", "current"})
IDENTITY_NAMES = frozenset({"tier", "subtask_id", "subtask_ids", "repository", "origin_experiment", "priority",
                            "severity", "run_id", "task_id", "lease_id", "fencing_token", "project_id"})
EXPLICIT_FIELDS = frozenset({"task-graph-update.add_tasks[].repairs_incident",
                             "run-result.failure.class"})       # decides T09/T10 (C03.5)

RUNTIME_REQUESTS = ("runtime/heartbeat", "runtime/telemetry-batch", "runtime/permission-request", "events/proposal",
                    "runtime/run-result")
# the kinds the composed plane has a committer for (composition.proposal_pipeline: A, B, C, D), as schema names: each claim
# field of these is named below by hand, so a new one fails the build
ADMITTED_PROPOSALS = frozenset({
    "task-graph-update", "research-plan-update", "interface-contract-update", "adr-draft", "design-compilation-submit",
    "memory-propose", "trace-link-propose", "dependency-add",
    "requirement-draft", "requirement-derive", "requirement-clarify", "discovery-report-submit", "consultation-request",
    "elicitation-report-submit", "constraint-add",
    "protected-test-submit", "merge-request", "rubric-score-submit",
    # composed from phase 2 on
    "research-evidence-add", "spike-report-submit", "research-report-submit", "claim-verdict-submit", "experiment-dependency-add",
    "implementation-provenance-submit"})


def _schemas() -> Iterator[tuple[str, dict[str, Any]]]:
    from asmh.schemas.registry import k5
    ks = k5()
    for name in RUNTIME_REQUESTS:
        yield name, ks.schema(name + ".schema.json")
    for key in sorted(ks.keys()):
        if key.startswith("proposals/"):
            yield key.removesuffix(".schema.json"), ks.schema(key)


def _resolve(ref: str, base: str) -> dict[str, Any] | None:
    from asmh.schemas.registry import k5
    try:
        return k5().registry.resolver(base_uri=base).lookup(ref).contents
    except Exception:                                   # noqa: BLE001 (unresolvable refs fail K5 loading already)
        return None


def agent_claim_fields() -> list[str]:
    """`<schema>.<path>` of every agent-writable status-like or identity-bearing property."""
    found: set[str] = set()

    def walk(node: Any, path: str, base: str, seen: frozenset) -> None:
        if not isinstance(node, dict):
            return
        ref = node.get("$ref")
        if isinstance(ref, str) and (base, ref) not in seen:
            target = _resolve(ref, base)
            if isinstance(target, dict):
                walk(target, path, target.get("$id", base), seen | {(base, ref)})
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        for k, v in props.items():
            if path == "events/proposal" and k == "body":
                continue                                # each kind's body is enumerated from proposals/<kind>
            short = path.split("/", 1)[-1]
            if ((k in CLAIM_NAMES or k in IDENTITY_NAMES or f"{short}.{k}" in EXPLICIT_FIELDS)
                    and not (isinstance(v, dict) and v.get("x-asmh-derived"))):
                found.add(f"{path}.{k}")
            walk(v, f"{path}.{k}", base, seen)
        for k in ("items", "oneOf", "anyOf", "allOf", "additionalProperties", "then", "else"):
            x = node.get(k)
            for y in (x if isinstance(x, list) else [x] if isinstance(x, dict) else []):
                walk(y, path + "[]" if k in ("items", "additionalProperties") else path, base, seen)

    for name, doc in _schemas():
        walk(doc, name, doc.get("$id", ""), frozenset())
    return sorted(found)


_LEASE = ("MUST_EQUAL", "C's B2 gate (RunEndpoints._lease_problem): must equal the task's committed lease id and "
          "fencing token, lease not expired, before any effect; A's run_result_valid re-reads the CURRENT lease")
_RUN = ("MUST_EQUAL", "must equal the path run, and the bearer's run (EngineRunDirectory.authenticate); a token is "
        "accepted only on its own run's endpoints")
_TASK = ("MUST_EQUAL", "must equal the run's task (RunEndpoints: proposal/result task_id differs -> refused)")
_PROJECT = ("MUST_EQUAL", "the kind's committer refuses an artifact that names another project than the proposing run's")
_AUTHOR = ("UNUSED", "no guard reads it: the committed record names the proposing run or task from the controller's own state")
_PLAN = ("BOUND_APPROVAL", "no guard reads it: the plan as a whole counts at P05 only with a GRANTED REVIEW bound to its digest "
         "(DesignStagePredicates.research_resolved)")
_REPORT = ("RESTRICTS_ONLY", "an open entry stops Q01 (no_blocking_ambiguity, the automated review); any other value only lifts "
           "that stop: Q02 still needs the owner's SPEC approval of the requirement's content and cited assumptions, and an "
           "entry that names a part of the request is resolved only by the owner's approval (asmh.req.coverage)")

CLAIM_CONTROLS: dict[str, tuple[str, str]] = {
    # ---- K1 runtime requests (the RUNTIME class; S1.17.11 STR-03 tests the gate)
    **{f"{doc}.{f}": c for doc in RUNTIME_REQUESTS for f, c in (("fencing_token", _LEASE), ("lease_id", _LEASE),
                                                                 ("run_id", _RUN))},
    "events/proposal.task_id": _TASK,
    "runtime/run-result.task_id": _TASK,
    "runtime/run-result.status": (
        "RESTRICTS_ONLY", "COMPLETED only moves the task to VERIFYING (T06, R12 needs a schema-valid result under the "
        "current lease); acceptance needs controller-observed signed evidence (T12, B evidence_current_signed, D's "
        "verifier), never the agent's status; FAILED only ends the agent's own run"),
    "runtime/run-result.failure.class": (
        "RESTRICTS_ONLY", "every class ends the run FAILED; a retry is bounded by the controller's attempt counter "
        "(attempts_remaining, max_attempts) and the route out of FAILED_RETRYABLE is D's diagnosis (RECOVERY_GUARDS), "
        "a terminal class only ends the task with an escalation (LLD C03.5, A task_effects)"),
    "runtime/run-result.local_tests[].passed": (
        "UNUSED", "no guard reads the builder's local test report; verification re-runs tests in the verifier's "
        "sandbox (D) and only controller-observed evidence counts"),
    # ---- task_graph.update (A's PlannerAdmission)
    "proposals/task-graph-update.add_tasks[].repairs_incident": (
        "MUST_EQUAL", "PlannerAdmission refuses any task that names an incident, unless the proposing task is the OPERATIONS task the "
        "control plane created for exactly that incident (its authorization_basis; phase 6, R31 INC-b)"),
    "proposals/task-graph-update.add_tasks[].risk_class": (
        "RESTRICTS_ONLY", "PlannerAdmission stores max(declared, the project's owner-assessed risk class): the "
        "planner can raise a task's risk (deeper verification, stricter gates and routes), never lower it below the "
        "project; a project with no known class admits no task (sched.admission.effective_risk)"),
    # ---- design stage records (A's design_committers)
    "proposals/research-plan-update.plan.project_id": _PROJECT,
    **{f"proposals/research-plan-update.plan.{f}": _PLAN for f in (
        "reflections[].outcomes[].result", "reflections[].verdict", "subtasks[].status", "subtasks[].waiver",
        "subtasks[].waiver.approval")},
    "proposals/interface-contract-update.contract.project_id": _PROJECT,
    "proposals/interface-contract-update.contract.interface.reuse.decision": (
        "MUST_EQUAL", "the contract's interface must be the current design's own definition of it "
        "(design_stage.interface_contract_problems); one that differs counts only with a GRANTED REVIEW of its digest"),
    "proposals/design-compilation-submit.compilation.project_id": _PROJECT,
    "proposals/design-compilation-submit.compilation.interfaces[].reuse.decision": (
        "BOUND_APPROVAL", "no guard reads it: the design as a whole counts only with a GRANTED REVIEW bound to the digest of the "
        "current record"),
    "proposals/design-compilation-submit.compilation.test_obligations[].tier": (
        "RESTRICTS_ONLY", "tier 2 asks for a protected test with controller-observed evidence; any other tier leaves an approved "
        "criterion uncovered and the design incomplete (derive_coverage), except one that only CLI commands realise, which "
        "the product validation journey verifies (CR-0018)"),
    # ---- trace links (B's thread committers)
    "proposals/trace-link-propose.link.project_id": _PROJECT,
    "proposals/trace-link-propose.link.produced_by.run_id": ("MUST_EQUAL", "must be the proposing run"),
    "proposals/trace-link-propose.link.produced_by.task_id": ("MUST_EQUAL", "must be the proposing task"),
    "proposals/trace-link-propose.link.validation.status": (
        "MUST_EQUAL", "must be PROPOSED; only the trace validator or a human sets another status (SR-11)"),
    # ---- requirements (C's committers)
    "proposals/requirement-draft.priority": (
        "HUMAN_APPROVED", "part of the requirement's content (records.SPEC_CONTENT), whose digest the owner's SPEC approval binds"),
    "proposals/requirement-derive.priority": (
        "RESTRICTS_ONLY", "a derived requirement only adds to its parent, which stays approved with its own priority and criteria; "
        "`critical` is taken from the parent, and a child outside the parent's scope needs a SPEC approval (SR-14)"),
    "proposals/constraint-add.priority": (
        "HUMAN_APPROVED", "phase 1 refuses every constraint.add (CR-0023, records.CONSTRAINT_EVALUATORS); from phase 2 on the owner approves the "
        "constraint, its priority included, before it binds"),
    "proposals/discovery-report-submit.report.project_id": (
        "UNUSED", "no code reads it: the report is stored on the proposing task's own project, and P02 needs the owner's DISCOVERY "
        "approval of its digest"),
    "proposals/elicitation-report-submit.report.project_id": _PROJECT,
    **{f"proposals/elicitation-report-submit.report.{f}": _REPORT for f in (
        "ambiguities[].severity", "ambiguities[].status", "conflicts[].status", "rounds[].questions[].status")},
    # ---- phase 2: research (asmh/research/proposals.py, controller.py) and implementation provenance (asmh/sched/phase2_trace.py)
    "proposals/research-evidence-add.claim_ledger.project_id": _PROJECT,
    "proposals/research-evidence-add.claim_ledger.claims[].answers[].subtask_id": (
        "RE_DERIVED", "add_evidence drops the agent's `answers`; the controller writes them from the independent claim check"),
    "proposals/research-evidence-add.claim_ledger.claims[].materiality": (
        "RESTRICTS_ONLY", "a question is answered only by a SUPPORTED claim that is DECISIVE, and a DECISIVE claim needs the stronger "
        "sources (SR-12); one with contradicting evidence cannot be lowered (dropped_contradictions)"),
    "proposals/research-evidence-add.claim_ledger.claims[].subtask_ids": (
        "RESTRICTS_ONLY", "names the questions the claim is judged against; it answers one only by the independent check's ANSWERS for it"),
    **{f"proposals/research-evidence-add.claim_ledger.sources[].{f}": (
        "RE_DERIVED", "derive_source sets it from the catalog and this run's own fetch log; the agent's word is kept as `declared_...`")
       for f in ("fresh", "quality")},
    "proposals/research-evidence-add.claim_ledger.sources[].identity.repository": (
        "RESTRICTS_ONLY", "gives the source a quality only when the controller has indexed that repository of the project"),
    "proposals/research-evidence-add.claim_ledger.sources[].origin_experiment": (
        "RESTRICTS_ONLY", "gives the source a quality only when it is an experiment whose replay the controller made (_replayed_origins)"),
    "proposals/spike-report-submit.report.subtask_id": ("MUST_EQUAL", "must be a SPIKE subtask of the task's committed plan (SR-16)"),
    **{f"proposals/research-report-submit.report.{f}": (
        "RE_DERIVED", "submit_report refuses a report that holds it; the synthesis audit writes it (SR-13)")
       for f in ("audit.status", "extracted_statements[].verdict")},
    **{f"proposals/{doc}.report.project_id": (
        "UNUSED", "no code reads it: the report is stored on the proposing run's own project")
       for doc in ("spike-report-submit", "research-report-submit")},
    **{f"proposals/claim-verdict-submit.{f}": (
        "ROLE_OUTPUT", "the independent checker's own judgement, on its own job, of a ledger and report bound by digest; a relevance "
        "outside the fixed set is refused, one for a question the claim does not name counts for nothing, and the outcome is derived (derive_claim)")
       for f in ("relevance[].subtask_id", "relevance[].verdict", "report_statements[].verdict")},
    "proposals/implementation-provenance-submit.provenance.project_id": _PROJECT,
    "proposals/implementation-provenance-submit.provenance.run_id": ("MUST_EQUAL", "must be the submitting run"),
    **{f"proposals/{doc}.produced_by.{f}": ("MUST_EQUAL", "must be the submitting run and its task, or be left out")
       for f in ("run_id", "task_id") for doc in ("research-evidence-add.claim_ledger", "spike-report-submit.report",
                                                  "research-report-submit.report", "implementation-provenance-submit.provenance")},
    # ---- verification jobs (D's committers)
    "proposals/protected-test-submit.test.project_id": _PROJECT,
    "proposals/rubric-score-submit.score.project_id": _PROJECT,
    "proposals/rubric-score-submit.score.verdict": (
        "RE_DERIVED", "RubricScorer.submit derives it from the item scores the held evidence supports (SR-07)"),
    **{f"proposals/{doc}.produced_by.{f}": _AUTHOR for f in ("run_id", "task_id") for doc in (
        "research-plan-update.plan", "interface-contract-update.contract", "design-compilation-submit.compilation",
        "discovery-report-submit.report", "elicitation-report-submit.report", "protected-test-submit.test",
        "rubric-score-submit.score")},
}

_NOT_ADMITTED = ("NOT_ADMITTED", "no committer of this kind is composed in this phase: the proposal pipeline rejects it "
                 "(asmh.sched.proposals); register a real control before admitting the kind")


def _not_admitted() -> dict[str, tuple[str, str]]:
    out = {}
    for f in agent_claim_fields():
        doc = f.split(".", 1)[0]
        if doc.startswith("proposals/") and doc.removeprefix("proposals/") not in ADMITTED_PROPOSALS:
            out[f] = _NOT_ADMITTED
    return out


CLAIM_CONTROLS.update({k: v for k, v in _not_admitted().items() if k not in CLAIM_CONTROLS})

GRANTED_USES: dict[str, tuple[str, str]] = {
    "asmh/sched/paper_plane.py::denied_on": (
        "NON_AUTHORITY", "phase 5 S5.2.4 (FR-RS-12): finds a person's DENIED of exactly this content that no later GRANTED of the same binds replaced, "
        "so that the work stops; what a yes allows is read by granted_on"),
    "asmh/discovery/report.py::effective": (
        "AUTHORITY", "phase 3 S3.2.1 (FR-RQ-05): discovery outputs take effect only on a GRANTED, unexpired DISCOVERY approval of "
        "the same project, decided by a human, whose binds_digest equals this exact report's digest"),
    "asmh/discovery/validation_plan.py::_granted": (
        "AUTHORITY", "phase 3 S3.3.2 (FR-RQ-14): every acceptance role, and every usability and accessibility obligation, needs a GRANTED, unexpired "
        "approval of the same project, decided by the person of that role or by an independent reviewer, whose binds_digest equals this exact increment, "
        "report and obligation"),
    "asmh/discovery/acceptance.py::_update": (
        "NON_AUTHORITY", "phase 3 S3.3.2: an updated discovery report whose approval is GRANTED already is not asked about twice; it comes into force only "
        "through asmh/discovery/report.py::effective"),
    "asmh/evals/approval_review.py::settle": (
        "AUTHORITY", "phase 2 trial runner: fires T17 as the owner whose signed decision granted the task's ESCALATION; T17's "
        "own guard approval_current(ESCALATION) compares the grant's binds digest with the task's current binds"),
    "asmh/evals/approval_review.py::_take": (
        "NON_AUTHORITY", "phase 2 trial runner: an approval already GRANTED or DENIED is not refused or decided twice; the "
        "grant itself is B's approvals.grant with the current binds digest"),
    "asmh/ops/records.py::grant_in_force": (
        "AUTHORITY", "phase 6 (C16): the owner's yes counts only as a GRANTED approval of the same project and kind whose binds_digest "
        "equals the digest the caller recorded for exactly this question"),
    "asmh/release/deploy_verifier.py::_approval": (
        "AUTHORITY", "phase 4 (C15): a release or staging approval counts only as GRANTED by a person, not over, with the exact manifest, files, "
        "requirements and evidence of this release bound"),
    "asmh/sched/release_path.py::_ask_staging": (
        "NON_AUTHORITY", "phase 4 (C15): an answered question about exactly these files and this evidence is not asked again; whether the grant "
        "authorises the deploy is approval_current's and the deployment verifier's decision"),
    "asmh/sched/release_permits.py::open": (
        "NON_AUTHORITY", "CR-0137: lists the approvals of a release that the owner may sign or has signed; what a yes allows is approval_current's decision "
        "and the deployer's, which reads the person's signature itself"),
    "asmh/sched/release_permits.py::withdraw": (
        "NON_AUTHORITY", "CR-0137: takes the owner's yes back, or denies the request that still waits"),
    "asmh/sched/sign_in_reviews.py::sign_in_answer": (
        "NON_AUTHORITY", "CR-0132: asks a person, and passes on what they signed; with the verification service that service decides on the signature"),
    "asmh/req/recovery_consultation.py::unanswered": (
        "AUTHORITY", "checkpoint 30 CR-0042 (owner decision 7): T16's replan of a REQUIREMENT_MISUNDERSTANDING waits "
        "for the owner's GRANT of the task's recovery-consultation ASK; GRANTED counts only for an ASK of that task "
        "whose binds digest equals the task's current binds digest, unexpired and decided by a human"),
    "asmh/sched/composition.py::_task_ask_state": (
        "NON_AUTHORITY", "checkpoint 30 CR-0042: decides only whether the recovery consultation's ASK must be asked "
        "again (LIVE while REQUESTED or GRANTED at the current binds); it grants nothing, T16's guard decides through "
        "recovery_consultation.unanswered"),
    "asmh/req/service.py::answer_question": (
        "NON_AUTHORITY", "RUN-05: an ASK already GRANTED is not granted again when the same signed answer is applied twice (a stop "
        "between the grant and the recorded choice); one in any other state is refused. The answer resumes nothing: T11's guard "
        "reads the ASK itself, at the task's current binds"),
    "asmh/policy/risk.py::acceptance_grant_problem": (
        "AUTHORITY", "EV2-04: a risk is ACCEPTED only by a GRANTED, unexpired RISK_ACCEPTANCE of its owner whose binds "
        "digest is the digest of exactly this assessment, recomputed from the register's entry"),
    "asmh/policy/risk.py::accept_signed": (
        "NON_AUTHORITY", "decision 6: an acceptance of exactly this assessment that is GRANTED already is used again when the same signed "
        "operation is applied twice; RiskRegister.accept judges the grant itself (acceptance_grant_problem)"),
    "asmh/policy/pep.py::known_ask_outcome": (
        "AUTHORITY", "checkpoint 28 CR-0033 / CP27-03: the known outcome of an ASK's exact scope; GRANTED only from "
        "approvals.find_grant, which requires the grant's binds digest to equal the ASK's current binds digest"),
    "asmh/policy/engine.py::_ask_outcome": (
        "AUTHORITY", "checkpoint 28 CR-0033 / CP27-03: decides an ASK by its known outcome (GRANTED -> ALLOW, DENIED/"
        "EXPIRED -> DENY) only as answered by known_ask_outcome, whose grant binds the current binds digest"),
    "asmh/sched/trace_nodes.py::trace_node_versions": (
        "NON_AUTHORITY", "checkpoint 24 (FR-DT-02): trace node currency for queries and audits; an APPROVAL node is "
        "current only while GRANTED in its project; no decision is authorised by a trace node"),
    "asmh/sched/trace_nodes.py::current": (
        "NON_AUTHORITY", "inner function of trace_node_versions (same use: node currency for trace queries only)"),
    "asmh/thread/trace_maintainer.py::plan": (
        "NON_AUTHORITY", "checkpoint 24 (FR-DT-02): writes an `approves` trace link for a GRANTED SPEC approval that "
        "binds exactly the requirement version (approval_binds_version); the link serves backward queries and audits "
        "(TraceGraph.requirements_for); every gate re-checks its approvals and their binds itself"),
    "asmh/req/records.py::spec_quality_problem": (
        "AUTHORITY", "cp22 F-runtime-02 (C06.7): the REVIEW approval of the human REQUIREMENT_REVIEW verdict record is "
        "GRANTED by the record's reviewer and binds exactly the record and the CURRENT requirement-set digest"),
    "asmh/req/service.py::open_quality_review": (
        "NON_AUTHORITY", "dedupe only (checkpoint 23 B2): a REVIEW approval of this requirement review already "
        "REQUESTED, GRANTED or DENIED is returned instead of asking again; SPEC approval is decided by "
        "records.spec_quality_problem, which re-checks the grant, its approver and its binds"),
    "asmh/req/service.py::signed_again_for": (
        "NON_AUTHORITY", "FR-04-8: which file is a recorded decision signed again (its ask is still GRANTED, never one that was revoked or is "
        "open); record_signed_again then verifies the signature and the content in full, and the grant itself is not changed"),
    "asmh/req/service.py::reopen_quality_review": (
        "NON_AUTHORITY", "checkpoint 23 pass 2 P2-RV-03: refuses to re-open while an ask is REQUESTED, GRANTED or "
        "DENIED; it only asks again (a new ask that only a new decision answers); nothing is authorised by it"),
    "asmh/req/service.py::review_needs": (
        "NON_AUTHORITY", "checkpoint 23 pass 2 P2-RV-01: reporting only (a person's pending work): a review with a "
        "REQUESTED, GRANTED or DENIED ask is not reported revoked; nothing is authorised by it"),
    "asmh/sched/design_stage.py::_gap_dispositions": (
        "AUTHORITY", "checkpoint 23 pass 2 P2-RV-04: the owner's GRANTED / DENIED decision of the capability gap's "
        "OWN escalation ask (its id kept on the gap record; with WaitBounds, the ask-only wait's own ask via "
        "WaitBounds.owner_decision, checkpoint 23 pass 3 P3-ER-02) picks the disposition, used once per gap record "
        "(optimistic concurrency); a lapsed ask is only asked again; P07 is not relaxed by it"),
    "asmh/sched/design_stage.py::_noes_before": (
        "NON_AUTHORITY", "V-UBA-01, V-YAD-02: which earlier gap records hold a no of the owner; one whose decision is GRANTED hands on "
        "no noes. It only words the next question and picks the kind of task a further no opens; authorises nothing"),
    "asmh/sched/waits.py::dispose": (
        "NON_AUTHORITY", "checkpoint 23 pass 2 P3-RV-07: bookkeeping only: marks a wait whose OWN decided ask "
        "(GRANTED/DENIED, via _own_ask) its controller already used; nothing is authorised by it"),
    "asmh/req/service.py::_ensure_quality_review": (
        "NON_AUTHORITY", "trigger only (checkpoint 23 B2): a review of the current set whose REVIEW approval is "
        "REQUESTED, GRANTED or DENIED is not opened again; nothing is authorised by it"),
    "asmh/req/service.py::_apply_settlement": (
        "AUTHORITY", "CP23-04: settles a recorded requirement review decision; before its first effect the ask must be "
        "REQUESTED, unexpired, the newest ask of the CURRENT set's review, binding exactly the recorded binds_digest "
        "and the record's review_binding, and the kept signed decision must re-verify for exactly that ask against the "
        "reviewer register (ACTIVE key); an ask already GRANTED/DENIED only counts as this decision's own effect when "
        "decided by exactly the record's reviewer the way the decision says (idempotent replay), never as authority"),
    "asmh/sched/waits.py::_release": (
        "AUTHORITY", "checkpoint 23 F-core-03 / Fverify-05: a persistent wait is RELEASED only by its OWN escalation "
                     "(WaitBounds._own_ask: kind ESCALATION, project, subject = the wait record, target, binds = the "
                     "escalation digest) GRANTED and the project hold released; EXPIRED / REVOKED is asked again, a "
                     "released DENIED ask is a durable disposition (held, never re-asked by itself: pass 2 P3-RV-07; "
                     "only the human owner re-opens it through ControlPlane.reopen_wait), never a release"),
    "asmh/sched/waits.py::_holder": (
        "AUTHORITY", "V-SDD-05: the project hold a persistent wait placed ends only when EVERY wait that needs it has its "
                     "OWN escalation (WaitBounds._own_ask) GRANTED by the owner, or DENIED where the denial is itself the "
                     "step (deny_ends); decided again in the transaction that ends the hold, which must be exactly the "
                     "hold of that wait: a person's own hold, or one another wait's question needs, stays"),
    "asmh/sched/waits.py::owner_decision": (
        "AUTHORITY", "checkpoint 23 Fcold-02: the owner's GRANTED/DENIED decision of the wait's OWN escalation (binds = "
                     "the escalation digest, via _own_ask) once the hold is released; the parked-effect disposition "
                     "uses each decision once"),
    "asmh/sched/waits.py::reask_lapsed": (
        "NON_AUTHORITY", "checkpoint 23 F-core-03: trigger only: an escalation whose ask is REQUESTED, GRANTED or DENIED "
                         "is not re-asked by the sweep; nothing is authorised by it"),
    "asmh/sched/lapsed.py::needless": (
        "NON_AUTHORITY", "V-SEE-03 report only: a newer escalation of the same stop, REQUESTED or GRANTED on the digest that "
                         "is current now, makes an older open one nobody's pending work; nothing is authorised by it"),
    "asmh/sched/lapsed.py::due": (
        "NON_AUTHORITY", "SW3-01 trigger only: a question that lapsed (EXPIRED, STALE, or GRANTED past expires_at) is asked "
                         "again as a new REQUESTED approval; the sweep grants nothing"),
    "asmh/sched/lapsed.py::reopen_granted": (
        "AUTHORITY", "V-RD-01: a human's GRANT of a FAILED_TERMINAL task's ESCALATION whose binds digest is the task's "
                     "CURRENT one fires T17 as that human, once per approval; T17's guard approval_current decides again"),
    "asmh/sched/lapsed.py::_refused_questions": (
        "NON_AUTHORITY", "V-RD-02: lists the owner's no as their pending item unless a question or a grant for the same "
                         "content is in force; authorises nothing"),
    "asmh/verify/test_jobs.py::request_test_review": (
        "NON_AUTHORITY", "takes up the open or granted request of exactly this test instead of asking a second time after a stop; it returns "
                         "the request's id, and record_review judges the approval against the test's current binds before it counts"),
    "asmh/sched/accepted_work.py::_report_approved": (
        "NON_AUTHORITY", "V-P1C-01: ends a DISCOVERY task that no run holds, because the report whose digest the project names now was "
                         "GRANTED and another one is not wanted; the project moves on only by P02, whose own guard judges the approval"),
    "asmh/policy/approvals.py::renew": (
        "NON_AUTHORITY", "SW3-01: creates a REQUESTED approval with the question of a lapsed one; it grants nothing"),
    "asmh/sched/composition.py::_discovery_grants": (
        "NON_AUTHORITY", "candidate selection only: the callers judge each one (intake_baseline_due offers the newest to "
                         "record_intake_baseline; intake_approval_current: binds digest of baseline 0's basis and approval_problems empty)"),
    "asmh/sched/composition.py::intake_approval_current": (
        "AUTHORITY", "its port, below"),
    "asmh/sched/composition.py::port": (
        "AUTHORITY", "CR-0010 item 3 warm start: baseline 0 names this approval, still GRANTED (never REVOKED), and that "
                     "approval, or the owner's grant of the same question asked again (same project, kind and binds "
                     "digest as the baseline's basis), has no approval_problems"),
    "asmh/sched/composition.py::_dispose_parked": (
        "AUTHORITY", "checkpoint 23 Fcold-02: a PARKED outbox row is requeued (GRANTED) or discarded (DENIED) only by "
                     "WaitBounds.owner_decision (this row's own escalation, binds = its digest, hold released), "
                     "each decision used once (deterministic disposition record per approval)"),
    "asmh/sched/waits.py::owner_granted": (
        "AUTHORITY", "checkpoint 23 B7: the owner's decision of an escalated persistent wait counts only when the "
                     "approval IS that wait's (kind ESCALATION, project, subject = the wait record, target, binds = the "
                     "escalation digest; WaitBounds._release) and the project hold is released"),
    "asmh/req/service.py::_request_ask": (
        "NON_AUTHORITY", "dedupe only (cp22 F-runtime-04): an ASK already requested or granted for exactly this "
        "consultation record (binds digest) is linked to it instead of asking the owner twice; resume still needs "
        "approval_current"),
    "asmh/policy/approvals.py::_current_grant": (
        "AUTHORITY", "B's approval_current(KIND) guard (and the Q02 approver recorder, FR-DT-01, through it): GRANTED, "
        "unexpired, subject = the transitioning entity, binds_digest == the entity's CURRENT binds digest, no revoked "
        "bound evidence"),
    "asmh/policy/approvals.py::find_grant": (
        "AUTHORITY", "PEP ASK grant: scope exactly (action, target, params_digest) and binds_digest == current"),
    "asmh/policy/approvals.py::owner_resolution_current": (
        "AUTHORITY", "B's CR-0021 owner resolution of a request part: GRANTED, unexpired, kind ASK, required_role "
        "owner, subject (request_resolution, id) of this project, approver a human owner, binds_digest == the "
        "subject's CURRENT binds digest (C's request_resolution_binds: resolution record, request and part digests)"),
    "asmh/policy/approvals.py::_answered_after": (
        "NON_AUTHORITY", "whether an expired question was answered by a later request of the same scope and binding; it decides whether "
                         "the question may be asked again and permits no action"),
    "asmh/policy/approvals.py::stale_candidates": (
        "NON_AUTHORITY", "candidate selection only (cp22 Fpolicy-02 restale job): lists live approvals/waivers whose "
        "recorded binds digest differs from the subject's current one; the A04 / W05 guard dependency_new_version "
        "decides again before anything moves to STALE, and no reader treats the list as a grant"),
    "asmh/policy/approvals.py::qualifying_test_review": (
        "AUTHORITY", "B's CR-0024 qualification reader: GRANTED, unexpired TEST_REVIEW of (protected_test_qualification, "
        "handle) in "
        "this project, decided by a HUMAN reviewer (never the CR-0012 operator), binds_digest == the test's CURRENT "
        "binds, bound evidence_ids include every candidate evidence id used, none revoked"),
    "asmh/sched/composition.py::approval_problems": (
        "AUTHORITY", "A's CR-0010 intake check (composed B currency): the stored record, GRANTED, unexpired, "
        "binds_digest == the subject's CURRENT binds digest, no revoked bound evidence"),
    "asmh/sched/integration/worker.py::_stopped": (
        "AUTHORITY", "SW3-04: a stopped merge request moves on only by WaitBounds.owner_decision (this request's own "
                     "escalation, binds = its digest, hold released), each decision used once (dispose)"),
    "asmh/sched/integration/controller.py::record_intake_baseline": (
        "AUTHORITY", "D's CR-0010 baseline 0: GRANTED DISCOVERY of this project by a human (or, checkpoint 29, by the "
        "CR-0012 operator only as the delegate the plane passes where operator_allowed holds), binds hold the CURRENT "
        "discovery report digest, binds_digest == digest(binds), and approval_problems (A/B currency) empty"),
    "asmh/gates/approvals.py::approval_current": (
        "AUTHORITY", "D's release-gate readiness: GRANTED, kind, target release, binding_problems(record, current)"),
    "asmh/verify/observation.py::granted": (
        "AUTHORITY", "the signed table of how each criterion is verified: GRANTED REVIEW, project, subject type, unexpired, and the "
        "decision kept beside it: signature by a key that is ACTIVE now over this approval's packet and binds, signer == approver (observation._signed); "
        "problems() uses it only when its digest is that of the table computed now, and it adds no route"),
    "asmh/verify/approved_records.py::methods_in_force": (
        "NON_AUTHORITY", "which approvals of the verification methods the plane shows to the verification service or names as ended; the service checks signature, table and time itself"),
    "asmh/sched/design_stage.py::granted_on": (
        "AUTHORITY", "A's design-stage predicates (P05/P07, ADR acceptance): GRANTED, unexpired, kind, subject = the "
        "artifact, binds artifact_digests hold its CURRENT content digest and binds_digest == digest(binds)"),
    "asmh/sched/design_stage.py::_reviews": (
        "NON_AUTHORITY", "A's design-stage controller: which (artifact, digest) pairs already have a REQUESTED or "
        "GRANTED REVIEW, only to avoid requesting a second review; authorises nothing (P05/P07 use granted_on)"),
    "asmh/sched/design_stage.py::spec_denial": (
        "NON_AUTHORITY", "A's CR-0016 rev 2 rework trigger: a live (REQUESTED or GRANTED) SPEC approval that covers "
        "the requirement's CURRENT binds only suppresses an ELICITATION rework task; authorises nothing (Q02 uses B's "
        "approval_current)"),
    "asmh/req/service.py::settle_escalated_constraints": (
        "AUTHORITY", "SW3-05: the owner's decision of an escalated constraint's own wait, read through "
        "WaitBounds.owner_decision (an ESCALATION whose subject is the wait record and whose binds hold its digest); the "
        "wait key holds the digest of the constraint record as it was asked about"),
    "asmh/sched/composition.py::resolve_intent": (
        "NON_AUTHORITY", "SW3-11: returns the intent's newest ESCALATION as the API's answer; I07 itself is decided by the "
        "guard (mismatch_resolution_recorded with B's current approval)"),
    "asmh/sched/composition.py::intent_needs": (
        "NON_AUTHORITY", "SW3-11: lists a MISMATCH intent as the owner's pending item once its escalation was granted; "
        "authorises nothing"),
    "asmh/verify/env_currency.py::step": (
        "AUTHORITY", "SW3-10: the owner's decision of exactly this environment change (WaitBounds.owner_decision: an "
        "ESCALATION whose binds hold the wait's digest; the key names the pinned and the live digest); repin checks the "
        "approver's owner role again"),
    "asmh/verify/env_currency.py::_finish": (
        "AUTHORITY", "SW3-10: the same decision, still unused, of the change the committed pin records as made (its history "
        "digest to its digest): the recovery a crash cut short is completed"),
    "asmh/arch/capabilities.py::manual_design_reviewed": (
        "AUTHORITY", "C's capability check: GRANTED REVIEW whose binds artifact_digests include the CURRENT design "
        "record digest"),
    "asmh/gates/approvals.py::stale_on_change": (
        "NON_AUTHORITY", "marks GRANTED or REQUESTED approvals STALE when a bound version changes (only invalidates)"),
    "asmh/verify/protected_store.py::record_review": (
        "AUTHORITY", "binds a GRANTED TEST_REVIEW approval to a critical test: kind, human approver, subject, and "
        "review_binding_problems (the approval binds this exact test body digest and its requirement at the version "
        "in force now, intact binds_digest; D 48b00ab). CR-0012 amendment 2: the evaluation operator's decision is "
        "accepted only where the store's operator_allowed port says the project is an evaluation project (D 3a4349e)"),
    "asmh/evals/test_review_packet.py::_approvals": (
        "NON_AUTHORITY", "CP19-05/CP20-01 qualification test review: lists the project's qualification approvals "
        "(any K2 state, GRANTED among them) to find the request a packet generation records for each test, to take an "
        "open one nobody records, and to mark a superseded or duplicate REQUESTED one STALE (it only invalidates); "
        "the decision is accepted by ProtectedTestStore.record_review and qualifies only through B's "
        "qualifying_test_review"),
    "asmh/evals/test_review_packet.py::_still_answers": (
        "NON_AUTHORITY", "cold review CP21 P1-4/P2-9: decides only whether a test of the packet generation must be "
        "asked again (a GRANTED approval keeps it unasked only while B's qualifying_test_review accepts it for the "
        "evidence the generation bound); authorises nothing"),
    "asmh/evals/test_review_packet.py::_apply": (
        "NON_AUTHORITY", "CP20-01 / cold review CP21 P1-4: reads GRANTED/DENIED of the request each test's generation "
        "records only to keep a decision committed earlier and to refuse a contradicting one before anything is "
        "decided (cold review 2 N2-03: and to record, per test, which request a signed decision answered, so it never "
        "answers a later request of that test); it decides REQUESTED approvals through ApprovalService.grant/deny "
        "(binds digest and approver checked there); B's qualifying_test_review decides what qualifies"),
    "asmh/evals/test_review_packet.py::_unattributed": (
        "NON_AUTHORITY", "CP21-01/C1-11: detects a decided (GRANTED or DENIED) qualification approval WITHOUT its "
        "reviewer; such a decision never answers a test by itself (the test is asked again, or the attribution is "
        "recovered by B's recover_attribution from the committed transition for the verified signer only); it only "
        "withholds, it authorises nothing (qualification is B's qualifying_test_review)"),
    "asmh/evals/test_review_packet.py::_binding": (
        "NON_AUTHORITY", "CP21-01: maps the wanted state (GRANTED/DENIED) of a verified signed decision to its verdict "
        "text in the decision item handed to B's recover_attribution, which re-checks the committed transition, its "
        "actor and the binding; reads no approval and authorises nothing"),
    "asmh/verify/judged_review.py::reopen_undecidable": (
        "NON_AUTHORITY", "checkpoint 22 C1-10: a DECIDED judged-review record whose approval cannot carry the decision "
        "(EXPIRED/STALE/REVOKED, missing, or GRANTED/DENIED without or by another reviewer) is reopened and the earlier "
        "verdict superseded; it only invalidates (nothing is granted or denied; a decision counts only through "
        "_decided, which compares the approval's binding)"),
    "asmh/verify/test_jobs.py::_bind_reviews": (
        "NON_AUTHORITY", "finds GRANTED TEST_REVIEW approvals of the project's critical protected tests and hands each to "
        "ProtectedTestStore.record_review, which re-checks the approver and the binding itself (D 3a4349e)"),
    "asmh/verify/test_jobs.py::accepted_test": (
        "AUTHORITY", "CR-0024 amendment 1: the owner's yes to the open questions of ONE protected test: the escalation (kind, project, "
                     "required role owner, a human approver) is GRANTED and binds the digest of the words it was asked with, which name "
                     "the test's handle, body digest, requirement version and questions; the evaluation operator (_owner_accepted) then "
                     "passes exactly these questions and no failed check"),
    "asmh/verify/test_jobs.py::_escalation_wait": (
        "AUTHORITY", "checkpoint 23 pass 3 (escalation class): the owner's GRANT of a spent rework bound's escalation "
        "counts only through WaitBounds.owner_decision (this ask-only wait's OWN ask: subject = the wait record, binds = "
        "the escalation digest) and only for the rework slot the escalation names; used once (the slot RELEASED with "
        "optimistic concurrency, the wait DISPOSED): one more bounded round of MAX_REWORK rework jobs, or, when it asked about a test's open questions, one new review of that test (accepted_test), nothing else; "
        "a decision of an earlier slot is disposed of, never applied"),
    "asmh/security/dep_install.py::granted_problem": (
        "AUTHORITY", "B's dependency install authority (CP15-07): GRANTED, same project, scope exactly (action, target, "
        "params_digest: dep.add params digest or dep.admit view digest), binds_digest == digest of the bound policy "
        "bundle, kind ASK with role security_approver or owner, human approver, unexpired; re-checked at every "
        "install"),
    "asmh/verify/judged_review.py::_decided": (
        "AUTHORITY", "a human judged review of the source counts only when its REVIEW approval is GRANTED or DENIED by "
        "the same human named in the record (never the eval operator) and binds_digest == digest of (frozen source "
        "digest, checklist digest) of the session (D 02cc5cc, CR-0017 part 2)"),
    # ---- phase 2 (CR-0048 branch)
    "asmh/sched/owner_operations.py::_replay_approved": (
        "AUTHORITY", "CR-0170 point 5, LLD A10: a reproduction counts with the expert's GRANTED, unexpired REVIEW of this replay in this project, whose binds "
        "digest is the digest of the record as it is stored, granted from the signed file that is verified again beside it (decision_problem)"),
    "asmh/sched/owner_operations.py::_approve_replay": (
        "NON_AUTHORITY", "CR-0170: an approval of exactly this stored record that is there already is used again when the same signed file is applied twice; "
        "_replay_approved judges it"),
    "asmh/sched/phase2_reviews.py::standing_approval": (
        "AUTHORITY", "the one reader of phase 2 REVIEW decisions: same project and subject, the asked role, a registered "
        "human approver, binds_digest == digest of the subject's current binds and of the recorded binds, unexpired"),
    "asmh/sched/phase2_statements.py::_decider": (
        "AUTHORITY", "S2.7.2, S2.8.3: a person's statement counts when its authenticated author has the role in the directory, "
        "else only on the decision `standing` returns for the statement's current digest, by another person"),
    "asmh/sched/phase2_statements.py::step": (
        "AUTHORITY", "S2.7.2, S2.8.3: applies the statement whose decision `_decider` returned in the same round"),
    "asmh/sched/phase2_constraints.py::step": (
        "AUTHORITY", "S2.2.1: a PROPOSED constraint is accepted only on the owner's decision `standing` returns (current "
        "binds digest, human, unexpired); the register re-checks conflicts and records who accepted"),
    "asmh/sched/phase2_constraints.py::_manual": (
        "AUTHORITY", "S2.2.5: a MANUAL constraint's check of one tree is the QA human's decision `standing` returns for the "
        "check request (constraint version, tree and commit in its binds digest)"),
    "asmh/sched/phase2_trace.py::_validate": (
        "AUTHORITY", "S2.7.1/FR-TR: compiler-derived mapping links count as confirmed only while `standing` returns a "
        "reviewer's GRANT for the design, or its mapping, at the design's current binds digest"),
    "asmh/sched/phase2_trajectory.py::human_wait": (
        "NON_AUTHORITY", "S2.7.2: decides only whether T12 waits for a person; a decided review ends the wait, the T12 guard "
        "decides through task_trajectory_reasons"),
    "asmh/req/trajectory.py::task_trajectory_reasons": (
        "AUTHORITY", "S2.7.2: a MANDATORY trajectory FAIL is cleared only by an unexpired GRANTED REVIEW of the task whose "
        "binds.artifact_digests name the digest of that very result"),
    "asmh/sched/phase2_compat.py::merge_check": (
        "AUTHORITY", "S2.5.2/K06: an UNKNOWN library compatibility result merges only on an unexpired GRANT whose binds are "
        "exactly the current result's body digest; BREAKING is never granted"),
    "asmh/sched/phase2_design.py::_waiting": (
        "NON_AUTHORITY", "C10.2: whether the owner already has the extraction question; the extraction is confirmed by "
        "the design stage's own binding check"),
    "asmh/sched/phase2_research.py::_asked": (
        "NON_AUTHORITY", "C09.4: asks once per content digest for the decision an unresolved research outcome needs; P05's "
        "research_resolved guard decides"),
    "asmh/sched/phase2_research.py::_approval": (
        "NON_AUTHORITY", "C09.4: the owner's answer that a source can be read now, for exactly this record's content, has the same question "
        "asked again by a new task; what it finds goes through the same controller and guards"),
    "asmh/sched/phase2_research.py::depth_review_asked": (
        "NON_AUTHORITY", "C09.1: whether the owner's signed depth file was used in time (its review was asked for exactly this level and "
        "depth record), so it does not lapse while it waits; set_depth reads the grant itself (granted_on) before it lowers anything"),
    "asmh/verify/regression_scenarios.py::bind_review": (
        "NON_AUTHORITY", "S2.8.3: hands the scenario's own TEST_REVIEW to ProtectedTestStore.record_review, which re-checks "
        "the approver and the binding itself; without that the scenario stays SUBMITTED"),
}
