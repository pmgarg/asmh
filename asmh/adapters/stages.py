"""The stage-obligation table (CR-0016 revision 2, APPROVED 2026-12-15; checkpoint 18 CP18-01).

One row per agent task kind (and per assurance type for VERIFICATION_JOB). Everything that decides whether a stage
run is finished, and what the agent is told about it, reads this table:

* the completion gate (`mw.completion_gate`, R12/T06 `run_result_valid`): `completion_problem`;
* the submission checks at the B2 proposal endpoint, before the proposal pipeline: `submission_findings`
  (deterministic checks the next step applies; a proposal that adds findings is REJECTED with them, nothing is
  committed). Checks that need an independent decider (reviewer, approver, QA) are never here;
* the generated part of each task instruction (`instruction_lines`, asmh.context TaskContext).

A task kind (or assurance type) with no row is refused, at completion and at submission: never a default pass.
Rework after an independent "no" and escalation are A's controller (asmh.sched.design_stage); the table names the
trigger so the CR text, the controller and the tests share one inventory.

Run-level bound, every row: N = COMPLETION_GATE_REFUSALS (2) refused completions, then the run reports FAILED with
class OUTPUT_INVALID, and T09/T14 (max_attempts) and T15 apply unchanged (asmh.adapters.pi.runtime).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE, thaw
from asmh.core.api import authority_violations as violations

ACK_RECORD = "proposal_ack"          # = runflow.ACK_RECORD (C's sink writes one per proposal)
COMPLETION_GATE = "completion_gate"


@dataclass(frozen=True)
class StageObligation:
    kind: str                                  # task kind, or "VERIFICATION_JOB/<assurance type>"
    deliverables: tuple[str, ...]              # proposal kinds; one ACCEPTED in the run is the deliverable
    completion: str                            # the exact completion condition (what the gate checks)
    submission_checks: tuple[str, ...]         # deterministic checks at submission (names of CHECKS / owners')
    feedback: str                              # where the agent sees findings and refusals
    rework_trigger: str                        # independent "no" that reopens the stage (A's controller)
    escalation: str
    independent_decision: str                  # unchanged by CR-0016
    enabled: bool = True                       # False: refused in this phase (enablement)
    extra_completion: str | None = None        # name of an additional completion check (EXTRA_COMPLETION)


IN_RUN = "the REJECTED ack lists the findings; a refused completion comes back to the model as a new turn"
BOUND = "MAX_REWORK = 2 rework tasks per stage kind, then ESCALATED to the owner (as T15)"
RUN_BOUND = "N = 2 refused completions -> FAILED (OUTPUT_INVALID) -> T09/T14 -> T15"
JOB_REWORK = ("none in the stage (no independent decision reopens a job); a FAILED job run is retried by the existing "
              "recovery (T09/T14); what follows a refused job result is D's verification controller (C13), unchanged "
              "by CR-0016")

STAGE_OBLIGATIONS: dict[str, StageObligation] = {o.kind: o for o in (
    StageObligation(
        "DISCOVERY", ("discovery_report.submit",),
        "a discovery_report.submit of this run is ACCEPTED",
        ("k5_body", "id_refs", "derived_fields", "discovery_intake"), IN_RUN,
        "the DISCOVERY approval of the current report digest is DENIED", BOUND,
        "DISCOVERY approval (owner; CR-0012 operator in evaluation projects)"),
    StageObligation(
        "ELICITATION", ("elicitation_report.submit",),
        "an elicitation_report.submit of this run is ACCEPTED and the project's DRAFT requirement set has no "
        "draft-level specification-review finding",
        ("k5_body", "id_refs", "derived_fields", "draft_review", "report_review", "constraint_entity"), IN_RUN,
        "the automated specification review of the current requirement set fails (SPEC cannot be submitted)", BOUND,
        "SPEC approval of each requirement (Q01/A01, separation of duties)",
        extra_completion="draft_set_clean"),
    StageObligation(
        "RESEARCH", ("research_plan.update",),
        "a research_plan.update of this run is ACCEPTED (phase 1: P05 reads research plans on the expert-review "
        "route; research_report.submit is the C09 pipeline, composed from phase 2)",
        ("k5_body", "id_refs", "derived_fields", "research_plan"), IN_RUN,
        "the REVIEW of the current research plan digest is DENIED", BOUND,
        "REVIEW of the plan (P05 research_resolved)"),
    # phase 2 (C09): a task whose depth the controller selected as level 1 (K5: a research plan starts at level 2), and the
    # control plane's experiment task of a plan (asmh.sched.phase2_research)
    StageObligation(
        "RESEARCH/LEVEL1", ("research_evidence.add",),
        "a research_evidence.add of this run is ACCEPTED",
        ("k5_body", "id_refs", "derived_fields"), IN_RUN,
        "none in the stage: the independent claim check decides each claim", RUN_BOUND,
        "the independent CLAIM_CHECK job; the controller derives the outcome (SR-12, C09.10)"),
    StageObligation(
        "RESEARCH/EXPERIMENT", ("spike_report.submit", "research_plan.update"),
        "a spike_report.submit or research_plan.update of this run is ACCEPTED",
        ("k5_body", "id_refs", "derived_fields", "research_plan"), IN_RUN,
        "none in the stage: the controller replays each spike", RUN_BOUND,
        "the controller's spike replay (SR-16) and the expert review of the plan"),
    StageObligation(
        "RESEARCH/REPRODUCTION", ("artifact.register",),
        "an artifact.register of this run is ACCEPTED: the implementation provenance of the commit it ends with",
        ("k5_body", "id_refs", "derived_fields"), IN_RUN,
        "none in the stage: the controller checks the product and orders its repair (C13.12)", RUN_BOUND,
        "the independent requirement review, the runtime checks and the clean replay (C13.11)"),
    StageObligation(
        "DESIGN", ("design_compilation.submit",),
        "a design_compilation.submit of this run is ACCEPTED",
        ("k5_body", "id_refs", "derived_fields", "design_coverage"), IN_RUN,
        "the REVIEW of the current design record digest is DENIED", BOUND,
        "REVIEW of the design record, P07 coverage (strict), ADR acceptance (SR-04)"),
    StageObligation(
        "PLANNING", ("task_graph.update",),
        "a task_graph.update of this run is ACCEPTED",
        ("k5_body", "id_refs", "planner_admission"), IN_RUN,
        "none (no independent decision on a task graph)", RUN_BOUND,
        "PlannerAdmission (deterministic, SR-24 derived priorities)"),
    StageObligation(
        "IMPLEMENTATION", ("merge.request",),
        "a merge.request of this run is ACCEPTED (the existing builder obligation)",
        ("k5_body", "id_refs", "merge_request"), IN_RUN,
        "verification failure -> existing recovery (T14-T16, REPAIR)", RUN_BOUND,
        "independent verification (SR-10) and the integration controller"),
    StageObligation(
        "REPAIR", ("merge.request",),
        "a merge.request of this run is ACCEPTED (the existing builder obligation)",
        ("k5_body", "id_refs", "merge_request"), IN_RUN,
        "verification failure -> existing recovery (T14-T16)", RUN_BOUND,
        "independent verification (SR-10) and the integration controller"),
    StageObligation(
        "VERIFICATION_JOB/TEST_AUTHORING", ("protected_test.submit",),
        "a protected_test.submit of this run is ACCEPTED",
        ("k5_body", "id_refs", "protected_test"), IN_RUN, JOB_REWORK, RUN_BOUND,
        "SR-15 and a GRANTED TEST_REVIEW for critical requirements"),
    StageObligation(
        "VERIFICATION_JOB/SEMANTIC_JUDGE", ("rubric_score.submit",),
        "a rubric_score.submit of this run is ACCEPTED", ("k5_body", "id_refs", "rubric_score"), IN_RUN, JOB_REWORK,
        RUN_BOUND, "the controller recomputes the verdict (SR-07)"),
    StageObligation(
        "VERIFICATION_JOB/REQUIREMENT_REVIEW", ("rubric_score.submit",),
        "a rubric_score.submit of this run is ACCEPTED", ("k5_body", "id_refs", "rubric_score"), IN_RUN, JOB_REWORK,
        RUN_BOUND, "the controller recomputes the verdict (SR-07)"),
    StageObligation(
        "VERIFICATION_JOB/CLAIM_CHECK", ("claim_verdict.submit",),
        "a claim_verdict.submit of this run is ACCEPTED", ("k5_body", "id_refs", "claim_verdict"), IN_RUN, JOB_REWORK,
        RUN_BOUND, "the controller derives each claim status (SR-12)"),
    StageObligation(
        "VERIFICATION_JOB/TRACE_DISCOVERY", ("trace_link.discover",),
        "a trace_link.discover of this run is ACCEPTED", ("k5_body", "id_refs", "trace_link"), IN_RUN, JOB_REWORK,
        RUN_BOUND, "the controller validates the link (SR-11)"),
    StageObligation(
        "OPERATIONS/INCIDENT", ("task_graph.update",),
        "a task_graph.update of this run is ACCEPTED that adds the REPAIR tasks of its incident",
        ("k5_body", "id_refs", "planner_admission"), IN_RUN,
        "none (no independent decision on a task graph)", RUN_BOUND,
        "PlannerAdmission (deterministic: only REPAIR tasks that name this incident, R31 INC-b); each repair is then verified "
        "and merged like any build"),
    StageObligation(
        "OPERATIONS/MAINTENANCE", ("task_graph.update",),
        "a task_graph.update of this run is ACCEPTED that adds the REPAIR tasks of its maintenance item",
        ("k5_body", "id_refs", "planner_admission"), IN_RUN,
        "none (no independent decision on a task graph)", RUN_BOUND,
        "PlannerAdmission (deterministic: only REPAIR tasks, FR-OP-04); each repair is then verified and merged like any build"),
    StageObligation(
        "OPERATIONS", (), "refused: only the OPERATIONS task of an incident or of a recorded maintenance item runs an agent (R31); a step "
        "of a retirement is worked by the operations component", (), "refused", "-", "-", "-", enabled=False),
)}


def stage_key(task: Mapping[str, Any]) -> str:
    kind = str(task.get("kind"))
    if kind == "RESEARCH" and task.get("research_of") and task.get("paper_order"):      # written by the controller only (C09.12)
        return "RESEARCH/REPRODUCTION"
    if kind == "RESEARCH" and task.get("research_of"):
        return "RESEARCH/EXPERIMENT"
    if kind == "RESEARCH" and task.get("research_level") == 1:          # written by the controller only (C09.1)
        return "RESEARCH/LEVEL1"
    if kind == "OPERATIONS":
        basis = task.get("authorization_basis") or {}
        if basis.get("kind") == "INCIDENT":
            return "OPERATIONS/INCIDENT"
        if basis.get("kind") == "MAINTENANCE" and basis.get("maintenance_item") and task.get("maintenance_item") is None:
            return "OPERATIONS/MAINTENANCE"            # a retirement's step carries its item itself (asmh.sched.project)
    return f"{kind}/{task.get('assurance_type')}" if kind == "VERIFICATION_JOB" else kind


def obligation_of(task: Mapping[str, Any]) -> StageObligation | None:
    """The row for this task (None: no row, so the task's runs are refused)."""
    return STAGE_OBLIGATIONS.get(stage_key(task))


def _accepted_kinds(view: Any, run_id: str) -> set[str]:
    return {p.data.get("kind") for p in view.projections(f"record:{ACK_RECORD}")
            if p.data.get("run_id") == run_id and p.data.get("status") == "ACCEPTED"}


def completion_problem(view: Any, task: Any, run_id: str) -> str | None:
    """mw.completion_gate: why the run may not report COMPLETED yet (None: it may). Reads committed acks and
    committed state only, never the run result's claims."""
    data = thaw(task.data)
    ob = obligation_of(data)
    key = stage_key(data)
    if ob is None:
        return f"{COMPLETION_GATE}: no stage obligation for task kind {key} (refused, never passed)"
    if not ob.enabled or not ob.deliverables:
        return f"{COMPLETION_GATE}: {key}: {ob.completion}"
    if not set(ob.deliverables) & _accepted_kinds(view, run_id):
        return (f"{COMPLETION_GATE}: a {key} run completes only after its {' or '.join(ob.deliverables)} proposal "
                f"is ACCEPTED, and run {run_id} has none accepted")
    if ob.extra_completion:
        problems = EXTRA_COMPLETION[ob.extra_completion](view, data)
        if problems:
            return f"{COMPLETION_GATE}: {key}: " + "; ".join(problems[:8])
    return None


def refused_deliverable(view: Any, task: Any) -> list[str] | None:
    """Why the task's last deliverable was refused, from the committed acks of all its runs (None: one was accepted). Empty: none came
    in a form that could be judged at all."""
    ob = obligation_of(thaw(task.data))
    acks = sorted((p for p in view.projections(f"record:{ACK_RECORD}") if p.data.get("task_id") == task.entity_id
                   and p.data.get("kind") in (ob.deliverables if ob is not None else ())), key=lambda p: p.last_seq)
    if any(p.data.get("status") == "ACCEPTED" for p in acks):
        return None
    last = thaw(acks[-1].data).get("ack") or {} if acks else {}
    return [str(e.get("message") if isinstance(e, Mapping) else e)[:1000] for e in last.get("errors") or ()][:5]


# ------------------------------------------------------------------------------------------- completion extras
def _draft_set_clean(view: Any, task: Mapping[str, Any]) -> list[str]:
    """The project's requirement set passes the draft-level part of the automated specification review (FR-RQ-07):
    what the review finds over the requirements still in DRAFT, beyond what it finds on the submitted ones.

    Run 10: the evaluation operator submitted the SPEC (Q01, DRAFT -> PROPOSED) as soon as the elicitation report
    was ACCEPTED, while the ELICITATION run was still running. The gate then read "no DRAFT requirement", refused the
    run's completion twice and failed it (FAILED_RETRYABLE) although its work was done. A requirement that left DRAFT
    through Q01 passed this review (Q01 requires the attached automated review), so the set is judged as it is now:
    remaining DRAFTs are checked against the submitted ones; none left but submitted ones present = clean; neither =
    refused."""
    from asmh.req.api import added_findings, refused_constraint_findings, request_coverage_findings, review_sets
    pid = str(task.get("project_id"))
    drafts, submitted = review_sets(view.projections("requirement"), pid)
    if not drafts and not submitted:
        return ["the project has no DRAFT requirement: draft each requirement with requirement.draft"]
    found = added_findings(submitted, drafts) if drafts else []
    # run 37 (request coverage CR, FR-RQ-07): every request statement and explicit value reaches the specification
    found += request_coverage_findings(view, pid)
    # CR-0024: a refused constraint is rewritten once (or escalated), never silently left behind
    found += refused_constraint_findings(view, pid)
    return [f"the specification review finds: {f}" for f in found]


EXTRA_COMPLETION: dict[str, Callable[[Any, Mapping[str, Any]], list[str]]] = {"draft_set_clean": _draft_set_clean}


# ------------------------------------------------------------------------------------------- submission checks
@lru_cache(maxsize=None)
def _schema(rel: str) -> dict[str, Any]:
    src = resources.files("asmh.schemas").joinpath("k5", *rel.split("/"))
    return json.loads(src.read_text(encoding="utf-8"))


def _resolve(rel: str, ref: str) -> tuple[str, dict[str, Any]]:
    path, _, frag = ref.partition("#")
    if path:
        base = rel.rsplit("/", 1)[0] if "/" in rel else ""
        parts = [p for p in (base + "/" + path).split("/") if p and p != "."]
        out: list[str] = []
        for p in parts:
            if p == "..":
                out.pop()
            else:
                out.append(p)
        rel = "/".join(out)
    node: Any = _schema(rel)
    for seg in [s for s in frag.split("/") if s]:
        node = node[seg.replace("~1", "/").replace("~0", "~")]
    return rel, node


def derived_field_findings(schema_rel: str, instance: Any) -> list[str]:
    """Values an agent may not set (SR-00, asmh.core.authority: the rule the proposal pipeline applies too): every
    field the controller derives, unless the value is one the field's `agent_may_set` lists."""
    return [v.message() + "; it is derived by the controller: " +
            ("leave it out" if v.allowed is None else f"send one of {list(v.allowed)}")
            for v in violations(schema_rel, instance)]


def _body_schema_rel(kind: str) -> str:
    return "proposals/" + kind.replace(".", "-").replace("_", "-") + ".schema.json"


def _derived(view, task, kind, body, phase=RUNTIME_PHASE) -> list[str]:
    try:
        return derived_field_findings(_body_schema_rel(kind), thaw(body))
    except (OSError, KeyError, IndexError):
        return []                                  # a kind with no body schema: the pipeline refuses it anyway


MAX_PLAN_DEPTH = 3                  # LLD C09.2 rule 2 (d(v) <= 3)


def _research_plan(view, task, kind, body, phase=RUNTIME_PHASE) -> list[str]:
    plan = thaw(body).get("plan") if isinstance(body, Mapping) else None
    if not isinstance(plan, Mapping):
        return []
    out = []
    if plan.get("project_id") != task.get("project_id"):
        out.append(f"plan.project_id {plan.get('project_id')!r} is not this project ({task.get('project_id')})")
    subs = [s for s in plan.get("subtasks") or [] if isinstance(s, Mapping)]
    ids = [s.get("id") for s in subs]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        out.append(f"duplicate subtask ids {dup}")
    known = set(ids)
    for s in subs:
        bad = sorted(set(s.get("depends_on") or []) - known)
        if bad:
            out.append(f"subtask {s.get('id')} depends on unknown subtasks {bad}")
    graph = {s.get("id"): set(s.get("depends_on") or []) & known for s in subs}
    state: dict[Any, int] = {}

    def cyclic(n: Any) -> bool:
        if state.get(n) == 1:
            return True
        if state.get(n) == 2:
            return False
        state[n] = 1
        hit = any(cyclic(m) for m in graph.get(n, ()))
        state[n] = 2
        return hit
    if any(cyclic(n) for n in list(graph)):
        out.append("subtask dependencies form a cycle")
    # LLD C09.2 plan_check (P19 App A.1) structural rules 1-4, enforced on every plan update
    depth = {s.get("id"): s.get("depth") for s in subs}
    for s in subs:
        same = sorted(d for d in set(s.get("depends_on") or []) & known if depth.get(d) == s.get("depth"))
        if same:
            out.append(f"subtask {s.get('id')} depends on subtasks at its own depth {same} (rule 1)")
        if isinstance(s.get("depth"), int) and s["depth"] > MAX_PLAN_DEPTH:
            out.append(f"subtask {s.get('id')} has depth {s['depth']} > {MAX_PLAN_DEPTH} (rule 2)")
    synth = [s for s in subs if s.get("type") == "SYNTHESIS"]
    deepest = max((s.get("depth") for s in subs if isinstance(s.get("depth"), int)), default=None)
    if len(synth) != 1:
        out.append(f"the plan needs exactly one SYNTHESIS subtask, it has {len(synth)} (rule 3)")
    elif synth[0].get("depth") != deepest:
        out.append("the SYNTHESIS subtask must be at the last stage (the greatest depth) (rule 3)")
    rub = [r.get("id") for r in plan.get("persistent_rubric") or [] if isinstance(r, Mapping)]
    if len(set(rub)) != len(rub):
        out.append(f"duplicate persistent_rubric ids {sorted({r for r in rub if rub.count(r) > 1})}")
    targets = set(plan.get("unknowns") or []) | set(rub) | {r.get("id") for r in plan.get("ephemeral_rubric") or []
                                                            if isinstance(r, Mapping)}
    for s in subs:
        bad = sorted(set(s.get("addresses") or []) - targets)
        if bad:
            out.append(f"subtask {s.get('id')} addresses {bad}, which are neither unknowns nor rubric items (rule 4)")
    return out


def _design_coverage(view, task, kind, body, phase=RUNTIME_PHASE) -> list[str]:
    """SR-01 coverage (A's derive_coverage, the function P07 and the rework controller use) of the submitted
    compilation against the project's APPROVED criteria. An ALTERNATIVE realisation is counted as approved here (it
    needs a comparison approval the run cannot give); P07 stays the strict check. A criterion an ancestor adaptation leaves out is
    kept by the committer (FR-AC-08), so it is not missing here."""
    from asmh.sched.api import approved_criteria, derive_coverage, kept_criteria
    comp = thaw(body).get("compilation") if isinstance(body, Mapping) else None
    if not isinstance(comp, Mapping):
        return []
    out = []
    if comp.get("project_id") != task.get("project_id"):
        out.append(f"compilation.project_id {comp.get('project_id')!r} is not this project ({task.get('project_id')})")
    crit = approved_criteria(view, str(task.get("project_id")))
    if crit:
        kept = kept_criteria(view, str(task.get("project_id")), task.get("id"), comp)
        crit = [c for c in crit if c not in kept]
        try:
            cov = derive_coverage(comp, crit, alternatives_approved=True, phase=phase)
        except (KeyError, TypeError) as e:
            return out + [f"coverage cannot be derived: {e!r}"]
        out += [f"{k}: {v}" for k, v in cov.items() if k != "verdict" and v]
    return out


def _report_review(view, task, kind, body, phase=RUNTIME_PHASE) -> list[str]:
    """What the automated specification review finds once this elicitation report is the linked one, beyond what
    it finds on the requirements alone: OPEN BLOCKING/MAJOR ambiguities, OPEN conflicts, UNANSWERED questions."""
    from asmh.req.api import check_set, review_sets
    rep = thaw(body).get("report") if isinstance(body, Mapping) else None
    if not isinstance(rep, Mapping):
        return []
    drafts, submitted = review_sets(view.projections("requirement"), str(task.get("project_id")))
    reqs = submitted + drafts
    before = set(check_set(reqs)["findings"]) if reqs else set()
    return [f for f in check_set(reqs, rep)["findings"] if f not in before]


def _draft_review(view, task, kind, body, phase=RUNTIME_PHASE) -> list[str]:
    """requirement.draft: what the review newly finds with this draft added (or replacing the draft it revises),
    against the other drafts AND the requirements already submitted (run 10: the SPEC can be submitted mid-run)."""
    from asmh.req.api import added_findings, review_sets, revisable_draft
    pid = str(task.get("project_id"))
    reqs = list(view.projections("requirement"))
    target = revisable_draft([p for p in reqs if p.data.get("project_id") == pid],
                             thaw(body).get("title") if isinstance(body, Mapping) else None)
    drafts, submitted = review_sets(reqs, pid, exclude={target} if target else ())
    return added_findings(submitted + drafts, [{**thaw(body), "id": "this draft"}])


def _constraint_entity(view, task, kind, body, phase=RUNTIME_PHASE) -> list[str]:
    """constraint.add: a constraint whose check has no registered evaluator (CR-0023: none in phase 1) goes on to its
    committer, which refuses it AND keeps it for its one rewrite (CR-0024). V-SDD-01: refused here, it was never kept, so no
    real run could rewrite it and the owner was never asked. For the others the
    checker name must be one the K5 constraint entity allows (the proposal body schema does not carry the enum)."""
    from asmh.req.api import constraint_refusal
    why = constraint_refusal(body, phase=phase)          # CR-0023: refused while no evaluator is registered
    b = thaw(body) if isinstance(body, Mapping) else {}
    if why:
        return [] if str(b.get("statement") or "").strip() else [why]       # nothing stated: nothing to keep
    name = (b.get("checker") or {}).get("name") if isinstance(b.get("checker"), Mapping) else None
    allowed = CONSTRAINT_CHECKERS()
    if name is not None and name not in allowed:
        return [f"checker.name {name!r} is not one of {list(allowed)}; a check no checker covers is check_kind "
                "MANUAL"]
    return []


def CONSTRAINT_CHECKERS() -> tuple[str, ...]:                            # noqa: N802 (a derived constant)
    ent = _schema("entities/constraint.schema.json")
    return tuple(ent["properties"]["checker"]["properties"]["name"]["enum"])


# check name -> (proposal kind it applies to or "*", function(view, task, kind, body, phase) -> findings). Names without an
# entry here are owners' committer checks (listed in the table for the inventory; they already refuse in-run).
def _id_refs(view, task, kind, body, phase=RUNTIME_PHASE) -> list[str]:
    """Real-model run 9: every id-pattern field (body and committed schema), naming the allowed ids."""
    from asmh.adapters.id_refs import id_findings
    return id_findings(view, task, task.get("current_run_id"), kind, body)


CHECKS: dict[str, tuple[str, Callable[[Any, Mapping[str, Any], str, Any, int], list[str]]]] = {
    "id_refs": ("*", _id_refs),
    "derived_fields": ("*", _derived),
    "research_plan": ("research_plan.update", _research_plan),
    "design_coverage": ("design_compilation.submit", _design_coverage),
    "report_review": ("elicitation_report.submit", _report_review),
    "draft_review": ("requirement.draft", _draft_review),
    "constraint_entity": ("constraint.add", _constraint_entity),
}
OWNER_CHECKS = {
    "k5_body": "A's proposal pipeline (K5 envelope and body)",
    "discovery_intake": "C's discovery committer (asmh.req.intake: accepted request, personas, seed references)",
    "planner_admission": "A's PlannerAdmission (checks 1-8)",
    "merge_request": "D's merge.request committer",
    "protected_test": "D's protected_test.submit committer (SR-15)",
    "rubric_score": "D's rubric_score.submit committer (SR-07)",
    "claim_verdict": "D's claim_verdict.submit committer (SR-12/13)",
    "trace_link": "the trace_link.discover committer (SR-11)",
}


# What the agent is told about each check (the instruction is generated from the table).
CHECK_TEXT = {
    "k5_body": "the body is valid against its kind's schema (`propose` with `schema_only: true`)",
    "id_refs": "every identifier field holds an id of its kind that exists (see the context item `id-references`)",
    "derived_fields": "fields the controller derives hold only the values an agent may set",
    "discovery_intake": "the discovery rules above (the accepted request, personas, seed references)",
    "draft_review": "the specification review rules above for each draft",
    "report_review": "the report adds no specification-review finding (open ambiguity, conflict or question)",
    "constraint_entity": ("no constraint.add in phase 1 (CR-0023): rules go in criteria or prohibitions",         # below phase 2, from phase 2
                          "a constraint.add whose check this deployment evaluates (CR-0023)"),
    "research_plan": "the plan check above",
    "design_coverage": "the coverage check above",
    "planner_admission": "the task-graph admission checks (objectives, links, acyclic graph, risk, priorities)",
    "merge_request": "the merge-request checks",
    "protected_test": "the protected-test rules in the context item `test-authoring` (the file handed back through "
                      "outputs/ and {{output:<name>}}, the obligation, criterion, requirement, contract and authoring "
                      "fields)",
    "rubric_score": "the rubric-score checks",
    "claim_verdict": "the claim-verdict checks",
    "trace_link": "the trace-link checks",
}


def submission_findings(view: Any, task: Mapping[str, Any], kind: str, body: Any, run_id: str | None = None,
                        *, phase: int = RUNTIME_PHASE) -> list[str]:
    """Deterministic findings for a proposal of `kind` from a run of `task`, before the pipeline commits it. A task
    with no (enabled) row gets one finding: its proposals are refused."""
    ob = obligation_of(task)
    if ob is None or not ob.enabled:
        return [f"no stage obligation for task kind {stage_key(task)}: its proposals are refused"]
    from asmh.sched.api import too_long
    if long := too_long(kind, body):
        return [long]
    out: list[str] = []
    if run_id:
        task = {**task, "current_run_id": run_id}
    for name in ob.submission_checks:
        applies, fn = CHECKS.get(name, (None, None))
        if fn is not None and applies in ("*", kind):
            out += fn(view, task, kind, body, phase)
    return out


def instruction_lines(task: Mapping[str, Any], *, phase: int = RUNTIME_PHASE) -> list[str]:
    """The generated part of a task's instruction: what completes the run and how it is checked (from the table)."""
    ob = obligation_of(task)
    if ob is None or not ob.enabled:
        return [f"This task kind ({stage_key(task)}) has no stage obligation: its runs are refused."]
    lines = [f"Completion: {ob.completion}. The harness refuses to complete the run before that; after 2 refused "
             "completions the run fails."
             + (" Once it is ACCEPTED, end with one short sentence." if ob.completion.endswith("ACCEPTED") else "")]
    named = [t if isinstance(t, str) else t[phase >= 2] for t in (CHECK_TEXT.get(c, c.replace("_", " ")) for c in ob.submission_checks)]
    lines.append("Checked when you submit (a REJECTED answer lists every finding; fix and resend): "
                 + "; ".join(named) + ".")
    lines.append(f"Then: {ob.independent_decision}.")
    return lines


def table_rows() -> list[dict[str, Any]]:
    """The table as data (inventory, CR text, tests)."""
    return [{"kind": o.kind, "deliverables": list(o.deliverables), "completion": o.completion,
             "submission_checks": list(o.submission_checks), "feedback": o.feedback,
             "rework_trigger": o.rework_trigger, "escalation": o.escalation,
             "independent_decision": o.independent_decision, "enabled": o.enabled}
            for o in STAGE_OBLIGATIONS.values()]


def all_deliverables() -> Sequence[str]:
    return sorted({k for o in STAGE_OBLIGATIONS.values() for k in o.deliverables})


__all__ = ["CHECKS", "COMPLETION_GATE", "CONSTRAINT_CHECKERS", "OWNER_CHECKS", "STAGE_OBLIGATIONS",
           "StageObligation", "all_deliverables", "completion_problem", "derived_field_findings",
           "instruction_lines", "obligation_of", "refused_deliverable", "stage_key", "submission_findings", "table_rows"]
