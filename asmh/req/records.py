"""Requirement records: drafting, derivation (SR-14), versions, clarifications, SPEC binding and the C06 guards
(S1.7.1, S1.7.2, S1.7.4, S1.16.9; FR-RQ-01..03, FR-RQ-07, FR-RQ-08, FR-RQ-11; LLD C06.1, C06.5, C10.1).

Everything here is deterministic and reads only controller-owned records. The proposal pipeline (C02.9) calls
`check_proposer` and then the `requirement_*` builders; the result is committed by the transition engine
(`RequirementsService` in service.py). Entity data follows K5 entities/requirement plus the controller fields the
guards read (shared with the reference kernel):

* `version` is the requirement's content version; a new version is a NEW entity whose `supersedes` names the old
  one (kernel propose_requirement_version), so a SPEC approval of one version never silently covers another;
* `criteria` lists the criterion ids `<req-id>.AC<n>`; `lint_errors` and `blocking_ambiguity` are computed here,
  never taken from the proposal;
* `derived_from.adds_behaviour` is computed by SR-14; `scope_review` stays None until an independent
  REQUIREMENT_REVIEW result is recorded (FR-RQ-11);
* `clarifications` (DRAFT/PROPOSED) and `pending_change` (APPROVED) hold applied consultation answers.
"""
from __future__ import annotations

from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Iterable, Mapping

import yaml

from asmh.core.api import GuardContext, PolicyDenied, RUNTIME_PHASE, ValidationError, named_in, record_digest, thaw
from asmh.req.linter import criterion_ids, lint_criteria
from asmh.schemas import k5

ENTITY_SCHEMA = "entities/requirement.schema.json"
K5_FIELDS = ("id", "version", "project_id", "data_class", "created_at", "created_by", "digest", "title", "statement",
             "kind", "priority", "critical", "state", "acceptance_criteria", "prohibitions", "quality_characteristic",
             "target", "parent", "depends_on", "source_refs", "assumption_ids", "elicitation_report", "approver",
             "derived_from")


@lru_cache(maxsize=1)
def proposal_kinds() -> dict[str, Any]:
    text = resources.files("asmh.core").joinpath("contracts/proposal-kinds.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text)["kinds"]


def check_proposer(kind: str, role: str, task_kind: str) -> None:
    """proposal-kinds.yaml: the (role, task kind) pair must be listed (FR-RQ-11: requirement.draft only from
    ELICITATION and DISCOVERY, requirement.derive only from DESIGN)."""
    spec = proposal_kinds().get(kind)
    if spec is None:
        raise ValidationError(f"unknown proposal kind {kind!r}")
    if role not in spec["roles"] or task_kind not in spec["task_kinds"]:
        raise PolicyDenied(f"{kind} is not accepted from role {role} in a {task_kind} task "
                           f"(allowed roles {spec['roles']}, task kinds {spec['task_kinds']})")


# CR-0023 (owner 2026-12-17 02:35 UTC): a constraint is accepted only when a check of its kind is evaluated before
# merge. Entries are (check_kind, checker name or None) pairs a later phase registers with its evaluator (capability
# register); never extended by an agent or operator. Phase 1 evaluates none: D's constraint_graph_of reads only
# specification prohibitions, and no checker nor the RULE/TEST/LLM_JUDGE/MANUAL check kinds has an evaluator.
CONSTRAINT_EVALUATORS: frozenset[tuple[str, str | None]] = frozenset()
CONSTRAINT_REFUSAL = (
    "constraint.add is refused in phase 1 (CR-0023): no phase 1 check evaluates a recorded constraint before merge, "
    "so it would be an unverified obligation. State the rule instead as (a) an acceptance criterion of a "
    "requirement (requirement.draft: Given/When/Then with an observable Then; verified by a protected test or the "
    "product journey), or (b) an entry of the requirement's `prohibitions` (requirement.draft; verified by the "
    "owner's source review, CR-0017). Cite the request part in the requirement's source_refs as usual.")


# Phase 2 (S2.2.1, S2.2.5): the evidence the control plane collects itself before a merge (asmh.sched.phase2_constraints)
CONSTRAINT_PHASE = 2
COLLECTED_EVIDENCE = ("DIFF", "SOURCE", "COMMIT_MESSAGE", "TRAJECTORY")


def _phase2_refusal(b: Mapping[str, Any]) -> str | None:
    """From phase 2 a constraint is accepted for review when this control plane can decide its check before the merge."""
    if b.get("relation") or b.get("check_kind") in ("MANUAL", "LLM_JUDGE"):
        return None                              # a composite of constraints, or a QA human's recorded check
    if b.get("check_kind") == "RULE" and b.get("evidence_type") in COLLECTED_EVIDENCE:
        return None
    return (f"constraint.add is refused (CR-0023): no check of kind {b.get('check_kind')} over {b.get('evidence_type')} "
            f"evidence is evaluated before merge (evaluated: RULE over {list(COLLECTED_EVIDENCE)}, MANUAL, LLM_JUDGE), "
            "so it would be an unverified obligation. State the rule as an acceptance criterion or a `prohibitions` "
            "entry of a requirement.")


def constraint_refusal(body: Any, *, phase: int = RUNTIME_PHASE) -> str | None:
    """Why a constraint.add body is refused (CR-0023), or None when an evaluator for its check is registered."""
    b = thaw(body) if isinstance(body, Mapping) else {}
    if phase >= CONSTRAINT_PHASE:
        return _phase2_refusal(b)
    checker = b.get("checker") if isinstance(b.get("checker"), Mapping) else {}
    kind, name = b.get("check_kind"), checker.get("name")
    if (kind, name) in CONSTRAINT_EVALUATORS or (kind, None) in CONSTRAINT_EVALUATORS:
        return None
    return CONSTRAINT_REFUSAL


def _body(kind: str, body: Mapping[str, Any]) -> dict[str, Any]:
    b = thaw(body)
    issues = k5().issues(f"proposals/{kind.replace('.', '-').replace('_', '-')}.schema.json", b)
    if issues:
        raise ValidationError(f"{kind} body invalid: {issues[:3]}")
    return b


def report_assumptions(reports: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for r in reports:
        for a in r.get("assumptions") or []:
            out[a["id"]] = dict(a)
    return out


def blocking_open(report: Mapping[str, Any] | None) -> list[str]:
    """BLOCKING ambiguities not RESOLVED (C06.5: BLOCKING must be RESOLVED before spec submit)."""
    if not report:
        return []
    return [a["id"] for a in report.get("ambiguities") or [] if a["severity"] == "BLOCKING" and a["status"] != "RESOLVED"]


def project_blocking_open(view: Any, project_id: str) -> list[str]:
    """FR-RQ-08 / AT-FR-RQ-08: BLOCKING ambiguities open in the project's RECORDED elicitation reports (controller
    records `record:elicitation_report`, in submission order; the latest version of each ambiguity id counts, so a
    later report can resolve it). Spec submit is refused while any is open, whether or not the requirement links the
    report (a requirement drafted before the report was recorded links none)."""
    reps = sorted((r for r in view.projections("record:elicitation_report") if r.data.get("project_id") == project_id),
                  key=lambda r: (r.data.get("submitted_seq", 0), r.entity_id))
    latest: dict[str, Mapping[str, Any]] = {}
    for r in reps:
        for a in (thaw(r.data).get("report") or {}).get("ambiguities") or []:
            latest[a["id"]] = a
    return sorted(i for i, a in latest.items() if a.get("severity") == "BLOCKING" and a.get("status") != "RESOLVED")


def sourcing_problems(body: Mapping[str, Any], assumptions: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """C06.5: every value must cite a source locator or an assumption record. A draft with neither is rejected, an
    assumption id must exist in the linked report, and a draft stating numbers needs at least one of them."""
    errs = []
    srcs, asm = body.get("source_refs") or [], body.get("assumption_ids") or []
    if not srcs and not asm:
        errs.append("unsourced requirement: no source locator and no assumption record (C06.5)")
    for a in asm:
        if a not in assumptions:
            errs.append(f"assumption {a} is not recorded in the linked elicitation or discovery report")
    return errs


def requirement_draft(*, req_id: str, project_id: str, task: Mapping[str, Any], body: Mapping[str, Any],
                      reports: Iterable[Mapping[str, Any]] = (), elicitation_report: Mapping[str, Any] | None = None,
                      elicitation_ref: Mapping[str, str] | None = None, created_at: str,
                      data_class: str = "SPEC", version: int = 1, supersedes: str | None = None) -> dict[str, Any]:
    """Entity data for a `requirement.draft` (state DRAFT). Rejects unsourced drafts; computes criterion ids, lint
    errors and the blocking-ambiguity flag from the linked elicitation report."""
    check_proposer("requirement.draft", task["role"], task["kind"])
    b = _body("requirement.draft", body)
    reports = list(reports) + ([elicitation_report] if elicitation_report else [])
    errs = sourcing_problems(b, report_assumptions(reports))
    if b["kind"] == "NON_FUNCTIONAL" and not (b.get("quality_characteristic") and b.get("target")):
        errs.append("a NON_FUNCTIONAL requirement needs quality_characteristic and target")
    if errs:
        raise ValidationError("; ".join(errs))
    crit = criterion_ids(req_id, b["acceptance_criteria"])
    data: dict[str, Any] = {
        "id": req_id, "version": version, "project_id": project_id, "data_class": data_class,
        "created_at": created_at, "created_by": {"id": task["id"], "kind": "agent_role"},
        "title": b["title"], "statement": b["statement"], "kind": b["kind"], "priority": b["priority"],
        "critical": b["priority"] == "MANDATORY", "acceptance_criteria": crit,
        "prohibitions": [{"id": f"{req_id}.PR{n}", "rule": r} for n, r in enumerate(b.get("prohibitions") or [], 1)],
        "source_refs": b["source_refs"], "assumption_ids": b["assumption_ids"],
        "criteria": [c["id"] for c in crit], "lint_errors": lint_criteria(b["acceptance_criteria"]),
        "blocking_ambiguity": bool(blocking_open(elicitation_report)), "clarifications": []}
    for k in ("quality_characteristic", "target", "parent", "depends_on"):
        if k in b:
            data[k] = b[k]
    if elicitation_ref is not None:
        data["elicitation_report"] = dict(elicitation_ref)
    if supersedes is not None:
        data["supersedes"] = supersedes
    entity_problems(data, "DRAFT", raise_=True)
    return data


def adds_behaviour(child_criteria: Iterable[Mapping[str, Any]], parent: Mapping[str, Any]) -> bool:
    """SR-14 (kernel semantic.derive_adds_behaviour): true if a child criterion has no parent criterion within the
    parent version."""
    pc = set(parent.get("criteria") or [c["id"] for c in parent["acceptance_criteria"]])
    return any(not c.get("parent_criteria") or not set(c["parent_criteria"]) <= pc for c in child_criteria)


def requirement_derive(*, req_id: str, project_id: str, task: Mapping[str, Any], body: Mapping[str, Any],
                       parent: Mapping[str, Any], parent_state: str, created_at: str) -> dict[str, Any]:
    """Entity data for a `requirement.derive` child (state DRAFT). SR-14: the parent must be the APPROVED current
    version. A child that adds behaviour needs Q01 and a SPEC approval; one that appears to add none stays DRAFT until
    an independent REQUIREMENT_REVIEW confirms it (the agent's own parent_criteria are not trusted)."""
    check_proposer("requirement.derive", task["role"], task["kind"])
    b = _body("requirement.derive", body)
    errs = []
    if parent_state != "APPROVED":
        errs.append("SR-14: parent requirement version is not APPROVED")
    if b["parent"]["id"] != parent["id"] or b["parent"]["version"] != parent["version"]:
        errs.append("SR-14: parent reference is not the current parent version")
    if parent.get("stale"):
        errs.append("SR-14: parent approval is STALE")
    if errs:
        raise ValidationError("; ".join(errs))
    crit = criterion_ids(req_id, b["acceptance_criteria"])
    adds = adds_behaviour(b["acceptance_criteria"], parent)
    # owner decision 10 (FR-VR-17, C10.1): the derivation_scope rubric's four mandatory items, checked
    # deterministically first; a child failing any item is refused as a derived requirement (not within its parent's
    # scope: no scope review, Q01 + a SPEC approval as for a child that adds behaviour)
    from asmh.req import derivation_scope
    scope = derivation_scope.check(b["acceptance_criteria"], parent)
    adds = adds or not scope["passed"]
    data: dict[str, Any] = {
        "id": req_id, "version": 1, "project_id": project_id, "data_class": parent.get("data_class", "SPEC"),
        "created_at": created_at, "created_by": {"id": task["id"], "kind": "agent_role"},
        "title": b["title"], "statement": b["statement"], "kind": b["kind"], "priority": b["priority"],
        "critical": bool(parent.get("critical")), "acceptance_criteria": crit,
        "source_refs": list(parent.get("source_refs") or []), "assumption_ids": list(parent.get("assumption_ids") or []),
        "derived_from": {"parent": dict(b["parent"]), "design_task": task["id"], "adds_behaviour": adds,
                         "criterion_trace": [{"child_criterion": c["id"], "parent_criteria": list(a["parent_criteria"])}
                                             for c, a in zip(crit, b["acceptance_criteria"])]},
        "criteria": [c["id"] for c in crit], "lint_errors": lint_criteria(b["acceptance_criteria"]),
        "blocking_ambiguity": False, "clarifications": [], "rationale": b["rationale"],
        "needs_spec_approval": adds, "scope_review": None, "derivation_scope": scope}
    for k in ("quality_characteristic", "target"):
        if k in parent:
            data[k] = parent[k]
    if data["kind"] == "NON_FUNCTIONAL" and not (data.get("quality_characteristic") and data.get("target")):
        raise ValidationError("a NON_FUNCTIONAL derived requirement needs the parent's quality_characteristic and target")
    entity_problems(data, "DRAFT", raise_=True)
    return data


def record_scope_review(data: Mapping[str, Any], *, verdict: str, review_ref: str, calibrated: bool,
                        decided_by: Mapping[str, str] | None = None,
                        parent: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Apply the independent REQUIREMENT_REVIEW result for a derived child (C10.1). PASS from a CALIBRATED judge, or
    a QA/owner human-review decision, confirms the child is within scope (Q06 may fire) only when the owner's four
    derivation_scope items (decision 10) pass, recomputed here from the child and its committed `parent` version (no
    parent given: they fail, closed): the review is advisory and never overrides a failed item. Anything else sets
    adds_behaviour, so the child goes through Q01 and a SPEC approval."""
    from asmh.req import derivation_scope
    d = thaw(data)
    if "derived_from" not in d:
        raise ValidationError("scope review applies only to a derived requirement")
    human = decided_by is not None and decided_by.get("kind") == "human"
    scope = derivation_scope.check_record(d, parent)
    ok = verdict == "PASS" and (calibrated or human) and scope["passed"]
    d["derivation_scope"] = scope
    d["scope_review"] = {"verdict": verdict, "review_ref": review_ref, "calibrated": calibrated,
                         "decided_by": dict(decided_by) if decided_by else None, "within_scope": ok}
    if not ok:
        d["derived_from"]["adds_behaviour"] = True
        d["needs_spec_approval"] = True
    return d


def entity_view(data: Mapping[str, Any], state: str) -> dict[str, Any]:
    d = thaw(data)
    v = {k: d[k] for k in K5_FIELDS if k in d and k != "state"}
    v["state"] = state
    if "derived_from" in v:
        v["derived_from"] = {k: v["derived_from"][k] for k in ("parent", "design_task", "criterion_trace",
                                                                 "adds_behaviour") if k in v["derived_from"]}
    return v


def entity_problems(data: Mapping[str, Any], state: str, *, raise_: bool = False) -> list[str]:
    issues = [str(i) for i in k5().issues(ENTITY_SCHEMA, entity_view(data, state))]
    if issues and raise_:
        raise ValidationError(f"requirement entity invalid: {issues[:3]}")
    return issues


def content_problems(data: Mapping[str, Any]) -> list[str]:
    """FR-RQ-02 / AT-FR-RQ-02: what the requirement content lacks to be submitted for (or bound by) a SPEC approval:
    the K5 requirement entity checked as content, whatever its state (a priority MANDATORY/PREFERRED/OPTIONAL, at
    least one acceptance criterion, title, statement, kind, version). The state-only rule (an APPROVED requirement
    names its approver) is not content and is left to the state machine."""
    return entity_problems(data, "DRAFT")


# ----------------------------------------------------------------------------------------- SPEC binding and sign-off

# Independent review CP33-IR03 (FR-GT-05, FR-RQ-13): EVERY field that says what the requirement means, where it comes from or
# what it rests on is bound, so changing one of them (the kind, a source, an assumption, a dependency ...) is new content no
# earlier approval covers. A field is in exactly one of the two tuples below; test_cp33_requirement_binding.py refuses a draft
# or a derived child that carries a field in neither.
SPEC_CONTENT = ("id", "version", "data_class", "title", "statement", "kind", "priority", "critical", "acceptance_criteria",
                "criteria", "prohibitions", "quality_characteristic", "target", "source_refs", "assumption_ids",
                "parent", "depends_on", "supersedes", "clarifications", "rationale", "derived_from")
# not what is approved: whose record it is and when (its authors are bound by the review set), the link to the report the cited
# assumptions were recorded in (the approvals bind the assumption records themselves, cited_assumptions; the link alone would
# make a denied draft resent unchanged under a new report look revised), what the controller derives from the content (lint,
# ambiguity flag, reviews, scope) and what follows an approval
SPEC_NOT_CONTENT = ("project_id", "created_at", "created_by", "elicitation_report", "lint_errors", "blocking_ambiguity",
                    "needs_spec_approval", "scope_review", "derivation_scope", "review", "review_set", "review_binding", "quality_defects",
                    "quality_review", "returned_with_set", "spec_submitted_by", "pending_change", "approver", "stale", "state",
                    "digest")


def spec_content(data: Mapping[str, Any]) -> dict[str, Any]:
    """The requirement content a SPEC approval and the requirement review bind and the review packet shows, without its empty
    fields. Of ``derived_from`` the parent version and the criterion trace (``adds_behaviour`` is the scope review's)."""
    d = thaw(data)
    out = {k: d[k] for k in SPEC_CONTENT if d.get(k) not in (None, [], {}, "")}
    if "derived_from" in out:
        out["derived_from"] = {k: out["derived_from"].get(k) for k in ("parent", "criterion_trace")}
    return out


def spec_binding(data: Mapping[str, Any]) -> str:
    """What a SPEC approval binds: the digest of the requirement's content (spec_content), so any rework of it is new content
    that is reviewed again (paid run 51946599942: a failed title), never the denied one resubmitted. Not the projection
    counter, which the approval's own Q02 changes."""
    return record_digest(spec_content(data))


def cited_assumptions(view: Any, data: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The assumption records the requirement cites, as recorded: of the elicitation report it links, else the project's latest
    report holding that id. The requirement names them by id only, so the approvals bind these records too (CP33-IR03). An id
    no report holds is shown and bound as such."""
    d = thaw(data)
    ids = sorted(set(d.get("assumption_ids") or ()))
    if not ids:
        return []
    from asmh.req import coverage
    link = view.projection("record:elicitation_report", (d.get("elicitation_report") or {}).get("artifact_id") or "")
    known = {a["id"]: a for a in coverage.report_entries(coverage.project_reports(view, d.get("project_id", "")))[0]}
    if link is not None:
        known.update(report_assumptions([thaw(link.data).get("report") or {}]))
    return [dict(known.get(i) or {"id": i, "statement": None}) for i in ids]


def unvalidated_assumptions(data: Mapping[str, Any], assumptions: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """UNVALIDATED assumptions on a MANDATORY requirement: listed on the SPEC approval; the grant acknowledges each."""
    d = thaw(data)
    if d.get("priority") != "MANDATORY":
        return []
    ids = set(d.get("assumption_ids") or [])
    ids |= {a for a, rec in assumptions.items() if d["id"] in (rec.get("affects") or [])}
    return sorted(a for a in ids if (assumptions.get(a) or {}).get("validation_status", "UNVALIDATED") == "UNVALIDATED")


def spec_approval_request(data: Mapping[str, Any], assumptions: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Q01's `payload.approval` in WS-B's contract (asmh.policy approvals PAYLOAD_KEYS): kind, subject {type, id} and
    the UNVALIDATED assumptions to acknowledge, and who wrote the content: an author never approves it (FR-POL-06). What the approval binds is not sent: B's effect asks the subject's
    binds provider (`requirement_binds`), so the version and the content digest come from current state."""
    from asmh.req.review import requirement_authors
    d = thaw(data)
    return {"kind": "SPEC", "subject": {"type": "requirement", "id": d["id"]}, "authors": requirement_authors(d),
            "must_acknowledge": unvalidated_assumptions(d, assumptions)}


NOT_CURRENT = ("SUPERSEDED", "WITHDRAWN")       # requirement states that bind no approval (FR-GT-05)


def requirement_binds(view: Any, requirement_id: str) -> dict[str, Any] | None:
    """Binds provider for subject type `requirement` (WS-B make_effects / ApprovalGuards): a SPEC approval binds the
    requirement version, the digest of its content and clarifications (spec_binding) and the digest of the automated
    review (FR-RQ-07) attached to exactly that content, and the assumption records it cites (CP33-IR03). Any change to either makes the approval's binds digest stale
    (409 on grant, approval_current false).

    Checkpoint 13 C5: this provider runs inside EVERY Q01 transaction (B's approval.request(SPEC) effect), whatever
    path issued the command (the service, the API, the evaluation operator or a direct engine transition). With no
    review, or a review made for other content or another version, it returns None: the effect raises and Q01 does
    not commit, and an existing SPEC approval stops being current.

    FR-GT-05: a SUPERSEDED or WITHDRAWN requirement binds nothing, so its SPEC approval goes STALE when B's A04
    re-checks subjects (a new version is a new entity, so v1's own content never changes)."""
    p = view.projection("requirement", requirement_id)
    if p is None or p.state in NOT_CURRENT:
        return None
    d = thaw(p.data)
    if review_binding_problem(d) or content_problems(d):
        return None                     # FR-RQ-02: no priority or no criteria binds nothing, on every Q01 path
    digests = [spec_binding(d), record_digest(d["review"])]
    if assumed := cited_assumptions(view, d):
        digests.append(record_digest({"assumptions": assumed}))
    if not d.get("derived_from"):
        # CR-0021 section 10: the request coverage report is bound by its own digest; a report that no longer
        # describes the accepted request, the requirements or the owner resolutions makes the approval not current. V-TA-03: a
        # proposed next version of an approved requirement is not one of them until it is approved, and never if it is withdrawn
        from asmh.req import coverage
        cov = d["review"].get("coverage")
        if cov is None:
            if coverage.enabled() and coverage.accepted_request(view, d["project_id"]) is not None:
                return None                     # the pass is on: a review without its coverage report binds nothing
        else:
            if coverage.report_stale(view, d["project_id"], cov, of_approved=p.state == "APPROVED"):
                return None
            digests.append(record_digest(cov))
    return {"requirement_versions": [{"id": d["id"], "version": d["version"]}], "artifact_digests": digests}


# ----------------------------------------------------------------------------------------- human REQUIREMENT_REVIEW gate
# cp22 F-runtime-02 (owner decision 2026-12-18): readers over controller records only (C06.7, FR-RQ-13).

def current_review_set(view: Any, project_id: str, *, in_force: bool = False) -> tuple[list[dict[str, Any]], str | None, str]:
    """(set entries, stakeholder map digest or None, set digest) of the project's requirement set as it is now. `in_force`: without
    the proposed next version of an approved requirement, which changes nothing until it is approved (V-TA-03, CR-0083)."""
    from asmh.req import review as RV
    from asmh.req.withdrawal import standing
    members = [(p.state, p.data) for p in view.projections("requirement")
               if p.data.get("project_id") == project_id and RV.in_review_set(p.state, p.data)]
    if in_force:
        from asmh.req.coverage import pending_changes
        pending = pending_changes(view, project_id)
        members = [(state, d) for state, d in members if d.get("id") not in pending]
    entries = RV.set_entries(members, spec_binding, lambda d: cited_assumptions(view, d))
    m = view.projection(f"record:{RV.MAP_RECORD}", project_id)
    map_digest = thaw(m.data).get("digest") if m is not None else None
    return entries, map_digest, RV.set_digest(entries, map_digest, standing(view, project_id, entries))


def requirement_review_binds(view: Any, review_id: str) -> dict[str, Any] | None:
    """Binds provider for subject type `requirement_review` (the REVIEW approval of a human verdict record): the
    record and the set digest it was made for. None once the project's requirement set or stakeholder map changed, so
    the REVIEW approval cannot be granted and goes STALE (FR-GT-05). A proposed change of an approved requirement is no such change
    (V-TA-03): the review stays that of the set in force; `spec_quality_problem` never lets it approve the proposed version."""
    from asmh.req import review as RV
    p = view.projection(f"record:{RV.QUALITY_RECORD}", review_id)
    if p is None:
        return None
    rec = thaw(p.data)
    if rec.get("set_digest") not in (current_review_set(view, rec.get("project_id", ""), in_force=f)[2] for f in (False, True)):
        return None
    return {"artifact_digests": [RV.review_binding(rec)]}


def spec_quality_problem(view: Any, requirement_id: str, approver: str | None = None, *,
                         other_person: Callable[[str, str], str | None] | None = None) -> str | None:
    """Why SPEC approval of this requirement is blocked by the independent requirement-quality review (C06.7,
    FR-RQ-13; cp22 F-runtime-02), or None. Needed: the review the requirement names (`quality_review`) is the
    recorded one, made for the project's CURRENT requirement set and stakeholder map, covering this requirement at its
    current content, with a verdict on every item and every verdict PASS, decided by a human who is no author of the
    set and no simulated stakeholder, whose REVIEW approval of exactly that record is GRANTED by that same human. A
    simulated stakeholder never grants the SPEC approval either (`approver`). `other_person(who, author)`: why the owner's register does not show
    them to be two people now (V-ZA-02); without it nobody is shown to be another person than a human author."""
    from asmh.req import review as RV
    p = view.projection("requirement", requirement_id)
    if p is None:
        return f"no requirement {requirement_id}"
    d = thaw(p.data)
    pid = d.get("project_id", "")
    m = view.projection(f"record:{RV.MAP_RECORD}", pid)
    smap = thaw(m.data).get("map") if m is not None else None
    if approver is not None and named_in(approver, RV.simulated_stakeholders(smap)):
        return f"{approver} is a simulated stakeholder: a simulated persona never approves anything (C06.7)"
    if approver is not None and named_in(approver, RV.requirement_authors(d)):
        return f"{approver} wrote {requirement_id}: an author never approves it (FR-POL-06)"
    author = RV.human_author(d)
    if author and approver is not None and (why := not_shown(other_person, approver, author)):
        return f"{why} (FR-POL-06, CR-0083)"
    ptr = d.get("quality_review")
    if not isinstance(ptr, Mapping) or not isinstance(ptr.get("review_id"), str):
        return f"no independent requirement-quality review (REQUIREMENT_REVIEW) of {requirement_id} (C06.7)"
    r = view.projection(f"record:{RV.QUALITY_RECORD}", ptr["review_id"])
    if r is None or record_digest(thaw(r.data)) != ptr.get("digest"):
        return f"the requirement-quality review {ptr['review_id']} named by {requirement_id} is not the recorded one"
    rec = thaw(r.data)
    if rec.get("project_id") != pid or rec.get("assurance_type") != "REQUIREMENT_REVIEW":
        return "the requirement-quality review is not a REQUIREMENT_REVIEW of this project"
    if rec.get("status") != "DECIDED":
        return "the requirement-quality review is not decided by its reviewer (an open review is never a pass)"
    if smap is None:
        return "no stakeholder map recorded at discovery (C06.7)"
    if current_review_set(view, pid)[2] != rec.get("set_digest"):
        return "the requirement set or the stakeholder map changed since the requirement-quality review: it is stale"
    mine = [e for e in rec.get("set") or () if e.get("id") == requirement_id]
    if len(mine) != 1 or mine[0].get("spec_binding") != spec_binding(d):
        return f"the requirement-quality review does not cover {requirement_id} at its current content"
    items = list(rec.get("items") or ())
    ids = [e["id"] for e in rec.get("set") or ()]
    if not items or sorted(items) != sorted(RV.quality_items(ids)):
        return "the requirement-quality review does not list every 29148 item of the set"
    bad = RV.verdict_problems(items, rec.get("verdicts") or {})
    if bad:
        return f"the requirement-quality review is incomplete: {bad[:3]}"
    defects = RV.verdict_defects(items, rec.get("verdicts") or {})
    if defects:
        return f"requirement-quality defects block SPEC approval: {dict(list(defects.items())[:3])}"
    reviewer = rec.get("reviewer") or {}
    authors = RV.barred(rec)
    if reviewer.get("kind") != "human" or not reviewer.get("id") or named_in(reviewer["id"], authors) \
            or named_in(reviewer["id"], RV.simulated_stakeholders(smap)):
        return "the requirement-quality reviewer is not a human independent of the authors"
    if author and (why := not_shown(other_person, reviewer["id"], author)):
        return f"the requirement-quality reviewer is not shown to be independent now: {why} (CR-0083); {way_on(requirement_id)}"
    want = RV.review_binding(rec)
    for a in view.projections("approval"):
        ad = a.data
        subj = ad.get("subject") or {}
        if (a.state == "GRANTED" and ad.get("kind") == "REVIEW" and ad.get("project_id") == pid
                and subj.get("type") == RV.QUALITY_SUBJECT and subj.get("id") == ptr["review_id"]
                and want in list((ad.get("binds") or {}).get("artifact_digests") or ())
                and (ad.get("approver") or {}).get("id") == reviewer["id"]):
            return None
    return "the requirement-quality review is not GRANTED (REVIEW approval) by its reviewer for the current binding"


def way_on(requirement: str) -> str:
    """What to do with a change whose review does not count any more: a review is given once, so nobody can repeat it (V-WAA-01)."""
    return (f"unless the register is put right, an owner withdraws {requirement} (owner operation REQUIREMENT_CHANGE / withdraw, targets "
            "requirement, reason) and the change is proposed again")


def not_shown(other_person: Callable[[str, str], str | None] | None, who: str, author: str) -> str | None:
    return f"no register says whether {who} is another person than {author}" if other_person is None else other_person(who, author)


def review_binding_problem(data: Mapping[str, Any]) -> str | None:
    """Why the requirement's attached automated review is not the review of its exact current version, or None."""
    d = thaw(data)
    review = d.get("review")
    if not isinstance(review, Mapping) or "rounds" not in review:
        return "no automated review report attached"
    if d.get("review_binding") != spec_binding(d):
        return f"the attached review was made for other content than version {d.get('version')}"
    if d["id"] not in (d.get("review_set") or [d["id"]]):
        return "the attached review does not cover this requirement"
    return None


def spec_grant_problems(grant: Mapping[str, Any], data: Mapping[str, Any], state: str,
                        assumptions: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Checks a SPEC grant (K5 api/approval-grant) against the requirement version it approves (Q02 guard text):
    the requirement is PROPOSED, the grant binds its current content, and every UNVALIDATED assumption on a
    MANDATORY requirement is acknowledged."""
    issues = k5().issues("api/approval-grant.schema.json", thaw(grant))
    if issues:
        return [f"grant invalid: {issues[:2]}"]
    errs = []
    if state != "PROPOSED":
        errs.append(f"requirement is {state}, not PROPOSED")
    if grant["expected_binds_digest"] != spec_binding(data):
        errs.append("grant binds other content than the current requirement version")
    missing = sorted(set(unvalidated_assumptions(data, assumptions)) - set(grant.get("acknowledged_assumptions") or []))
    if missing:
        errs.append(f"unvalidated assumptions not acknowledged: {missing}")
    return errs


def spec_submit_problems(data: Mapping[str, Any], state: str, review: Mapping[str, Any] | None,
                         elicitation_report: Mapping[str, Any] | None) -> list[str]:
    """Q01 guard text: criteria linted, automated review report attached, no BLOCKING ambiguity open in the linked
    elicitation report, every value sourced or an assumption (checked at draft), and no open requirement-quality
    defect from the independent review (C06.7)."""
    d = thaw(data)
    errs = []
    if state != "DRAFT":
        errs.append(f"requirement is {state}, not DRAFT")
    content = content_problems(d)
    if content:
        errs.append(f"requirement content is not a valid K5 requirement (FR-RQ-02): {content[:3]}")
    if not d.get("criteria") or d.get("lint_errors"):
        errs.append(f"criteria missing or lint errors: {d.get('lint_errors')}")
    if not review:
        errs.append("no automated review report attached")
    if d.get("elicitation_report") and elicitation_report is None:
        errs.append("the linked elicitation report must be supplied (resolved by its reference)")
    blocking = blocking_open(elicitation_report) if elicitation_report is not None else (
        ["recorded on the requirement"] if d.get("blocking_ambiguity") else [])
    if blocking:
        errs.append(f"BLOCKING ambiguity open: {blocking}")
    if d.get("quality_defects"):
        errs.append(f"requirement-quality defects open: {d['quality_defects']}")
    cov = (review or {}).get("coverage") if isinstance(review, Mapping) else None
    if isinstance(cov, Mapping) and cov.get("verdict") != "PASS":
        # CR-0021 section 9: SPEC submit is blocked while request coverage has a finding or an unresolved owner item
        errs.append("request coverage incomplete (CR-0021): "
                    + "; ".join(f.get("message", "") for f in (cov.get("findings") or [])[:6]))
    if "derived_from" in d and not d.get("needs_spec_approval"):
        errs.append("derived child within parent scope: settled by REQUIREMENT_REVIEW and Q06, not by Q01")
    return errs


# ----------------------------------------------------------------------------------------- versions and clarifications

def new_version(old: Mapping[str, Any], old_state: str, *, new_id: str, task: Mapping[str, Any],
                body: Mapping[str, Any], reports: Iterable[Mapping[str, Any]] = (), created_at: str,
                elicitation_report: Mapping[str, Any] | None = None, elicitation_ref: Mapping[str, str] | None = None) -> dict[str, Any]:
    """A changed requirement is a new DRAFT entity superseding an APPROVED one; it needs Q01 and a SPEC approval,
    and only once it is APPROVED may the old version take Q04 (kernel propose_requirement_version)."""
    if old_state != "APPROVED":
        raise ValidationError(f"{old['id']} is {old_state}; only an APPROVED version can be superseded")
    data = requirement_draft(req_id=new_id, project_id=old["project_id"], task=task, body=body, reports=reports,
                             created_at=created_at, version=int(old["version"]) + 1, supersedes=old["id"],
                             elicitation_report=elicitation_report, elicitation_ref=elicitation_ref,
                             data_class=old.get("data_class", "SPEC"))
    return {**data, "clarifications": kept_clarifications(old, data)}


def kept_clarifications(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[dict[str, Any]]:
    """FR-04-7: the owner's answers recorded on `old`, for its revision or next version `new`: an answer is applied once, so what is left
    out here is lost. Each keeps its author; it names a criterion only while that criterion reads the same."""
    o = thaw(old)
    said = {tuple(c[k] for k in ("given", "when", "then")): c["id"] for c in reversed(new["acceptance_criteria"])}
    now = {c["id"]: said.get(tuple(c[k] for k in ("given", "when", "then"))) for c in o["acceptance_criteria"]}
    return [{**c, "criterion": now.get(c.get("criterion"))}
            for c in [*(o.get("clarifications") or []), *([o["pending_change"]] if o.get("pending_change") else [])]]


def clarification(data: Mapping[str, Any], state: str, *, task: Mapping[str, Any], body: Mapping[str, Any],
                  consultation: Mapping[str, Any]) -> dict[str, Any]:
    """`requirement.clarify` (kernel commit_requirement_clarify): rests on an ANSWERED consultation asked by this
    task about this requirement, applied once. On DRAFT/PROPOSED the clarification is recorded on the requirement
    (a PROPOSED version's SPEC binding changes, so a grant for the old content no longer matches); on APPROVED it
    becomes a pending change, which P06 (change_needed) reads. Returns the new entity data."""
    check_proposer("requirement.clarify", task["role"], task["kind"])
    b = _body("requirement.clarify", body)
    d = thaw(data)
    errs = []
    if consultation.get("status") != "ANSWERED":
        errs.append("requirement.clarify needs an ANSWERED consultation")
    elif (consultation.get("requirement_ref") or {}).get("id") != d["id"] or consultation.get("task") != task["id"]:
        errs.append("the consultation was not asked by this task about this requirement")
    elif consultation.get("used"):
        errs.append("the consultation answer was already applied")
    if b["requirement_ref"] != {"id": d["id"], "version": d["version"]}:
        errs.append("requirement.clarify names a requirement version that is not current")
    if b.get("criterion_ref") and b["criterion_ref"] not in d.get("criteria", []):
        errs.append(f"criterion {b['criterion_ref']} is not in {d['id']}")
    if state in ("SUPERSEDED", "WITHDRAWN"):
        errs.append(f"requirement is {state}")
    if errs:
        raise ValidationError("; ".join(errs))
    clar = {"consultation": b["consultation_id"], "answer": consultation["answer"], "text": b["clarification"],
            "criterion": b.get("criterion_ref"), "by_task": task["id"]}
    if state == "APPROVED":
        d["pending_change"] = clar
    else:
        d["clarifications"] = list(d.get("clarifications") or []) + [clar]
    return d


# ----------------------------------------------------------------------------------------- guards (predicates C06 owns)

def _data(ctx: GuardContext) -> dict[str, Any]:
    return thaw(ctx.entity.data)


def criteria_linted(ctx: GuardContext):
    d = _data(ctx)
    return (bool(d.get("criteria")) and not d.get("lint_errors"), "criteria missing or lint errors")


def no_blocking_ambiguity(ctx: GuardContext):
    d = _data(ctx)
    if d.get("blocking_ambiguity"):
        return (False, "blocking ambiguity open")
    open_ = project_blocking_open(ctx.view, d.get("project_id") or ctx.command.project_id)
    return (not open_, f"blocking ambiguity open in the project's elicitation report: {open_}")


def parent_approved_current(ctx: GuardContext):
    df = _data(ctx).get("derived_from") or {}
    ref = df.get("parent") or {}
    p = ctx.view.projection("requirement", ref.get("id", "")) if ref else None
    ok = (p is not None and p.state == "APPROVED" and thaw(p.data).get("version") == ref.get("version")
          and not thaw(p.data).get("stale"))
    return (ok, "parent not APPROVED at the derived version")


def derivation_within_parent_scope(ctx: GuardContext):
    d = _data(ctx)
    df = d.get("derived_from") or {}
    ok = df.get("adds_behaviour") is False and (d.get("scope_review") or {}).get("within_scope") is True
    if not ok:
        return (False, "derived requirement adds behaviour or its scope is not confirmed by an independent review: "
                       "needs Q01 and SPEC approval")
    # owner decision 10 (FR-VR-17): the four derivation_scope items, recomputed in the transition's own transaction
    # from the committed child and its committed parent version (a stored verdict is never trusted)
    from asmh.req import derivation_scope
    ref = df.get("parent") or {}
    p = ctx.view.projection("requirement", ref.get("id", "")) if isinstance(ref, Mapping) and ref else None
    scope = derivation_scope.check_record(d, thaw(p.data) if p is not None else None)
    return (scope["passed"], "derivation_scope rubric (owner decision 10) fails: "
            + "; ".join(derivation_scope.failed_items(scope)))


def change_needed(ctx: GuardContext):
    """P06 (kernel change_needed): a requirement of the project is SUPERSEDED or WITHDRAWN, or an APPROVED one has a
    recorded pending change (an applied consultation answer)."""
    pid = ctx.command.project_id
    return (any(p.data.get("project_id") == pid and (p.state in ("SUPERSEDED", "WITHDRAWN") or p.data.get("pending_change"))
                for p in ctx.view.projections("requirement")),
            "no superseded, withdrawn or changed requirement")


REQUIREMENT_GUARDS = {"criteria_linted": criteria_linted, "no_blocking_ambiguity": no_blocking_ambiguity,
                      "parent_approved_current": parent_approved_current,
                      "derivation_within_parent_scope": derivation_within_parent_scope,
                      "change_needed": change_needed}


def derived_approver(view: Any, cmd: Any, cur: Any, data: Mapping[str, Any]) -> dict | None:
    """FR-DT-01 (K5 requirement: an APPROVED requirement records its approver): the engine's state recorder of Q06. A
    derived requirement settled within its parent's scope is approved under the parent's approval: its approver is the
    human who confirmed the scope (scope_review.decided_by, kind human) or else the approver of the APPROVED parent
    version it derives from (parent_approved_current checks that version). None: nothing recorded (K5 refuses)."""
    d = thaw(data)
    by = (d.get("scope_review") or {}).get("decided_by")
    if isinstance(by, Mapping) and by.get("kind") == "human" and isinstance(by.get("id"), str):
        return {"approver": {"id": by["id"], "kind": "human"}}
    ref = (d.get("derived_from") or {}).get("parent") or {}
    parent = view.projection("requirement", ref.get("id", "")) if isinstance(ref, Mapping) and ref else None
    ap = None if parent is None or parent.state != "APPROVED" else thaw(parent.data).get("approver")
    return {"approver": ap} if isinstance(ap, Mapping) else None


REQUIREMENT_RECORDERS = {"Q06": derived_approver}
