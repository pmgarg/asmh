"""Full product discovery at submission (S3.2.1; FR-RQ-05; LLD C07.2 to C07.4). Runs from phase 3, after the phase 1 checks
of `asmh.req` (`discovery_submission`: K5 validity, references, the accepted request), never instead of them.

`review_report` decides one submitted report on committed state. It refuses a report its author can correct, naming what to
change; what only the product owner can judge is not refused but handed to them:

* `must_acknowledge`: every assumption nobody confirmed. The DISCOVERY approval cannot be granted without naming each.
* `summary`: shown with the approval: those assumptions (HIGH risk first), open questions, contradictions, research seeds, the
  answers behind each confirmed assumption, the sources this plane cannot find and the personas no assumption covers.

An agent writes the whole report, `validated_by` included, so a CONFIRMED or REJECTED assumption counts only when it cites an
answered question of this project (its consultation id as `source_refs[].source_id`) that the named person answered. The answer
itself is committed by the owner's authenticated operation, not by the agent.
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import ValidationError, record_digest, thaw
from asmh.discovery.report import approval_summary, full_problems


def answered_questions(view: Any, project_id: str) -> dict[str, dict[str, Any]]:
    """Consultation id -> the question a person answered, of every task of the project."""
    return {cid: {"question": r["question"], "answer": r["answer"], "answered_by": r["answered_by"]}
            for t in view.projections("task") if t.data.get("project_id") == project_id
            for cid, r in (thaw(t.data).get("consultations") or {}).items()
            if r.get("status") == "ANSWERED" and (r.get("answered_by") or {}).get("kind") == "human"}


def _sources(assumption: Mapping[str, Any]) -> list[str]:
    return [s["source_id"] for s in assumption.get("source_refs") or ()]


def _decided_by_a_person(report: Mapping[str, Any], answers: Mapping[str, Mapping[str, Any]]) -> tuple[list[str], list[dict]]:
    problems, shown = [], []
    for a in report["assumptions"]:
        if a["validation_status"] == "UNVALIDATED":
            continue
        who = (a.get("validated_by") or {}).get("id")
        mine = [answers[s] for s in _sources(a) if s in answers and answers[s]["answered_by"].get("id") == who]
        if not mine:
            problems.append(f"assumption {a['id']} is {a['validation_status']}, but it cites no question of this project that {who} "
                            "answered: name the consultation id in source_refs, or leave it UNVALIDATED for the owner")
        shown += [{"id": a["id"], "statement": a["statement"], "status": a["validation_status"], "question": m["question"],
                   "answer": m["answer"], "answered_by": who} for m in mine]
    return problems, shown


def _version_problem(report: Mapping[str, Any], current: Mapping[str, Any] | None) -> list[str]:
    """C07.3: another content is another version, so an approved or refused report is never rewritten under its own number."""
    if not current or record_digest(dict(current)) == record_digest(dict(report)) or report["version"] == current["version"] + 1:
        return []
    return [f"the project already has discovery report version {current['version']}: a changed report is version {current['version'] + 1}, "
            f"not {report['version']}"]


def review_report(view: Any, project_id: str, report: Mapping[str, Any]) -> dict[str, Any]:
    """{"must_acknowledge", "summary"} of a report that may be put before the product owner; ValidationError otherwise."""
    rep = thaw(report)
    project = view.projection("project", project_id)
    current = None if project is None else thaw(project.data).get("discovery_report")
    answers = answered_questions(view, project_id)
    unproven, confirmed = _decided_by_a_person(rep, answers)
    problems = [*full_problems(rep), *unproven, *_version_problem(rep, current)]
    if problems:
        raise ValidationError("discovery report refused: " + "; ".join(problems))
    known = {rep["request_ref"]["artifact_id"], *answers}
    if index := (rep.get("brownfield_baseline") or {}).get("index_ref"):
        known.add(index["artifact_id"])
    covered = {x for a in rep["assumptions"] for x in a["affects"]}
    summary = {**approval_summary(rep), "confirmed_assumptions": confirmed,
               "sources_not_found": sorted({s for a in rep["assumptions"] for s in _sources(a)} - known),
               "personas_without_an_assumption": sorted({u["persona"] for u in rep["users"]} - covered)}
    return {"must_acknowledge": [a["id"] for a in summary["unvalidated_assumptions"]], "summary": summary}
