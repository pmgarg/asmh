"""Structured consultation and the minimal discovery report (S1.7.3, S1.7.5; FR-RQ-06, FR-RQ-10; LLD C06.4, C07).

Pure checks over controller-owned records; `RequirementsService` (service.py) commits them.

* A consultation cites the requirement version (and criterion) it is about; the requirement must exist and be the
  current version, the criterion must belong to it. A blocking consultation suspends the run (T07 with R05, reason
  CONSULTATION). Only an authenticated human answers, with one of the offered options; the answer is applied once,
  through `requirement.clarify` (records.clarification).
* The minimal discovery report (phase 1, C07 minimal path) must satisfy K5 discovery-report, name only known
  personas in journeys and only known journeys and metrics in requirement seeds, and, for a brownfield project,
  reference the repository baseline index. It can be submitted only while the project is in INTAKE or DISCOVERY
  (frozen after P02). The DISCOVERY approval binds the report digest.
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest, thaw
from asmh.discovery.api import REPORT_SCHEMA, SUBMIT_SCHEMA, schema_issues
from asmh.req.records import check_proposer
from asmh.schemas import k5


def consultation_record(*, consultation_id: str, task: Mapping[str, Any], run_id: str | None,
                        body: Mapping[str, Any], requirement: Mapping[str, Any] | None,
                        requirement_state: str | None) -> dict[str, Any]:
    check_proposer("consultation.request", task["role"], task["kind"])
    b = thaw(body)
    issues = k5().issues("proposals/consultation-request.schema.json", b)
    if issues:
        raise ValidationError(f"consultation.request body invalid: {issues[:3]}")
    errs = []
    if len(set(b["options"])) != len(b["options"]):
        errs.append("options must be distinct")
    ref = b.get("requirement_ref")
    if b.get("criterion_ref") and not ref:
        errs.append("a criterion_ref needs its requirement_ref")
    if ref:
        if requirement is None:
            errs.append(f"requirement {ref['id']} unknown")
        else:
            if requirement["version"] != ref["version"] or requirement_state in ("SUPERSEDED", "WITHDRAWN"):
                errs.append(f"requirement {ref['id']} v{ref['version']} is not the current version")
            if b.get("criterion_ref") and b["criterion_ref"] not in requirement.get("criteria", []):
                errs.append(f"criterion {b['criterion_ref']} is not in {ref['id']}")
    if errs:
        raise ValidationError("; ".join(errs))
    return {"id": consultation_id, "task": task["id"], "run": run_id, "question": b["question"],
            "options": list(b["options"]), "blocking": bool(b["blocking"]), "requirement_ref": ref,
            "criterion_ref": b.get("criterion_ref"), "status": "OPEN", "used": False}


def question_digest(record: Mapping[str, Any]) -> str:
    """What a signed answer names (RUN-05): the question exactly as it was asked. The record's later fields (its approval, the
    answer) are not in it."""
    r = thaw(record)
    return record_digest({k: r.get(k) for k in ("id", "task", "question", "options", "blocking", "requirement_ref",
                                                "criterion_ref")})


def answer_consultation(record: Mapping[str, Any], *, choice: str, principal: Mapping[str, str],
                        changes_scope: bool = False, at: str) -> dict[str, Any]:
    """A human owner answers with one of the options (kernel answer_consultation)."""
    r = thaw(record)
    if r["status"] != "OPEN":
        raise ValidationError(f"consultation {r['id']} is {r['status']}")
    if principal.get("kind") != "human":
        raise ValidationError("only an authenticated human answers a consultation")
    if choice not in r["options"]:
        raise ValidationError(f"answer {choice!r} is not one of the options {r['options']}")
    r.update(status="ANSWERED", answer=choice, answered_by=dict(principal), answered_at=at,
             changes_scope=bool(changes_scope))
    return r


def discovery_problems(report: Mapping[str, Any], *, brownfield: bool) -> list[str]:
    rep = thaw(report)
    issues = schema_issues(REPORT_SCHEMA, rep, rep)
    if issues:
        return [f"discovery report invalid: {issues[:3]}"]
    errs = []
    personas = {u["persona"] for u in rep["users"]}
    journeys = {j["id"] for j in rep["journeys"]}
    metrics = {m["id"] for m in rep["success_metrics"]}
    for j in rep["journeys"]:
        if j["persona"] not in personas:
            errs.append(f"journey {j['id']} names unknown persona {j['persona']!r}")
    for s in rep.get("requirement_seeds") or []:
        bad = sorted(set(s["journey_ids"]) - journeys) + sorted(set(s["metric_ids"]) - metrics)
        if bad:
            errs.append(f"requirement seed {s['title']!r} names unknown journeys or metrics {bad}")
    if brownfield and not rep.get("brownfield_baseline"):
        errs.append("brownfield project: the discovery report must reference the repository baseline index")
    return errs


def request_ref_for(record_id: str, data: Mapping[str, Any]) -> dict[str, str]:
    """The K5 artifactRef {artifact_id, digest} of a record:project_request with this id and committed data (the
    data as stored, with its project_id): digest = record_digest(data)."""
    return {"artifact_id": record_id, "digest": record_digest(thaw(data))}


def request_ref_of(record: Any) -> dict[str, str]:
    """The K5 artifactRef of an accepted record:project_request projection: {artifact_id, digest}; the digest is
    the record digest of the record's committed data (what the project's `request_ref` and every citation bind)."""
    return request_ref_for(record.entity_id, record.data)


def accepted_request_problem(project_id: str, project_data: Mapping[str, Any], record: Any) -> str | None:
    """Why the project's request_ref does not name its current ACCEPTED request, or None. `record` is the
    record:project_request projection the ref names (None when it does not exist)."""
    ref = dict(project_data.get("request_ref") or {})
    if set(ref) != {"artifact_id", "digest"}:
        return "the project has no accepted request reference {artifact_id, digest}"
    if record is None or record.entity_id != ref["artifact_id"]:
        return f"the project's request {ref.get('artifact_id')} does not exist"
    if record.data.get("project_id") != project_id or record.data.get("status") != "ACCEPTED":
        return f"request {record.entity_id} is not this project's ACCEPTED request"
    if request_ref_of(record) != ref:
        return f"request {record.entity_id} changed after it was accepted (digest mismatch)"
    return None


def discovery_submission(*, task: Mapping[str, Any], body: Mapping[str, Any], project_state: str,
                         brownfield: bool, accepted_request: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Validates a `discovery_report.submit`; returns the report and the DISCOVERY approval request it needs.
    `accepted_request` is the project's verified request_ref (accepted_request_problem): the report must cite exactly
    it; none (no verified accepted request) refuses (fail closed)."""
    check_proposer("discovery_report.submit", task["role"], task["kind"])
    b = thaw(body)
    rep = b.get("report") if isinstance(b, Mapping) else None
    issues = schema_issues(SUBMIT_SCHEMA, rep if isinstance(rep, Mapping) else {}, b)
    if issues:
        raise ValidationError(f"discovery_report.submit body invalid: {issues[:3]}")
    if project_state not in ("INTAKE", "DISCOVERY"):
        raise ValidationError(f"project is {project_state}: the discovery report was approved at P02 and is frozen")
    errs = discovery_problems(b["report"], brownfield=brownfield)
    if errs:
        raise ValidationError("; ".join(errs))
    if not accepted_request:
        raise PolicyDenied("the project has no verified accepted request: a discovery report cannot bind one")
    if dict(b["report"].get("request_ref") or {}) != dict(accepted_request):
        raise ValidationError(f"the discovery report cites request {b['report'].get('request_ref')}, not the "
                              f"project's accepted request {dict(accepted_request)}")
    return {"report": b["report"], "binds_digest": record_digest(b["report"])}
