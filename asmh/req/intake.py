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

from asmh.core.api import ValidationError, record_digest, thaw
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
    issues = [str(i) for i in k5().issues("artifacts/discovery-report.schema.json", rep)]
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


def discovery_submission(*, task: Mapping[str, Any], body: Mapping[str, Any], project_state: str,
                         brownfield: bool) -> dict[str, Any]:
    """Validates a `discovery_report.submit`; returns the report and the DISCOVERY approval request it needs."""
    check_proposer("discovery_report.submit", task["role"], task["kind"])
    b = thaw(body)
    issues = k5().issues("proposals/discovery-report-submit.schema.json", b)
    if issues:
        raise ValidationError(f"discovery_report.submit body invalid: {issues[:3]}")
    if project_state not in ("INTAKE", "DISCOVERY"):
        raise ValidationError(f"project is {project_state}: the discovery report was approved at P02 and is frozen")
    errs = discovery_problems(b["report"], brownfield=brownfield)
    if errs:
        raise ValidationError("; ".join(errs))
    return {"report": b["report"], "binds_digest": record_digest(b["report"])}
