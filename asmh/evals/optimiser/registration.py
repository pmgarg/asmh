"""What the evaluation is made of, registered by an owner and not by the optimiser (FR-EV-05, FR-EV-14, FR-EV-16; CR-0180 points 4 and 6).

An evaluation registration names, for one project: the task classes that the harness serves, the pinned models, the trials, the token cap and the money, and
every training and validation task with its class, the digest of its manifest, who wrote it, who reviewed its tests and who signed that review. A current owner of the project signs it with
their OWNER_APPROVER key. The optimiser chooses a change and its predictions; everything else of a plan is worked out from this document (`derived`), by the
optimiser and again by the evaluation service. A later version replaces it, and nothing that rests on an older one goes on.

Those three roles are rows {"id", "kind", "people"}, and three different people may stand there: whoever looked at the tests is `tests_reviewed_by`, whoever put a key
under that review is `review_signed_by` (empty: no signed review exists). `people` names every human who contributed materially, for an agent the people behind it."""
from __future__ import annotations

from typing import Any, Mapping

from asmh.core.api import PolicyDenied, record_digest, thaw
from asmh.evals.optimiser.manifest import K_MIN
from asmh.evals.optimiser.records import ProjectRecords
from asmh.evals.reviewers import OWNER_APPROVER, ReviewerTrust

STATEMENT = "asmh-evaluation-registration/1"
FIELDS = frozenset({"statement", "project_id", "version", "classes", "models", "trials", "token_cap", "budget_usd", "tasks"})
ROLES = ("written_by", "tests_reviewed_by", "review_signed_by")
TASK_FIELDS = frozenset({"set", "manifest_digest", "task_class", *ROLES})
WORK = ("diagnosis", "round")
SETS = ("TRAINING", "VALIDATION")                        # sealed tasks are registered elsewhere and never named here
KINDS = ("human", "agent", "service")


def _names(x: Any, least: int) -> bool:
    return isinstance(x, (list, tuple)) and len(x) >= least and all(isinstance(n, str) and n.strip() for n in x) and len(set(x)) == len(x)


def _amount(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and 0 < x < float("inf")


def _contributors(rows: Any) -> bool:
    return isinstance(rows, (list, tuple)) and all(isinstance(r, Mapping) and set(r) == {"id", "kind", "people"} and r["kind"] in KINDS and _names([r["id"]], 1)
                                                   and _names(r["people"], 0) for r in rows)


def problems(body: Any) -> list[str]:
    if not isinstance(body, Mapping) or set(body) != FIELDS or body["statement"] != STATEMENT:
        return [f"an evaluation registration holds exactly {sorted(FIELDS)}"]
    out = []
    if type(body["version"]) is not int or body["version"] < 1:
        out.append("a registration has a version, counted from 1")
    if not _names(body["classes"], 1):
        out.append("it names every task class that the harness serves, each once")
    if not _names(body["models"], 2):
        out.append("it names the pinned model and at least a second one for the transfer")
    if not isinstance(body["trials"], Mapping) or set(body["trials"]) != set(WORK) or not all(type(n) is int and n >= K_MIN for n in body["trials"].values()):
        out.append(f"at least {K_MIN} trials of each task in each {' and '.join(WORK)} (P22)")
    if not _amount(body["token_cap"]):
        out.append("it fixes the token cap")
    if not isinstance(body["budget_usd"], Mapping) or set(body["budget_usd"]) != set(WORK) or not all(map(_amount, body["budget_usd"].values())):
        out.append(f"it fixes the money for {' and '.join(WORK)}")
    tasks = body["tasks"]
    if not isinstance(tasks, Mapping) or not all(isinstance(t, Mapping) and set(t) == TASK_FIELDS for t in tasks.values()):
        return out + [f"each task is registered with exactly {sorted(TASK_FIELDS)}"]
    if {t["set"] for t in tasks.values()} != set(SETS):
        out.append("it names training and validation tasks, and no others")
    for name, t in tasks.items():
        if t["task_class"] not in body["classes"]:
            out.append(f"{name}: {t['task_class']!r} is no class of the harness")
        if not isinstance(t["manifest_digest"], str) or not t["manifest_digest"].startswith("sha256:"):
            out.append(f"{name}: no digest of its manifest")
        if not all(_contributors(t[r]) for r in ROLES) or not t["written_by"]:
            out.append(f"{name}: who wrote it, reviewed its tests and signed that review is not stated as id, kind and people")
    return out


def reference(body: Mapping[str, Any]) -> dict[str, Any]:
    return {"version": body["version"], "digest": record_digest(thaw(body))}


def in_force(signed: Any, trust: ReviewerTrust, records: ProjectRecords) -> dict[str, Any]:
    """The body of a registration that a CURRENT owner of this project signed. After the project went to another owner, the new one signs."""
    body = signed.get("body") if isinstance(signed, Mapping) else None
    if not isinstance(body, Mapping) or body.get("statement") != STATEMENT:
        raise PolicyDenied("no evaluation registration of an owner: the classes, models and limits of an evaluation are not the optimiser's to choose")
    trust.verify(signed.get("signer"), OWNER_APPROVER, signed.get("key_id") or "", thaw(body), signed.get("signature"), STATEMENT)
    if body.get("project_id") != records.project_id:
        raise PolicyDenied("the evaluation registration is about another project")
    if signed["signer"] not in records.owners():
        raise PolicyDenied(f"{signed['signer']} is no owner of this project")
    if why := problems(body):
        raise PolicyDenied("the evaluation registration is refused", issues=why)
    return thaw(body)


def tasks_of(body: Mapping[str, Any], set_: str) -> list[str]:
    return sorted(t for t, row in body["tasks"].items() if row["set"] == set_)


def derived(body: Mapping[str, Any]) -> dict[str, Any]:
    """Every part of a plan that is not the change itself."""
    return {"registration": reference(body), "training_tasks": tasks_of(body, "TRAINING"), "validation_tasks": tasks_of(body, "VALIDATION"), "classes": sorted(body["classes"]),
            "task_classes": {t: row["task_class"] for t, row in body["tasks"].items()}, "trials": body["trials"]["round"], "models": list(body["models"]),
            "token_cap": body["token_cap"], "budget_usd": body["budget_usd"]["round"]}
