"""The ``build_job`` port of VerificationController.work for IMPLEMENTATION and REPAIR tasks (C13.2, K2 T12).

``build_jobs(...)`` returns ``fn(request) -> verify_task keyword arguments | None`` derived from committed state only:

* candidate: the commit of the task's CURRENT run result (the builder run that moved it to VERIFYING); candidate_run = that
  run; verifying_run = a fresh run id of the controller's own job (separation, FR-VR-07);
* repo: ``repo_of(task data)`` (A: the increment workspace repository of the task);
* expected (C13.2): every test obligation of the CURRENT design compilation that covers one of the task's criteria; tier 2
  obligations require controller observation (CONTROLLER_OBSERVED evidence, black-box or controller-decided), every
  covering obligation is mandatory. A build task with criteria that no obligation covers gets an EMPTY expected set, which
  T12 refuses (INV-14: design incomplete), so it is returned rather than hidden;
* plan: task id, kind, risk class, criteria, the builder's claims (a K1 claim string supports exactly the one task
  criterion whose id it names; any other claim stays an unsupported-claim gap, which blocks T12), and the product's build and test interface from
  ``product_of(project_id)`` ({build_command, service_command, service_port, pythonpath, timeout_s}: the controller's
  trusted runtime configuration, never the candidate's);
* requirement_versions: the task's requirement refs; suite: {suite_id, digest} of the project's protected store.

Returns None (the worker reports WAITING, nothing recorded) while any input is missing: no run result with a commit, no
repo, no design compilation, no protected store or no product configuration.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record
from asmh.core.api import ReadView, new_id, thaw
from asmh.verify.obligations import expected_obligations
from asmh.verify.service import VerificationPlan
from asmh.verify.test_jobs import _compilation

SUITE_ID = "protected"
BUILDER_KINDS = ("IMPLEMENTATION", "REPAIR")


def default_run_result(view: Any, task: Mapping, run_id: str) -> Mapping | None:
    """The K1 run result recorded on the task's current execution run (``result`` in its data), if any."""
    p = view.projection("execution_run", run_id) if run_id else None
    if p is None:
        return None
    d = thaw(p.data)
    r = d.get("result")
    return r if isinstance(r, Mapping) else None


def claims_of(result: Mapping, criteria) -> tuple[dict, ...]:
    """K1 claims are strings. A claim names the criterion it claims by its id (``req_<ULID>.AC<n>``); a claim that names
    none of the task's criteria cannot be supported by any result and stays a gap (C13.2 unsupported claims)."""
    out = []
    for c in result.get("claims") or []:
        text = str(c)
        named = [k for k in criteria if k in text]
        out.append({"text": text, "criterion": named[0] if len(named) == 1 else None})
    return tuple(out)


def build_jobs(engine: Any, *, repo_of: Callable[[Mapping], Any], product_of: Callable[[str], Mapping | None],
               protected_store_of: Callable[[str], Any],
               run_result_of: Callable[[Any, Mapping, str], Mapping | None] = default_run_result
               ) -> Callable[[Mapping], dict | None]:
    def job(request: Mapping) -> dict | None:
        tid = request["subject"]["id"]
        with engine.store.read() as u:
            view = ReadView(u)
            t = view.projection("task", tid)
            if t is None:
                return None
            d = thaw(t.data)
            if d.get("kind") not in BUILDER_KINDS:
                return None
            run_id = d.get("current_run_id")
            result = run_result_of(view, d, run_id)
            comp, _why = _compilation(current_design_record(view, d["project_id"]))
        if not isinstance(result, Mapping) or not result.get("commit") or comp is None:
            return None
        pid = d["project_id"]
        repo, product, store = repo_of(d), product_of(pid), protected_store_of(pid)
        if repo is None or not product or store is None or not product.get("build_command"):
            return None
        criteria = tuple(d.get("acceptance_criteria_refs") or ())
        plan = VerificationPlan(
            task_id=tid, task_kind=d["kind"], risk_class=d.get("risk_class", "MEDIUM"), criteria=criteria,
            build_command=tuple(product["build_command"]), pythonpath=tuple(product.get("pythonpath") or (".",)),
            timeout_s=int(product.get("timeout_s", 300)),
            claims=claims_of(result, criteria),
            service_command=tuple(product.get("service_command") or ()), service_port=int(product.get("service_port", 8080)))
        return {"candidate": result["commit"], "repo": repo, "plan": plan,
                "builder": {"id": d.get("role") or "builder", "kind": "agent_role"},
                "candidate_run": run_id, "verifying_run": new_id("run"),
                "expected": expected_obligations(comp, criteria),
                "requirement_versions": {r["id"]: int(r["version"]) for r in d.get("requirement_refs") or []},
                "suite": {"suite_id": SUITE_ID, "digest": store.suite_digest()}}
    return job


__all__ = ["SUITE_ID", "build_jobs", "claims_of", "default_run_result"]
