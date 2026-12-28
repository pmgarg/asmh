"""Isolated parallel workers (S5.1.1; LLD C03.7 delegate step, C11.5; FR-TG-04): what must hold before a second builder starts.

FR-TG-04: a build task is worked on beside another one only when its component has an isolated worktree, stable interface contracts and its
own tests. P03 §5.6: a worktree does not isolate runtime resources, so the ports and the database of a worker must be its own too: its
sandbox has no network at all, so whatever it starts listens in its own network namespace and keeps its data in its own sandbox.

A worker is an ordinary task: the scheduler leases it, so its sandbox profile, policy, budget reservation and lease are what every task has
(nothing here grants any of them). The merge is the integration controller's, after the tests of the merged tree (integration.py)."""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record, design_record_digest
from asmh.core.api import VERIFIED_BASELINE, ValidationError, thaw
from asmh.sched.parallel.integration import builds, interface_graph
from asmh.sched.phase2_adaptation import in_force
from asmh.sched.phase2_design import implemented_interfaces
from asmh.sched.project import FINISHED
from asmh.verify.api import task_expected

PHASE = 5
STORIES = ("S5.1.1",)
APART = ("worktree", "database")          # what no two workers may share
NO_NETWORK = "none"

# (view, task projection) -> {"worktree": ref, "network": class, "database": where} of the worker the task would get; None: it is not
# known to be apart from the others, so it works alone
Isolation = Callable[[Any, Any], Mapping[str, str] | None]


def container_isolation(runtime: Any) -> Isolation:
    """The isolation of the composed agent runtime (asmh.adapters.trial.PiTrial). A build task of a project with a verified baseline works
    in its own checkout `inc/<task id>`; its sandbox is the adapter's, with the network the adapter really starts it with. The database
    is a process or a file inside that sandbox. No verified baseline: the builders would share the project's clone (None)."""
    def of(view: Any, task: Any) -> Mapping[str, str] | None:
        network = getattr(getattr(runtime, "adapter", None), "network", None)
        if not network or not has_baseline(view, task.data.get("project_id"), first=0):
            return None
        return {"worktree": f"inc/{task.entity_id}", "network": str(network), "database": f"sandbox of {task.entity_id}"}
    return of


def has_baseline(view: Any, project_id: str, *, first: int = 1) -> bool:
    return any(p.data.get("project_id") == project_id and p.data.get("sequence", -1) >= first
               for p in view.projections(f"record:{VERIFIED_BASELINE}"))


def isolation_problems(isolation: Isolation, view: Any, tasks: list[Any]) -> list[str]:
    """[] when every task's worker has a worktree, ports and a database of its own."""
    out, seen = [], {}
    for t in tasks:
        got = isolation(view, t)
        if not isinstance(got, Mapping) or any(not got.get(k) for k in (*APART, "network")):
            out.append(f"no isolated worktree, ports and database are known for {t.entity_id}")
            continue
        if got["network"] != NO_NETWORK:
            out.append(f"the sandbox of {t.entity_id} is on network {got['network']!r}: its ports are not its own")
        for k in APART:
            other = seen.setdefault((k, str(got[k])), t.entity_id)
            if other != t.entity_id:
                out.append(f"{t.entity_id} and {other} share the {k} {got[k]}")
    return out


def stable_design(view: Any, project_id: str) -> tuple[Mapping[str, Any] | None, str]:
    """(the compilation the project builds from, "") when its contracts are settled: accepted, the current one, and no design task is
    still at work on it; else (None, why)."""
    try:
        force = in_force(view, project_id)
    except ValidationError as e:
        return None, f"the design in force cannot be trusted: {e}"
    now = current_design_record(view, project_id)
    if force is None or not force["accepted"]:
        return None, "no accepted design is in force"
    if now is None or (now.entity_id, design_record_digest(now.data)) != (force["id"], force["digest"]):
        return None, "a later design is not in force yet"
    if open_ := sorted(t.entity_id for t in view.projections("task") if t.data.get("project_id") == project_id
                       and t.data.get("kind") == "DESIGN" and t.state not in (*FINISHED, "FAILED_TERMINAL")):
        return None, f"design tasks {open_} are still open"
    return force["content"], ""


def contract_problems(view: Any, comp: Mapping[str, Any], task: Any) -> list[str]:
    """[] when everything the task's interfaces call or are fed by is built already (or by the task itself): it is written against code
    that is there, not against another worker's intention."""
    own, graph = builds(comp, thaw(task.data)), interface_graph(comp)
    if not own:
        return [f"the design names no interface that {task.entity_id} builds"]
    needs = {d for i in own for d in graph.get(i, ())} - own
    missing = sorted(needs - implemented_interfaces(view, task.data.get("project_id")))
    return [f"{task.entity_id} needs interfaces {missing}, which are not implemented"] if missing else []


def own_tests(view: Any, comp: Mapping[str, Any], task: Any, *, phase: int) -> set[str]:
    """The test obligations the task must pass itself (C13.2)."""
    return {e["id"] for e in task_expected(view, comp, task.entity_id, thaw(task.data), phase=phase)}


__all__ = ["Isolation", "container_isolation", "contract_problems", "has_baseline", "isolation_problems", "own_tests", "stable_design"]
