"""Parallel integration protocol (S5.1.4; LLD C03.7, C03.13; FR-TG-09; P18 §2.1-§2.3, §4.2): which build tasks are apart.

plan_parallel of C03.7, in two parts. `conflicts` is the pair rule the scheduler's guard applies in the lease transaction; `plan_parallel`
applies the same rule to a set of tasks, critical path first, as the scheduler's tick does lease by lease.

* An interface cycle (call edges and data flows; Tarjan) is one unit: tasks that build in the same cycle are never beside each other.
* Two tasks conflict when they build the same interface or one builds what the other's interfaces call, feed or are fed by; when their
  interfaces lie in the same file or one's folder holds the other's; when both build a stored entity (a database migration); when both
  serve the same startup setting (a port). A location that names no file is not known to be apart, so its task works alone.

What it trusts: the design compilation in force, never a task's words. A file the design does not name (a shared entry point) is not seen
here: Git's conflict and the tests of the exact merge tree (`beside`, used by the integration worker) decide that at the merge.

The other half of C03.7, integrate(branch), is the phase 1 integration controller: Git merges the verified commit onto the CURRENT target
head in an integration tree, and that tree is verified; when the target moves, this is done again on the new head (J03). `beside` adds the
obligations of the tasks merged since the branch began, so the tests of BOTH sides must pass on the merged tree."""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from asmh.arch.api import criterion_realisers, current_design_record
from asmh.core.api import START_TREE, VERIFIED_BASELINE, ReadView, thaw
from asmh.verify.api import design_compilation, expected_obligations, task_expected

PHASE = 5
STORIES = ("S5.1.4",)
MAX_WORKERS = 2                # LLD C03.7: default 2 (TBC)
BUILDS = ("IMPLEMENTATION", "REPAIR")


def builds(comp: Mapping[str, Any], task: Mapping[str, Any]) -> set[str]:
    """The interfaces a build task provides: the realisers of its criteria and the ones it names."""
    real = criterion_realisers(comp)
    return {i for c in task.get("acceptance_criteria_refs") or () for i in real.get(c, ())} | {
        r["id"] if isinstance(r, Mapping) else str(r) for r in task.get("interface_refs") or ()}


def interface_graph(comp: Mapping[str, Any]) -> dict[str, set[str]]:
    """interface -> what it depends on: the callee of a call, the producer of an event it consumes."""
    graph: dict[str, set[str]] = {i["id"]: set() for i in comp.get("interfaces") or ()}
    for a, b in comp.get("call_edges") or ():
        graph.setdefault(a, set()).add(b)
        graph.setdefault(b, set())
    for f in comp.get("data_flows") or ():
        graph.setdefault(f["consumer"], set()).add(f["producer"])
        graph.setdefault(f["producer"], set())
    return graph


def cycles(graph: Mapping[str, set[str]]) -> dict[str, frozenset[str]]:
    """node -> its strongly connected component (Tarjan, iterative)."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    out: dict[str, frozenset[str]] = {}
    for root in sorted(graph):
        if root in index:
            continue
        index[root] = low[root] = len(index)
        stack.append(root)
        work = [(root, iter(sorted(graph[root])))]
        while work:
            node, deps = work[-1]
            nxt = next(deps, None)
            if nxt is None:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    at = stack.index(node)
                    group = frozenset(stack[at:])
                    del stack[at:]
                    out.update(dict.fromkeys(group, group))
            elif nxt not in index:
                index[nxt] = low[nxt] = len(index)
                stack.append(nxt)
                work.append((nxt, iter(sorted(graph[nxt]))))
            elif nxt not in out:
                low[node] = min(low[node], index[nxt])
    return out


def place(location: Any) -> tuple[str, ...] | None:
    """The file or folder of an interface's location as compared path parts (case and the file's suffix dropped, a `#symbol` or `:line`
    behind it ignored), or None when it names no path inside the product: such an interface is not known to be apart from any other."""
    text = str(location or "").strip().replace("\\", "/").split("#", 1)[0]
    head, _, line = text.rpartition(":")
    while head and line.isdigit():
        text = head
        head, _, line = text.rpartition(":")
    if not text or text.startswith(("/", "~")) or any(c in text for c in ":?*$\0"):
        return None
    parts = [p for p in text.casefold().split("/") if p not in ("", ".")]
    if ".." in parts:
        return None
    if parts and "." in parts[-1].lstrip("."):
        parts[-1] = parts[-1].rsplit(".", 1)[0]
    return tuple(parts)


def _overlap(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    n = min(len(a), len(b))
    return a[:n] == b[:n]


def conflicts(comp: Mapping[str, Any], a: Mapping[str, Any], b: Mapping[str, Any]) -> list[str]:
    """Why the build tasks `a` and `b` may not be worked on at the same time under this design ([]: they are apart)."""
    mine, theirs = builds(comp, a), builds(comp, b)
    if not mine or not theirs:
        return ["the design names no interface that the task builds"]
    known = {i["id"]: i for i in comp.get("interfaces") or ()}
    if unknown := sorted((mine | theirs) - set(known)):
        return [f"interfaces {unknown} are not in the design in force"]
    graph = interface_graph(comp)
    near = lambda own: {d for i in own for d in graph[i]} | {n for n, ds in graph.items() if ds & own}         # noqa: E731
    out = []
    if same := sorted(mine & theirs):
        out.append(f"both build {same}")
    if touch := sorted((mine & near(theirs)) | (theirs & near(mine))):
        out.append(f"one builds what the other's interfaces are connected to: {touch}")
    group = cycles(graph)
    if ring := sorted({i for i in mine for j in theirs if i != j and group[i] == group[j]}):
        out.append(f"interfaces {ring} are in one dependency cycle with the other task's: one unit")
    at = {i: place(known[i].get("location")) for i in mine | theirs}
    if lost := sorted(i for i, p in at.items() if p is None):
        out.append(f"the design names no file for {lost}")
    if files := sorted({f"{i} and {j}" for i in mine for j in theirs if i != j and at[i] is not None and at[j] is not None
                        and _overlap(at[i], at[j])}):
        out.append(f"the same file or folder: {files}")
    entity = lambda own: sorted(i for i in own if known[i].get("kind") == "DATA_ENTITY")                      # noqa: E731
    if entity(mine) and entity(theirs):
        out.append(f"both change the stored data: {entity(mine)} and {entity(theirs)}")
    served = lambda t: {c["name"] for c in comp.get("configuration") or ()                                    # noqa: E731
                        if set(c.get("criteria") or ()) & set(t.get("acceptance_criteria_refs") or ())}
    if shared := sorted(served(a) & served(b)):
        out.append(f"both serve the startup setting {shared}")
    return out


def same_group(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    """Two candidates of one N-version group (C03.8): they build the same thing on purpose and at most one of them is merged."""
    x, y = a.get("nversion_group") or {}, b.get("nversion_group") or {}
    return bool(x.get("group_id")) and x.get("group_id") == y.get("group_id") and x.get("candidate_no") != y.get("candidate_no")


def plan_parallel(tasks: Mapping[str, Mapping[str, Any]], comp: Mapping[str, Any], *, critical: Mapping[str, int],
                  max_workers: int = MAX_WORKERS) -> list[str]:
    """The READY tasks (id -> data) to work on together: greedily by critical path, without a conflict among them, at most `max_workers`."""
    chosen: list[str] = []
    for t in sorted(tasks, key=lambda t: (tasks[t].get("priority", 100), -critical.get(t, 0), t)):
        if len(chosen) < max_workers and all(same_group(tasks[t], tasks[o]) or not conflicts(comp, tasks[t], tasks[o]) for o in chosen):
            chosen.append(t)
    return chosen


def beside(view: Any, project_id: str, task_id: str) -> list[str]:
    """The build tasks of the project merged after `task_id` began: their work is on the target branch and not in this task's branch. The
    beginning is the verified baseline C02 recorded as the task's start (record:start_tree); without it, every merged task counts."""
    recs = {p.entity_id: p.data for p in view.projections(f"record:{VERIFIED_BASELINE}") if p.data.get("project_id") == project_id}
    start = view.projection(f"record:{START_TREE}", task_id)
    named = (start.data.get("verified_baseline") or {}) if start is not None and start.data.get("project_id") == project_id else {}
    base = recs.get(named.get("id")) if isinstance(named, Mapping) else None
    since = int(base["sequence"]) if base is not None else -1
    merged = {m.entity_id: m.data.get("task") for m in view.projections("record:merge_request") if m.data.get("project_id") == project_id}
    return sorted({t for d in recs.values() if d["sequence"] > since and (t := merged.get(d.get("merge_request"))) and t != task_id})


def obligations_beside(view: Any, comp: Mapping[str, Any], project_id: str, task_id: str, *, phase: int) -> dict[str, tuple[str, ...]]:
    """{obligation: its criteria} of the tasks merged beside `task_id`, as they were required of those tasks."""
    by_id = {o["id"]: o for o in comp.get("test_obligations") or ()}
    out: dict[str, tuple[str, ...]] = {}
    for t in beside(view, project_id, task_id):
        p = view.projection("task", t)
        if p is not None and p.state == "SUCCEEDED" and p.data.get("kind") in BUILDS:        # an invalidated one is built again
            out |= {e["id"]: tuple(by_id[e["id"]].get("criteria") or ()) for e in task_expected(view, comp, t, thaw(p.data), phase=phase)}
    return out


def with_beside(engine: Any, project_id: str, task_id: str, job: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    """The merge-tree verification job of `task_id`, from phase 5 on also with the obligations of every task merged beside it: their protected
    tests run on the exact merge tree and are required there like the task's own (per-branch results are never evidence for the merge)."""
    if not job or engine is None or engine.deployed_phase < PHASE:
        return job
    with engine.store.read() as u:
        view = ReadView(u)
        comp, _why = design_compilation(current_design_record(view, project_id))
        if comp is None:
            return job                                      # job_of gives no job without a design; nothing is dropped here
        extra = obligations_beside(view, comp, project_id, task_id, phase=engine.deployed_phase)
        for e in job.get("expected") or ():
            extra.pop(e["id"], None)
        if not extra:
            return job
        criteria = {c for cs in extra.values() for c in cs}
        versions = {p.entity_id: int(p.data.get("version", 1)) for p in view.projections("requirement")
                    if p.state == "APPROVED" and set(p.data.get("criteria") or ()) & criteria}
    plan = job["plan"]
    return {**job, "plan": replace(plan, target_obligations=tuple(sorted({**dict(plan.target_obligations), **extra}.items()))),
            "expected": [*(job.get("expected") or ()), *(e for e in expected_obligations(comp, criteria) if e["id"] in extra)],
            "requirement_versions": {**versions, **(job.get("requirement_versions") or {})},
            "obligation_criteria": {**(job.get("obligation_criteria") or {}), **{o: list(cs) for o, cs in extra.items()}}}


__all__ = ["BUILDS", "MAX_WORKERS", "beside", "builds", "conflicts", "cycles", "interface_graph", "obligations_beside", "place",
           "plan_parallel", "same_group", "with_beside"]
