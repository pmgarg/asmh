"""Current versions of trace nodes (S1.16.1; SR-11, G13; LLD C18.4) for B's trace graph and P10 report.

B's `trace_guards(current_of)` and `TraceGraph(engine, current)` need `current(type, id) -> version | None`: a
link counts only while both endpoints are at the version it names, and an endpoint that does not exist is None. The
control plane answers from the SAME transaction view the guard runs in (INV-16):

| node type | exists when | current version |
|---|---|---|
| REQUIREMENT | a requirement of the project | its data `version` (1 when unset) |
| CRITERION (`<req>.AC<n>`) | listed in that requirement's criteria | the requirement's version |
| INTERFACE, TEST_OBLIGATION | in the CURRENT design compilation (manual record before phase 2) | digest of its definition (an interface: without its reuse decision) |
| DECISION | a record:architecture_decision of the project | the record version |
| COMMIT | named by a record:verified_baseline of the project (commit or verified_commit) | the commit id itself |
| TASK, RUN | a task / execution_run of the project | "1" (identity: a task has no content version) |
| APPROVAL | an approval of the project while GRANTED | the approval record version |
| TEST, EVIDENCE, other | only through the `extra(type, id)` port (D's protected store, B's evidence store) | as the port says |

A version from a definition digest means any edit of the interface or obligation makes every link to it stale.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record
from asmh.core.api import record_digest, thaw

BASELINE = "record:verified_baseline"
ADR = "record:architecture_decision"


def interface_version(interface: Mapping[str, Any]) -> str:
    """Digest of what an interface IS: every field but how the compiler came by it. The same interface submitted again is
    REUSED where it was NEW; a digest over that decision made every link to it stale, and a person was asked to confirm an
    unchanged mapping again at each redesign."""
    return record_digest({**interface, **({"reuse": {"decision": "NEW"}} if "reuse" in interface else {})})


def trace_node_versions(view: Any, project_id: str, *,
                        extra: Callable[[str, str], str | None] | None = None) -> Callable[[str, str], str | None]:
    reqs: dict[str, Any] = {}
    for r in view.projections("requirement"):
        if r.data.get("project_id") == project_id:
            reqs[r.entity_id] = thaw(r.data)
    rec = current_design_record(view, project_id)
    content = thaw(rec.data).get("content") if rec is not None else None
    content = content if isinstance(content, dict) else {}
    ifaces = {i.get("id"): i for i in content.get("interfaces") or [] if isinstance(i, dict)}
    obls = {o.get("id"): o for o in content.get("test_obligations") or [] if isinstance(o, dict)}

    def current(node_type: str, node_id: str) -> str | None:
        if node_type == "REQUIREMENT":
            d = reqs.get(node_id)
            return None if d is None else str(d.get("version", 1))
        if node_type == "CRITERION":
            rid = node_id.split(".", 1)[0]
            d = reqs.get(rid)
            return str(d.get("version", 1)) if d is not None and node_id in (d.get("criteria") or []) else None
        if node_type == "INTERFACE":
            return interface_version(ifaces[node_id]) if node_id in ifaces else None
        if node_type == "TEST_OBLIGATION":
            return record_digest(obls[node_id]) if node_id in obls else None
        if node_type == "DECISION":
            p = view.projection(ADR, node_id)
            return str(p.version) if p is not None and p.data.get("project_id") == project_id else None
        if node_type == "COMMIT":
            for b in view.projections(BASELINE):
                d = b.data
                if d.get("project_id") == project_id and node_id in (d.get("commit"), d.get("verified_commit")):
                    return node_id
            return None
        if node_type == "APPROVAL":
            # checkpoint 24 round 2 (FR-DT-02): an approval is a current node only while GRANTED in this project;
            # a STALE, expired or revoked one (a new version of the record) drops its approves links from queries
            p = view.projection("approval", node_id)
            return str(p.version) if (p is not None and p.state == "GRANTED"
                                      and p.data.get("project_id") == project_id) else None
        if node_type in ("TASK", "RUN"):
            p = view.projection("task" if node_type == "TASK" else "execution_run", node_id)
            return "1" if p is not None and p.data.get("project_id") == project_id else None
        return extra(node_type, node_id) if extra is not None else None
    return current


__all__ = ["interface_version", "trace_node_versions"]
