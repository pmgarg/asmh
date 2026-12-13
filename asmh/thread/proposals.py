"""Committers for the thread-owned proposal kinds of the C02.9 proposal pipeline (S1.12.1, S1.12.3; K6 section 7;
SR-11; FR-KN-01).

The pipeline (WS-A, asmh/sched/proposals.py) checks the proposal envelope and body schema, asks the policy engine
(`proposal.commit`, only ALLOW commits) and then calls the committer for the kind. A committer is
`callable(ctx) -> {"entity", "id", "version"}`; any AsmhError it raises becomes the REJECTED acknowledgement.
`ctx` carries `.run` (the proposing run's RunView), `.task` (the proposing task's data plus "id"), `.body` and
`.idempotency_key`.

* `memory.propose` -> ProjectMemory.propose with the run's identity. The entry id is derived from the idempotency
  key, so a retried proposal returns the record it already created instead of writing a second one; a screened
  refusal is still recorded (REJECTED, reason only) and raised.
* `trace_link.propose` -> TraceGraph.propose. The link is committed only as PROPOSED (validation is the trace
  validator's or a human's, SR-11), with origin AGENT_PROPOSED, produced by the proposing run itself: principal
  {id: run_id, kind: agent_role}, produced_by.run_id = the run, produced_by.task_id (if given) = the task, and the
  run's project. Endpoint versions come from `current_of(view, project_id)` (WS-A trace_node_versions).
"""
from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ReadView, ValidationError, new_id, thaw
from asmh.thread.memory import RECORD as MEMORY_RECORD, ProjectMemory
from asmh.thread.trace import RECORD as TRACE_RECORD, TraceGraph

CurrentOf = Callable[[Any, str], Callable[[str, str], "str | None"]]


def derived_id(prefix: str, key: str) -> str:
    """A well-formed <prefix>_<ULID> that is a pure function of `key` (deterministic retries)."""
    h = hashlib.sha256(key.encode()).digest()
    return new_id(prefix, ms=int.from_bytes(h[:6], "big"), rand=h[6:16])


def _key(ctx: Any) -> str:
    k = getattr(ctx, "idempotency_key", None)
    if not isinstance(k, str) or not k:
        raise ValidationError("a proposal commit needs an idempotency key")
    return k


def _ref(store: Any, record: str, rid: str):
    with store.read() as u:
        return u.projections.get(f"record:{record}", rid)


def run_principal(run: Any) -> dict[str, str]:
    return {"id": run.run_id, "kind": "agent_role"}


def proposal_committers(engine: Any, *, current_of: CurrentOf, clock: Callable[[], str]) -> dict[str, Callable]:
    def memory(ctx: Any) -> dict[str, Any]:
        run, key = ctx.run, _key(ctx)
        entry_id = derived_id("art", f"memory.propose:{run.run_id}:{key}")
        prior = _ref(engine.store, MEMORY_RECORD, entry_id)
        if prior is not None:                                  # a retry of a proposal already decided
            d = thaw(prior.data)
            if d.get("status") != "ACCEPTED":
                raise PolicyDenied(f"memory proposal refused: {d.get('reason')}", entry_id=entry_id)
            return {"entity": f"record:{MEMORY_RECORD}", "id": entry_id, "version": prior.version}
        mem = ProjectMemory(engine, lambda rid: {"project_id": run.project_id} if rid == run.run_id else None,
                            clock=clock)
        token = SimpleNamespace(project_id=run.project_id, run_id=run.run_id)
        rec = mem.propose(token, ctx.body, entry_id=entry_id)
        return {"entity": f"record:{MEMORY_RECORD}", "id": rec["entry_id"],
                "version": _ref(engine.store, MEMORY_RECORD, entry_id).version}

    def trace_link(ctx: Any) -> dict[str, Any]:
        run, key = ctx.run, _key(ctx)
        body = thaw(ctx.body)
        if not isinstance(body, Mapping) or set(body) != {"link"} or not isinstance(body["link"], Mapping):
            raise ValidationError("trace_link.propose body is {link}")
        link = dict(body["link"])
        actor = run_principal(run)
        by = link.get("produced_by") if isinstance(link.get("produced_by"), Mapping) else {}
        task_id = (ctx.task or {}).get("id")
        if link.get("project_id") != run.project_id:
            raise PolicyDenied("a trace link is proposed in the proposing run's own project")
        if (link.get("validation") or {}).get("status") != "PROPOSED":
            raise PolicyDenied("a trace link is proposed as PROPOSED; only the trace validator or a human validates")
        if link.get("origin") != "AGENT_PROPOSED":
            raise PolicyDenied("an agent proposal has origin AGENT_PROPOSED")
        if dict(by.get("principal") or {}) != actor or by.get("run_id") != run.run_id:
            raise PolicyDenied("produced_by must be the proposing run (principal {run_id, agent_role} and run_id)")
        if "task_id" in by and by["task_id"] != task_id:
            raise PolicyDenied("produced_by.task_id must be the proposing task")
        def current(node_type: str, node_id: str):
            with engine.store.read() as u:                  # the same ReadView API the P10 guard sees
                return current_of(ReadView(u), run.project_id)(node_type, node_id)
        # put_record is idempotent per (link id, key): a retried proposal replays; another proposal reusing the
        # link id is refused by the create-only version check
        TraceGraph(engine, current).propose(link, actor=actor, idempotency_key=f"proposal:{key}")
        p = _ref(engine.store, TRACE_RECORD, link["link_id"])
        return {"entity": f"record:{TRACE_RECORD}", "id": link["link_id"], "version": p.version}

    return {"memory.propose": memory, "trace_link.propose": trace_link}


__all__ = ["derived_id", "proposal_committers", "run_principal"]
