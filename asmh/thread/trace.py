"""Typed, version-bound trace graph and impact queries (S1.12.1; FR-DT-01, FR-DT-02; LLD C18.1, C18.2, C18.5).

Links are K5 `TraceLink` records stored through the core TransitionEngine (`put_record("trace_link", ...)`: every
write is a hash-chained event; a link is never overwritten, a status change is a new version). A link is accepted only
if its (from type, edge, to type) triple is in trace-edge-rules.yaml (packaged byte-identical copy) and both endpoints
exist at the stated versions. SR-11: agents may only PROPOSE; only the trace validator service or a human sets
VALIDATED or REJECTED; assurance levels are computed here (structural) or supplied by the validator service, never by
the proposer; origin INDEPENDENT_DISCOVERY only from the verification controller. A link whose endpoint is no longer
the current version reads as STALE.

Queries (node = (type, id, version)):

* `upstream` / `downstream`: one-direction closures over chosen edges;
* `requirements_for(node)`: the backward query: from a digest (ARTIFACT/COMMIT) towards intent
  (built_from, implements, realises, covers, verifies, tests, produced_by, executes, decides, and derives from a child
  to its parent), returning the APPROVED requirements reached (an `approves` link from an APPROVAL, current version);
* `impact(node)`: everything that traces to the node (reverse of the above) and derived children: what must be
  re-checked when it changes.
"""
from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Iterable, Iterator, Mapping

import yaml

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, ReadView, ValidationError, is_id, thaw

RECORD = "trace_link"
VALIDATOR_ID = "asmh-verification-controller"
LEVELS = ("structural", "semantic", "behavioural", "release_bound")
SEMANTIC_FROM_PHASE = 2            # capability-availability.yaml: independent_trace_discovery available_from_phase


def required_levels(edge: str, phase: int = RUNTIME_PHASE) -> list[str]:
    """Assurance levels a VALIDATED link of this edge needs now: semantic assurance is a phase 2 capability
    (independent trace discovery); before that the STRUCTURAL_ONLY fallback applies and the report says NOT_RUN."""
    need = edge_rules()[edge]["validated_requires"]
    return [a for a in need if not (phase < SEMANTIC_FROM_PHASE and a == "semantic")]
TOWARD_INTENT = frozenset({"built_from", "implements", "realises", "covers", "verifies", "tests", "produced_by",
                           "executes", "decides"})


@lru_cache(maxsize=1)
def edge_rules() -> dict[str, dict[str, Any]]:
    text = resources.files("asmh.thread").joinpath("contracts/trace-edge-rules.yaml").read_text()
    return {r["edge"]: r for r in yaml.safe_load(text)["rules"]}


def triple_allowed(from_type: str, edge: str, to_type: str) -> bool:
    r = edge_rules().get(edge)
    return bool(r) and from_type in r["from"] and to_type in r["to"]


@dataclass(frozen=True)
class Node:
    type: str
    id: str
    version: str

    @classmethod
    def of(cls, m: Mapping[str, Any]) -> "Node":
        return cls(m["type"], m["id"], str(m["version"]))


def _check_k5(link: Mapping[str, Any]) -> None:
    from asmh.schemas import k5
    errors = sorted(e.message for e in k5().validator("artifacts/trace-link.schema.json").iter_errors(dict(link)))
    if errors:
        raise ValidationError(f"trace link violates K5: {errors[:3]}")


def _is_validator(p: Mapping[str, Any]) -> bool:
    return p.get("kind") == "service" and p.get("id") == VALIDATOR_ID


class TraceGraph:
    """`current(type, id)` returns the node's current version (str) or None if it does not exist."""

    def __init__(self, engine: Any, current: Callable[[str, str], str | None], *, phase: int = RUNTIME_PHASE):
        self.engine, self.current, self.phase = engine, current, phase
        self._current_of: Callable[[Any], Callable[[str, str], str | None]] | None = None

    @classmethod
    def of_project(cls, engine: Any, current_of: Callable[[Any, str], Callable[[str, str], "str | None"]], project_id: str, *,
                   phase: int = RUNTIME_PHASE) -> "TraceGraph":
        """The graph whose nodes `current_of(view, project)` resolves. Making that resolver reads the project's requirements, design,
        suites and builds, so everything that looks at many nodes makes it once (`one_view`), never once per node."""
        def current(node_type: str, node_id: str) -> str | None:
            with engine.store.read() as u:
                return current_of(ReadView(u), project_id)(node_type, node_id)
        graph = cls(engine, current, phase=phase)
        graph._current_of = lambda view: current_of(view, project_id)
        return graph

    @contextmanager
    def one_view(self) -> Iterator[Callable[[str, str], "str | None"]]:
        """The resolver of one transaction view, for any number of nodes."""
        if self._current_of is None:
            yield self.current
            return
        with self.engine.store.read() as u:
            yield self._current_of(ReadView(u))

    def as_of_now(self, links: Iterable[Mapping[str, Any]]) -> "TraceGraph":
        """This graph with the endpoints of `links` resolved now, in one view; a write that follows does not resolve them again. A node that
        changes meanwhile makes its link STALE for every later reader (`status`), as it does right after any write."""
        with self.one_view() as cur:
            known = {(n["type"], n["id"]): cur(n["type"], n["id"]) for lk in links for n in (lk["from"], lk["to"])}
        return TraceGraph(self.engine, lambda t, i: known[(t, i)] if (t, i) in known else self.current(t, i), phase=self.phase)

    # ---- writes -----------------------------------------------------------------------------------------
    def propose(self, link: Mapping[str, Any], *, actor: Mapping[str, str], idempotency_key: str) -> dict[str, Any]:
        link = thaw(link)
        _check_k5(link)
        if not is_id(link["link_id"], "art"):
            raise ValidationError("link_id must be an art_<ULID> id (a trace link is an artifact) (it keys the versioned record)")
        f, t = Node.of(link["from"]), Node.of(link["to"])
        if not triple_allowed(f.type, link["edge"], t.type):
            raise PolicyDenied(f"trace edge {f.type} -{link['edge']}-> {t.type} is not in trace-edge-rules")
        status = link["validation"]["status"]
        if status != "PROPOSED":
            raise PolicyDenied("a link is submitted as PROPOSED; only validate() sets other statuses (SR-11)")
        if link["validation"].get("assurance"):
            raise PolicyDenied("assurance levels are computed by the trace validator, never submitted (C18.5)")
        if link["origin"] == "INDEPENDENT_DISCOVERY" and not _is_validator(actor):
            raise PolicyDenied("only a TRACE_DISCOVERY job of the verification controller submits discoveries")
        if link["origin"] in ("HUMAN",) and actor.get("kind") != "human":
            raise PolicyDenied("origin HUMAN needs a human actor")
        if dict(link["produced_by"]["principal"]) != {k: actor[k] for k in ("id", "kind")}:
            raise PolicyDenied("produced_by must be the submitting principal")
        for n in (f, t):
            if self.current(n.type, n.id) is None:
                raise ValidationError(f"endpoint {n.type} {n.id} does not exist")
        self.engine.put_record(RECORD, link["link_id"], link, project_id=link["project_id"], actor=actor,
                               idempotency_key=idempotency_key, expected_version=0)
        return link

    def validate(self, link_id: str, *, by: Mapping[str, str], at: str, assurance: Mapping[str, str],
                 evidence: Iterable[Mapping[str, Any]] = (), reason: str = "") -> dict[str, Any]:
        """Validator service or human. `assurance` gives semantic / behavioural / release_bound results
        (PASS | FAIL | ABSTAIN | NOT_ASSESSED); structural is computed here. VALIDATED iff every level the edge
        requires is PASS and there is evidence; ABSTAIN never counts (it stays PROPOSED for human review). The
        validator service may LOWER structural (FAIL, NOT_ASSESSED: its signature or coverage check); nobody may
        supply a structural PASS, and a link whose endpoints are not current is FAIL whatever is supplied."""
        if by.get("kind") != "human" and not _is_validator(by):
            raise PolicyDenied("only the trace validator service or a human validates links (SR-11)")
        p = self._projection(link_id)
        link = thaw(p.data)
        lowered = assurance.get("structural")
        if "structural" in assurance and not (_is_validator(by) and lowered in ("FAIL", "NOT_ASSESSED")):
            raise PolicyDenied("structural assurance is computed by the kernel (the validator may only lower it)")
        levels = {lvl: "NOT_ASSESSED" for lvl in LEVELS}
        levels.update({k: v for k, v in assurance.items() if k in LEVELS})
        levels["structural"] = (lowered or "PASS") if self._endpoints_current(link) else "FAIL"
        need = required_levels(link["edge"], self.phase)
        assessed = edge_rules()[link["edge"]]["validated_requires"]    # a level assessed anyway still decides
        ev = list(link["evidence"]) + [dict(e) for e in evidence]
        if any(levels[n] == "FAIL" for n in assessed):
            status = "REJECTED"
        elif all(levels[n] == "PASS" for n in need) and ev and not any(levels[n] == "ABSTAIN" for n in assessed):
            status = "VALIDATED"
        else:
            status = "PROPOSED"                           # ABSTAIN / not assessed: human review, never valid
        link["evidence"] = ev
        link["validation"] = {"status": status, "by": dict(by), "at": at, "assurance": levels,
                              **({"reason": reason} if reason else {})}
        link["version"] = int(link["version"]) + 1
        _check_k5(link)
        self.engine.put_record(RECORD, link_id, link, project_id=link["project_id"], actor=by,
                               idempotency_key=f"validate:{link['version']}", expected_version=p.version)
        return link

    # ---- reads ------------------------------------------------------------------------------------------
    def _projection(self, link_id: str):
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", link_id)
        if p is None:
            raise ValidationError(f"no trace link {link_id}")
        return p

    def _endpoints_current(self, link: Mapping[str, Any], current: Callable[[str, str], str | None] | None = None) -> bool:
        cur = current or self.current
        return all(cur(n["type"], n["id"]) == str(n["version"]) for n in (link["from"], link["to"]))

    def status(self, link: Mapping[str, Any], current: Callable[[str, str], str | None] | None = None) -> str:
        """The link's status now; `current`: the resolver of `one_view`, for a caller with many links."""
        s = link["validation"]["status"]
        return "STALE" if s in ("PROPOSED", "VALIDATED") and not self._endpoints_current(link, current) else s

    def links(self, project_id: str, *, statuses: Iterable[str] = ("VALIDATED", "PROPOSED")) -> list[dict]:
        want = set(statuses)
        with self.engine.store.read() as u:
            items = u.projections.list(f"record:{RECORD}")
        of_project = [d for d in (thaw(p.data) for p in items) if d.get("project_id") == project_id]
        with self.one_view() as cur:
            return [d for d in of_project if self.status(d, cur) in want]

    def _walk(self, project_id: str, start: Node, step: Callable[[dict, Node], Node | None],
              statuses: Iterable[str]) -> set[Node]:
        links = self.links(project_id, statuses=statuses)
        seen, q = {start}, deque([start])
        while q:
            n = q.popleft()
            for lk in links:
                nxt = step(lk, n)
                if nxt is not None and nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        return seen - {start}

    def downstream(self, project_id: str, node: Node, edges: Iterable[str] | None = None,
                   statuses: Iterable[str] = ("VALIDATED", "PROPOSED")) -> set[Node]:
        es = set(edges) if edges else None
        return self._walk(project_id, node, lambda lk, n: Node.of(lk["to"]) if Node.of(lk["from"]) == n and (
            es is None or lk["edge"] in es) else None, statuses)

    def upstream(self, project_id: str, node: Node, edges: Iterable[str] | None = None,
                 statuses: Iterable[str] = ("VALIDATED", "PROPOSED")) -> set[Node]:
        es = set(edges) if edges else None
        return self._walk(project_id, node, lambda lk, n: Node.of(lk["from"]) if Node.of(lk["to"]) == n and (
            es is None or lk["edge"] in es) else None, statuses)

    @staticmethod
    def _toward_intent(lk: dict, n: Node) -> Node | None:
        f, t = Node.of(lk["from"]), Node.of(lk["to"])
        if lk["edge"] in TOWARD_INTENT and f == n:
            return t
        if lk["edge"] == "derives" and t == n:        # from a derived child up to its parent
            return f
        return None

    def requirements_for(self, project_id: str, node: Node, *, validated_only: bool = False) -> set[Node]:
        """Backward query (backlog S1.12.1 acceptance): approved requirements reached from `node`."""
        statuses = ("VALIDATED",) if validated_only else ("VALIDATED", "PROPOSED")
        reached = self._walk(project_id, node, self._toward_intent, statuses)
        approved = {Node.of(lk["to"]) for lk in self.links(project_id, statuses=("VALIDATED",))
                    if lk["edge"] == "approves" and lk["to"]["type"] == "REQUIREMENT"}
        return {n for n in reached if n.type == "REQUIREMENT" and n in approved}

    def impact(self, project_id: str, node: Node) -> set[Node]:
        """Everything that traces to `node` (or derives from it): re-check these when it changes."""
        def step(lk, n):
            f, t = Node.of(lk["from"]), Node.of(lk["to"])
            if t == n and (lk["edge"] in TOWARD_INTENT or lk["edge"] in ("constrains", "depends_on", "governs")):
                return f
            if lk["edge"] == "derives" and f == n:
                return t
            return None
        return self._walk(project_id, node, step, ("VALIDATED", "PROPOSED"))
