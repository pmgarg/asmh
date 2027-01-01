"""C10.1 to C10.7 design compiler (ARC, P15 §4 Alg. 1 to 3; FR-AC-05; S2.4.1, S2.4.2).

Division of work (token principle 1: deterministic code before a model):

* the ONLY non-deterministic step is GEN_INTERFACES of P15 Alg. 2: a `Synthesizer` proposes interfaces for the part
  of a requirement node not covered by adapted ancestor interfaces. In production the synthesizer is the planner-role
  session (C11 runtime, C05 model routing), composed by the control plane; `SpecSynthesizer` covers structured sources
  (OpenAPI operations, Protocol Buffers messages) without a model, and `ProposedSynthesizer` replays the interfaces of
  a submitted design_compilation.submit so the control plane re-derives everything else itself;
* everything else is computed here: the requirement decomposition graph (C10.1), confidence-gated extraction (C10.2),
  the resumable post-order driver with cycle detection (C10.3), reuse / adapt / create against ancestors and the
  brownfield catalogue with the duplicate guard (C10.4, C10.15), events, data flows and call edges (C10.5), test
  obligations with executable contracts from the approved Given/When/Then criteria (C10.6, C10.14) and the
  bottom-up implementation order refined by the profile's layer order and the call edges (C10.7).

The output is a K5 design-compilation. design_state is UNPROCESSED / WORKING / DESIGNED; implementation_state is
always NOT_STARTED here (it is derived from evidence later, SR-08, C10.13).
"""
from __future__ import annotations

import copy
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Protocol, Sequence

from asmh.arch.api_spec import SpecError, openapi, proto
from asmh.arch.coverage import is_tested_command
from asmh.arch.profiles import USER_FACING, Profile
from asmh.arch.semantic import (EVENT_SCHEMAS_FORM, SUBJECT_KEY, contract_digest, derive_flow_compat, derive_interface_reuse, differing_parts, event_schemas,
                                interface_change, normalise_signature, sr08_interface, subject_name)
from asmh.core.api import ValidationError, record_digest

LOW_CONFIDENCE = 0.7            # C10.2 (TBC)
MAX_INTERFACES_PER_NODE = 7     # C10.1 (TBC): a larger requirement is decomposed by a DESIGN task
DESIGN_CONTROLLER = {"id": "asmh-design-controller", "kind": "service"}
SCHEMA = "artifacts/design-compilation.schema.json"


class CycleError(ValidationError):
    """A requirement cycle is a specification defect: the compile pauses and the owner is consulted (C10.11)."""

    def __init__(self, cycle: list[str]):
        super().__init__(f"requirement cycle {' -> '.join(cycle)}")
        self.cycle = cycle


# ------------------------------------------------------------------------------------------------ C10.1 graph
@dataclass
class Node:
    id: str                                   # RN-<n>
    requirement: dict[str, Any]               # versionRef {id, version}
    criteria: list[dict[str, Any]]            # approved criteria {id, given, when, then}
    children: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    sources: list[dict[str, Any]] = field(default_factory=list)   # {source_id, modality, extraction, confidence, ...}


@dataclass
class RequirementGraph:
    nodes: dict[str, Node]
    roots: list[str]
    by_requirement: dict[str, str]

    def ancestors(self, nid: str) -> list[str]:
        parents = {c: p for p, n in self.nodes.items() for c in n.children}
        out = []
        while nid in parents:
            nid = parents[nid]
            if nid in out:                             # each other's parent: nothing approved now can be (asmh.req.service), what was before may
                raise CycleError([*out, nid])
            out.append(nid)
        return out


def requirement_graph(requirements: Sequence[Mapping[str, Any]],
                      sources: Mapping[str, Sequence[Mapping[str, Any]]] | None = None) -> RequirementGraph:
    """Nodes are APPROVED requirement versions (K5 requirement entities); `parent` gives the derives edges and
    `depends_on` the dependency edges. sources: requirement id -> extracted sources (C10.2)."""
    reqs = sorted(requirements, key=lambda r: r["id"])
    for r in reqs:
        if r.get("state") not in (None, "APPROVED"):
            raise ValidationError(f"requirement {r['id']} v{r.get('version')} is {r.get('state')}, not APPROVED")
    ids = {r["id"]: f"RN-{n}" for n, r in enumerate(reqs, 1)}
    nodes: dict[str, Node] = {}
    for r in reqs:
        nodes[ids[r["id"]]] = Node(ids[r["id"]], {"id": r["id"], "version": r["version"]},
                                   [dict(c) for c in r.get("acceptance_criteria", [])],
                                   sources=[dict(s) for s in (sources or {}).get(r["id"], [])])
    for r in reqs:
        p = (r.get("parent") or {}).get("id")
        if p in ids:
            nodes[ids[p]].children.append(ids[r["id"]])
        for d in r.get("depends_on") or []:
            did = d.get("id") if isinstance(d, dict) else d
            if did in ids:
                nodes[ids[r["id"]]].depends_on.append(ids[did])
    for n in nodes.values():
        n.children.sort(key=lambda x: int(x[3:]))
    child = {c for n in nodes.values() for c in n.children}
    roots = [n for n in sorted(nodes, key=lambda x: int(x[3:])) if n not in child]
    return RequirementGraph(nodes, roots, ids)


def low_confidence(graph: RequirementGraph, threshold: float = LOW_CONFIDENCE) -> list[dict[str, str]]:
    """C10.2: extractions below the threshold (an unparseable attachment has confidence 0) must be confirmed by the
    design owner before the compilation can be COMPLETE; each becomes an elicitation question."""
    out = []
    for n in graph.nodes.values():
        for s in n.sources:
            # `confirmed_by`: the id of the owner's confirmation record, set by the design controller only (a source
            # an agent submits is rebuilt from its K5 fields, asmh.sched.phase2_design.resolve_sources)
            if float(s.get("confidence", 0)) < threshold and not s.get("confirmed_by"):
                out.append({"source_id": s["source_id"], "question": extraction_question(s, n.requirement)})
    return out


def extraction_question(source: Mapping[str, Any], requirement: Mapping[str, Any]) -> str:
    """The owner's question about one extraction, with every reason why the controller does not take it as certain."""
    what = source.get("extraction") or "(nothing could be extracted)"
    more = f" [{len(what) - 300} more characters, in full in the extraction record]" if len(what) > 300 else ""
    why = "; ".join(source.get("doubts") or ())
    return (f"Confirm the {source.get('modality', 'TEXT').lower()} extraction of {source['source_id']} for requirement "
            f"{requirement['id']} v{requirement['version']}: {what[:300]}{more}" + (f" (asked because: {why})" if why else ""))


def elicitation_questions(compilation: Mapping[str, Any]) -> list[dict[str, Any]]:
    """AT-FR-AC-05: low-confidence extractions as consultation questions for C06 (structured consultation)."""
    return [{"kind": "EXTRACTION_CONFIRMATION", "source_id": x["source_id"], "question": x["question"],
             "blocking": True} for x in compilation.get("low_confidence_extractions", [])]


# ------------------------------------------------------------------------------------------------ C10.4 synthesis
class Synthesizer(Protocol):
    def synthesize(self, node: Node, adapted: Sequence[Mapping[str, Any]], profile: Profile) -> list[dict[str, Any]]:
        """Interfaces (K5 design-compilation interface items) for the part of `node` that `adapted` (ancestor and
        catalogue interfaces) does not cover. Each names the criteria of `node` it realises."""
        ...


class ProposedSynthesizer:
    """The interfaces a planner session proposed per node (design_compilation.submit); everything else is re-derived."""

    def __init__(self, proposed: Mapping[str, Sequence[Mapping[str, Any]]]):
        self.proposed = {k: [copy.deepcopy(dict(i)) for i in v] for k, v in proposed.items()}

    def synthesize(self, node: Node, adapted: Sequence[Mapping[str, Any]], profile: Profile) -> list[dict[str, Any]]:
        return copy.deepcopy(self.proposed.get(node.id, []))


class SpecSynthesizer:
    """Deterministic interfaces from structured sources (modality API_SPEC): an OpenAPI 3 document gives one
    API_OPERATION per operation, a Protocol Buffers source one PROTOCOL_MESSAGE per message and one API_OPERATION per call. A criterion is realised by
    an operation only when the criterion's text names its path or operationId (or the message name); criteria no
    interface names are left to the planner session (`fallback`)."""

    def __init__(self, fallback: Synthesizer | None = None):
        self.fallback = fallback

    def synthesize(self, node: Node, adapted: Sequence[Mapping[str, Any]], profile: Profile) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for s in node.sources:
            if s.get("modality") != "API_SPEC" or float(s.get("confidence", 0)) < LOW_CONFIDENCE:
                continue
            doc = s.get("document")
            if isinstance(doc, Mapping) and "openapi" in doc and "API_OPERATION" in profile.interface_kinds:
                out += _openapi_interfaces(doc, node)
            elif isinstance(doc, str):
                out += [i for i in _proto_interfaces(doc, node) if i["kind"] in profile.interface_kinds]
        covered = {c for i in out for c in i["realises"]}
        if self.fallback is not None and any(c["id"] not in covered for c in node.criteria):
            out += self.fallback.synthesize(node, list(adapted) + out, profile)
        return out


def _iid(text: str) -> str:
    return "IF-" + (re.sub(r"[^A-Z0-9]+", "-", text.upper()).strip("-") or "X")


def _iids(named: list[tuple[str, Any]]) -> list[str]:
    """An id for each (name, what it stands for) of one specification. A name that is too long, or that another one becomes too (`listNotes`
    and `listnotes`), gets a digest of the whole: each thing has its own id, whichever criterion asks for it."""
    ids = [_iid(n) for n, _w in named]
    times = Counter(ids)
    return [i if len(i) <= 63 and times[i] == 1 else i[:54].rstrip("-") + "-" + record_digest({"name": n, "what": w})[-8:].upper()
            for i, (n, w) in zip(ids, named)]


def _realised_by(node: Node, *names: str, operation: tuple[str, ...] = ()) -> list[str]:
    """The criteria of `node` whose text uses one of `names` as a whole word, or the (method, path, and the path with its server's before
    it) of `operation`: the whole path
    (a template's parameter stands for one segment), after no other HTTP method. `/orders` is not used by a text about `/orders/7`."""
    rx = [re.compile(rf"(?<![\w/-]){re.escape(n)}(?![\w-])", re.I) for n in names if n]
    for said in dict.fromkeys(p for p in operation[1:] if p.strip("/")):
        path = "".join("[^/\\s?#]+" if part.startswith("{") else re.escape(part) for part in re.split(r"(\{[^{}/]*\})", said.rstrip("/")))
        rx.append(re.compile(rf"(?<!\bGET )(?<!\bPUT )(?<!\bPOST )(?<!\bHEAD )(?<!\bPATCH )(?<!\bDELETE )(?<!\bOPTIONS )(?<![\w/]){path}/?(?![\w/-])|"
                             rf"\b{operation[0].upper()} +{path}/?(?![\w/-])", re.I))
    return [c["id"] for c in node.criteria
            if any(r.search(" ".join((c.get("given", ""), c.get("when", ""), c.get("then", "")))) for r in rx)]


def spec_catalogue(document: Any) -> list[dict[str, Any]]:
    """C10.15: every interface an OpenAPI document or a Protocol Buffers source declares, with its full signature, as
    reuse-catalogue entries (they realise nothing until a design reuses them)."""
    if isinstance(document, Mapping) and "openapi" in document:
        return _openapi_interfaces(document, None)
    return _proto_interfaces(document, None) if isinstance(document, str) else []


def _openapi_interfaces(doc: Mapping[str, Any], node: Node | None) -> list[dict[str, Any]]:
    """One API_OPERATION per operation, as asmh.arch.api_spec reads it (parameters of every place, references replaced)."""
    out, version = [], str((doc.get("info") or {}).get("version") or "") if isinstance(doc.get("info"), Mapping) else ""
    ops = openapi(doc)[0]
    for iid, op in zip(_iids([(op["name"], op["signature"]["operation"]) for op in ops]), ops):
        realises = _realised_by(node, op["name"] if op["named"] else "", operation=(op["method"], op["path"], op["base"] + op["path"])) if node is not None else []
        if node is not None and not realises:
            continue
        out.append({"id": iid, "kind": "API_OPERATION", "name": op["name"], "location": op["location"],
                    "signature": op["signature"], "consumes": [], "produces": [], "realises": realises,
                    "requirement_nodes": [node.id] if node is not None else [], "reuse": {"decision": "NEW"}, "status": "PROPOSED",
                    "binding": {"language": "OTHER", "encoding": "JSON"},
                    "semantics": {"operation": op["signature"]["operation"],
                                  **({"preconditions": op["preconditions"]} if op["preconditions"] else {}),
                                  "postconditions": [op["summary"]], "errors": op["errors"], "state_effects": [],
                                  "idempotent": op["method"] in ("get", "put", "delete", "head", "options"),
                                  "version": version if re.fullmatch(r"\d+(\.\d+){0,2}", version) else "1.0"}})
    return out


def _proto_interfaces(text: str, node: Node | None) -> list[dict[str, Any]]:
    """One PROTOCOL_MESSAGE per message and one API_OPERATION per call of a service (an RPC, never an HTTP operation: its operation
    names no HTTP method and its encoding is PROTOBUF). A criterion uses a call when it names ``Service.Call`` or ``Service/Call``."""
    try:
        messages, calls, _doubts = proto(text)
    except SpecError:
        return []
    out = []
    said = [(m["name"], "message") for m in messages] + [(f"{c['service']}.{c['name']}", "call") for c in calls]
    ids = dict(zip(said, _iids(said)))

    def add(kind: str, name: str, location: str, signature: dict, realises: list[str], operation: str, post: str, idempotent: bool) -> None:
        out.append({"id": ids[name, "message" if kind == "PROTOCOL_MESSAGE" else "call"], "kind": kind, "name": name, "location": location, "signature": signature,
                    "consumes": [], "produces": [], "realises": realises, "requirement_nodes": [node.id] if node is not None else [],
                    "reuse": {"decision": "NEW"}, "status": "PROPOSED", "binding": {"language": "OTHER", "encoding": "PROTOBUF"},
                    "semantics": {"operation": operation, "postconditions": [post], "errors": [], "state_effects": [],
                                  "idempotent": idempotent, "version": "1.0"}})
    for m in messages:
        realises = _realised_by(node, m["name"]) if node is not None else []
        if node is None or realises:
            add("PROTOCOL_MESSAGE", m["name"], f"proto:{m['name']}", {"message": m["name"], "fields": m["fields"], "encoding": "PROTOBUF",
                                                                      **({"reserved": m["reserved"]} if m["reserved"] else {})}, realises,
                f"encode/decode {m['name']}", f"{m['name']} round-trips through its wire encoding", True)
    for c in calls:
        name, full = f"{c['service']}.{c['name']}", ".".join(x for x in (c["package"], c["service"]) if x)
        realises = _realised_by(node, name, f"{c['service']}/{c['name']}") if node is not None else []
        if node is None or realises:
            sig = {"event_in": f"{name}.requested", "operation": f"RPC /{full}/{c['name']}", "event_out": f"{name}.completed"}
            sig.update({k: {"message": c[side], "fields": c[side + "_fields"], **({"stream": True} if c.get(side + "_stream") else {})}
                        for k, side in (("request", "request"), ("response", "response"))})
            add("API_OPERATION", name, f"proto:{name}", sig, realises, sig["operation"], f"{name} answers with {c['response']}", False)
    return out


# ------------------------------------------------------------------------------------------------ compile
@dataclass
class CompileResult:
    compilation: dict[str, Any]
    reuse_decisions: list[dict[str, Any]]
    pending_reviews: list[dict[str, Any]]       # ADAPT_NEEDS_REVIEW: interface-contract PENDING_REVIEW + REVIEW approval
    needs_decomposition: list[str]              # nodes with more than MAX_INTERFACES_PER_NODE interfaces (C10.1)
    problems: list[str]                         # SR-08 and derivation problems; a compilation with problems is refused


def compile_design(graph: RequirementGraph, profile: Profile, synthesizer: Synthesizer, *, project_id: str,
                   version: int = 1, produced_by: Mapping[str, Any] | None = None,
                   catalogue: Sequence[Mapping[str, Any]] = (), previous: Mapping[str, Any] | None = None,
                   now: datetime | None = None,
                   realisation_modes: Sequence[Mapping[str, Any]] = ()) -> CompileResult:
    """P15 Alg. 1 over `graph`. `catalogue`: interfaces already known (earlier compilations of the project and the
    brownfield catalogue, C10.15). `previous`: an earlier (possibly stopped) compilation; its DESIGNED nodes are not
    synthesised again (resume, and no repeated model work for unchanged requirements). `realisation_modes` (C10.19): the
    design's JOINT/ALTERNATIVE declarations, kept in the compilation; the acceptance obligations of a criterion follow
    `criterion_realisers`. The declaration approves nothing: coverage stays INCOMPLETE until its selection is reviewed."""
    state: dict[str, str] = {n: "UNPROCESSED" for n in graph.nodes}
    prev_ifs: dict[str, list[dict]] = {}
    if previous:
        req_of = {n.id: (n.requirement["id"], n.requirement["version"]) for n in graph.nodes.values()}
        for pn in previous.get("nodes", []):
            nid = graph.by_requirement.get(pn["requirement"]["id"])
            if nid and req_of[nid] == (pn["requirement"]["id"], pn["requirement"]["version"]) \
                    and pn.get("design_state") == "DESIGNED":
                prev_ifs[nid] = [copy.deepcopy(i) for i in previous.get("interfaces", [])
                                 if pn["id"] in i.get("requirement_nodes", [])]
    interfaces: dict[str, dict] = {}
    per_node: dict[str, list[str]] = {}
    order_nodes: list[str] = []
    decisions: list[dict] = []
    pending: list[dict] = []
    problems: list[str] = []
    taken: dict[str, dict] = {}                        # a catalogue interface this design reuses -> what the design called it
    stack: list[str] = []

    def visit(r: str) -> None:
        if state[r] == "DESIGNED":
            return
        if state[r] == "WORKING":
            raise CycleError(stack[stack.index(r):] + [r])
        state[r] = "WORKING"
        stack.append(r)
        node = graph.nodes[r]
        for d in node.depends_on:                      # a dependency is designed first (it is not a child)
            visit(d)
        ancestors_i = [i for a in graph.ancestors(r) for i in (interfaces[x] for x in per_node.get(a, []))]
        if r in prev_ifs:
            new = prev_ifs[r]
        else:
            new = synthesizer.synthesize(node, ancestors_i + list(catalogue), profile)
        ids = []
        for i in new:
            i = _place(i, r, node)
            if i["kind"] not in profile.interface_kinds:
                problems.append(f"C10.9: {i['id']} kind {i['kind']} is not in profile {profile.domain}")
            same = interfaces.get(i["id"])
            if same is not None and contract_digest(same) == contract_digest(i):   # one interface, several nodes
                same["realises"] = sorted(set(same["realises"]) | set(i["realises"]))
                same["requirement_nodes"] = sorted(set(same["requirement_nodes"]) | {r}, key=lambda x: int(x[3:]))
                ids.append(i["id"])
                continue
            # an interface this design has under an id of the catalogue stands for the catalogue's: its older form is no match
            known = [x for x in [*interfaces.values(), *(x for x in catalogue if x["id"] not in interfaces)] if x["id"] != i["id"]]
            held = next((x for x in catalogue if x["id"] == i["id"]), None)
            if held is not None:                       # the interface the project already has under this id
                d, match, ev = _same_id_change(held, i)
                if ev.get("error"):
                    problems.append(ev["error"])
            else:
                d, match, ev = derive_interface_reuse(i, known)
                if d == "CREATE" and (old := _same_subject(i, known)) is not None:
                    d, match, ev = "ADAPT_NEEDS_REVIEW", old["id"], {"compatibility": ["UNKNOWN"]}
            if d == "REUSE" and match != i["id"]:      # C10.15: two that say different things are never made one
                own = taken.get(match) or interfaces.get(match)            # what this design itself has said about it so far
                if own is not None and (differs := differing_parts(own, i)):
                    problems.append(_duplicate(i, own, differs))
                    continue
                if own is None and ev.get("differs") and not match.startswith(READ_FROM_CODE):
                    problems.append(f"SR-27: {i['id']} has the signature of {match}, which the project already has, but another "
                                    f"{' and '.join(ev['differs'])}: use the id {match} to reuse or change it, or "
                                    f"{_telling_apart(i['kind'])}")
                    continue
            decisions.append({"interface": i["id"], "decision": d, "existing": match, "evidence": ev, "node": r})
            if d == "REUSE" and match == i["id"]:
                i["reuse"] = {"decision": "REUSED", "of": match}
            elif d == "REUSE":
                tgt = interfaces.get(match)
                if tgt is None:                        # a catalogue interface becomes part of this design as is
                    tgt = copy.deepcopy(next(x for x in catalogue if x["id"] == match))
                    tgt["reuse"] = {"decision": "REUSED", "of": match}
                    tgt["realises"], tgt["requirement_nodes"] = [], []
                    tgt["status"] = "PROPOSED"
                    tgt.pop("verification", None)
                    tgt.pop("origin", None)
                    interfaces[match], taken[match] = tgt, i
                tgt["realises"] = sorted(set(tgt["realises"]) | set(i["realises"]))
                tgt["requirement_nodes"] = sorted(set(tgt["requirement_nodes"]) | {r}, key=lambda x: int(x[3:]))
                ids.append(match)
                continue
            if d in ("ADAPT", "ADAPT_NEEDS_REVIEW"):
                i["reuse"] = {"decision": "ADAPTED", "of": match, "change": json.dumps(ev.get("compatibility"))}
                if d == "ADAPT_NEEDS_REVIEW":
                    pending.append({"interface": i["id"], "adapts": match, "compatibility": ev.get("compatibility"),
                                    "source": "SR-27"})
            if i["id"] in interfaces:
                problems.append(f"SR-08: interface id {i['id']} is defined twice")
                continue
            interfaces[i["id"]] = i
            ids.append(i["id"])
        per_node[r] = ids
        if len(ids) > MAX_INTERFACES_PER_NODE:
            needs_decomp.append(r)
        for c in node.children:
            visit(c)
        state[r] = "DESIGNED"
        stack.pop()
        order_nodes.append(r)                          # post-order: children before parents

    needs_decomp: list[str] = []
    for root in graph.roots:
        visit(root)
    for n in graph.nodes:                              # nodes reachable only through depends_on cycles are visited too
        visit(n)

    ifs = list(interfaces.values())
    seen: dict[tuple, dict] = {}
    for i in ifs:                                      # SR-08 and the duplicate guard (G12)
        problems += sr08_interface(i)                  # status is PROPOSED here, so only keys and postconditions
        k = (i["kind"], repr(normalise_signature(i["signature"], i["kind"])))
        if k in seen:
            problems.append(_duplicate(i, seen[k], differing_parts(seen[k], i)))
        seen[k] = i
    events, flows, ev_problems = derive_events(ifs)
    problems += ev_problems
    edges = derive_call_edges(ifs, flows, profile)
    modes = [dict(m) for m in realisation_modes]
    declared = [m.get("criterion") for m in modes]
    problems += [f"C10.19: criterion {c} has more than one realisation mode" for c in sorted(
        {str(c) for c in declared if declared.count(c) > 1})]
    known_criteria = {c for i in ifs for c in i.get("realises", [])}
    problems += [f"C10.19: realisation mode for {c}, which no interface realises" for c in declared
                 if c not in known_criteria]
    obligations = derive_obligations(graph, ifs, profile, order_nodes,
                                     criterion_realisers({"interfaces": ifs, "realisation_modes": modes}))
    problems += contract_problems(ifs, obligations)
    order = implementation_order(ifs, edges, profile, order_nodes)
    n = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    comp = {
        "artifact_type": "DesignCompilation", "schema_version": "1.0.0-draft.3", "project_id": project_id,
        "version": version, "created_at": n.strftime("%Y-%m-%dT%H:%M:%S.") + f"{n.microsecond // 1000:03d}Z",
        "produced_by": dict(produced_by or {"principal": dict(DESIGN_CONTROLLER)}),
        "domain_profile": profile.domain,
        "requirement_versions": [graph.nodes[x].requirement for x in sorted(graph.nodes, key=lambda x: int(x[3:]))],
        "nodes": [_node_record(graph.nodes[x], state[x]) for x in sorted(graph.nodes, key=lambda x: int(x[3:]))],
        "interfaces": sorted(ifs, key=lambda i: i["id"]),
        "events": events,
        "data_flows": [{"event": f["event"], "producer": f["producer"], "consumer": f["consumer"]} for f in flows],
        "call_edges": edges,
        "test_obligations": obligations,
        "implementation_order": order,
        "low_confidence_extractions": low_confidence(graph),
        **({"realisation_modes": sorted(modes, key=lambda m: str(m.get("criterion")))} if modes else {}),
    }
    by_id = {i["id"]: i for i in ifs}
    for f in comp["data_flows"]:                       # SR-01: computed, never declared
        v = derive_flow_compat(comp, f)              # the comparator says BREAKING; the K5 flow enum says INCOMPATIBLE
        f["compatibility"] = v if v in ("COMPATIBLE", "UNKNOWN") else "INCOMPATIBLE"
        if f["compatibility"] == "INCOMPATIBLE":
            problems.append(f"C10.5: flow {f['event']} {f['producer']} -> {f['consumer']} is INCOMPATIBLE")
        elif f["compatibility"] == "UNKNOWN":         # not provable statically: an executed contract test decides
            crit = sorted(set(by_id[f["producer"]].get("realises", [])) | set(by_id[f["consumer"]].get("realises", [])))
            comp["test_obligations"].append({
                "id": "TO-C-" + re.sub(r"[^A-Z0-9_-]+", "-", f"{f['producer'][3:]}-{f['consumer'][3:]}-{f['event']}".upper()),
                "level": "CONTRACT" if "CONTRACT" in profile.test_levels else "INTEGRATION",
                "interfaces": [f["producer"], f["consumer"]], "criteria": crit, "tier": 2,
                "scenario_step": f"payload of {f['event']} produced by {f['producer']} is accepted by {f['consumer']}",
                "contract": {"preconditions": [], "inputs": {}, "trigger": {"kind": "EVENT", "ref": f["event"]},
                             "expected": {"events_emitted": [f["event"]]},
                             "assertions": [{"subject": f"{f['consumer']} accepts {f['event']}", "operator": "EQUALS",
                                             "expected": True}], "polarity": "POSITIVE", "cleanup": []}})
    ids = [o["id"] for o in comp["test_obligations"]]
    problems += [f"C10.6: obligation id {x} is not unique" for x in sorted({x for x in ids if ids.count(x) > 1})]
    return CompileResult(comp, decisions, pending, needs_decomp, problems)


# catalogue entries whose semantics were read from a specification or from code (asmh.sched.phase2_design.build_catalogue): no designer
# promised them, so another wording of the same operation reuses the entry and stays in the decision's evidence
READ_FROM_CODE = ("IF-SPEC-", "IF-REPO-")


def _telling_apart(kind: str) -> str:
    key = SUBJECT_KEY.get(kind) or {"API_OPERATION": "operation", "CLI_COMMAND": "command", "JOB": "operation", "UI_VIEW": "layout_ref"}.get(kind)
    return f"give each its own signature.{key}" if key else "if they are two things, name each in its signature (\"symbol\": its own name)"


def _duplicate(i: Mapping[str, Any], of: Mapping[str, Any], differs: Iterable[str]) -> str:
    """The refusal of a second interface with the signature of a first one of the same design, and what its author can do."""
    how = f", but another {' and '.join(differs)}: {_telling_apart(i['kind'])}, or" if differs else ":"
    return f"SR-08: {i['id']} duplicates {of['id']} (same normalised signature){how} keep one interface that realises the criteria of both"


def _same_subject(new: Mapping[str, Any], known: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """C10.15 for the kinds derive_interface_reuse has no name for (it compares operation, command and event_in): an
    existing interface of the same kind about the same symbol, entity, message or event. Its compatibility is not
    decided here, so the design is an adaptation that waits for a REVIEW, never silently a new interface."""
    key = SUBJECT_KEY.get(str(new.get("kind")))
    name = (new.get("signature") or {}).get(key) if key else None
    if not isinstance(name, str) or not name:
        return None
    return next((x for x in known if x.get("kind") == new["kind"] and isinstance((x.get("signature") or {}).get(key), str)
                 and subject_name(x["signature"][key]) == subject_name(name)), None)


def _same_id_change(old: Mapping[str, Any], new: Mapping[str, Any]) -> tuple[str, str, dict[str, Any]]:
    """FR-AC-09: an interface the project already has, designed again under the same id. Unchanged contract: REUSE;
    every part COMPATIBLE: ADAPT; anything else waits for a REVIEW, and a breaking change without a higher version (or
    under policy FORBIDDEN) is refused."""
    if contract_digest(old) == contract_digest(new):
        return "REUSE", old["id"], {}
    verdicts, error = interface_change(old, new)
    ok = bool(verdicts) and all(v == "COMPATIBLE" for v in verdicts)
    return ("ADAPT" if ok else "ADAPT_NEEDS_REVIEW"), old["id"], {"compatibility": verdicts or ["UNKNOWN"],
                                                                  **({"error": error} if error else {})}


def _place(i: Mapping[str, Any], r: str, node: Node) -> dict[str, Any]:
    i = copy.deepcopy(dict(i))
    i.setdefault("consumes", [])
    i.setdefault("produces", [])
    i.setdefault("reuse", {"decision": "NEW"})
    i["status"] = "PROPOSED"                           # agents may set only PROPOSED (SR-08)
    i.pop("verification", None)
    crit = {c["id"] for c in node.criteria}
    i["realises"] = sorted(c for c in i.get("realises", []) if c in crit) or sorted(i.get("realises", []))
    i["requirement_nodes"] = sorted(set(i.get("requirement_nodes", [])) | {r}, key=lambda x: int(x[3:]))
    return i


def _node_record(n: Node, state: str) -> dict[str, Any]:
    return {"id": n.id, "requirement": n.requirement, "children": list(n.children), "depends_on": list(n.depends_on),
            "scenarios": [{"id": f"SC-{c['id'].rsplit('.', 1)[-1]}-{n.id}", "criterion": c["id"],
                           "steps": [{"given": c.get("given", ""), "when": c.get("when", ""),
                                      "then": c.get("then", "")}]} for c in n.criteria],
            "sources": [{k: s[k] for k in ("source_id", "modality", "extraction", "confidence") if k in s}
                        for s in n.sources],
            "design_state": state, "implementation_state": "NOT_STARTED"}


# ------------------------------------------------------------------------------------------------ C10.5
def derive_events(ifs: Sequence[Mapping[str, Any]]) -> tuple[list[dict], list[dict], list[str]]:
    """Events are the names interfaces produce or consume; the payload schema comes from a producer's declaration
    (signature.event_schemas[e], or payload_schema of an EVENT_MESSAGE named e). A data flow exists for every
    producer and consumer of the same event. An event no interface declares a schema for is a problem: compatibility
    is computed, never assumed."""
    prod: dict[str, list[str]] = {}
    cons: dict[str, list[str]] = {}
    schema: dict[str, Any] = {}
    problems: list[str] = []
    for i in sorted(ifs, key=lambda x: x["id"]):
        sig = i.get("signature") or {}
        for e in i.get("produces", []):
            prod.setdefault(e, []).append(i["id"])
        for e in i.get("consumes", []):
            cons.setdefault(e, []).append(i["id"])
        for e, s in event_schemas(i).items():
            if e in i.get("produces", []) and isinstance(s, dict):
                schema.setdefault(e, s)
        if i["kind"] == "EVENT_MESSAGE" and isinstance(sig.get("payload_schema"), dict):
            schema.setdefault(sig.get("name") or i["name"], sig["payload_schema"])
    for i in ifs:                                      # consumer declarations only when no producer declares one
        for e, s in event_schemas(i).items():
            if isinstance(s, dict):
                schema.setdefault(e, s)
    events = []
    for e in sorted(set(prod) | set(cons)):
        if e not in schema:
            problems.append(f"C10.5: event {e} has no declared payload schema: state it once in events[] of the design as "
                            f"{{name, payload_schema}}, or in the signature of its producer, where event_schemas {EVENT_SCHEMAS_FORM}")
            continue
        events.append({"name": e, "payload_schema": schema[e]})
    flows = [{"event": e, "producer": p, "consumer": c} for e in sorted(prod) for p in prod[e]
             for c in cons.get(e, []) if p != c]
    return events, flows, problems


def derive_call_edges(ifs: Sequence[Mapping[str, Any]], flows: Sequence[Mapping[str, Any]],
                      profile: Profile) -> list[list[str]]:
    """C10.5: call edges derived from flows, [caller, callee]. The interface in the later layer of the profile calls
    the one in the earlier layer (a UI producing a request event calls the API consuming it; an API writing an entity
    calls the data layer); flows within one layer are asynchronous and give no call edge."""
    kind = {i["id"]: i["kind"] for i in ifs}
    out: set[tuple[str, str]] = set()
    for f in flows:
        lp, lc = profile.layer_of(kind[f["producer"]]), profile.layer_of(kind[f["consumer"]])
        if lp > lc:
            out.add((f["producer"], f["consumer"]))
        elif lc > lp:
            out.add((f["consumer"], f["producer"]))
    return [list(e) for e in sorted(out)]


# ------------------------------------------------------------------------------------------------ C10.6, C10.14
# Words are a sign of a refusal only where they say that THIS outcome is one: "failed", "error" and "invalid" also name data
# ("the field failed is 3", "the error rate is shown"), and "no error is printed" is a success.
_REFUSED = re.compile(r"\b(?:is|are|was|were|be|being|gets?|and|or)\s+(?:\w+ly\s+)?(?:rejected|refused|denied|forbidden)\b"
                      r"|\b(?:rejects?|refuses?|denies|deny|raises?|throws?|fails?)\b(?!\s+(?:is|are|was|were|count|rate)\b)"
                      r"|\b(?:prints?|printed|shows?|shown|returns?|returned|answers?|gives?|given|reports?|reported|contains?|names?|with|gets?|sees?|is)"
                      r"\s+(?:back\s+)?(?:(?:an?|the|its|that)\s+)?(?:[\w-]+\s+){0,2}?(?:error|exception)\b(?!\s+(?:rate|count|log|list|page|budget|of)\b)"
                      r"|\b(?:error|exception)\s+(?:is|was)\s+(?:shown|printed|returned|given|reported|raised|thrown|displayed|logged)\b"
                      r"|\berror\s+(?:message|status|code|answer|response|text)\b(?!\s+(?:is|are)\s+(?:empty|null|none|0)\b)", re.I)
_BAD_STATUS = re.compile(r"\b(?:HTTP|status(?:\s+code)?|answers?(?:\s+with)?|code)\s+(?:is\s+)?[45]\d\d\b"
                         r"|\b(?:exit(?:s|ed)?|returns?)\b[^.;]{0,24}?\b(?:status|code)(?:\s+is)?\s+[1-9]\d{0,2}\b", re.I)
_GOOD_STATUS = re.compile(r"\b(?:HTTP|status(?:\s+code)?|answers?(?:\s+with)?|code)\s+(?:is\s+)?[23]\d\d\b"
                          r"|\b(?:exit(?:s|ed)?|returns?)\b[^.;]{0,24}?\b(?:status|code)(?:\s+is)?\s+0\b", re.I)
_DENIED = re.compile(r"\b(?:no|not|never|without|nor|neither|zero|nothing)\b(?:\s+[\w-]+){0,3}\s*$", re.I)
_EMITS = re.compile(r"\b(emit|emits|emitted|publish|publishes|published|event|notif\w*|sends?|sent)\b", re.I)
_STATE = re.compile(r"\b(state|becomes|transitions?|stored|persist\w*|saved|recorded)\b", re.I)
_NUM = re.compile(r"\b(within|tolerance|accurate|precision|error of|relative|absolute)\b", re.I)


def _trigger(kind: str) -> str:
    return {"UI_VIEW": "UI_ACTION", "CLI_COMMAND": "CLI", "EVENT_MESSAGE": "MESSAGE", "PROTOCOL_MESSAGE": "MESSAGE",
            "JOB": "SCHEDULE", "DATA_PIPELINE_STAGE": "SCHEDULE"}.get(kind, "CALL")


def tolerance_of(stated: Any) -> dict[str, float] | None:
    """A stated tolerance in K5's form ({abs, rel}); a number, also written as text, is an absolute one. None: nothing a test could apply."""
    if isinstance(stated, str):
        try:
            stated = float(stated)
        except ValueError:
            return None
    if isinstance(stated, (int, float)) and not isinstance(stated, bool):
        stated = {"abs": stated}
    if not isinstance(stated, Mapping) or not stated or set(stated) - {"abs", "rel"} or not all(
            isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and x >= 0 for x in stated.values()):
        return None
    return dict(stated)


def _tolerance(ifs: Iterable[Mapping[str, Any]]) -> dict[str, float]:
    """The tolerance of an assertion over numeric routines (C10.14): what their signatures state (SR-08), the smallest where they differ;
    {} when one states none that can be applied (`contract_problems` refuses the design)."""
    got = [tolerance_of((i.get("signature") or {}).get("tolerance")) for i in ifs if i["kind"] == "NUMERIC_ROUTINE"]
    if not got or None in got:
        return {}
    return {k: min(g[k] for g in got) for k in ("abs", "rel") if all(k in g for g in got)}


def contract_problems(ifs: Sequence[Mapping[str, Any]], obligations: Sequence[Mapping[str, Any]]) -> list[str]:
    """C10.14: an assertion has an expected value, and a tolerance for WITHIN_TOLERANCE. The unit obligation of an interface asserts its
    postconditions, so a blank one states no expected value; a tolerance in words states none either."""
    out = [f"C10.14: {i['id']} has a blank postcondition, which no test can expect" for i in ifs
           if any(not str(p).strip() for p in (i.get("semantics") or {}).get("postconditions") or ())]
    numeric = {i["id"]: (i.get("signature") or {}).get("tolerance") for i in ifs if i["kind"] == "NUMERIC_ROUTINE"}
    for o in obligations:
        if any(a["operator"] == "WITHIN_TOLERANCE" and not a.get("tolerance") for a in o["contract"]["assertions"]):
            said = {x: numeric[x] for x in o["interfaces"] if x in numeric}
            out.append(f"C10.14: {o['id']} asserts a value within a tolerance the design does not state as a number (absolute) or "
                       f"{{abs, rel}}, the same way for each routine: {json.dumps(said, default=str)}")
    return out


def refusal(then: str) -> bool:
    """The criterion's outcome is said to be a refusal or an error, in words that are not denied and beside no status of success
    alone. An outcome that could be either is not taken for one: a test of it is not made to assert an error."""
    if _GOOD_STATUS.search(then) and not _BAD_STATUS.search(then):
        return False
    return any(not _DENIED.search(then[:m.start()]) and not re.search(r"\b(?:no|zero|without)\b", m[0], re.I) for m in _REFUSED.finditer(then))


def _assertion(then: str, on: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The operator is one the interfaces that realise the criterion can show: a command's refusal is the exit status and the
    text it prints (EQUALS), and only a message kind emits anything; on an API operation "event" is a word of its data."""
    kinds = [i["kind"] for i in on]
    if "NUMERIC_ROUTINE" in kinds and _NUM.search(then):
        op = "WITHIN_TOLERANCE"
    elif refusal(then) and "CLI_COMMAND" not in kinds:
        op = "RAISES"
    elif {"EVENT_MESSAGE", "PROTOCOL_MESSAGE"} & set(kinds) and _EMITS.search(then):
        op = "EMITS"
    elif _STATE.search(then):
        op = "STATE_IS"
    else:
        op = "EQUALS"
    a: dict[str, Any] = {"subject": "observable outcome of the trigger", "operator": op, "expected": then}
    if op == "WITHIN_TOLERANCE":
        a["tolerance"] = _tolerance(on)
    return a


INTERNAL_KINDS = ("DATA_ENTITY", "CONFIG_SCHEMA", "STATE_MACHINE")


def _behind(ifs: Sequence[Mapping[str, Any]]) -> set[str]:
    """Of a criterion's realisers, those a test sees only through another one: stored data, configuration and a state
    machine no HTTP operation names, beside an API_OPERATION that realises the same criterion."""
    if not any(i["kind"] == "API_OPERATION" for i in ifs):
        return set()
    return {i["id"] for i in ifs if i["kind"] in INTERNAL_KINDS
            and not any((i.get("signature") or {}).get(k) for k in ("operation", "method", "path", "http", "route", "url"))}


def derive_obligations(graph: RequirementGraph, ifs: Sequence[Mapping[str, Any]], profile: Profile,
                       order_nodes: Sequence[str],
                       realisers: Mapping[str, Iterable[str]] | None = None) -> list[dict[str, Any]]:
    """For every approved criterion: one tier-2 (acceptance) obligation per realising interface (tier 1 when
    only CLI commands realise it, CR-0018), at that interface's
    level, and, when several interfaces realise it (JOINT, C10.19), one more tier-2 obligation over all of them at the
    interaction's level (END_TO_END, INTEGRATION or PROTOCOL_CONFORMANCE). An interface that is seen only through an API
    operation (`_behind`) has no obligation of its own, which nothing could observe: the joint one covers it, and also the
    operation when that is the only one. Given -> preconditions and fixtures (ancestor
    obligations as fixtures), When -> trigger, Then -> assertions (C10.14 TEST_CONTRACT). One tier-1 UNIT obligation per
    interface is given to builders. Tier-2 tests are written by the test-authoring session (C13.3), never builders.
    `realisers`: criterion -> the interfaces that must provide it (`criterion_realisers`)."""
    by_id = {i["id"]: i for i in ifs}
    realisers = criterion_realisers({"interfaces": ifs}) if realisers is None else realisers
    obls: list[dict[str, Any]] = []
    node_obls: dict[str, list[str]] = {}
    for r in reversed(order_nodes):                    # ancestors first: their obligations are the fixtures of children
        node = graph.nodes[r]
        fixtures = [o for a in graph.ancestors(r) for o in node_obls.get(a, [])]
        for c in node.criteria:
            rs = sorted(realisers.get(c["id"], []))
            if not rs:
                continue                               # SR-01 reports criteria_without_interface
            # CR-0018: no protected test can observe a criterion only CLI commands realise; its obligation is tier 1 and
            # the mandatory product-validation journey is its controller observation (coverage.cli_only_criteria)
            tier = 1 if all(by_id[x]["kind"] == "CLI_COMMAND" for x in rs) and not all(is_tested_command(by_id[x], phase=2) for x in rs) else 2
            behind = _behind([by_id[x] for x in rs])
            driven = [x for x in rs if x not in behind]
            alone = [] if behind and len(driven) == 1 else driven
            groups = [[x] for x in alone] + ([rs] if len(rs) > 1 else [])
            for g in groups:
                kinds = [by_id[x]["kind"] for x in g]
                level = profile.level_for(kinds)
                oid = f"TO-{c['id'].rsplit('.', 1)[-1]}-{r[3:]}-{'-'.join(x[3:] for x in g)}"[:120]
                oid = "TO-" + re.sub(r"[^A-Z0-9_-]+", "-", oid[3:].upper())
                lead = next((x for x in g if by_id[x]["kind"] in USER_FACING),
                            next((x for x in g if x not in behind), g[0]))
                obls.append({
                    "id": oid, "level": level, "interfaces": list(g), "criteria": [c["id"]],
                    "scenario_step": f"{c['id']}: given {c.get('given', '')}; when {c.get('when', '')}; "
                                     f"then {c.get('then', '')}",
                    "tier": tier, "fixtures_from": list(fixtures),
                    "contract": {"preconditions": [c.get("given", "")], "fixtures": list(fixtures), "inputs": {},
                                 "trigger": {"kind": _trigger(by_id[lead]["kind"]),
                                             "ref": (by_id[lead].get("signature") or {}).get("operation")
                                             or by_id[lead]["id"]},
                                 "sequence": [c.get("when", "")], "expected": {},
                                 "assertions": [_assertion(c.get("then", ""), [by_id[x] for x in g])],
                                 "polarity": "NEGATIVE" if refusal(c.get("then", "")) else "POSITIVE",
                                 "cleanup": []}})
                node_obls.setdefault(r, []).append(oid)
    for i in sorted(ifs, key=lambda x: x["id"]):
        post = list((i.get("semantics") or {}).get("postconditions") or [])
        obls.append({"id": "TO-U-" + i["id"][3:], "level": profile.level_for([i["kind"]]), "interfaces": [i["id"]],
                     "criteria": list(i.get("realises", []))[:1] or [], "tier": 1,
                     "contract": {"preconditions": list((i.get("semantics") or {}).get("preconditions") or []),
                                  "inputs": {}, "trigger": {"kind": _trigger(i["kind"]), "ref": i["id"]},
                                  "expected": {}, "assertions": [{"subject": i["id"], "operator": "EQUALS",
                                                                  "expected": p} for p in post] or
                                  [{"subject": i["id"], "operator": "EQUALS", "expected": "postcondition holds"}],
                                  "polarity": "POSITIVE", "cleanup": []}})
    return [o for o in obls if o["criteria"]]


# ------------------------------------------------------------------------------------------------ C10.7
def implementation_order(ifs: Sequence[Mapping[str, Any]], edges: Sequence[Sequence[str]], profile: Profile,
                         order_nodes: Sequence[str]) -> list[dict[str, Any]]:
    """Bottom-up order (P15 Alg. 3): callees before callers (call edges), then the profile's layer order, then the
    post-order of the requirement nodes. Each step is the set of interfaces that become ready together in one layer."""
    kind = {i["id"]: i["kind"] for i in ifs}
    node_pos = {n: k for k, n in enumerate(order_nodes)}
    first_node = {i["id"]: min((node_pos.get(n, len(node_pos)) for n in i.get("requirement_nodes", [])),
                               default=len(node_pos)) for i in ifs}
    callees: dict[str, set[str]] = {i["id"]: set() for i in ifs}
    for a, b in edges:
        if a in callees and b in callees:
            callees[a].add(b)
    done: set[str] = set()
    steps: list[dict[str, Any]] = []
    remaining = set(callees)
    while remaining:
        ready = sorted((x for x in remaining if callees[x] <= done),
                       key=lambda x: (profile.layer_of(kind[x]), first_node[x], x))
        if not ready:                                  # a call cycle: break it at the earliest layer, recorded
            ready = sorted(remaining, key=lambda x: (profile.layer_of(kind[x]), first_node[x], x))[:1]
        layer = profile.layer_of(kind[ready[0]])
        batch = [x for x in ready if profile.layer_of(kind[x]) == layer]
        steps.append({"step": len(steps) + 1, "interfaces": batch, "layer": profile.layer_name(kind[batch[0]])})
        done |= set(batch)
        remaining -= set(batch)
    return steps


def planning_tasks(compilation: Mapping[str, Any]) -> list[dict[str, Any]]:
    """C10.7 task plan: one IMPLEMENTATION task per order step (interfaces of one layer that become ready together),
    depending on the steps of their callees; each carries its target interfaces, the realised child interfaces it may
    use (D_r) and its tier-1 obligations. The scheduler (C03) creates the tasks; this is the plan it reads."""
    step_of = {x: s["step"] for s in compilation["implementation_order"] for x in s["interfaces"]}
    calls: dict[str, set[str]] = {}
    for a, b in compilation.get("call_edges", []):
        calls.setdefault(a, set()).add(b)
    out = []
    for s in compilation["implementation_order"]:
        deps = sorted({step_of[b] for a in s["interfaces"] for b in calls.get(a, ()) if b in step_of} - {s["step"]})
        out.append({"step": s["step"], "interfaces": list(s["interfaces"]), "layer": s["layer"], "depends_on_steps": deps,
                    "realised_dependencies": sorted({b for a in s["interfaces"] for b in calls.get(a, ())}),
                    "tier1_obligations": sorted(o["id"] for o in compilation["test_obligations"]
                                                if o["tier"] == 1 and set(o["interfaces"]) & set(s["interfaces"])),
                    "acceptance_obligations": sorted(o["id"] for o in compilation["test_obligations"]
                                                     if o["tier"] == 2 and set(o["interfaces"]) & set(s["interfaces"]))})
    return out


def criterion_realisers(compilation: Mapping[str, Any]) -> dict[str, set[str]]:
    """criterion -> the interfaces an implementation of it must provide (C10.19): every realiser (JOINT), or only the
    selected ones when the design declares the criterion ALTERNATIVE with a selection its realisers all contain."""
    out: dict[str, set[str]] = {}
    for i in compilation.get("interfaces") or ():
        for c in i.get("realises") or ():
            out.setdefault(c, set()).add(i["id"])
    for m in compilation.get("realisation_modes") or ():
        sel = set(m.get("selected") or ())
        if m.get("mode") == "ALTERNATIVE" and sel and sel <= out.get(m.get("criterion"), set()):
            out[m["criterion"]] = sel
    return out


def order_problems(compilation: Mapping[str, Any], targets: Mapping[str, Iterable[str]],
                   depends_on: Mapping[str, Iterable[str]], built: Iterable[str] = (),
                   check: Iterable[str] | None = None) -> dict[str, list[str]]:
    """C10.7: a caller's task starts only after its callees are implemented. `targets`: task -> the interfaces it
    builds, `depends_on`: task -> its direct dependencies, `built`: interfaces already implemented, `check`: the tasks
    asked about (default all). Returns task -> problems; a task is in order when every callee of its interfaces is its
    own, already built, or built by a task it depends on, directly or through others."""
    targets = {t: set(v) for t, v in targets.items()}
    built = set(built)
    calls: dict[str, set[str]] = {}
    for a, b in compilation.get("call_edges") or ():
        calls.setdefault(a, set()).add(b)

    def before(t: str) -> set[str]:
        seen, todo = set(), list(depends_on.get(t, ()))
        while todo:
            d = todo.pop()
            if d not in seen:
                seen.add(d)
                todo += depends_on.get(d, ())
        return seen - {t}

    out: dict[str, list[str]] = {}
    for t in targets if check is None else check:
        earlier = {i for d in before(t) for i in targets.get(d, ())}
        need = {b: a for a in sorted(targets.get(t, ())) for b in calls.get(a, ())}
        for b in sorted(set(need) - targets.get(t, set()) - built - earlier):
            who = sorted(u for u, v in targets.items() if b in v and u != t)
            out.setdefault(t, []).append(
                f"it builds {need[b]}, which calls {b}: " +
                (f"depend on {' or '.join(who)}, which builds {b}, or build both in one task" if who else
                 f"no task builds {b}, and it is not implemented yet: plan it first or in this task"))
    return out


def order_respected(compilation: Mapping[str, Any], task_steps: Iterable[int]) -> bool:
    """AT-FR-AC-05: implementation tasks follow the compiled order (a task's step never precedes a callee's step)."""
    seen: set[int] = set()
    plan = {t["step"]: t for t in planning_tasks(compilation)}
    for s in task_steps:
        if not set(plan[s]["depends_on_steps"]) <= seen:
            return False
        seen.add(s)
    return True


__all__ = ["CompileResult", "CycleError", "LOW_CONFIDENCE", "MAX_INTERFACES_PER_NODE", "Node", "ProposedSynthesizer",
           "RequirementGraph", "SpecSynthesizer", "Synthesizer", "compile_design", "contract_problems", "criterion_realisers",
           "derive_call_edges",
           "derive_events", "derive_obligations", "elicitation_questions", "implementation_order", "low_confidence",
           "order_problems", "order_respected", "planning_tasks", "requirement_graph", "spec_catalogue", "tolerance_of"]
