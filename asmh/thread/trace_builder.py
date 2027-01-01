"""Automatic trace-link construction from five sources (S2.5.1; FR-DT-04; LLD C18.3; P16 TraceDev Alg. 2).

Every builder here is a deterministic function that returns K5 `TraceLink` proposals (status PROPOSED, no assurance).
Nothing here validates: links are submitted through `TraceGraph.propose` by the trace deriver service, and only the
independent validator (asmh.thread.trace_validator, identity asmh-verification-controller) or a human can move them
to VALIDATED or REJECTED (SR-11). Link ids are derived from the link's endpoints and versions, so a repeated round is
idempotent and a new version of an endpoint produces a new link (the old one reads STALE).

| Source | Origin | Links (edge directions as in trace-edge-rules.yaml) |
|---|---|---|
| Design compilation (C10) | COMPILER_DERIVED | INTERFACE -realises-> CRITERION; TEST_OBLIGATION -covers-> CRITERION and INTERFACE; REQUIREMENT -derives-> REQUIREMENT |
| Implementation provenance (builder runs) | AGENT_PROPOSED | CODE_SYMBOL / CODE_FILE -implements-> INTERFACE |
| Commit trailers `ASMH-Task:` / `ASMH-Req:` | COMMIT_TRAILER | COMMIT -produced_by-> TASK; TASK -depends_on-> REQUIREMENT |
| AST symbol mapping (C08 index) | STRUCTURAL_ANALYSIS | CODE_SYMBOL -implements-> INTERFACE when name and signature match |
| Coverage maps (C08.2) | STRUCTURAL_ANALYSIS | TEST -tests-> CODE_SYMBOL; TEST -tests-> TEST_OBLIGATION (the obligation's test_ref) |

Note: LLD C18.3's table writes "criterion -> interface (realises)", "interface -> test obligation (verifies)" and
"test obligation -> test (covers)"; the normative trace-edge-rules.yaml allows the directions above, which are used.

`python_symbols` is a minimal AST symbol extractor for Python files (name, qualified name, parameter list) used until
the C08 repository index (workstream w1, S2.1.1) supplies symbols; any index with the same row shape can replace it.
"""
from __future__ import annotations

import ast
import re
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import ValidationError, record_digest, thaw
from asmh.thread.proposals import derived_id
from asmh.thread import trace_signature as SIG
from asmh.thread.trace import triple_allowed

SCHEMA_VERSION = "1.0.0-draft.3"
DERIVER = {"id": "asmh-trace-deriver", "kind": "service"}
TRAILER = re.compile(r"^(ASMH-Task|ASMH-Req):\s*(\S+)\s*$", re.MULTILINE)

Node = tuple[str, str, str]          # (type, id, version)


def link(pid: str, edge: str, f: Node, t: Node, *, origin: str, at: str, commit: str, digest: str,
         evidence: Sequence[Mapping[str, Any]], by: Mapping[str, str] = DERIVER) -> dict[str, Any]:
    if not triple_allowed(f[0], edge, t[0]):
        raise ValidationError(f"trace edge {f[0]} -{edge}-> {t[0]} is not in trace-edge-rules")
    key = f"trace:{pid}:{edge}:{f[0]}:{f[1]}@{f[2]}->{t[0]}:{t[1]}@{t[2]}"
    return {"artifact_type": "TraceLink", "schema_version": SCHEMA_VERSION, "project_id": pid, "version": 1,
            "created_at": at, "produced_by": {"principal": dict(by)}, "link_id": derived_id("art", key),
            "from": {"type": f[0], "id": f[1], "version": str(f[2])}, "to": {"type": t[0], "id": t[1], "version": str(t[2])},
            "edge": edge, "origin": origin, "artifact_version": {"source_commit": commit, "artifact_digest": digest},
            "evidence": [dict(e) for e in evidence], "validation": {"status": "PROPOSED"}}


def _crit_version(comp: Mapping[str, Any], crit: str) -> str:
    """A criterion's version is its requirement's version recorded in the compilation (`requirement_versions`)."""
    req = crit.split(".", 1)[0]
    for rv in comp.get("requirement_versions") or []:
        if rv.get("id") == req:
            return str(rv["version"])
    raise ValidationError(f"compilation has no requirement version for {crit}")


def from_compilation(comp: Mapping[str, Any], comp_ref: Mapping[str, str], *, at: str, commit: str,
                     interface_version: str | None = None,
                     version_of: Callable[[str, str], str | None] | None = None) -> list[dict[str, Any]]:
    """COMPILER_DERIVED links of one design compilation. Interfaces and test obligations are versioned by the
    compilation's digest (the artifact that defines them) unless `interface_version` is given. `version_of(type, id)`
    (the plane's node resolver) gives every endpoint its current version instead; a link with an endpoint that is no
    current node is left out."""
    comp = thaw(comp)
    pid, dg = comp["project_id"], comp_ref["digest"]
    iv = interface_version or dg
    ev = [{"method": "PROVENANCE_RECORD", "ref": f"compilation {comp_ref['artifact_id']} {dg}"}]
    if version_of is not None:
        links = from_compilation(comp, comp_ref, at=at, commit=commit)
        out = []
        for lk in links:
            f, t = lk["from"], lk["to"]
            fv, tv = version_of(f["type"], f["id"]), version_of(t["type"], t["id"])
            if fv is not None and tv is not None:
                out.append(link(pid, lk["edge"], (f["type"], f["id"], fv), (t["type"], t["id"], tv),
                                origin="COMPILER_DERIVED", at=at, commit=commit, digest=dg, evidence=ev))
        return _dedupe(out)
    out = []
    for i in comp.get("interfaces") or []:
        for c in i.get("realises") or []:
            out.append(link(pid, "realises", ("INTERFACE", i["id"], iv), ("CRITERION", c, _crit_version(comp, c)),
                            origin="COMPILER_DERIVED", at=at, commit=commit, digest=dg, evidence=ev))
    for o in comp.get("test_obligations") or []:
        for c in o.get("criteria") or []:
            out.append(link(pid, "covers", ("TEST_OBLIGATION", o["id"], iv), ("CRITERION", c, _crit_version(comp, c)),
                            origin="COMPILER_DERIVED", at=at, commit=commit, digest=dg, evidence=ev))
        for i in o.get("interfaces") or []:
            out.append(link(pid, "covers", ("TEST_OBLIGATION", o["id"], iv), ("INTERFACE", i, iv),
                            origin="COMPILER_DERIVED", at=at, commit=commit, digest=dg, evidence=ev))
    nodes = {n["id"]: n for n in comp.get("nodes") or []}
    for n in nodes.values():                         # decomposition graph: a child node's requirement derives
        p = n.get("requirement") or {}
        for cid in n.get("children") or []:
            c = (nodes.get(cid) or {}).get("requirement") or {}
            if p.get("id") and c.get("id") and p["id"] != c["id"]:
                out.append(link(pid, "derives", ("REQUIREMENT", p["id"], str(p["version"])),
                                ("REQUIREMENT", c["id"], str(c["version"])), origin="COMPILER_DERIVED", at=at,
                                commit=commit, digest=dg, evidence=ev))
    return _dedupe(out)


def from_trailers(pid: str, commits: Iterable[Mapping[str, str]], current: Callable[[str, str], str | None], *,
                  at: str) -> list[dict[str, Any]]:
    """COMMIT_TRAILER links: `ASMH-Task: tsk_...` gives COMMIT -produced_by-> TASK; `ASMH-Req: req_...` with a task
    gives TASK -depends_on-> REQUIREMENT. Endpoints must exist (current version); unknown ids are skipped and
    returned in no link (the validator reports the commit as an unjustified change if nothing else links it)."""
    out = []
    for c in commits:
        sha, msg = c["sha"], c.get("message") or ""
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ValidationError("commit sha must be a full 40-hex id")
        trailers = TRAILER.findall(msg)
        tasks = [v for k, v in trailers if k == "ASMH-Task" and current("TASK", v) is not None]
        reqs = [v for k, v in trailers if k == "ASMH-Req" and current("REQUIREMENT", v) is not None]
        dg = record_digest({"commit": sha, "message": msg})
        ev = [{"method": "EXPLICIT_ANNOTATION", "ref": f"commit {sha} trailer"}]
        for t in tasks:
            out.append(link(pid, "produced_by", ("COMMIT", sha, sha), ("TASK", t, current("TASK", t)),
                            origin="COMMIT_TRAILER", at=at, commit=sha, digest=dg, evidence=ev))
            for r in reqs:
                out.append(link(pid, "depends_on", ("TASK", t, current("TASK", t)),
                                ("REQUIREMENT", r, current("REQUIREMENT", r)), origin="COMMIT_TRAILER", at=at,
                                commit=sha, digest=dg, evidence=ev))
    return _dedupe(out)


def normalise_signature(sig: Any) -> Any:
    """Order-insensitive canonical form for signature comparison (parameter names and types, return type)."""
    if isinstance(sig, Mapping):
        return {str(k): normalise_signature(v) for k, v in sorted(sig.items())}
    if isinstance(sig, (list, tuple)):
        return [normalise_signature(x) for x in sig]
    return re.sub(r"\s+", "", str(sig)) if sig is not None else None


def signatures_match(interface_sig: Mapping[str, Any], symbol_sig: Mapping[str, Any]) -> bool:
    """Every key the interface states must be present and equal in the symbol's signature (the symbol may state more,
    for example defaults). An empty interface signature never matches (nothing to check)."""
    i, s = normalise_signature(dict(interface_sig or {})), normalise_signature(dict(symbol_sig or {}))
    return bool(i) and all(k in s and s[k] == v for k, v in i.items())


def from_ast(pid: str, symbols: Iterable[Mapping[str, Any]], interfaces: Iterable[Mapping[str, Any]], *,
             interface_version: str, at: str, commit: str) -> list[dict[str, Any]]:
    """STRUCTURAL_ANALYSIS implements links: a symbol that matches the interface's signature for its kind
    (asmh.thread.trace_signature: the SR-08 design shape against the extractor's shape). Symbol rows:
    {id, name, qualname, file, signature, routes, version}."""
    out = []
    syms = list(symbols)
    for i in interfaces:
        for s in syms:
            if SIG.match(i, s) is True:
                out.append(link(pid, "implements", ("CODE_SYMBOL", s["id"], s["version"]),
                                ("INTERFACE", i["id"], interface_version), origin="STRUCTURAL_ANALYSIS", at=at,
                                commit=commit, digest=record_digest(s),
                                evidence=[{"method": "AST_MATCH", "ref": f"{s['id']} ~ {i['id']}"}]))
    return _dedupe(out)


def from_coverage(pid: str, coverage: Mapping[str, Iterable[str]], symbol_versions: Mapping[str, str],
                  test_versions: Mapping[str, str], obligations: Iterable[Mapping[str, Any]], *,
                  obligation_version: str, at: str, commit: str) -> list[dict[str, Any]]:
    """STRUCTURAL_ANALYSIS links from a coverage map {test id: [symbol ids executed]}: TEST -tests-> CODE_SYMBOL,
    and TEST -tests-> TEST_OBLIGATION for each obligation whose `test_ref` names the test."""
    out = []
    for t in sorted(coverage):
        if t not in test_versions:
            continue
        tv = test_versions[t]
        for s in sorted(set(coverage[t])):
            if s in symbol_versions:
                out.append(link(pid, "tests", ("TEST", t, tv), ("CODE_SYMBOL", s, symbol_versions[s]),
                                origin="STRUCTURAL_ANALYSIS", at=at, commit=commit,
                                digest=record_digest({"coverage": t, "symbol": s}),
                                evidence=[{"method": "COVERAGE", "ref": f"{t} executes {s}"}]))
    for o in obligations:
        t = o.get("test_ref")
        if t in test_versions:
            out.append(link(pid, "tests", ("TEST", t, test_versions[t]), ("TEST_OBLIGATION", o["id"], obligation_version),
                            origin="STRUCTURAL_ANALYSIS", at=at, commit=commit,
                            digest=record_digest({"obligation": o["id"], "test": t}),
                            evidence=[{"method": "EXPLICIT_ANNOTATION", "ref": f"{o['id']}.test_ref"}]))
    return _dedupe(out)


def from_provenance(pid: str, records: Iterable[Mapping[str, Any]], *, interface_version: str, at: str,
                    by: Mapping[str, str]) -> list[dict[str, Any]]:
    """AGENT_PROPOSED implements links from builder implementation-provenance rows {node_type CODE_SYMBOL|CODE_FILE,
    node_id, node_version, interface, commit, ref}. They are proposals like any other: a builder can never validate."""
    out = []
    for r in records:
        if r["node_type"] not in ("CODE_SYMBOL", "CODE_FILE"):
            raise ValidationError("provenance links start at a CODE_SYMBOL or CODE_FILE")
        out.append(link(pid, "implements", (r["node_type"], r["node_id"], r["node_version"]),
                        ("INTERFACE", r["interface"], interface_version), origin="AGENT_PROPOSED", at=at,
                        commit=r["commit"], digest=record_digest(dict(r)), by=by,
                        evidence=[{"method": "PROVENANCE_RECORD", "ref": str(r.get("ref") or r["commit"])}]))
    return _dedupe(out)


def python_symbols(files: Mapping[str, str], version: str, unread: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Functions, methods and classes of Python files: id `path::qualname`; signature {params: [...], returns, types}
    with the `routes` a function handles, or {attributes: {name: annotation}} of a class. `version` "" gives each symbol
    the digest of its own source text (its version changes only when it does). A file that cannot be read has no symbols, so
    nothing is implemented there: ``unread`` gets {path: why}."""
    out = []
    for path in sorted(files):
        if not path.endswith(".py"):
            continue
        try:
            out += _file_symbols(path, files[path], version)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as e:      # no Python, a NUL, or nested deeper than Python follows
            if unread is not None:
                unread[path] = f"{type(e).__name__}: {e}"[:200].encode("utf-8", "backslashreplace").decode()
    return out


def _file_symbols(path: str, text: str, version: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    tree = ast.parse(text)
    prefixes, lines = SIG.router_prefixes(tree), text.splitlines()

    def row(ch: Any, prefix: str, sig: dict[str, Any], **more: Any) -> dict[str, Any]:
        start = min([ch.lineno, *(d.lineno for d in ch.decorator_list)])
        end = getattr(ch, "end_lineno", ch.lineno)
        return {"id": f"{path}::{prefix}{ch.name}", "name": ch.name, "qualname": f"{prefix}{ch.name}", "file": path,
                "signature": sig, "line": ch.lineno, "end_line": end,
                "version": version or record_digest({"source": lines[start - 1:end]}), **more}

    def visit(node: ast.AST, prefix: str) -> None:
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, ast.ClassDef):
                out.append(row(ch, prefix, {"attributes": SIG.class_attributes(ch)}))
                visit(ch, f"{prefix}{ch.name}.")
            elif isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = ch.args
                params = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs if x.arg not in ("self", "cls")]
                types = {x.arg: ast.unparse(x.annotation) for x in a.posonlyargs + a.args + a.kwonlyargs
                         if x.annotation is not None}
                sig = {"params": params, "returns": ast.unparse(ch.returns) if ch.returns else None, "types": types}
                out.append(row(ch, prefix, sig, routes=SIG.routes_of(ch, prefixes)))
                visit(ch, f"{prefix}{ch.name}.")
    visit(tree, "")
    return out


def _dedupe(links: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen, out = set(), []
    for lk in links:
        if lk["link_id"] not in seen:
            seen.add(lk["link_id"])
            out.append(lk)
    return out


def propose_all(graph: Any, links: Iterable[Mapping[str, Any]], *, actor: Mapping[str, str] = DERIVER) -> list[str]:
    """Submit proposals through TraceGraph (K5, edge rules, endpoint existence, hash-chained). A link already stored
    is skipped (idempotent round). Returns the ids submitted now."""
    from asmh.thread.trace import RECORD
    done = []
    for lk in links:
        with graph.engine.store.read() as u:
            if u.projections.get(f"record:{RECORD}", lk["link_id"]) is not None:
                continue
        graph.propose(lk, actor=actor, idempotency_key=f"build:{lk['link_id']}")
        done.append(lk["link_id"])
    return done
