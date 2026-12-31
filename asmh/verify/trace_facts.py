"""What the trace of one integrated tree is derived from and judged by (S2.5.1, S2.5.2, S2.7.5; FR-DT-04 to FR-DT-07; LLD C18.3 to C18.6), as plain functions:
the control plane (asmh/sched/phase2_trace.py) and the verification controller's service (asmh/verify/controller_gates.py) use the same ones, each
on the requirements, the design, the tree and the runs that it holds itself."""
from __future__ import annotations

import json
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import record_digest
from asmh.repo.api import language_symbols
from asmh.thread.api import OBLIGATION_FOR, trace_builder, trace_req2
from asmh.verify.behaviour import expectation_digest, expectations
from asmh.verify.signed_evidence import VERIFIER_ID

PROTECTED_PATHS = ("tests/protected/*", ".github/*")                 # of a target repository, as a trace report knows them
PRIORITY = ("STATE_MACHINE", "CONCURRENCY", "CROSS_COMPONENT_INVARIANT", "DATA_FLOW", "TIMING", "INTERACTION")


def interface_version(interface: Mapping[str, Any]) -> str:
    """Digest of what an interface IS: every field but how the compiler came by it. The same interface submitted again is
    REUSED where it was NEW; a digest over that decision made every link to it stale, and a person was asked to confirm an
    unchanged mapping again at each redesign."""
    return record_digest({**interface, **({"reuse": {"decision": "NEW"}} if "reuse" in interface else {})})


def behaviour_kinds(comp: Mapping[str, Any]) -> tuple[dict[str, str], dict[str, list[dict]]]:
    """({criterion: behaviour kind}, {criterion: [{id, kind}] obligations}) as the design states them: a criterion
    realised by a STATE_MACHINE interface is STATE_MACHINE behaviour, whether or not an obligation states its transitions
    (none: the validator's DESIGN gap); an obligation that states a state path, a time limit or an ordered message
    sequence, a data flow or overlapping requests in executable form (asmh.verify.behaviour.expectations) makes its criteria
    that kind. A criterion that both ends of a data flow of the design realise is carried by it: DATA_FLOW, or
    CROSS_COMPONENT_INVARIANT when more than one flow carries it. A sequence in prose states nothing that can be checked, so it
    makes no kind and no obligation of one. Any other criterion has none. That a criterion's TEXT asks for concurrency or a
    time limit is decided before, by the route of its obligation (asmh.verify.capabilities: NEED_CONCURRENCY, NEED_TIMING),
    which refuses an obligation that does not state it."""
    machine = {c for i in comp.get("interfaces") or [] if i.get("kind") == "STATE_MACHINE" for c in i.get("realises") or []}
    realises = {i["id"]: set(i.get("realises") or ()) for i in comp.get("interfaces") or [] if i.get("id")}
    carried: dict[str, int] = {}
    for f in comp.get("data_flows") or []:
        for c in realises.get(f["producer"], set()) & realises.get(f["consumer"], set()) if f["producer"] != f["consumer"] else ():
            carried[c] = carried.get(c, 0) + 1
    kinds: dict[str, str] = {}
    obls: dict[str, list[dict]] = {}
    for o in comp.get("test_obligations") or []:
        own = expectations(o.get("contract")) if o.get("tier") == 2 else {}
        for c in o.get("criteria") or []:
            obls.setdefault(c, []).extend([{"id": o["id"], "kind": k} for k in own] + [{"id": o["id"], "kind": "TEST"}])
            mine = [k for k in PRIORITY if OBLIGATION_FOR[k] in own or k == kinds.get(c)]
            if mine:
                kinds[c] = mine[0]
    kinds.update({c: "DATA_FLOW" if n == 1 else "CROSS_COMPONENT_INVARIANT" for c, n in carried.items()})
    kinds.update({c: "STATE_MACHINE" for c in machine})
    return kinds, obls


def requirement_facts(requirements: Mapping[str, Mapping[str, Any]]) -> dict[str, dict]:
    """The approved requirements {id: content} as the validator's baseline has them."""
    return {r: {"version": str(d.get("version", 1)), "priority": d.get("priority") or "MANDATORY", "criteria": [c for c in d.get("criteria") or [] if isinstance(c, str)]}
            for r, d in requirements.items()}


def trace_suite(requirements: Mapping[str, Mapping[str, Any]], design: str | None) -> str:
    """What a trace report is about, besides the tree: ``requirements`` (:func:`requirement_facts`) and the digest of the current design record."""
    return record_digest({"requirements": requirements, "design": design})


def approved_inputs(requirements: Mapping[str, Mapping[str, Any]], compilation: Mapping[str, Any]) -> str:
    """The digest of what is approved, as a verification's measurements and a gate's results depend on it: the requirements {id: content} in force and the
    content of the design. A measurement that was made under another one is no measurement for this one (P2-IR02, P2-IR03)."""
    return record_digest({"requirements": requirement_facts(requirements), "design": record_digest(compilation)})


def tree_symbols(files: Mapping[str, str], unread: dict[str, str]) -> list[dict]:
    return trace_builder.python_symbols(files, "", unread) + language_symbols(files)


def executed_symbols(coverage: Mapping[str, Iterable[str]], symbols: Iterable[Mapping[str, Any]]) -> dict[str, set[str]]:
    """{test: symbols of the tree it executed}; a class is executed by a test that ran one of its methods."""
    known = {s["id"]: s for s in symbols}
    out: dict[str, set[str]] = {}
    for t, ids in coverage.items():
        got = {i for i in ids if i in known}
        got |= {c for i in got if (c := i.rpartition(".")[0]) in known and "attributes" in known[c]["signature"]}
        if t in known and got:
            out[t] = got
    return out


def changed_regions(paths: Iterable[str], commit: str, symbols: Iterable[Mapping[str, Any]]) -> list[dict]:
    rows = list(symbols)
    return [{"path": p, "lines": "", "commit": commit, "symbols": [s["id"] for s in rows if s["file"] == p]} for p in paths]


def executed_links(project: str, links: Iterable[Mapping[str, Any]], symbols: Iterable[Mapping[str, Any]], regions: Iterable[Mapping[str, Any]],
                   coverage: Mapping[str, set[str]], tests: Mapping[str, Sequence[Mapping[str, Any]]], obligation_version: Any, *, commit: str, at: str,
                   most: int) -> list[dict]:
    """`tests` links: each own test to the symbols it executed that implement an interface or are in a changed file
    (never a test to another test), and each protected test of the run to its obligation."""
    version = {s["id"]: s["version"] for s in symbols}
    wanted = {x["from"]["id"] for x in links if x["edge"] == "implements" and x["from"]["type"] == "CODE_SYMBOL"} | {i for r in regions for i in r["symbols"]}
    files = {t.partition("::")[0] for t in coverage}
    rows = {t: sorted(i for i in ids if i in wanted and i.partition("::")[0] not in files) for t, ids in coverage.items()}
    out, left = [], most
    for t, ids in sorted(rows.items()):
        out += trace_builder.from_coverage(project, {t: ids[:left]}, version, {t: version[t]}, (), obligation_version="", at=at, commit=commit)
        left -= len(ids[:left])
    for ob, ran in sorted(tests.items()):
        if (ov := obligation_version(ob)) is None:
            continue                                                # an obligation of an earlier design
        for t in ran:
            out += trace_builder.from_coverage(project, {}, {}, {t["handle"]: t["test_digest"]}, [{"id": ob, "test_ref": t["handle"]}],
                                               obligation_version=ov, at=at, commit=commit)
    return out


def stated_behaviour(contract: Mapping[str, Any] | None, tests: Sequence[Mapping[str, Any]]) -> str:
    """What the controller itself observed, in the tests of one run, of the behaviour that ``contract`` (the CURRENT design's) states: PASS, FAIL or
    UNKNOWN. An observation judged against another contract and a row without one are UNKNOWN. Every stated check must have PASSED."""
    want = expectation_digest(contract)
    if want is None:
        return "UNKNOWN"
    need, verdicts = set(expectations(contract)), []
    for t in tests:
        b = t.get("behaviour") or {}
        checks = b.get("checks") or {}
        if b.get("expectation") != want or set(checks) != need or not b.get("observed"):
            verdicts.append("UNKNOWN")
            continue
        vs = {c.get("verdict") for c in checks.values()}
        verdicts.append("FAIL" if "FAIL" in vs else "PASS" if vs == {"PASS"} else "UNKNOWN")
    return "FAIL" if "FAIL" in verdicts else "PASS" if "PASS" in verdicts else "UNKNOWN"


def observations(rows: Sequence[tuple[Mapping[str, Any], str, str]], obligations: Mapping[str, Sequence[Mapping[str, Any]]]) -> list[dict]:
    """The validator's observations of ``rows``: (a `verifies` link of a PASS evidence, its obligation, what was seen of the stated behaviour)."""
    out = []
    for lk, ob, seen in rows:
        crit = lk["to"]["id"]
        for k in sorted({o["kind"] for o in obligations[crit] if o["id"] == ob}):
            verdict = "PASS"
            if k != "TEST":
                # every obligation that states a behaviour of this criterion was itself observed, or none counts: a
                # design with two stated behaviours is not proved by one of them
                stating = {o["id"] for o in obligations[crit] if o["kind"] != "TEST"}
                got = {o: {s for x, b, s in rows if x["to"]["id"] == crit and b == o} for o in stating}
                verdict = "FAIL" if seen == "FAIL" else "PASS" if all("PASS" in v for v in got.values()) and seen == "PASS" else None
            if verdict is not None:
                out.append({"obligation": ob, "kind": k, "verdict": verdict, "observed_by": VERIFIER_ID, "release": None, "artifact_versions": {
                    f"EVIDENCE:{lk['from']['id']}": lk["from"]["version"], f"CRITERION:{crit}": lk["to"]["version"]}})
    return out


def last_completed(runs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The last of a merge's verifications, oldest first, when it came to a usable end (PASS or UNVERIFIABLE); else no run at all: what an earlier one
    executed never stands in for a later one that failed."""
    if runs and runs[-1]["outcome"] in ("PASS", "UNVERIFIABLE"):
        return dict(runs[-1])
    return {"attempt": None, "coverage": {}, "tests": {}}


def interface_facts(compilation: Mapping[str, Any]) -> dict[str, dict]:
    return {i["id"]: {"version": interface_version(i), "kind": i.get("kind"), "name": i.get("name"), "signature": i.get("signature") or {},
                      "in_scope": bool(i.get("realises"))} for i in compilation.get("interfaces") or []}


def trace_items(report: Mapping[str, Any], compilation: Mapping[str, Any], links: Iterable[Mapping[str, Any]], commit: str) -> dict[str, dict[str, Any]]:
    """{TRACE, REQ-2, ARC-2: {scope, outcome, details, gate_item?}} that a report says. ``links``: its links, each with the ``status`` it was given."""
    why, links = trace_req2(report, candidate_commit=commit), list(links)
    text = "; ".join(why) or f"trace {report['verdict']}: {report['counts']}"
    # ARC-2: every interface in scope has a validated implementation, and no implementation contradicts its signature
    scope = [i["id"] for i in compilation.get("interfaces") or [] if i.get("realises")]
    by_symbol = {x["to"]["id"] for x in links if x["edge"] == "implements" and x["from"]["type"] == "CODE_SYMBOL" and x["status"] == "VALIDATED"}
    # a builder's rejected statement decides nothing where a validated symbol implements the interface (it stays in the
    # report's invalid edges); any other rejected implementation, and a statement with nothing better, contradicts it
    clash = sorted({x["to"]["id"] for x in links if x["edge"] == "implements" and x["status"] == "REJECTED"
                    and not (x["origin"] == "AGENT_PROPOSED" and x["to"]["id"] in by_symbol)})
    lacking = sorted(set(scope) - by_symbol)
    outcome = "FAIL" if clash or report["unimplemented_interfaces"] else "PASS" if scope and not lacking else "UNVERIFIABLE"
    whole = {"outcome": "FAIL" if why else "PASS", "details": text}
    return {"TRACE": {"scope": "TRACE_VALIDATION", **whole},
            "REQ-2": {"scope": "GATE_ITEM", "gate_item": {"gate": "REQUIREMENTS", "item": "REQ-2"}, **whole},
            "ARC-2": {"scope": "GATE_ITEM", "gate_item": {"gate": "ARCHITECTURE", "item": "ARC-2"}, "outcome": outcome,
                      "details": f"interfaces {scope}: contradicted {clash}, not implemented {report['unimplemented_interfaces']}, "
                                 f"{UNMATCHED}{json.dumps(lacking)}"}}


UNMATCHED = "no symbol with a comparable signature "


def unmatched_of(details: str) -> list[str] | None:
    """The interfaces that a signed ARC-2 answer of :func:`trace_items` names as not comparable; None: it does not say."""
    _, found, names = str(details).rpartition(UNMATCHED)
    try:
        got = json.loads(names) if found else None
    except ValueError:
        return None
    return got if isinstance(got, list) and all(isinstance(x, str) for x in got) else None


__all__ = ["PROTECTED_PATHS", "behaviour_kinds", "changed_regions", "executed_links", "executed_symbols", "interface_facts", "interface_version", "last_completed", "observations", "requirement_facts",
           "stated_behaviour", "trace_items", "trace_suite", "approved_inputs", "tree_symbols", "unmatched_of"]
