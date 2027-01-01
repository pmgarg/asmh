"""Ancestor adaptation (FR-AC-08 second clause; LLD C10.4, C10.13 Alg. 2): which design decision an implementation or
verification feedback asks to change, and whether a new design changed that decision and no other.

A decision is what the design fixed about an interface and about who realises a criterion. Everything here is computed from
two compiled designs and the affected criteria or interfaces: no model, no clock, no record.

* :func:`levels`: from the affected node outwards. Level 0 is the decision nearest to the feedback: the interfaces that realise
  the criterion (or the interface itself; for a criterion nothing realises, those of its nearest ancestor requirement that has
  any). The next level is what stands above it: the callers of a level's interfaces (call edges) and the interfaces of the nearest
  ancestor requirement nodes that hold any. A node seen before is never climbed again, so a call cycle ends. After the last level
  comes the ROOT: the whole design is open;
* :func:`adaptation_decisions`: the feedback's targets, each at its own step, become one decision per independent group: the
  interfaces that cover every target of the group when there are any, else all of theirs;
* :func:`adaptation_problems`: what is wrong with a redesign that answers these decisions. A new name, id, version or wording of a
  schema is no change; an interface that is neither named nor nearer to the feedback may change only when it is a direct neighbour
  (call, data flow) or a child requirement's interface of a named one whose contract did change."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from asmh.arch.compiler import criterion_realisers
from asmh.arch.semantic import contract_digest
from asmh.core.api import record_digest

_JSON_TYPES = ("object", "array", "string", "number", "integer", "boolean", "null")
_PROSE = ("title", "description", "examples", "$comment")


def _plain(v: Any) -> Any:
    if isinstance(v, Mapping):
        schema = v.get("type") in _JSON_TYPES if isinstance(v.get("type"), str) else False
        return {str(k): _plain(x) for k, x in v.items() if not (schema and k in _PROSE and not isinstance(x, Mapping))}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return " ".join(v.split()) if isinstance(v, str) else v


def decision_digest(interface: Mapping[str, Any]) -> str:
    """What was decided about an interface: its contract without id, name, place, version and change policy."""
    i = interface
    return record_digest(_plain({
        "kind": i.get("kind"), "signature": i.get("signature") or {}, "binding": i.get("binding"),
        "produces": sorted(i.get("produces") or ()), "consumes": sorted(i.get("consumes") or ()),
        "semantics": {k: v for k, v in (i.get("semantics") or {}).items() if k not in ("version", "breaking_change_policy")}}))


def _nodes(comp: Mapping[str, Any]) -> tuple[dict[str, dict], dict[str, str]]:
    nodes = {n["id"]: n for n in comp.get("nodes") or ()}
    return nodes, {c: p for p, n in nodes.items() for c in n.get("children") or ()}


def _held(comp: Mapping[str, Any]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for i in comp.get("interfaces") or ():
        for n in i.get("requirement_nodes") or ():
            out.setdefault(n, set()).add(i["id"])
    return out


def _above(comp: Mapping[str, Any], node: str) -> set[str]:
    """The interfaces of the nearest ancestor requirement of `node` that holds any (none: empty)."""
    (_, parent), held, seen = _nodes(comp), _held(comp), {node}
    while (node := parent.get(node)) is not None and node not in seen:
        if held.get(node):
            return set(held[node])
        seen.add(node)
    return set()


def criterion_node(comp: Mapping[str, Any], criterion: str) -> str | None:
    rid = criterion.rsplit(".", 1)[0]
    return next((n["id"] for n in comp.get("nodes") or () if n["requirement"]["id"] == rid), None)


def levels(comp: Mapping[str, Any], *, criterion: str | None = None, interface: str | None = None) -> list[list[str]]:
    """The decisions from the affected criterion or interface up to the last one before the root, nearest first. Nothing in the
    design answers for the target: no level, so the root."""
    ifs = {i["id"]: i for i in comp.get("interfaces") or ()}
    if interface is not None:
        first = {interface} & set(ifs)
    else:
        node = criterion_node(comp, str(criterion))
        first = set(criterion_realisers(comp).get(str(criterion), ())) or (
            set(_held(comp).get(node, ())) or _above(comp, node) if node is not None else set())
    out, seen = [], set()
    while first:
        out.append(sorted(first))
        seen |= first
        up = {a for a, b in comp.get("call_edges") or () if b in first}
        for i in first:
            for n in ifs[i].get("requirement_nodes") or ():
                up |= _above(comp, n)
        first = (up & set(ifs)) - seen
    return out


def dependants(comp: Mapping[str, Any], interfaces: Iterable[str]) -> set[str]:
    """What must follow a changed signature: call and flow neighbours, and the interfaces of the child requirements."""
    mine, (nodes, _), held = set(interfaces), _nodes(comp), _held(comp)
    pairs = [tuple(e) for e in comp.get("call_edges") or ()] + [(f["producer"], f["consumer"]) for f in comp.get("data_flows") or ()]
    out = {b for a, b in pairs if a in mine} | {a for a, b in pairs if b in mine}
    todo = [c for n, h in held.items() if h & mine for c in (nodes.get(n) or {}).get("children") or ()]
    seen: set[str] = set()
    while todo:
        n = todo.pop()
        if n not in seen:
            seen.add(n)
            out |= held.get(n, set())
            todo += (nodes.get(n) or {}).get("children") or ()
    return out - mine


def _target(t: Mapping[str, Any]) -> tuple[str, str]:
    return ("criterion", t["criterion"]) if t.get("criterion") is not None else ("interface", str(t.get("interface")))


def adaptation_decisions(comp: Mapping[str, Any], targets: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """targets: [{criterion | interface, step}]; a target with neither is feedback nothing in the design can be named for. Step
    counts how often the nearest decision was adapted for this same feedback already. One target at the root makes the whole
    design one decision."""
    rows: list[dict[str, Any]] = []
    for t in sorted((dict(t) for t in targets), key=lambda t: (*_target(t), t.get("step", 0))):
        about = {k: t[k] for k in ("criterion", "interface") if t.get(k) is not None}
        up, n = levels(comp, **about) if about else [], max(0, int(t.get("step", 0)))
        rows.append({**about, "step": min(n, len(up)), "interfaces": up[n] if n < len(up) else [],
                     "open": sorted(i for x in up[:n] for i in x)})
    if any(not r["interfaces"] for r in rows):
        return [{"root": True, "interfaces": [], "open": [], "dependants": [], "targets": rows,
                 "criteria": sorted({r["criterion"] for r in rows if "criterion" in r})}]
    groups: list[list[dict]] = []
    for r in rows:
        near = [g for g in groups if any(set(r["interfaces"]) & set(x["interfaces"]) for x in g)]
        groups = [g for g in groups if g not in near] + [[x for g in near for x in g] + [r]]
    out = []
    for g in groups:
        sets = [set(r["interfaces"]) for r in g]
        named, reach = set.intersection(*sets) or set.union(*sets), set.union(*sets)
        out.append({"root": False, "interfaces": sorted(named), "dependants": sorted(dependants(comp, named) - reach),
                    "open": sorted((reach | {i for r in g for i in r["open"]}) - named),
                    "criteria": sorted({r["criterion"] for r in g if "criterion" in r}),
                    "targets": sorted(g, key=lambda r: _target(r))})
    return sorted(out, key=lambda d: (d["interfaces"], d["criteria"]))


# ------------------------------------------------------------------------------------------------ was it adapted, and only it
def behaviour(comp: Mapping[str, Any], criterion: str) -> list:
    """What the design states for a criterion's tier 2 tests beyond its text: effects, state path, sequence, time, settings."""
    return sorted((_plain({"expected": (k := o.get("contract") or {}).get("expected") or {}, "sequence": k.get("sequence") or [],
                           "timing": k.get("timing") or {}, "launch_settings": sorted(o.get("launch_settings") or ())})
                   for o in comp.get("test_obligations") or () if o.get("tier") == 2 and criterion in (o.get("criteria") or ())),
                  key=record_digest)


def _mode(comp: Mapping[str, Any], criterion: str) -> Any:
    return next((dict(m) for m in comp.get("realisation_modes") or () if m.get("criterion") == criterion), None)


def _realised(comp: Mapping[str, Any]) -> dict[str, list[str]]:
    by = {i["id"]: decision_digest(i) for i in comp.get("interfaces") or ()}
    return {c: sorted(by[i] for i in v) for c, v in criterion_realisers(comp).items()}


def _moved(old: Mapping[str, Any], new: Mapping[str, Any], interfaces: Iterable[str]) -> set[str]:
    """The interfaces of the old design whose decision the new design does not hold under any id."""
    have = {decision_digest(i) for i in new.get("interfaces") or ()}
    return {i["id"] for i in old.get("interfaces") or () if i["id"] in set(interfaces) and decision_digest(i) not in have}


def target_changed(old: Mapping[str, Any], new: Mapping[str, Any], target: Mapping[str, Any]) -> bool:
    """Whether the decision `target` stood at in the old design was adapted in the new one. At the criterion itself (step 0) also a
    different set of realisers, selection or stated behaviour is an adaptation."""
    if not target.get("interfaces"):
        return design_changed(old, new)
    c = target.get("criterion")
    if c is not None and not target.get("step") and (_realised(old).get(c) != _realised(new).get(c)
                                                     or behaviour(old, c) != behaviour(new, c)):
        return True
    return bool(_moved(old, new, target["interfaces"]))


def design_changed(old: Mapping[str, Any], new: Mapping[str, Any]) -> bool:
    both = [sorted(decision_digest(i) for i in d.get("interfaces") or ()) for d in (old, new)]
    crit = {c for d in (old, new) for i in d.get("interfaces") or () for c in i.get("realises") or ()}
    return both[0] != both[1] or _realised(old) != _realised(new) or any(behaviour(old, c) != behaviour(new, c) for c in crit)


def _criteria(comp: Mapping[str, Any]) -> dict[str, Any]:
    """criterion -> the requirement version it was designed for."""
    return {s.get("criterion"): n["requirement"].get("version") for n in comp.get("nodes") or () for s in n.get("scenarios") or ()}


def new_criteria(old: Mapping[str, Any], new: Mapping[str, Any]) -> set[str]:
    """The criteria of a requirement version the old design was not made for: whoever designs next has to design them."""
    was, now = _criteria(old), _criteria(new)
    return {c for c in {*was, *now} if was.get(c) != now.get(c)}


def affected_criteria(old: Mapping[str, Any], decisions: Iterable[Mapping[str, Any]]) -> set[str]:
    """The criteria a redesign may map again: the feedback's own and those the named and nearer decisions realise."""
    ds = list(decisions)
    scope = {i for d in ds for i in (*d["interfaces"], *d["open"])}
    return {c for d in ds for c in d["criteria"]} | {c for i in old.get("interfaces") or () if i["id"] in scope
                                                     for c in i.get("realises") or ()}


def adaptation_problems(old: Mapping[str, Any], new: Mapping[str, Any], decisions: Iterable[Mapping[str, Any]]) -> list[str]:
    """Findings for the author of a redesign (empty: it adapts every named decision and nothing else). `old` is the design the
    feedback was raised on, `new` the compiled redesign."""
    ds = list(decisions)
    out = []
    for d in ds:
        if d["root"]:
            if not design_changed(old, new):
                out.append("this task asks for a changed design (its nearer decisions were adapted before and the defect came "
                           "back, or none could be named), and the submission is the design the project already has")
            continue
        if not all(target_changed(old, new, t) for t in d["targets"]):
            out.append(f"the submission leaves the decision this task names unchanged: change {', '.join(d['interfaces'])}"
                       + (f" (or who realises {', '.join(d['criteria'])}, or the behaviour its tier 2 obligation states)"
                          if d["criteria"] and not any(t["step"] for t in d["targets"]) else "")
                       + "; another name, id, version or wording is no change")
    if any(d["root"] for d in ds):
        return out
    was, now = ({i["id"]: i for i in c.get("interfaces") or ()} for c in (old, new))
    fresh = new_criteria(old, new)
    free = fresh | affected_criteria(old, ds)
    scope = {i for d in ds for i in (*d["interfaces"], *d["open"])}
    named = {i for d in ds for i in d["interfaces"]}
    moved = {i for i in named if i in was and (i not in now or decision_digest(was[i]) != decision_digest(now[i]))}
    added = set(now) - set(was)
    follow = dependants(old, moved) | dependants(new, (moved | added) & set(now))
    may = "only the named decision and what must follow its changed contract may change here; leave the rest out or send it as it is"
    for i in sorted(set(was) - scope):
        mine = set(was[i].get("realises") or ())
        if i not in now:
            if mine - fresh:
                out.append(f"{i} is not part of the decision this task names and is missing in the submission: {may}")
        elif contract_digest(was[i]) != contract_digest(now[i]) and i not in follow and not (mine and mine <= fresh):
            out.append(f"{i} is neither the decision this task names ({', '.join(sorted(named))}) nor a dependant of it: {may}")
        elif rest := sorted((mine ^ set(now[i].get("realises") or ())) - free):
            out.append(f"{i} no longer answers for the same criteria ({', '.join(rest)}): {may}")
    for i in sorted(added):
        if rest := sorted(set(now[i].get("realises") or ()) - free):
            out.append(f"the new interface {i} realises {', '.join(rest)}, which this feedback does not affect: {may}")
    for c in sorted({c for i in was.values() for c in i.get("realises") or ()} - free):
        if behaviour(old, c) != behaviour(new, c) or _mode(old, c) != _mode(new, c):
            out.append(f"the stated behaviour, settings or selection of {c} changed, which this feedback does not affect: {may}")
    was_set, now_set = ({e.get("name"): {**e, "criteria": sorted(set(e.get("criteria") or ()) - free)}
                         for e in c.get("configuration") or ()} for c in (old, new))
    for n in sorted(k for k in {*was_set, *now_set} if was_set.get(k) != now_set.get(k)):
        if crit := {c for e in (was_set.get(n), now_set.get(n)) if e for c in e["criteria"]}:
            out.append(f"the startup setting {n} is used by {', '.join(sorted(crit))}, which this feedback does not affect: {may}")
    if old.get("domain_profile") != new.get("domain_profile"):
        out.append(f"the domain profile stays {old.get('domain_profile')}: {may}")
    return out


__all__ = ["adaptation_decisions", "adaptation_problems", "affected_criteria", "behaviour", "decision_digest", "dependants", "design_changed",
           "levels", "new_criteria", "target_changed"]
