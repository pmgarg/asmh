"""Per-rule positive/negative cases for every conditional (if/then) rule in K5 (S0.1.2; K5 'positive and negative
cases for every conditional rule'). Imported by gen_k5_examples.py.

For each if/then rule reachable from a schema root through properties/items/allOf, the generator forces the `if`
(consts, enums, minimums, required members), repairs the rest of the instance against the real validator and keeps it
only if the `if` still holds and the instance is valid (positive control). It then violates the `then` (drops a
required member, changes a const, empties a minItems array, goes below a minimum, ...) and keeps the negative only
when the validator rejects it with an error whose schema path runs through that rule's `then`. Rules for which no
attributable case can be built are listed explicitly as uncovered; none are silently skipped.
"""
from __future__ import annotations

import copy
from jsonschema import Draft202012Validator


def rules(schema, spath=(), ipath=()):
    """Yield (schema_path, instance_path, rule) for if/then rules; instance_path uses 0 for array items."""
    if not isinstance(schema, dict):
        return
    if "if" in schema and ("then" in schema or "else" in schema):
        yield spath, ipath, schema
    for i, sub in enumerate(schema.get("allOf", [])):
        yield from rules(sub, spath + ("allOf", i), ipath)
    for name, sub in schema.get("properties", {}).items():
        yield from rules(sub, spath + ("properties", name), ipath + (name,))
    if isinstance(schema.get("items"), dict):
        yield from rules(schema["items"], spath + ("items",), ipath + (0,))


def _get(o, path):
    for p in path:
        if isinstance(o, list):
            if not o:
                return None
            o = o[p]
        elif isinstance(o, dict) and p in o:
            o = o[p]
        else:
            return None
    return o


def _force_if(node, cond, gen, res):
    props = cond.get("properties", {})
    for name in cond.get("required", []):
        if name not in node:
            node[name] = gen.gen(props.get(name, {}), res)
    for name, sub in props.items():
        if not isinstance(sub, dict):
            continue
        if name not in node and name not in cond.get("required", []):
            continue
        if "const" in sub:
            node[name] = copy.deepcopy(sub["const"])
        elif "enum" in sub:
            node[name] = copy.deepcopy(sub["enum"][0])
        elif "minimum" in sub:
            node[name] = sub["minimum"]
        elif "exclusiveMinimum" in sub:
            node[name] = sub["exclusiveMinimum"] + 1
        elif "minItems" in sub and isinstance(node.get(name), list) and len(node[name]) < sub["minItems"]:
            return False
        elif "properties" in sub and isinstance(node.get(name), dict):
            if _force_if(node[name], sub, gen, res) is False:
                return False
    return True


def _violations(node, then, depth=0):
    """Candidate mutations of `node` that break `then` (each returns a new node). Recurses into nested object and
    array-item conditions; for anyOf, every branch is broken at once."""
    out = []
    if depth > 6 or not isinstance(then, dict):
        return out
    if "if" in then and isinstance(then.get("then"), dict):      # nested conditional (its condition holds on node)
        out += [(f"nested.{label}", n) for label, n in _violations(node, then["then"], depth + 1)]
    for name in then.get("required", []):
        if name in node:
            n = copy.deepcopy(node); n.pop(name); out.append((f"drop-{name}", n))
    for name, sub in then.get("properties", {}).items():
        if not isinstance(sub, dict):
            continue
        if "const" in sub:
            c = sub["const"]
            n = copy.deepcopy(node)
            n[name] = (not c) if isinstance(c, bool) else (c + 1 if isinstance(c, (int, float)) else "__VIOLATES_CONST__")
            out.append((f"const-{name}", n))
        if "enum" in sub:
            n = copy.deepcopy(node); n[name] = "__NOT_IN_ENUM__"; out.append((f"enum-{name}", n))
        if "minItems" in sub:
            n = copy.deepcopy(node); n[name] = []; out.append((f"minItems-{name}", n))
        if "maxItems" in sub and isinstance(node.get(name), list):
            n = copy.deepcopy(node); n[name] = (node[name] or [None]) * (sub["maxItems"] + 1); out.append((f"maxItems-{name}", n))
        if "minimum" in sub:
            n = copy.deepcopy(node); n[name] = sub["minimum"] - 1; out.append((f"minimum-{name}", n))
        if "maximum" in sub:
            n = copy.deepcopy(node); n[name] = sub["maximum"] + 1; out.append((f"maximum-{name}", n))
        if "$ref" in sub or "type" in sub:
            n = copy.deepcopy(node); n[name] = "x" if isinstance(node.get(name), (list, dict)) else []; out.append((f"type-{name}", n))
        if isinstance(node.get(name), dict) and ("required" in sub or "properties" in sub or "not" in sub):
            for label, m in _violations(node[name], sub, depth + 1):
                n = copy.deepcopy(node); n[name] = m; out.append((f"{name}.{label}", n))
        if isinstance(node.get(name), list) and node[name] and isinstance(sub.get("items"), dict) and isinstance(node[name][0], dict):
            for label, m in _violations(node[name][0], sub["items"], depth + 1):
                n = copy.deepcopy(node); n[name][0] = m; out.append((f"{name}[0].{label}", n))
    nt = then.get("not")
    if isinstance(nt, dict):
        for name in nt.get("required", []):
            n = copy.deepcopy(node); n[name] = node.get(name, "x"); out.append((f"not-required-{name}", n))
        for alt in nt.get("anyOf", []):
            for name in alt.get("required", []) if isinstance(alt, dict) else []:
                n = copy.deepcopy(node); n[name] = node.get(name, "x"); out.append((f"not-anyOf-{name}", n))
    if isinstance(then.get("anyOf"), list):
        n = copy.deepcopy(node); ok = True
        for alt in then["anyOf"]:
            vs = _violations(n, alt, depth + 1)
            if not vs:
                ok = False; break
            n = vs[0][1]
        if ok:
            out.append(("anyOf-all-branches", n))
    return out


def _set(o, path, v):
    if not path:
        return v
    _get(o, path[:-1])[path[-1]] = v
    return o


# Rule-specific starting points where the condition conflicts with the minimal example's other conditions.
RULE_START = {
    ("events/proposal.schema.json", "allOf/1"): {"body": {"source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "1"}]}},
    ("artifacts/elicitation-report.schema.json", "allOf/0"): {"ambiguities": [
        {"id": "AMB-1", "text": "x", "severity": "BLOCKING", "affects": [], "status": "RESOLVED"}]},
    ("artifacts/harness-optimization-candidate.schema.json", "allOf/2"): {
        "decision": "PROCEED", "root_cause": "HARNESS_DEFECT", "change": {}, "predicted_fixes": [], "predicted_regressions": [],
        "approval_id": "tsk_01J00000000000000000000000", "model_specific": False, "min_meaningful_improvement": 0.03},
}


def _pins(cond, prefix):
    out = set()
    for name, sub in cond.get("properties", {}).items():
        if isinstance(sub, dict) and ("const" in sub or "enum" in sub):
            out.add(f"{prefix}/{name}")
        if isinstance(sub, dict) and "properties" in sub:
            out |= _pins(sub, f"{prefix}/{name}")
    return out


def build(S, key, base, gen_factory, repair):
    """Return (cases, uncovered). cases: list of (case_id, instance, expect_valid, rule_path)."""
    schema = S.schema(key)
    res = S.registry.resolver(base_uri=schema["$id"])
    cases, uncovered = [], []
    for n, (spath, ipath, rule) in enumerate(rules(schema)):
        rid = "/".join(str(p) for p in spath) or "(root)"
        if "then" not in rule:
            uncovered.append((rid, "else-only rule"))
            continue
        inst = copy.deepcopy(base)
        node = _get(inst, ipath)
        if node is None and ipath:
            # materialise the containing array item / object from a full example
            full = repair(key, gen_factory(True).instance(key))
            if full is not None and _get(full, ipath) is not None:
                inst, node = full, _get(full, ipath)
        if not isinstance(node, dict):
            uncovered.append((rid, "no instance location"))
            continue
        start = RULE_START.get((key, rid))
        if start:
            node.update(copy.deepcopy(start))
        if _force_if(node, rule["if"], gen_factory(False), res) is False:
            uncovered.append((rid, "if not forceable"))
            continue
        for name, sub in rule["then"].get("properties", {}).items():
            if isinstance(sub, dict) and "$ref" in sub:
                node[name] = gen_factory(False).gen(sub, res)
                if start and isinstance(start.get(name), dict) and isinstance(node[name], dict):
                    node[name].update(copy.deepcopy(start[name]))
        prefix = "/" + "/".join(str(p) for p in ipath) if ipath else ""
        pinned = {p if p.startswith("/") else "/" + p for p in _pins(rule["if"], prefix)}
        pos = repair(key, inst, pinned=pinned)
        ifv = Draft202012Validator(rule["if"], registry=S.registry)
        if pos is None or not isinstance(_get(pos, ipath), dict) or not ifv.is_valid(_get(pos, ipath)):
            uncovered.append((rid, "no valid instance with the condition true"))
            continue
        cases.append((f"C{n:02d}-pos", pos, True, rid))
        hit = False
        then_path = tuple(spath) + ("then",)
        for label, mutated in _violations(_get(pos, ipath), rule["then"]):
            cand = _set(copy.deepcopy(pos), ipath, mutated)
            if not ifv.is_valid(_get(cand, ipath)):
                continue
            errs = list(S.validator(key).iter_errors(cand))
            if errs and any(_through(e, then_path) for e in errs):
                cases.append((f"C{n:02d}-neg-{label}", cand, False, rid))
                hit = True
                break
        if not hit:
            uncovered.append((rid, "no attributable violation of then"))
    return cases, uncovered


def _through(err, then_path):
    def walk(e):
        p = tuple(e.absolute_schema_path)
        if p[: len(then_path)] == then_path:
            return True
        return any(walk(c) for c in e.context or [])
    return walk(err)
