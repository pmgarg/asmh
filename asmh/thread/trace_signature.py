"""Comparison of a design interface signature (SR-08, by interface kind) with a code symbol (S2.5.1, S2.5.2; phase 2
review R2).

The design compiler writes signatures by interface kind (`asmh.arch.semantic.SIGNATURE_KEYS`): an API operation is
`{event_in, operation: "POST /x", event_out}`, a library function `{symbol, parameters, returns}`. The AST extractor
writes `{params: [names], returns: annotation, types}`, the routes of a handler and the attributes of a class. They are
compared here per kind; `match` answers True, False or None:

* True: every fact the design states and code can show is present and equal;
* False: a stated fact is absent from the symbol or contradicts it;
* None: nothing comparable (an empty signature, or a kind whose signature is not visible in one symbol, such as
  CLI_COMMAND or HARDWARE_INTERFACE). None is never a match: the link stays unproven and the interface is reported.

A parameter without an annotation in code does not contradict the design's type; a different type does.

What it trusts: the design record given by the caller and the text of the exact tree. It does not follow a router
mounted under a prefix in another file; such a handler is reported as not implementing its operation.
"""
from __future__ import annotations

import ast
import re
from typing import Any, Mapping, Sequence

_TYPES = {"int": "integer", "integer": "integer", "float": "number", "number": "number", "decimal": "number",
          "str": "string", "string": "string", "text": "string", "bool": "boolean", "boolean": "boolean",
          "list": "array", "array": "array", "sequence": "array", "iterable": "array", "tuple": "array", "set": "array",
          "dict": "object", "mapping": "object", "object": "object", "none": "null", "null": "null", "void": "null",
          "nonetype": "null"}
_VERBS = ("get", "put", "post", "delete", "patch", "head", "options")


def canonical_route(path: str) -> str:
    p = re.sub(r"\{[^}/]*\}|<[^>/]*>|(?<=/):[A-Za-z_][^/]*", "{}", str(path).split("?", 1)[0].strip())
    return p.rstrip("/") or "/"


def _type(t: Any) -> frozenset[str] | None:
    """The set of base types stated by a JSON schema, a type name or a Python annotation; None: not stated."""
    if isinstance(t, Mapping):
        t = t.get("type")
    if t is None or t == "":
        return None
    if isinstance(t, (list, tuple)):
        parts = [_type(x) for x in t]
        return frozenset().union(*(p for p in parts if p)) or None
    s = re.sub(r"\s+", "", str(t)).strip("'\"")
    if m := re.fullmatch(r"(?:typing\.)?Optional\[(.*)\]", s):
        return (_type(m[1]) or frozenset()) | {"null"}
    if m := re.fullmatch(r"(?:typing\.)?Union\[(.*)\]", s):
        s = m[1].replace(",", "|")
    depth, cur, parts = 0, "", []
    for ch in s:
        depth += (ch == "[") - (ch == "]")
        if ch == "|" and depth == 0:
            parts, cur = parts + [cur], ""
        else:
            cur += ch
    names = [re.split(r"[\[(]", p, maxsplit=1)[0].rsplit(".", 1)[-1] for p in [*parts, cur]]
    return frozenset(_TYPES.get(n.lower(), n) for n in names if n) or None


def _known(t: str) -> bool:
    return t in _TYPES.values()


def type_conflict(design: Any, code: Any) -> bool:
    """Do two stated types contradict each other? An unstated one never does."""
    d, c = _type(design), _type(code)
    if d is None or c is None or "Any" in c or "Any" in d:
        return False
    d, c = d - {"null"} or d, c - {"null"} or c

    def fits(x: str) -> bool:
        return x in d or (x == "integer" and "number" in d) or ("object" in d and not _known(x))
    return not all(fits(x) for x in c)


def _params(p: Any) -> dict[str, Any] | None:
    """{name: type} of a design `parameters` / `inputs`: a JSON schema object, {name: type} or a list."""
    if isinstance(p, Mapping):
        if "properties" in p or p.get("type") == "object":
            return dict(p.get("properties") or {})
        return dict(p)
    if isinstance(p, (list, tuple)):
        out: dict[str, Any] = {}
        for x in p:
            if isinstance(x, Mapping) and x.get("name"):
                out[str(x["name"])] = x.get("type", x.get("schema"))
            elif isinstance(x, str) and x.strip():
                name, _, typ = x.partition(":")
                out[name.strip()] = typ.strip() or None
            else:
                return None
        return out
    return None


def _symbol_name(v: Any) -> list[str]:
    """`app.calc.Ledger.add(a, b)` -> ["app", "calc", "Ledger", "add"]."""
    return [x for x in re.split(r"[.:/#]+", str(v or "").split("(", 1)[0].strip()) if x]


def _module(path: str) -> list[str]:
    """The name parts a file gives its symbols: calc.py, calc/__init__.py and src/calc.hpp end in `calc`."""
    path = re.sub(r"\.[A-Za-z]+$", "", re.sub(r"(?:^|/)(?:__init__\.py|index\.[cm]?[jt]sx?|mod\.rs)$", "", path))
    return _symbol_name(path)


def _named(symbol: Mapping[str, Any], stated: Any) -> bool:
    """`calc.add` names `add` of calc.py, of the package file calc/__init__.py and of calc.cpp, calc.go or calc/index.ts;
    the file's folders and name are only ever read as leading parts of the name."""
    want, path = _symbol_name(stated), str(symbol.get("file") or "")
    own = _symbol_name(symbol.get("qualname") or symbol.get("name"))
    # outside Python a file's name is no part of a symbol's name (a Go package or Java package is its folder)
    haves = [_module(path) + own] + ([_module(path)[:-1] + own] if not path.endswith(".py") else [])
    return bool(want) and any(have[-len(want):] == want for have in haves)


def match(interface: Mapping[str, Any], symbol: Mapping[str, Any]) -> bool | None:
    sig, kind = dict(interface.get("signature") or {}), interface.get("kind")
    code = dict(symbol.get("signature") or {})
    if not sig:
        return None
    if "params" in sig and kind in (None, "LIBRARY_API"):               # the extractor's own shape
        from asmh.thread.trace_builder import signatures_match
        named = sig.get("symbol") or interface.get("name")            # a baseline row may carry no name
        return (named is None or _named(symbol, named)) and signatures_match(
            {k: v for k, v in sig.items() if k != "symbol"}, code)
    if kind == "API_OPERATION":
        verb, _, path = str(sig.get("operation") or f"{sig.get('method') or ''} {sig.get('path') or ''}").strip().partition(" ")
        if verb.lower() not in _VERBS or not path.strip().startswith("/"):
            return None
        return f"{verb.upper()} {canonical_route(path)}" in set(symbol.get("routes") or ())
    if kind in ("LIBRARY_API", "NUMERIC_ROUTINE"):
        want = _params(sig.get("parameters") if kind == "LIBRARY_API" else sig.get("inputs"))
        if want is None or "params" not in code:
            return None if want is None else False
        if not _named(symbol, sig.get("symbol") or interface.get("name")) or list(want) != list(code["params"]) and \
                set(want) != set(code["params"]):
            return False
        if kind == "NUMERIC_ROUTINE":                                   # array shapes are not Python annotations
            return True
        types = code.get("types") or {}
        return not any(type_conflict(t, types.get(n)) for n, t in want.items()) and \
            not type_conflict(sig.get("returns"), code.get("returns"))
    if kind == "DATA_ENTITY":
        want = _params(sig.get("attributes"))
        if not want or "attributes" not in code:
            return None if not want else False
        return _named(symbol, sig.get("entity")) and all(
            n in code["attributes"] and not type_conflict(t, code["attributes"][n]) for n, t in want.items())
    return None


# --------------------------------------------------------------------------------------------- extraction helpers
def _const(n: ast.AST | None) -> Any:
    return n.value if isinstance(n, ast.Constant) else None


def router_prefixes(tree: ast.AST) -> dict[str, str]:
    """{name: prefix} of the routers a file creates (`r = APIRouter(prefix="/x")`, `Blueprint(..., url_prefix=)`)."""
    out = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
            for k in n.value.keywords:
                if k.arg in ("prefix", "url_prefix"):
                    v = _const(k.value)
                    out.update({t.id: v if isinstance(v, str) else None for t in n.targets if isinstance(t, ast.Name)})
    return out


def routes_of(fn: ast.FunctionDef | ast.AsyncFunctionDef, prefixes: Mapping[str, str | None]) -> list[str]:
    """`VERB /path` of the decorators `@x.post("/p")` and `@x.route("/p", methods=[...])`."""
    out = set()
    for d in fn.decorator_list:
        if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)):
            continue
        path = next((_const(a) for a in d.args[:1]), None)
        if path is None:
            path = next((_const(k.value) for k in d.keywords if k.arg in ("path", "rule")), None)
        owner = d.func.value.id if isinstance(d.func.value, ast.Name) else ""
        prefix = prefixes.get(owner, "")
        if not isinstance(path, str) or prefix is None:
            continue
        if d.func.attr in _VERBS:
            verbs: Sequence[Any] = [d.func.attr]
        elif d.func.attr in ("route", "api_route"):
            m = next((k.value for k in d.keywords if k.arg == "methods"), None)
            verbs = [_const(e) for e in m.elts] if isinstance(m, (ast.List, ast.Tuple, ast.Set)) else ["GET"] if m is None else []
        else:
            continue
        out |= {f"{str(v).upper()} {canonical_route(prefix + path)}" for v in verbs if v}
    return sorted(out)


def class_attributes(c: ast.ClassDef) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for n in c.body:
        if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            out[n.target.id] = ast.unparse(n.annotation)
        elif isinstance(n, ast.Assign):
            out.update({t.id: None for t in n.targets if isinstance(t, ast.Name)})
        elif isinstance(n, ast.FunctionDef) and n.name == "__init__":
            for x in ast.walk(n):
                for t in x.targets if isinstance(x, ast.Assign) else [x.target] if isinstance(x, ast.AnnAssign) else []:
                    if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                        out.setdefault(t.attr, ast.unparse(x.annotation) if isinstance(x, ast.AnnAssign) else None)
    return out


__all__ = ["canonical_route", "class_attributes", "match", "router_prefixes", "routes_of", "type_conflict"]
