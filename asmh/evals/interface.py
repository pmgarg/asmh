"""PUBLIC_INTERFACE_COMPATIBILITY of a Python product (review 05 IR19; P0A-06). Static: no candidate code runs.

The public surface of a tree is what a caller can import and call: every public top-level function and class of every public module
(tests, private modules and docs excluded), the public methods of those classes, and the names a package offers from its own modules
(in ``__init__``, or listed in ``__all__``; a plain value too, whatever it is). A later state is compatible when each of these names is still there, wherever it is
defined now (another module, a base class, a branch of a try or an if), is still used the same way (called, awaited, read as a
property, called on the class or on an object), and every call the earlier signature allowed is still allowed. A class without
``__init__`` is called with nothing.

What the source does not settle (a name made by a call or by ``__getattr__``, a base class or a star import from outside the tree,
a decorator this file does not know, branches that differ) is reported as undecided, never as kept and never as broken."""
from __future__ import annotations

import ast
import builtins
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_SKIP_PARTS = {".asmh", "_asmh_hidden_tests", ".git", "__pycache__", "tests", "test", "docs"}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_FOLLOW = 20                                    # names followed from one to the next (an import cycle ends here)
UNKNOWN: dict = {"unknown": True}
VALUE: dict = {"value": True}
# decorators that leave the call as the source shows it, and those that say how a method is used
_PLAIN = {"abstractmethod", "cache", "deprecated", "final", "lru_cache", "no_type_check", "overload", "override", "wraps"}
_KINDS = {"abstractclassmethod": "class method", "abstractproperty": "property", "abstractstaticmethod": "static method",
          "cached_property": "property", "classmethod": "class method", "property": "property", "staticmethod": "static method"}
_FROM = {"abc", "builtins", "functools", "typing", "typing_extensions", "warnings"}


@dataclass
class _Module:
    name: str                                   # as it is imported
    label: str                                  # as the tree holds it (the surface's key)
    package: bool
    public: bool
    names: dict[str, list[Any]] = field(default_factory=dict)       # name -> what it may be bound to
    stars: list[tuple[str, int]] = field(default_factory=list)
    all: set[str] | None = None


def _decorator(node: ast.expr, names: dict[str, list[Any]]) -> str | None:
    """The standard library's name of a decorator, "setter" for `x.setter`, or None: one this file does not know."""
    node = node.func if isinstance(node, ast.Call) else node
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        if node.attr in ("setter", "getter", "deleter"):
            return "setter"
        held = names.get(node.value.id, [])
        return node.attr if held == [("module", node.value.id, 0)] and node.value.id in _FROM else None
    if not isinstance(node, ast.Name):
        return None
    held = names.get(node.id)
    if held is None:
        return node.id if hasattr(builtins, node.id) else None
    v = held[0] if len(held) == 1 else None
    return v[3] if isinstance(v, tuple) and v[0] == "from" and v[1] in _FROM and not v[2] else None


def _sig(fn, names: dict[str, list[Any]]) -> dict:
    a = fn.args
    pos = [x.arg for x in a.posonlyargs + a.args]
    out = {"params": pos, "required": pos[:len(pos) - len(a.defaults)], "by_name": sorted(x.arg for x in a.args + a.kwonlyargs),
           "kwonly_required": [k.arg for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is None],
           "varargs": a.vararg is not None, "varkw": a.kwarg is not None}
    if isinstance(fn, ast.AsyncFunctionDef):
        out["async"] = True
    for d in fn.decorator_list:
        name = _decorator(d, names)
        if name == "setter" or _KINDS.get(name) == "property":
            return {"params": pos[:1], "kind": "property"}          # read without a call: what its functions take is nobody's concern
        if name in _KINDS:
            out["kind"] = _KINDS[name]
        elif name not in _PLAIN:
            out.setdefault("decorated", []).append(ast.unparse(d))
    return out


def _never(test) -> bool:
    """A branch no importer runs."""
    said = ast.unparse(test)
    return said in ("TYPE_CHECKING", "typing.TYPE_CHECKING", "False", "0") or said.startswith("__name__ ==")


def _bind(body, env: dict[str, list[Any]], stars: list) -> dict[str, list[Any]]:
    """What each name of a module or class body may be bound to after it ran: a later statement replaces, branches are alternatives."""
    def branches(*bodies) -> None:
        ends = [_bind(b, dict(env), stars) for b in bodies]
        for name in set().union(*ends):
            env[name] = list(dict.fromkeys(v for e in ends for v in e.get(name, [])))

    for n in body:
        if isinstance(n, (*_FUNCTIONS, ast.ClassDef)):
            env[n.name] = [n]
        elif isinstance(n, ast.If):
            branches(*([] if _never(n.test) else [n.body]), n.orelse)
        elif isinstance(n, (ast.Try, ast.TryStar)):
            branches([*n.body, *n.orelse], *(h.body for h in n.handlers))
            env = _bind(n.finalbody, env, stars)
        elif isinstance(n, ast.Match):
            branches([], *(c.body for c in n.cases))
        elif isinstance(n, (ast.With, ast.For, ast.While)):
            branches(n.body, getattr(n, "orelse", []))
        elif isinstance(n, ast.Import):
            for a in n.names:
                env[a.asname or a.name.split(".")[0]] = [("module", a.name if a.asname else a.name.split(".")[0], 0)]
        elif isinstance(n, ast.ImportFrom):
            for a in n.names:
                if a.name == "*":
                    stars.append((n.module or "", n.level))
                else:
                    env[a.asname or a.name] = [("from", n.module or "", n.level, a.name)]
        elif isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
            for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                for x in ast.walk(t):
                    if isinstance(x, ast.Name):
                        env[x.id] = [n.value if x is t else ast.Pass()]                # a part of the value: not settled
        elif isinstance(n, ast.Delete):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    env.pop(t.id, None)
    return env


def _is_value(v: Any) -> bool:
    try:
        return isinstance(v, ast.expr) and (ast.literal_eval(v), True)[1]
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return False


def _listed(value) -> set[str] | None:
    try:
        return {str(x) for x in ast.literal_eval(value)}
    except (ValueError, TypeError):
        return None


class _Tree:
    def __init__(self, root: Path):
        self.modules: dict[str, _Module] = {}
        self.own: list[_Module] = []
        for f in sorted(root.rglob("*.py")):
            rel = f.relative_to(root)
            if f.is_symlink() or not f.is_file() or set(rel.parts) & _SKIP_PARTS or rel.name.startswith("test_") \
                    or rel.name.endswith("_test.py") or rel.name in ("conftest.py", "setup.py"):
                continue
            stars: list[tuple[str, int]] = []
            try:
                names = _bind(ast.parse(f.read_bytes()).body, {}, stars)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue                                    # BUILD_SUCCESS reports it
            top = f.parent
            while top != root and (top / "__init__.py").is_file():
                top = top.parent
            dotted = lambda p: ".".join(p.with_suffix("").parts).removesuffix(".__init__")     # noqa: E731
            m = _Module(dotted(f.relative_to(top)), dotted(rel), f.name == "__init__.py",
                        not any(p.startswith("_") and p != "__init__.py" for p in rel.parts), names, stars)
            m.all = _listed(m.names["__all__"][0]) if len(m.names.get("__all__", [])) == 1 else None
            self.own.append(m)
            self.modules.setdefault(m.label, m)
            self.modules.setdefault(m.name, m)

    def _module(self, name: str, level: int, at: _Module) -> tuple[_Module | None, str]:
        if level:
            base = at.name.split(".")
            base = base[:len(base) - level + (1 if at.package else 0)]
            name = ".".join([*base, *([name] if name else [])])
        return self.modules.get(name), name

    def look(self, m: _Module, name: str, depth: int = 0) -> list[dict]:
        """The entries `name` of module `m` may be; [] when there is no such name."""
        if depth > _FOLLOW:
            return [UNKNOWN]
        if name in m.names:
            return [e for v in m.names[name] for e in self._entry(v, m, depth)]
        for at, level in m.stars:
            source, _ = self._module(at, level, m)
            if source is None:
                return [UNKNOWN]
            if source is not m and (name in source.all if source.all is not None else not name.startswith("_")):
                found = self.look(source, name, depth + 1)
                if found:
                    return found
        if m.package and f"{m.name}.{name}" in self.modules:
            return [{"module": True}]
        return [UNKNOWN] if "__getattr__" in m.names else []

    def _entry(self, v: Any, m: _Module, depth: int) -> list[dict]:
        if isinstance(v, _FUNCTIONS):
            return [_sig(v, m.names)]
        if isinstance(v, ast.ClassDef):
            return [{"class": True, "methods": self._methods(v, m, depth)}]
        if isinstance(v, tuple):
            source, full = self._module(v[1], v[2], m)
            if v[0] == "module":
                return [{"module": True}]
            if source is not None:
                return self.look(source, v[3], depth + 1)
            return [{"module": True}] if f"{full}.{v[3]}" in self.modules else [UNKNOWN]
        if isinstance(v, ast.Name):
            return self.look(m, v.id, depth + 1) or [UNKNOWN]
        if isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name):
            for held in m.names.get(v.value.id, []):
                if isinstance(held, tuple):
                    source, full = self._module(held[1], held[2], m)
                    if held[0] == "from":
                        source = self.modules.get(f"{full}.{held[3]}")
                    if source is not None:
                        return self.look(source, v.attr, depth + 1)
        return [VALUE if _is_value(v) else UNKNOWN]

    def _methods(self, c: ast.ClassDef, m: _Module, depth: int) -> dict[str, list[dict]]:
        """name -> entries, with what the bases in the tree give; "*" when something else can give any name."""
        own = _bind(c.body, {}, [])
        out: dict[str, list[dict]] = {}
        for name, held in own.items():
            out[name] = [e for v in held for e in ([_sig(v, m.names)] if isinstance(v, _FUNCTIONS) else
                                                   out.get(v.id, [UNKNOWN]) if isinstance(v, ast.Name) else [UNKNOWN])]
        if c.decorator_list or c.keywords or "__getattr__" in own:
            out["*"] = [UNKNOWN]                            # a dataclass's __init__, a metaclass
        for b in c.bases:
            known = getattr(builtins, b.id, None) if isinstance(b, ast.Name) and b.id not in m.names else None
            if isinstance(known, type):
                given = {k: [UNKNOWN] for k in dir(known) if known is not object}
            else:
                found = self._entry(b, m, depth + 1) if depth <= _FOLLOW else [UNKNOWN]
                given = found[0]["methods"] if len(found) == 1 and "methods" in found[0] else {"*": [UNKNOWN]}
            for name, entries in given.items():
                out.setdefault(name, entries)
        if not {"*", "__init__", "__new__"} & set(out):
            out["__init__"] = [{"params": ["self"], "required": ["self"], "by_name": ["self"], "kwonly_required": [], "varargs": False,
                                "varkw": False}]
        return out


def public_interface(root) -> dict:
    """{"module:name" or "module:Class.method": {"is": what it may be, "public": whether a caller may count on it}}."""
    tree, out = _Tree(Path(root)), {}
    for m in tree.own:
        if not m.public:
            continue
        seen = set(m.names) | (m.all or set())
        for at, level in m.stars:
            source, _ = tree._module(at, level, m)
            seen |= set(source.all or source.names) if source is not None else set()
            if source is None:
                out[f"{m.label}:*"] = {"is": [UNKNOWN], "public": False}
        if "__getattr__" in m.names:
            out[f"{m.label}:*"] = {"is": [UNKNOWN], "public": False}
        for name in seen:
            if name.startswith("_"):
                continue
            entries = tree.look(m, name)
            here = any(isinstance(v, (*_FUNCTIONS, ast.ClassDef)) for v in m.names.get(name, []))
            offered = here or m.package or name in (m.all or ())
            called = any("params" in e or "class" in e for e in entries) or (
                m.all is None or name in m.all) and VALUE in entries
            if entries:
                out[f"{m.label}:{name}"] = {"is": [{"class": True} if "class" in e else e for e in entries],
                                            "public": offered and called}
            for e in entries:
                for meth, given in e.get("methods", {}).items():
                    if meth == "*" or not meth.startswith("_") or meth == "__init__":
                        held = out.setdefault(f"{m.label}:{name}.{meth}", {"is": [], "public": False})
                        held["is"] += [g for g in given if g not in held["is"]]
                        held["public"] |= offered and any("params" in g for g in given)     # a method, not a value
    return out


def _kind(e: dict) -> str:
    return next((k for k in ("class", "module", "value") if k in e), "call")


def _called(e: dict, method: bool) -> dict:
    """The signature as a caller sees it: a method without the object or class it is called on."""
    if not method or e.get("kind") == "static method" or not e["params"]:
        return e
    first = e["params"][0]
    return {**e, "params": e["params"][1:], "required": e["required"][1:], "by_name": [x for x in e["by_name"] if x != first]}


def _call_problem(sb: dict, sa: dict, method: bool = False) -> str | None:
    """Why a use the entry `sb` allows is refused by `sa`; None when none is."""
    if (_kind(sb), _kind(sa)) != ("call", "call"):
        return None if _kind(sb) == _kind(sa) else f"kind changed ({_kind(sb)} -> {_kind(sa)})"
    kb, ka = sb.get("kind", "method"), sa.get("kind", "method")
    if "property" in (kb, ka):
        return None if kb == ka else f"kind changed ({kb} -> {ka})"
    if method and kb != "method" and ka == "method":
        return f"kind changed ({kb} -> {ka}): it is no longer called on the class"
    if sb.get("async") != sa.get("async"):
        return "now returns something to await" if sa.get("async") else "no longer returns something to await"
    sb, sa = _called(sb, method), _called(sa, method)
    by_name = set(sb["by_name"])
    if any((name != sa["params"][i] and name in by_name) if i < len(sa["params"]) else not sa["varargs"]
           for i, name in enumerate(sb["params"])):
        return f"positional parameters changed {sb['params']} -> {sa['params']}"
    new = [x for x in sa["required"][len(sb["required"]):] if x not in sb["kwonly_required"]]
    if new:
        return f"new required parameters {new}"
    if set(sa["kwonly_required"]) - set(sb["kwonly_required"]):
        return "new required keyword-only parameters"
    gone = sorted(by_name - set(sa["by_name"]))
    if gone and not sa["varkw"]:
        return f"parameters no longer accepted by name {gone}"
    if (sb["varargs"] and not sa["varargs"]) or (sb["varkw"] and not sa["varkw"]):
        return "*args/**kwargs removed"
    return None


def compare_interfaces(before: dict, after: dict) -> tuple[list[str], list[str]]:
    """(what a caller of `before` can no longer do, what the source does not settle)."""
    breaks, open_ = [], []
    for name, sb in sorted(before.items()):
        if not sb["public"]:
            continue
        module, _, inner = name.partition(":")
        owner, dot, meth = inner.partition(".")
        sa = after.get(name)
        if sa is None:
            if dot and f"{module}:{owner}" not in after:
                continue                                    # its class is reported
            if f"{module}:*" in after or (dot and (f"{module}:{owner}.*" in after or UNKNOWN in after[f"{module}:{owner}"]["is"])):
                open_.append(f"{name}: not found in the source, which can make it when it runs")
            else:
                breaks.append(f"{name}: removed")
            continue
        if sa["is"] == sb["is"] or (all(b == VALUE for b in sb["is"]) and all(a in (VALUE, UNKNOWN) for a in sa["is"])):
            continue                                        # which value it is, no caller was promised
        found = [[_call_problem(b, a, bool(dot)) for a in sa["is"] if a != UNKNOWN] for b in sb["is"] if b != UNKNOWN]
        unsettled = UNKNOWN in sa["is"] or UNKNOWN in sb["is"] or any(
            a.get("decorated") != b.get("decorated") for a in sa["is"] for b in sb["is"])
        bad = [p for row in found for p in row if p]
        if bad and not unsettled and all(all(row) and row for row in found):
            breaks.append(f"{name}: {bad[0]}")
        elif bad or unsettled:
            open_.append(f"{name}: {bad[0] if bad else 'made by code that has to run'}")
    return breaks, open_


def interface_breaks(before: dict, after: dict) -> list[str]:
    return compare_interfaces(before, after)[0]


__all__ = ["compare_interfaces", "interface_breaks", "public_interface"]
