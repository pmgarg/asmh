"""What the controller reads itself in a paper-to-code candidate: which file needs which, and whether a declared surface is there (S5.2.3, S5.3.4;
LLD C13.18). Read from the committed text; nothing is run. What cannot be read for certain is said to be unknown, never guessed."""
from __future__ import annotations

import ast
from typing import Any, Iterable, Mapping

DYNAMIC = frozenset({"exec", "eval", "globals", "locals", "setattr", "vars", "__import__", "import_module"})


def _parse(text: str) -> ast.Module | None:
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _modules(files: Iterable[str]) -> dict[str, list[str]]:
    """{dotted name, by any part of its folders: files}: a script's folder or `sys.path` decides at run time which one is meant."""
    out: dict[str, list[str]] = {}
    for f in files:
        if f.endswith(".py"):
            parts = f[:-3].split("/")
            if parts[-1] == "__init__":
                parts = parts[:-1]
            for i in range(len(parts)):
                out.setdefault(".".join(parts[i:]), []).append(f)
    return out


def observed_imports(files: Mapping[str, str]) -> tuple[dict[str, list[str]], list[str]]:
    """({file: files of the candidate it imports}, files whose needs are not known for certain). A name that may mean two files means both."""
    mods, deps, unknown = _modules(files), {}, []
    for path, text in files.items():
        tree = _parse(text) if path.endswith(".py") else None
        if tree is None:
            unknown.append(path)
            continue
        got: set[str] = set()
        for n in ast.walk(tree):
            names: list[str] = []
            if isinstance(n, ast.Import):
                names = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                base = n.module or ""
                if n.level:
                    up = path.split("/")[:-1]
                    up = up[:len(up) - (n.level - 1)] if n.level > 1 else up
                    base = ".".join([*up, *([base] if base else [])])
                names = [base, *(f"{base}.{a.name}" if base else a.name for a in n.names)]
            elif isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) in ("__import__", "import_module", "exec", "eval"):
                unknown.append(path)
            for name in names:
                parts = name.split(".")
                for i in range(len(parts), 0, -1):
                    got.update(mods.get(".".join(parts[:i]), ()))
        deps[path] = sorted(got - {path})
    return deps, sorted(set(unknown))


def _bound(tree: ast.Module) -> set[str] | None:
    """The names a module binds, methods as Class.name; None: it may bind names nobody can read in its text."""
    out: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names):
            return None
        if isinstance(n, ast.Name) and n.id in DYNAMIC or isinstance(n, ast.Attribute) and n.attr in DYNAMIC:
            return None

    def walk(body: Iterable[Any], prefix: str) -> None:
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                out.add(prefix + n.name)
                if isinstance(n, ast.ClassDef):
                    walk(n.body, prefix + n.name + ".")
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                out.update(prefix + (a.asname or a.name.split(".")[0]) for a in n.names)
            else:
                out.update(prefix + x.id for x in ast.walk(n) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store))
                for part in ("body", "orelse", "finalbody"):
                    walk(getattr(n, part, None) or (), prefix)
                for h in getattr(n, "handlers", None) or ():
                    walk(h.body, prefix)
    walk(tree.body, "")
    return out


def surface_verdict(files: Mapping[str, str], path: str, symbol: str | None) -> str | None:
    """MISSING or WRONG_SURFACE when the text shows it for certain; None: the requirement review decides."""
    if path not in files:
        return "MISSING"
    if symbol is None or not path.endswith(".py"):
        return None
    tree = _parse(files[path])
    names = _bound(tree) if tree is not None else None
    # a method may come from a base class, so only a missing class or function is certain
    if names is None or symbol in names or ("." in symbol and symbol.split(".")[0] in names):
        return None
    for other, text in files.items():                       # defined there; a mere import of the name is no place it lives in
        t = _parse(text) if other != path and other.endswith(".py") else None
        if t is not None and any(getattr(n, "name", None) == symbol for n in t.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))):
            return "WRONG_SURFACE"
    return "MISSING"
