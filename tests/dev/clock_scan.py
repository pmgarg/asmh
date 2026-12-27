"""The scan behind tests/dev/test_clock_register.py: every place in the product and its tools that asks a machine for the time of day, also by
a name of its own (`DT = datetime.datetime`) and in SQL. Not found: a name put together at run time, another program (`date`), and the times
the file system gives to files."""
from __future__ import annotations

import ast
import re
from pathlib import Path

WALL = {("time", n) for n in ("time", "time_ns", "gmtime", "localtime", "ctime", "asctime", "strftime", "clock_gettime", "clock_gettime_ns")} | {
    (c, n) for c in ("datetime", "date") for n in ("now", "utcnow", "today")}
SQL = re.compile(r"(?i)\b(unixepoch|julianday)\s*\(|\bcurrent_(time|date|timestamp)\b|\b(date|time|datetime|strftime)\s*\([^)]*'now'")
DURATION = {("time", n) for n in ("monotonic", "monotonic_ns", "perf_counter", "perf_counter_ns")}       # never a date: no entry needed


def uses(root: Path, *folders: str) -> dict[str, int]:
    """`<file>:<qualified name>` -> how often it names a function that gives the time of day (a call, or the function handed on as a
    clock). Also through `from time import time` and `import time as t`. `<module>` stands for code outside every function."""
    out: dict[str, int] = {}
    for folder in folders:
        for f in sorted((root / folder).rglob("*.py")):
            rel = f.relative_to(root).as_posix()
            tree = ast.parse(f.read_text(encoding="utf-8"))
            real, direct = {"time": "time", "datetime": "datetime", "date": "date"}, {}
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    real.update({a.asname or a.name: a.name for a in n.names if a.name in ("time", "datetime")})
                elif isinstance(n, ast.ImportFrom) and n.module in ("time", "datetime"):
                    real.update({a.asname or a.name: a.name for a in n.names if a.name in ("datetime", "date")})
                    direct.update({a.asname or a.name: (n.module, a.name) for a in n.names if (n.module, a.name) in WALL})

            for n in ast.walk(tree):                                   # a name of its own for the class or the module
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                    v = n.value
                    if isinstance(v, ast.Name) and v.id in real:
                        real.setdefault(n.targets[0].id, real[v.id])
                    elif isinstance(v, ast.Attribute) and v.attr in ("datetime", "date") and isinstance(v.value, ast.Name) and \
                            real.get(v.value.id) == "datetime":
                        real.setdefault(n.targets[0].id, v.attr)
            docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}

            def visit(node: ast.AST, where: tuple[str, ...]) -> None:
                hit = isinstance(node, ast.Attribute) and (
                    isinstance(node.value, ast.Name) and (real.get(node.value.id), node.attr) in WALL
                    or isinstance(node.value, ast.Attribute) and (node.value.attr, node.attr) in WALL and node.value.attr != "time")
                hit = hit or isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in direct
                hit = hit or isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs and SQL.search(node.value)
                if hit and not _of_a_given_time(node):
                    key = f"{rel}:{'.'.join(where) or '<module>'}"
                    out[key] = out.get(key, 0) + 1
                here = (*where, node.name) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else where
                for c in ast.iter_child_nodes(node):
                    c.parent = node
                    # a default value and a decorator belong to the definition's own name
                    visit(c, here)
            visit(tree, ())
    return out


def _of_a_given_time(node: ast.AST) -> bool:
    """`time.gmtime(t)`, `time.strftime(form, t)`: they write a time that somebody else asked for."""
    call = getattr(node, "parent", None)
    if not isinstance(call, ast.Call) or call.func is not node:
        return False
    name = getattr(node, "attr", getattr(node, "id", ""))
    return name in ("gmtime", "localtime", "ctime", "asctime") and bool(call.args) or name == "strftime" and len(call.args) > 1
