"""The isolated grader's start (P0EV-01): its text is run with `python -P -s -c` in the grader container, never imported there.

Arguments: the candidate's import paths (joined by ':'), then pytest's own. Standard input: a word made for this run.

The candidate's modules run in this process, which also reports on them. So pytest is imported before the candidate's paths are
added (a candidate pytest.py is never the grader's), and after the run this compares with what it saw before the run:
  * pytest, pluggy, unittest and the XML writer: every function, every callable name added to one of their classes or modules, every
    class's bases;
  * the test files: every function and name of a collected module against the file, compiled before any candidate code ran;
  * the collected items: no callable set on one of them afterwards.
Before the candidate's paths are added it says STARTED: a container that never came so far has run no candidate code.
Anything changed: exit TAMPERED_EXIT. Nothing changed: the word is printed, so a candidate that ends the process before the
comparison leaves a run without it (the caller calls that tampered too)."""
import ast
import os
import sys
import types

import _pytest.assertion.rewrite
import _pytest.config
import _pytest.junitxml
import _pytest.python
import _pytest.unittest  # noqa: F401
import pytest
import unittest.mock  # noqa: F401
import xml.etree.ElementTree  # noqa: F401

for _plugin in _pytest.config.default_plugins:       # what a run loads later is watched from the start
    __import__(f"_pytest.{_plugin}")
unittest.IsolatedAsyncioTestCase                       # unittest adds this name to itself at its first use

TAMPERED_EXIT = 97
STARTED = "asmh-grader-started"
WATCHED = ("pytest", "_pytest", "pluggy", "unittest", "xml")


def code_of(value):
    """The function of a function, method, classmethod, staticmethod or property; None for anything else."""
    f = getattr(value, "__func__", None) or getattr(value, "fget", None) or value
    return f if isinstance(f, types.FunctionType) else None


def snapshot():
    """(module, class or '', name) -> what it is, and the names of each owner that hold something callable."""
    held, names = {}, {}
    for name, mod in list(sys.modules.items()):
        if name.split(".")[0] not in WATCHED or mod is None:
            continue
        for owner in [mod, *(c for c in vars(mod).values() if isinstance(c, type) and c.__module__ == name)]:
            at = name, getattr(owner, "__qualname__", "")
            held[*at, "bases"] = getattr(owner, "__mro__", type(owner))
            names[at] = set()
            for key, value in list(vars(owner).items()):
                f = code_of(value)
                if f is not None:
                    held[*at, "function", key] = (f, f.__code__)
                if callable(value) or hasattr(type(value), "__get__"):
                    names[at].add(key)
    return held, names


def same(old, new):
    if isinstance(old, tuple):
        return isinstance(new, tuple) and len(old) == len(new) and all(a is b for a, b in zip(old, new))
    return old is new


def test_sources(targets):
    """real path -> (what the file's own code defines, its names or None with a star import), read before any candidate code."""
    out = {}
    for t in targets:
        path = os.path.realpath(t.split("::")[0])
        files = [path] if os.path.isfile(path) else [os.path.join(d, f) for d, _, fs in os.walk(path) for f in fs if f.endswith(".py")]
        for f in files:
            try:
                source = open(f, "rb").read()
                tree = ast.parse(source, filename=f)
                plain = compile(tree, f, "exec", dont_inherit=True)
                rewritten = ast.parse(source, filename=f)
                _pytest.assertion.rewrite.rewrite_asserts(rewritten, source, f, None)
                rewritten = compile(rewritten, f, "exec", dont_inherit=True)
            except (SyntaxError, ValueError, RecursionError, OSError):
                continue                                    # it does not collect either: none of its tests passes
            out[f] = (tree, [plain, rewritten], bound_names(tree))
    return out


def bound_names(tree):
    """The names the file binds anywhere; None with a star import (unknown)."""
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            if any(a.name == "*" for a in n.names):
                return None
            out |= {a.asname or a.name.split(".")[0] for a in n.names}
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, ast.Global):
            out |= set(n.names)
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            out.add(n.id)
        elif getattr(n, "name", None):                      # except ... as x, match ... as x
            out.add(n.name)
    return out


def as_written(owner, body, compiled):
    """Whether each function and class the file defines directly in `body` is still what the file says."""
    held = vars(owner)
    last = {n.name: n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    again = {t.id for n in body for t in ast.walk(n) if isinstance(t, ast.Name) and isinstance(t.ctx, (ast.Store, ast.Del))}
    for name, node in last.items():
        if name in again:
            continue                                        # the file itself binds the name to something else as well
        value = held.get(name)
        if isinstance(node, ast.ClassDef):
            if isinstance(value, type):
                inner = [c for top in compiled for c in top.co_consts if isinstance(c, types.CodeType) and c.co_name == name]
                if not as_written(value, node.body, inner):
                    return False
            elif not node.decorator_list:
                return False
            continue
        f = code_of(value)
        plain = all(ast.unparse(d).startswith("pytest.mark.") or ast.unparse(d) in ("staticmethod", "classmethod", "property")
                    for d in node.decorator_list)
        if not plain:
            f = code_of(getattr(value, "_fixture_function", None) or value)
            while f is not None and hasattr(f, "__wrapped__"):
                f = code_of(f.__wrapped__)
            if f is None:
                continue                                    # an object of the decorator's own
        mine = [c for top in compiled for c in top.co_consts if isinstance(c, types.CodeType) and c.co_name == name]
        if f is None or (f.__code__ not in mine and (plain or f.__code__.co_name == name)):
            return False
    return True


class Collected:
    """The modules and items of the run, held from the end of the collection."""

    def __init__(self):
        self.modules, self.items = [], []

    def pytest_collection_finish(self, session):
        self.modules = list({id(i.module): i.module for i in session.items if getattr(i, "module", None)}.values())
        self.items = [(i, {k for k, v in vars(i).items() if callable(v)}, self.runs(i)) for i in session.items]

    @staticmethod
    def runs(item):
        """The code an item runs; None between runs, when pytest has let go of it."""
        f = code_of(vars(item).get("_obj"))
        return f and f.__code__

    def unchanged(self, sources):
        for mod in self.modules:
            known = sources.get(os.path.realpath(getattr(mod, "__file__", None) or ""))
            if known is None:
                continue
            tree, compiled, names = known
            if not as_written(mod, tree.body, compiled):
                return False
            if names is not None and any(callable(v) and k not in names and not k.startswith(("__", "@")) for k, v in vars(mod).items()):
                return False
        return all(self.runs(i) in (None, code) and {k for k, v in vars(i).items() if callable(v)} <= was | {"_obj", "_instance"}
                   for i, was, code in self.items)


def run(snapshot=snapshot, same=same, main=pytest.main, leave=sys.exit, say=sys.__stdout__.write, flush=sys.__stdout__.flush):
    word = sys.stdin.readline().strip()
    args = sys.argv[2:]
    sources = test_sources(args[max(i for i, a in enumerate(args) if a.startswith("--junitxml=")) + 1:])
    held, names = snapshot()
    collected = Collected()
    unchanged = collected.unchanged
    say(f"{STARTED}\n")
    flush()
    sys.path[:0] = [p for p in sys.argv[1].split(":") if p]
    code = main(args, plugins=[collected])
    now, now_names = snapshot()
    ok = (all(k in now and same(v, now[k]) for k, v in held.items())
          and all(now_names.get(at, set()) <= was for at, was in names.items()) and unchanged(sources))
    if ok:
        say(f"\n{word}\n")
        flush()
    leave(code if ok else TAMPERED_EXIT)


if __name__ == "__main__":
    run()
