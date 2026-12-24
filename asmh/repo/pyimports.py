"""What a Python file imports, for the checks that judge a tree by its imports (S2.2.2 layering, S2.2.1 import rules, S2.2.3 cycles).

:func:`python_imports` answers (names, unread). ``names``: every module name an import statement or a dynamic import with a readable target
names, relative ones resolved against the package. ``unread``: each place that can import a module the text does not name (a target that is
computed, a loader given a file, an import function passed on, exec of a computed text). A caller with an ``unread`` place knows only a part of
the imports: it may report a violation it sees, and never that there is none.

Trusts nothing but the text, which the candidate writes. Seen: the functions and classes listed below under any name an import statement or a
plain read gives them, ``sys.modules`` read by a key, the import hooks of ``sys``, a loader run by the names every loader has, `__package__` and
`__name__` as (part of) a target. Not seen: an import function reached without naming it or its module (through ``globals()``, a C extension,
another file's object), what data loads (pickle, a logging configuration) and what another process imports: a file that does that defeats any
reading of its text."""
from __future__ import annotations

import ast
from typing import Any

_RESOURCES = {"importlib.resources." + f for f in ("files", "open_text", "read_text", "open_binary", "read_binary", "path", "contents", "is_resource")}
_OBJECTS = {"pkgutil.resolve_name", "pydoc.locate", "django.utils.module_loading.import_string", "werkzeug.utils.import_string"}     # "module.object"
_BY_NAME = {"importlib.import_module", "importlib.__import__", "builtins.__import__", "runpy.run_module", "importlib.util.find_spec", "importlib.find_loader",
            "pkgutil.find_loader", "pkgutil.get_loader", "pydoc.safeimport"} | _OBJECTS | _RESOURCES
_OPAQUE = {"importlib.util.spec_from_file_location", "importlib.util.spec_from_loader", "importlib.util.module_from_spec", "runpy.run_path",
           "importlib.machinery.SourceFileLoader", "importlib.machinery.SourcelessFileLoader", "importlib.machinery.ExtensionFileLoader",
           "importlib.machinery.PathFinder", "importlib.machinery.FileFinder", "importlib.machinery.BuiltinImporter", "importlib.machinery.FrozenImporter",
           "importlib.util.LazyLoader", "importlib.metadata.entry_points", "importlib.metadata.EntryPoint", "pkg_resources.iter_entry_points", "pkg_resources.load_entry_point",
           "pkg_resources.get_entry_map", "pkg_resources.get_entry_info", "pkgutil.walk_packages", "pkgutil.get_importer", "pkgutil.iter_importers",
           "imp.load_module", "imp.load_source", "imp.load_compiled", "imp.load_dynamic", "imp.load_package", "zipimport.zipimporter",
           "code.InteractiveInterpreter", "code.InteractiveConsole", "code.interact", "timeit.timeit", "timeit.repeat", "timeit.Timer",
           "cProfile.run", "cProfile.runctx", "profile.run", "profile.runctx", "pdb.run", "pdb.runeval"}
_TEXT = {"builtins.exec", "builtins.eval"}
_HOOKS = {"sys.meta_path", "sys.path_hooks", "sys.path_importer_cache"}
_LOADED = "sys.modules"
_FUNCTIONS = _BY_NAME | _OPAQUE | _TEXT | _HOOKS | {_LOADED}
_MODULES = {f.rpartition(".")[0] for f in _FUNCTIONS}
_ON_ANY = {"import_module": "importlib.import_module", "__import__": "importlib.__import__", "import_string": "werkzeug.utils.import_string",
           "find_spec": "importlib.util.find_spec"}              # called on an object this does not know: taken for the real one
_LOADERS = {"load_module", "exec_module", "module_from_spec"}
_BARE = {"__import__": "builtins.__import__", "exec": "builtins.exec", "eval": "builtins.eval", "import_module": "importlib.import_module",
         "__builtins__": "builtins"}


def python_imports(text: str, module: str = "", package: str = "") -> tuple[set[str], list[str]]:
    """See the module docstring; ``module`` and ``package`` are the file's own `__name__` and `__package__`. Raises what ``ast.parse`` raises."""
    return _Reader(module, package).read(ast.parse(text))


def _relative(name: str, level: int, package: str) -> str | None:
    base = package.split(".") if package else []
    return None if level > len(base) + (not base) else ".".join([*base[:len(base) - level + 1], *([name] if name else [])])


class _Reader:
    def __init__(self, module: str, package: str):
        self.own = {"__package__": package, "__name__": module}
        self.package = package

    def read(self, tree: ast.AST) -> tuple[set[str], list[str]]:
        self.names: set[str] = set()
        self.unread: list[str] = []
        self.alias = dict(_BARE)
        nodes = list(ast.walk(tree))
        for n in nodes:
            if isinstance(n, ast.Import):
                self.names.update(a.name for a in n.names)
                self.alias.update({a.asname or a.name.split(".")[0]: a.name if a.asname else a.name.split(".")[0] for a in n.names
                                   if a.name.split(".")[0] in {m.split(".")[0] for m in _MODULES}})
            elif isinstance(n, ast.ImportFrom):
                self._from(n)
        self.bound = {(a.asname or a.name).split(".")[0] for n in nodes if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        self.stored = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        called = {id(n.func) for n in nodes if isinstance(n, ast.Call)}
        inner = {id(n.value) for n in nodes if isinstance(n, ast.Attribute)}
        keyed = {id(n.value) for n in nodes if isinstance(n, ast.Subscript)} | {id(c) for n in nodes if isinstance(n, ast.Compare)
                                                                              and all(isinstance(o, (ast.In, ast.NotIn)) for o in n.ops) for c in n.comparators}
        self.asked = set()                                       # "is it there?": nothing is taken from what find_spec answers
        for n in nodes:
            tests = [n.left] if isinstance(n, ast.Compare) and all(isinstance(c, ast.Constant) and c.value is None for c in n.comparators) else [n.test] if isinstance(
                n, (ast.If, ast.IfExp)) else [n.operand] if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not) else n.args if isinstance(
                n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "bool" else []
            self.asked |= {id(t) for t in tests}
        for n in nodes:
            f = self._full(n) if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, ast.Load) else None
            if isinstance(n, ast.Call):
                self._call(n)
            elif isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load) and self._full(n.value) == _LOADED:
                self._loaded(n, n.slice)
            elif f in _HOOKS or f in _OPAQUE and id(n) in inner:
                self._hide(n, f"{f} finds or loads modules")
            elif f == _LOADED and id(n) in keyed:
                pass                                             # read by a key (above), or only asked whether it holds one
            elif f in _FUNCTIONS and id(n) not in called | inner:
                self._hide(n, f"{f} is passed on")
            if isinstance(n, ast.Attribute) and n.attr == "entry_points" and f is None and isinstance(n.ctx, ast.Load):
                self._hide(n, "entry points load modules")       # of a distribution
            if isinstance(n, ast.Attribute) and n.attr == "__dict__" and self._full(n.value) in _MODULES:
                self._hide(n, f"{self._full(n.value)} is read by a name that is not in the text")
        return self.names, sorted(set(self.unread))

    def _hide(self, n: ast.AST, why: str) -> None:
        self.unread.append(f"line {getattr(n, 'lineno', '?')}: {why}")

    def _from(self, n: ast.ImportFrom) -> None:
        base = _relative(n.module or "", n.level, self.package) if n.level else n.module
        if base is None:                                             # above the top package: Python refuses it
            base = n.module or ""
        if base:
            self.names.add(base)
        self.names.update(f"{base}.{a.name}" if base else a.name for a in n.names)
        if not n.level:
            for a in n.names:
                full = f"{n.module}.{a.name}"
                if a.name == "*":
                    self.alias.update({f.rpartition(".")[2]: f for f in _FUNCTIONS if f.rpartition(".")[0] == n.module})
                elif full in _FUNCTIONS or full in _MODULES:
                    self.alias[a.asname or a.name] = full

    def _full(self, n: ast.AST) -> str | None:
        if isinstance(n, ast.Name):
            return self.alias.get(n.id)
        if isinstance(n, ast.Attribute):
            head = self._full(n.value)
            return f"{head}.{n.attr}" if head else None
        return None

    def _text(self, n: Any) -> str | None:
        if isinstance(n, ast.Constant):
            return n.value if isinstance(n.value, str) else None
        if isinstance(n, ast.Name) and n.id not in self.stored:
            return self.own.get(n.id)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            parts = [self._text(n.left), self._text(n.right)]
        elif isinstance(n, ast.JoinedStr):
            parts = [self._text(v.value if isinstance(v, ast.FormattedValue) and v.conversion == -1 and v.format_spec is None else v) for v in n.values]
        else:
            return None
        return None if None in parts else "".join(parts)

    def _loaded(self, n: ast.AST, key: Any) -> None:
        """A module taken from ``sys.modules``: it is used as if it had been imported."""
        name = self._text(key)
        if name is None:
            return self._hide(n, "a module is taken from sys.modules by a name that is not in the text")
        self.names.add(name)
        return None

    def _call(self, n: ast.Call) -> None:
        f, attr = self._full(n.func), n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id if isinstance(n.func, ast.Name) else ""
        if f not in _FUNCTIONS and attr in _ON_ANY and (isinstance(n.func, ast.Attribute) or attr in self.bound):
            f = _ON_ANY[attr]
        if f not in _FUNCTIONS and isinstance(n.func, ast.Attribute) and attr in _LOADERS:
            return self._hide(n, f"{attr} runs a loader")
        if f and f.startswith(_LOADED + "."):
            if attr in ("get", "pop", "setdefault", "__getitem__") and n.args:
                return self._loaded(n, n.args[0])
            return None if attr == "keys" else self._hide(n, "the modules of sys.modules are read without a name")
        if isinstance(n.func, ast.Name) and n.func.id in ("getattr", "vars") and n.args and self._full(n.args[0]) in _MODULES:
            name = self._text(n.args[1]) if n.func.id == "getattr" and len(n.args) > 1 else None
            full = f"{self._full(n.args[0])}.{name}"
            if name is None or name == "__dict__" or full in _FUNCTIONS or full in _MODULES:
                self._hide(n, f"{self._full(n.args[0])} is read by a name that is not in the text")
            return None
        if f not in _FUNCTIONS:
            return None
        if f in ("importlib.util.find_spec", "importlib.find_loader", "pkgutil.find_loader") and id(n) in self.asked:
            return None
        given = dict(enumerate(n.args)) | {k.arg: k.value for k in n.keywords}
        if f in _OPAQUE:
            return self._hide(n, f"{f} loads what the text does not name")
        first = given.get(0, given.get("mod_name", given.get("name", given.get("source"))))
        target = None if None in given or any(isinstance(a, ast.Starred) for a in n.args) else self._text(first)
        if f in _RESOURCES and (not given or isinstance(first, ast.Name) and first.id in self.bound):
            return None                                                        # its own package, or a module an import statement names
        if target is None:
            return self._hide(n, f"the target of {f} is not in the text")
        if f in _TEXT:
            try:
                names, unread = _Reader(self.own["__name__"], self.package).read(ast.parse(target.strip()))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                return self._hide(n, f"the text of {f} does not parse")
            self.names |= names
            self.unread += [f"line {n.lineno}: in the text of {f}, {u}" for u in unread]
            return None
        if f.endswith("__import__"):
            level = given.get(4, given.get("level"))
            level = 0 if level is None else level.value if isinstance(level, ast.Constant) and isinstance(level.value, int) else None
            name = target if level == 0 else _relative(target, level, self.package) if level and level > 0 else None
            only = given.get(3, given.get("fromlist"))
            if name and isinstance(only, (ast.List, ast.Tuple)):
                more = [self._text(e) for e in only.elts]
                self.names.update(f"{name}.{m}" for m in more if m)
                only = None if None not in more else only
            if name and only is not None and not (isinstance(only, ast.Constant) and not only.value):
                self._hide(n, f"the names {f} takes from {name} are not in the text")
        elif f in _OBJECTS:
            name = target.partition(":")[0]
        else:
            level, name = len(target) - len(target.lstrip(".")), target
            if level:
                package = self._text(given.get(1, given.get("package")))
                name = _relative(target.lstrip("."), level, package) if package else None
        if not name:
            return self._hide(n, f"the package {f} starts from is not in the text")
        self.names.add(name)
        return None


__all__ = ["python_imports"]
