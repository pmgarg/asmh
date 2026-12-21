"""Runtime scenario evidence for the requirement checklist (checkpoint 25 re-review CP25-03). TEST code: a pytest
plugin that tools/run_tests.py loads (`-p tests.dev.scenario_hits --asmh-scenario-hits=PATH`); nothing in asmh/
imports it and it changes no test outcome.

Per test node it records
  lines  the marked assertion statements (`# AT-..: POSITIVE|NEGATIVE <scenario>` on an assert / pytest.raises line)
         that EXECUTED in the node's thread: sys.monitoring LINE events, enabled only on the code objects of test
         files that carry a marker; a line that is not part of a marked statement disables its own event after its
         first hit, so the cost is one callback per such line per process plus one per executed marked statement;
  roots  the map's composition roots ("module:Symbol", candidates/integration/phase1-requirement-map.json, or
         --asmh-composition-roots) whose OWN methods (functions of the class body, or the function itself) the node's
         thread called: sys.monitoring PY_START events on those code objects only;
  files  the SHA-256 of each test file the hits are in, as the recorder read it.
The record is written as the JUnit testcase property `asmh.scenario_hits` (so it is inside the report that the CI
artifact digest covers) and, for the whole session, as JSON to the --asmh-scenario-hits path next to the report.
tools/requirement_execution.py reads the property; tools/requirement_checklist.py refuses a positive/negative case
whose marked assertion has no hit in its node, and a COMPOSED level without a root call. If no sys.monitoring tool id
is free the records say tracer null and prove nothing (fail closed).

A hit is evidence of CONTROL FLOW only (the marked statement executed in the node; the node's thread entered a root
method), never of assertion sufficiency or of a causal link between the root call and the asserted value (CP26-06).
tools/requirement_map.assertions_of statically refuses unreachable, swallowed, constant/tautological and non-causal
marked assertions before a hit can count (requirement_map.EVIDENCE_LIMITS); whether the assertion proves its
acceptance test is the independent reviewer's judgement. This file and tools/run_tests.py are builder-writable: the
verdict request binds their digests, and the cp27 governance patch adds them to the protected paths."""
from __future__ import annotations

import ast
import hashlib
import importlib
import inspect
import json
import sys
import threading
from pathlib import Path

import pytest

_TOOLS = Path(__file__).resolve().parents[2] / "tools"
if str(_TOOLS) not in sys.path:
    sys.path.insert(0, str(_TOOLS))
import requirement_execution as RE  # noqa: E402
import requirement_map as M  # noqa: E402

TOOL_IDS = (3, 4)                     # 0 debugger, 1 coverage, 2 profiler, 5 optimizer are reserved by convention
NAME = "asmh-scenario-hits"


def pytest_addoption(parser):
    g = parser.getgroup("asmh scenario evidence")
    g.addoption("--asmh-scenario-hits", default=None, metavar="PATH",
                help="record which marked assertions and composition roots each test executed; JSON to PATH")
    g.addoption("--asmh-composition-roots", default=None, metavar="MOD:SYM,..",
                help="composition roots to watch (default: the requirement map's composition_roots)")


def pytest_configure(config):
    out = config.getoption("--asmh-scenario-hits")
    if out:
        config.pluginmanager.register(Recorder(config, Path(out)), NAME)


def _code_tree(code, out: list) -> None:
    out.append(code)
    for c in code.co_consts:
        if inspect.iscode(c):
            _code_tree(c, out)


def _related(f, depth: int = 0):
    """A function and the functions a decorator wrapped in it: the __wrapped__ chain, Hypothesis' inner test
    (`f.hypothesis.inner_test`, which @given does not expose as __wrapped__) and functions held in its closure."""
    if not inspect.isfunction(f) or depth > 3:
        return
    yield f
    inner = [getattr(f, "__wrapped__", None), getattr(getattr(f, "hypothesis", None), "inner_test", None)]
    inner += [c.cell_contents for c in f.__closure__ or () if _cell_function(c)]
    for g in inner:
        if g is not None and g is not f:
            yield from _related(g, depth + 1)


def _cell_function(c) -> bool:
    try:
        return inspect.isfunction(c.cell_contents)
    except ValueError:                    # an empty cell
        return False


def _functions(obj, modname: str, depth: int = 0):
    """Plain functions of a test module's namespace and of the classes it defines (and what they wrap)."""
    for v in list(vars(obj).values()):
        if isinstance(v, (staticmethod, classmethod)):
            v = v.__func__
        if inspect.isfunction(v):
            yield from _related(v)
        elif inspect.isclass(v) and depth < 3 and v.__module__ == modname:
            yield from _functions(v, modname, depth + 1)


class Recorder:
    def __init__(self, config, out: Path):
        self.root = Path(config.rootpath)
        self.out = out
        self.spec = config.getoption("--asmh-composition-roots")
        self.problems: list[str] = []
        self.nodes: dict[str, dict] = {}
        self.files: dict[str, tuple[str, str, dict[int, int], dict[int, list[str]]] | None] = {}
        self.events: dict[int, int] = {}          # id(code) -> local events set
        self.keep: list = []                      # instrumented code objects stay alive (ids stay unique)
        self.root_codes: dict[int, str] = {}
        self.roots_done = False
        self.cur: dict | None = None
        self.tool = None
        mon = getattr(sys, "monitoring", None)
        if mon is None:
            self.problems.append("sys.monitoring is not available")
            return
        for tid in TOOL_IDS:
            try:
                mon.use_tool_id(tid, NAME)
            except ValueError:
                continue
            self.tool = tid
            mon.register_callback(tid, mon.events.LINE, self._line)
            mon.register_callback(tid, mon.events.PY_START, self._start)
            break
        else:
            self.problems.append(f"no free sys.monitoring tool id among {TOOL_IDS}")

    # ------------------------------------------------------------------------------------------- event callbacks
    def _line(self, code, line):
        f = self.files.get(code.co_filename)
        stmt = f[2].get(line) if f else None
        if stmt is None:
            return sys.monitoring.DISABLE
        cur = self.cur
        if cur is not None and threading.get_ident() == cur["thread"]:
            cur["lines"].add((code.co_filename, stmt))
        return None

    def _start(self, code, offset):
        cur = self.cur
        if cur is not None and threading.get_ident() == cur["thread"]:
            r = self.root_codes.get(id(code))
            if r is not None:
                cur["roots"].add(r)

    def _enable(self, code, event: int) -> None:
        have = self.events.get(id(code), 0)
        if have & event:
            return
        self.events[id(code)] = have | event
        self.keep.append(code)
        sys.monitoring.set_local_events(self.tool, code, have | event)

    # ------------------------------------------------------------------------------------------- test files
    def _analyse(self, filename: str):
        """(relative path, sha256, {line of a marked statement: statement line}, {statement line: markers}) of a test
        file with markers; None without (or outside the root)."""
        if filename in self.files:
            return self.files[filename]
        info = None
        try:
            p = Path(filename)
            rel = p.resolve().relative_to(self.root.resolve()).as_posix()      # outside the root: ValueError
            data = p.read_bytes()
            if M.MARKER_RE.search(data.decode("utf-8", "replace")):
                src = M._source(p)
                if src is not None:
                    tree, comments = src
                    stmts = list(M._all_statements(tree.body))
                    lines: dict[int, int] = {}
                    marks: dict[int, list[str]] = {}
                    for ln, text in comments.items():
                        found = [m.group(0) for m in M.MARKER_RE.finditer(text)]
                        inner = M._innermost(stmts, ln) if found else None
                        if inner is None:
                            continue
                        marks.setdefault(inner.lineno, []).extend(found)
                        end = inner.end_lineno or inner.lineno
                        if isinstance(inner, (ast.With, ast.AsyncWith)) and inner.body:
                            end = inner.body[0].lineno - 1                  # the header only
                        for x in range(inner.lineno, max(end, inner.lineno) + 1):
                            lines[x] = inner.lineno
                    if lines:
                        info = (rel, hashlib.sha256(data).hexdigest(), lines, marks)
        except (OSError, ValueError):
            info = None
        self.files[filename] = info
        return info

    def _instrument_item(self, item) -> None:
        mod = getattr(item, "module", None)
        objs = [getattr(item, "obj", None)]
        if mod is not None and getattr(mod, "__file__", None) and mod.__file__ not in self.files:
            if self._analyse(mod.__file__):
                objs += list(_functions(mod, mod.__name__))
        fns = []
        for o in objs:
            fns += list(_related(getattr(o, "__func__", o)))
        for fn in fns:
            code = fn.__code__
            if not self._analyse(code.co_filename):
                continue
            tree: list = []
            _code_tree(code, tree)
            for c in tree:
                if c.co_filename == code.co_filename:
                    self._enable(c, sys.monitoring.events.LINE)

    def _instrument_roots(self) -> None:
        self.roots_done = True
        spec = self.spec
        if spec is None:
            m = M.load(self.root / "candidates/integration/phase1-requirement-map.json")
            roots = [x for x in m.get("composition_roots") or [] if isinstance(x, str)]
        else:
            roots = [x.strip() for x in spec.split(",") if x.strip()]
        for r in roots:
            mod, _, sym = r.partition(":")
            try:
                obj = getattr(importlib.import_module(mod), sym)
            except Exception as ex:   # noqa: BLE001 - an unimportable root is recorded, never fatal
                self.problems.append(f"composition root {r} not importable ({type(ex).__name__})")
                continue
            fns = [obj] if inspect.isfunction(obj) else []
            if inspect.isclass(obj):
                for v in vars(obj).values():
                    if isinstance(v, (staticmethod, classmethod)):
                        v = v.__func__
                    if isinstance(v, property):
                        fns += [f for f in (v.fget, v.fset, v.fdel) if f is not None]
                    elif inspect.isfunction(v):
                        fns.append(v)
            # only code of the root's own module: a decorator's shared wrapper (e.g. contextlib's helper, which
            # every @contextmanager function runs) must not make unrelated calls count as the root's
            home = getattr(sys.modules.get(mod), "__file__", None)
            codes = {id(g.__code__): g.__code__ for f in fns for g in _related(f)
                     if home and g.__code__.co_filename == home}
            if not codes:
                self.problems.append(f"composition root {r} has no own function to watch")
            for c in codes.values():
                self.root_codes[id(c)] = r
                self._enable(c, sys.monitoring.events.PY_START)

    # ------------------------------------------------------------------------------------------- pytest hooks
    @pytest.hookimpl(tryfirst=True)
    def pytest_runtest_setup(self, item):
        if self.tool is not None:
            if not self.roots_done:
                self._instrument_roots()
            self._instrument_item(item)
        self.cur = {"thread": threading.get_ident(), "lines": set(), "roots": set()}

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item, call):
        if call.when == "teardown":
            cur, self.cur = self.cur or {"lines": set(), "roots": set()}, None
            lines, files = [], {}
            for filename, stmt in sorted(cur["lines"]):
                info = self.files.get(filename)
                if info:
                    lines.append([info[0], stmt, sorted(info[3].get(stmt, []))])
                    files[info[0]] = info[1]
            rec = {"format": RE.HITS_FORMAT, "node": item.nodeid,
                   "tracer": RE.TRACER if self.tool is not None else None, "lines": sorted(lines),
                   "roots": sorted(cur["roots"]), "files": files}
            self.nodes[item.nodeid] = rec
            item.user_properties.append((RE.HITS_PROP, json.dumps(rec, sort_keys=True, separators=(",", ":"))))
        yield

    def pytest_sessionfinish(self, session):
        self.out.parent.mkdir(parents=True, exist_ok=True)
        self.out.write_text(json.dumps({"format": RE.SIDECAR_FORMAT, "nodes": self.nodes, "problems": self.problems},
                                       sort_keys=True, indent=0) + "\n", encoding="utf-8")
        if self.tool is not None:
            for c in self.keep:
                try:
                    sys.monitoring.set_local_events(self.tool, c, 0)
                except ValueError:
                    pass
            sys.monitoring.register_callback(self.tool, sys.monitoring.events.LINE, None)
            sys.monitoring.register_callback(self.tool, sys.monitoring.events.PY_START, None)
            sys.monitoring.free_tool_id(self.tool)
            self.tool = None
