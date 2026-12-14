"""Brownfield fixture repositories for C08 tests (phase 2 w1): a Python product with a seeded deep chain
(configuration -> parser -> protocol handler -> state machine -> service -> behaviour) and a multi-language tree.

`traced_coverage` collects REAL per-test line coverage by running the fixture's pytest suite with a sys.settrace
plugin, so the coverage maps the tests use come from an actual run, not from hand-written data."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

DEEP_CHAIN = {
    "pyproject.toml": """
        [project]
        name = "chain"
        version = "0.1.0"
        [tool.asmh]
        application = true
        [tool.pytest.ini_options]
        testpaths = ["tests"]
        """,
    "config/app.yaml": """
        parser:
          max_depth: 3
          delimiter: ","
        protocol:
          version: 2
        report:
          width: 10
        """,
    "app/__init__.py": "",
    "app/settings.py": """
        import os
        import yaml

        _ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


        def _load():
            with open(os.path.join(_ROOT, "config", "app.yaml")) as f:
                return yaml.safe_load(f)


        def max_depth():
            return _load()["parser"]["max_depth"]


        def delimiter():
            return _load()["parser"]["delimiter"]


        def protocol_version():
            return _load()["protocol"]["version"]


        def report_width():
            return _load()["report"]["width"]
        """,
    "app/parser.py": """
        from app.settings import delimiter, max_depth


        def parse(line):
            parts = line.split(delimiter())
            if len(parts) > max_depth():
                raise ValueError("too deep")
            return [p.strip() for p in parts]
        """,
    "app/protocol.py": """
        from app.parser import parse
        from app.settings import protocol_version


        class Frame:
            def __init__(self, kind, args):
                self.kind = kind
                self.args = args


        def handle(message):
            fields = parse(message)
            if protocol_version() < 2 and fields[0] == "RESET":
                raise ValueError("unsupported")
            return Frame(fields[0], fields[1:])
        """,
    "app/state.py": """
        from app.protocol import handle


        class Machine:
            def __init__(self):
                self.state = "IDLE"

            def feed(self, message):
                frame = handle(message)
                self.state = self._next(frame)
                return self.state

            def _next(self, frame):
                if frame.kind == "START" and self.state == "IDLE":
                    return "RUNNING"
                if frame.kind == "STOP":
                    return "IDLE"
                if frame.kind == "RESET":
                    return "IDLE"
                return self.state
        """,
    "app/service.py": """
        from app.state import Machine


        def process(messages):
            m = Machine()
            for msg in messages:
                m.feed(msg)
            return m.state
        """,
    "app/report.py": """
        from app.settings import report_width


        def fmt(value):
            return str(value).rjust(report_width())
        """,
    "tests/test_parser.py": """
        from app.parser import parse


        def test_split():
            assert parse("A, b") == ["A", "b"]
        """,
    "tests/test_service.py": """
        from app.service import process


        def test_start_runs():
            assert process(["START,x,y"]) == "RUNNING"


        def test_stop_idles():
            assert process(["START", "STOP"]) == "IDLE"


        def test_reset():
            assert process(["START", "RESET"]) == "IDLE"
        """,
    "tests/test_report.py": """
        from app.report import fmt


        def test_width():
            assert fmt(7) == "         7"
        """,
}

# seeded changes: (name, path, old text, new text). Each changes behaviour that some test observes.
SEEDED = [
    ("config-depth", "config/app.yaml", "max_depth: 3", "max_depth: 1"),
    ("config-protocol", "config/app.yaml", "version: 2", "version: 1"),
    ("config-width", "config/app.yaml", "width: 10", "width: 4"),
    ("parser-strip", "app/parser.py", "return [p.strip() for p in parts]", "return [p for p in parts]"),
    ("protocol-kind", "app/protocol.py", "return Frame(fields[0], fields[1:])", "return Frame(fields[-1], fields[1:])"),
    ("state-start", "app/state.py", 'return "RUNNING"', 'return "STARTED"'),
    ("state-init", "app/state.py", 'self.state = "IDLE"', 'self.state = "OFF"'),
    ("service-loop", "app/service.py", "for msg in messages:", "for msg in messages[:1]:"),
    ("report-fmt", "app/report.py", "rjust", "ljust"),
]

TRACER = '''
import json, os, sys, threading
import pytest

_OUT = os.environ["ASMH_TRACE_OUT"]
_ROOT = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
_data = {}


def _tracer_for(test_id):
    hits = _data.setdefault(test_id, {})

    def tracer(frame, event, arg):
        f = os.path.realpath(frame.f_code.co_filename)
        if f.startswith(_ROOT + os.sep):
            hits.setdefault(os.path.relpath(f, _ROOT).replace(os.sep, "/"), set()).add(frame.f_lineno)
            return tracer
        return None
    return tracer


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    sys.settrace(_tracer_for(item.nodeid))
    try:
        yield
    finally:
        sys.settrace(None)


def pytest_sessionfinish(session, exitstatus):
    with open(_OUT, "w") as f:
        json.dump({t: {p: sorted(ls) for p, ls in fs.items()} for t, fs in _data.items()}, f)
'''


def write_tree(root: Path, tree: dict[str, str]) -> None:
    for rel, text in tree.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text).lstrip("\n"))


def git(root: Path, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True,
                          env=env).stdout.strip()


def make_repo(root: Path, tree: dict[str, str]) -> str:
    root.mkdir(parents=True, exist_ok=True)
    git(root, "init", "-q", "-b", "main")
    write_tree(root, tree)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    return git(root, "rev-parse", "HEAD")


def commit_change(root: Path, path: str, old: str, new: str) -> str:
    p = root / path
    text = p.read_text()
    assert old in text, (path, old)
    p.write_text(text.replace(old, new, 1))
    git(root, "commit", "-q", "-am", f"seed {path}")
    return git(root, "rev-parse", "HEAD")


def run_tests(root: Path) -> dict[str, str]:
    """pytest outcome per test node id at the current checkout."""
    report = root / ".outcomes.json"
    plugin = root / "_outcome_plugin.py"
    plugin.write_text(textwrap.dedent('''
        import json, os
        _R = {}
        def pytest_runtest_logreport(report):
            if report.when == "call" or report.outcome != "passed":
                _R[report.nodeid] = report.outcome
        def pytest_sessionfinish(session, exitstatus):
            json.dump(_R, open(os.environ["ASMH_OUTCOME_OUT"], "w"))
    '''))
    env = {**os.environ, "ASMH_OUTCOME_OUT": str(report), "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"}
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "_outcome_plugin", "-p", "no:cacheprovider",
                    "tests"], cwd=root, env=env, capture_output=True, text=True)
    out = json.loads(report.read_text())
    plugin.unlink()
    report.unlink()
    return out


def traced_coverage(root: Path) -> dict[str, dict[str, list[int]]]:
    """Per-test line coverage from a real traced pytest run of the fixture's suite."""
    out = root / ".trace.json"
    plugin = root / "_trace_plugin.py"
    plugin.write_text(TRACER)
    env = {**os.environ, "ASMH_TRACE_OUT": str(out), "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "_trace_plugin", "-p", "no:cacheprovider",
                        "tests"], cwd=root, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    data = json.loads(out.read_text())
    plugin.unlink()
    out.unlink()
    return data


MULTI_LANG = {
    "c/sum.h": "int sum(int a, int b);\n",
    "c/sum.c": '#include "sum.h"\nstatic int twice(int x) { return x * 2; }\nint sum(int a, int b) { return twice(a) + b; }\n',
    "cpp/shape.hpp": "class Shape { public: virtual double area() const = 0; };\n",
    "cpp/square.cpp": '#include "shape.hpp"\nclass Square : public Shape { double s; public: double area() const override '
                      '{ return s * s; } };\n',
    "go.mod": "module example.com/m\n\ngo 1.22\n",
    "go/pkg/calc.go": "package pkg\n\nfunc Add(a, b int) int { return a + b }\n",
    "go/main.go": 'package main\n\nimport "example.com/m/go/pkg"\n\nfunc main() { _ = pkg.Add(1, 2) }\n',
    "rs/src/lib.rs": "mod util;\npub fn api() -> i32 { util::helper() }\n",
    "rs/src/util.rs": "pub fn helper() -> i32 { 42 }\n",
    "java/src/main/java/p/Greeter.java": 'package p;\npublic class Greeter { public String hi() { return "hi"; } }\n',
    "web/src/api.ts": "export function get(path: string): string { return path; }\n",
    "web/src/app.js": "import { get } from './api';\nexport function main() { return get('/items'); }\n",
    "proto/msg.proto": 'syntax = "proto3";\npackage p;\nmessage Ping { string id = 1; }\n'
                       "service Svc { rpc Send(Ping) returns (Ping); }\n",
    "legacy/tool.rb": "def hello\n  puts 'hi'\nend\n",
    "broken/bad.py": "def broken(:\n    pass\n",
}
