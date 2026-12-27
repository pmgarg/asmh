"""Which code each of the candidate's own tests executed (S2.5.1; LLD C08.2, C18.3 "coverage maps").

From phase 2 the level 1 run of a test file also records, per test, the functions of the candidate's tree that started
while the test ran (setup and teardown included; what ran when modules were imported belongs to no test). Python's own
``sys.monitoring`` reports it, so the runner image needs no coverage package.

Trust: the tests and the code run in the same process, so a candidate could write a false record. It is therefore a
structural fact only: it gives ``tests`` links, the report's list of untested functions and the coverage map of the impact
analysis (C08.3: which own tests a later CANDIDATE's level 1 runs first; the merge tree and every release always run them
all), and no verdict, gate or behavioural assurance is ever read from it. What is read is parsed strictly and bounded; no
record is no coverage. Not visible: a value one test computed and a later one finds cached (the static closure of the impact
analysis follows such calls), and what another process runs, so a test that starts one is marked :data:`OTHER_PROCESS`.
"""
from __future__ import annotations

import json
import posixpath
import re
from typing import Any, Mapping

from asmh.core.api import record_digest

RECORD_FILE = "executed.json"
MAX_RECORD = 8 * 1024 * 1024
MAX_PAIRS = 20000                 # (test, function) pairs one attempt records; beyond it the map is not recorded at all
_NAME = re.compile(r"^[^\s:][^:\n]{0,300}::[^\s:][^:\n]{0,300}\Z")

# in a test's row: it also ran something this record cannot see (another process), so it may execute any code of the tree
OTHER_PROCESS = "*"

# the boot program's test session, with the recorder as an in-line pytest plugin
COLLECTOR = r'''
import json as _json, sys as _sys
import pytest
class _Asmh:
    test, unit, seen, units, uses = None, None, {}, {}, {}
    # a fixture shared by several tests runs once, in the first of them: what it executed belongs to every test that uses it
    @pytest.hookimpl(hookwrapper=True)
    def pytest_fixture_setup(self, fixturedef, request):
        before = _Asmh.unit
        if fixturedef.scope != 'function':
            _Asmh.unit = id(fixturedef)
        yield
        _Asmh.unit = before
    def pytest_collection_modifyitems(self, items):
        for i in items:
            defs = [d for ds in i._fixtureinfo.name2fixturedefs.values() for d in ds] if hasattr(i, '_fixtureinfo') else []
            _Asmh.uses[i.nodeid] = [id(d) for d in defs if d.scope != 'function']
    def pytest_runtest_logstart(self, nodeid, location):
        _Asmh.test = nodeid
        _Asmh.seen.setdefault(nodeid, set())
    def pytest_runtest_logfinish(self, nodeid, location):
        _Asmh.test = None
def _add(row):
    if _Asmh.test is None:
        if row[0] == '*':
            _Asmh.units.setdefault(None, set()).add(row)      # a process started at import may serve every test
        return
    _Asmh.seen.setdefault(_Asmh.test, set()).add(row)
    if _Asmh.unit is not None:
        _Asmh.units.setdefault(_Asmh.unit, set()).add(row)
_m = _sys.monitoring
def _start(code, offset):
    f = code.co_filename
    if code.co_name == 'spawnv_passfds' and f.endswith('multiprocessing/util.py'):
        _add(('*', '*'))
        return
    if not f.startswith('/ws/') or f.startswith('/ws/.asmh-deps/'):
        return _m.DISABLE
    _add((f, code.co_qualname))
def _audit(event, args):
    if event in ('subprocess.Popen', 'os.system', 'os.fork', 'os.forkpty', 'os.posix_spawn', 'os.exec'):
        _add(('*', '*'))
_sys.addaudithook(_audit)
_m.use_tool_id(_m.COVERAGE_ID, 'asmh')
_m.register_callback(_m.COVERAGE_ID, _m.events.PY_START, _start)
_m.set_events(_m.COVERAGE_ID, _m.events.PY_START)
_rc = pytest.main(sys.argv[2:], plugins=[_Asmh()])
_m.set_events(_m.COVERAGE_ID, 0)
for _t, _v in _Asmh.seen.items():
    for _u in [None, *_Asmh.uses.get(_t, ())]:
        _v |= _Asmh.units.get(_u, set())
with open('/out/executed.json', 'w') as _f:
    _json.dump({'format': 'asmh-executed/1', 'tests': {t: sorted(v) for t, v in _Asmh.seen.items()}}, _f)
sys.exit(_rc)
'''
COLLECTOR_DIGEST = record_digest({"collector": COLLECTOR})


def collecting_boot(boot: str) -> str:
    """The own-test boot program with the recorder around its session."""
    tail = "import pytest; sys.exit(pytest.main(sys.argv[2:]))"
    if not boot.endswith(tail):
        raise ValueError("the own-test boot program has another shape: the recorder cannot be added")
    return boot[:-len(tail)].rstrip().rstrip(";") + COLLECTOR


def _test_id(nodeid: str) -> str:
    """pytest's node id as a symbol id: ``t.py::TestX::test_a[1]`` -> ``t.py::TestX.test_a``."""
    path, _, rest = nodeid.partition("::")
    return f"{path}::{rest.split('[', 1)[0].replace('::', '.')}"


def read_record(text: str | None) -> dict[str, list[str]]:
    """{test id: [symbol ids executed]} of a whole, well-formed record; {} for anything else."""
    if not text or len(text) > MAX_RECORD:
        return {}
    try:
        d = json.loads(text)
    except ValueError:
        return {}
    if not isinstance(d, dict) or d.get("format") != "asmh-executed/1" or not isinstance(d.get("tests"), dict):
        return {}
    out: dict[str, set[str]] = {}
    for nodeid, rows in d["tests"].items():
        if not isinstance(rows, list):
            return {}
        ids = set()
        for r in rows:
            if not (isinstance(r, list) and len(r) == 2 and all(isinstance(x, str) for x in r)):
                return {}
            if r == [OTHER_PROCESS, OTHER_PROCESS]:
                ids.add(OTHER_PROCESS)
                continue
            # "/ws/./calc.py": a "." on sys.path; a lambda or comprehension is code of the function around it
            path, qual = posixpath.normpath(r[0]), re.sub(r"(^|\.)<(?!locals>).*$", "", r[1]).replace("<locals>.", "")
            qual = qual.removesuffix(".<locals>")
            if not path.startswith("/ws/") or path.startswith("/ws/.asmh-deps/"):
                continue
            path = path.removeprefix("/ws/")
            if qual and "<" not in qual and _NAME.match(f"{path}::{qual}"):
                ids.add(f"{path}::{qual}")
        test = _test_id(nodeid)
        if _NAME.match(test):                       # a test that executed nothing of the tree is recorded as such
            out.setdefault(test, set()).update(ids - {test})
    return {t: sorted(v) for t, v in sorted(out.items())}


def merged(maps: Any) -> dict[str, list[str]]:
    """The map of a whole run (one record per test file); {} when it is larger than an attempt records."""
    out: dict[str, set[str]] = {}
    for m in maps:
        for t, ids in (m or {}).items():
            out.setdefault(t, set()).update(ids)
    return {} if sum(map(len, out.values())) > MAX_PAIRS else {t: sorted(v) for t, v in sorted(out.items())}


def attempt_coverage(run: Any) -> Mapping[str, list[str]] | None:
    """What a verification run's level 1 tests executed; None: it collected nothing (phase 1, or no such run)."""
    rows = [r.executed for r in getattr(run, "results", None) or () if r.level == 1 and getattr(r, "executed", None)]
    return merged(rows) or None


__all__ = ["COLLECTOR", "COLLECTOR_DIGEST", "OTHER_PROCESS", "RECORD_FILE", "attempt_coverage", "collecting_boot", "merged", "read_record"]
