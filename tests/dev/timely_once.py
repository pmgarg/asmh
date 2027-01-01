"""Every test that tests/dev/timely.py may repeat, tried once (DEC28C-02). The approved workflow timely-once on the governance line carries its own copy.

* As a pytest plugin (`-p tests.dev.timely_once`) it switches the repetition off, keeps only the tests that go through the helper, and lists every refusal
  for time that the engine wrote.
* `test_control`, copied to a file `test_control.py` that pytest reads with `-p tests.dev.conftest`, passes at its second try without the plugin and fails
  with it: so the switch works.
* `python3 -B tests/dev/timely_once.py REPORT` compares a run's JUnit report with the source: every decorated test is there, and every case passed."""
from __future__ import annotations

import ast
import os
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

RUNS: list[tuple[str, list[str]]] = []                        # every try: its case and the refusals for time in it
SEEN: list[int] = []


def pytest_configure(config):
    from tests.dev import timely

    class Watch(timely._Watch):
        def __init__(self, patches):
            super().__init__(patches)
            RUNS.append((os.environ["PYTEST_CURRENT_TEST"].split(" ")[0], self.denies))
    timely._Watch, timely.TRIES = Watch, 1                    # the helper reads both at each call: the first try is the last, and its failure is raised


def pytest_collection_modifyitems(config, items):
    from tests.dev import timely
    mine = [i for i in items if i.function.__code__.co_filename == timely.__file__]
    config.hook.pytest_deselected(items=[i for i in items if i not in mine])
    items[:] = mine


def pytest_terminal_summary(terminalreporter):
    from tests.dev import timely
    late = [case for case, denies in RUNS if denies]
    terminalreporter.write_line(f"ONCE ONLY limit={timely.TRIES} tries={len(RUNS)} tries_with_a_refusal_for_time={len(late)}")
    for case in late:
        terminalreporter.write_line(f"  refusal for time in {case}")


def decorated(folder: Path) -> set[tuple[str, str]]:
    """(module, test) of every test under the helper, read from the source."""
    return {(f"tests.dev.{p.stem}", n.name) for p in folder.glob("test_*.py") if p.name != "test_timely.py" for n in ast.parse(p.read_text(encoding="utf-8")).body
            if isinstance(n, ast.FunctionDef) and any(isinstance(d, ast.Name) and d.id == "needs_timely_decisions" for d in n.decorator_list)}


def problems(report: Path, folder: Path = Path(__file__).parent) -> list[str]:
    cases = list(ET.parse(report).getroot().iter("testcase"))
    ran, want = {(c.get("classname"), c.get("name").split("[")[0]) for c in cases}, decorated(folder)
    print(f"tests {len(ran)} of {len(want)}, cases {len(cases)}")
    return [f"not passed: {c.get('name')}" for c in cases if any(c.find(t) is not None for t in ("failure", "error", "skipped"))] + [
        f"did not run: {m}::{t}" for m, t in sorted(want - ran)] + [f"not under the helper: {m}::{t}" for m, t in sorted(ran - want)] + ([] if want else ["no test is under the helper"])


def _control(base_registry, monkeypatch):
    """The engine itself misses the time limit of the first try's decision: the helper repeats nothing less."""
    from asmh.policy.engine import PolicyEngine
    from tests.dev.test_run_permissions import fresh, request, run_view
    SEEN.append(1)
    if len(SEEN) == 1:
        real = PolicyEngine._evaluate_audited
        monkeypatch.setattr(PolicyEngine, "_evaluate_audited", lambda engine, *a, **kw: (time.sleep(0.4), real(engine, *a, **kw))[1])
    assert fresh(base_registry)[2].decide(run_view(), request())["decision"] == "ALLOW"


if __name__ == "__main__":
    print("\n".join(bad := problems(Path(sys.argv[1]))) or "every case passed at its first try")
    sys.exit(bool(bad))
if Path(__file__).name == "test_control.py":                  # that copy; here it is no test
    from tests.dev.timely import needs_timely_decisions
    _control.__name__ = "test_control"
    test_control = needs_timely_decisions(_control)
