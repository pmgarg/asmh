"""The run without repetition (.github/workflows/timely-once.yml of the governance line, the same switch, control and check, byte for byte) once more on the
computer that runs the trials: every case of the 43 tests tried once on the frozen candidate. A look beside the candidate, USD 0; it replaces no earlier result."""
import os
import re
import subprocess
import sys

from tests.dev.kvm_real_start_checks import CANDIDATE, candidate_checkout

ONCE = 'import os\nimport tests.dev.timely as timely\ntimely.TRIES = 1      # the helper reads it at each call: the first try is the last one, and its failure is raised\nTRIES = []            # every try: its case and the refusals for time that the engine wrote in it\nclass Watch(timely._Watch):\n    def __init__(self, patches):\n        super().__init__(patches)\n        TRIES.append((os.environ["PYTEST_CURRENT_TEST"].split(" ")[0], self.denies))\ntimely._Watch = Watch\ndef pytest_collection_modifyitems(config, items):       # only the tests that go through the helper, found by their code\n    mine = [i for i in items if i.function.__code__.co_filename == timely.__file__]\n    config.hook.pytest_deselected(items=[i for i in items if i not in mine])\n    items[:] = mine\ndef pytest_terminal_summary(terminalreporter):\n    late = [case for case, denies in TRIES if denies]\n    terminalreporter.write_line(f"ONCE ONLY limit={timely.TRIES} tries={len(TRIES)} tries_with_a_refusal_for_time={len(late)}")\n    for case in late:\n        terminalreporter.write_line(f"  refusal for time in {case}")\n'
CONTROL = 'import time\nfrom asmh.policy.engine import PolicyEngine\nfrom tests.dev.test_run_permissions import fresh, request, run_view\nfrom tests.dev.timely import needs_timely_decisions\nSEEN = []\n@needs_timely_decisions\ndef test_control(base_registry, monkeypatch):      # the engine itself misses the time limit of the first try\'s decision\n    SEEN.append(1)\n    if len(SEEN) == 1:\n        real = PolicyEngine._evaluate_audited\n        monkeypatch.setattr(PolicyEngine, "_evaluate_audited", lambda engine, *a, **kw: (time.sleep(0.4), real(engine, *a, **kw))[1])\n    assert fresh(base_registry)[2].decide(run_view(), request())["decision"] == "ALLOW"\n'
CHECK = 'import sys, xml.etree.ElementTree as ET\ncases = list(ET.parse(sys.argv[1]).getroot().iter("testcase"))\nbad = [c.get("name") for c in cases if any(c.find(t) is not None for t in ("failure", "error", "skipped"))]\nfunctions = {(c.get("classname"), c.get("name").split("[")[0]) for c in cases}\nprint(f"functions {len(functions)}, cases {len(cases)}, not passed {bad}")\nsys.exit(0 if (len(functions), len(cases), bad) == (43, 81, []) else 1)\n'


def test_every_timely_case_tried_once(tmp_path, capfd):
    at, once = candidate_checkout(), tmp_path / "once"
    once.mkdir()
    for name, text in (("once_only.py", ONCE), ("test_control.py", CONTROL), ("check.py", CHECK)):
        (once / name).write_text(text, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ASMH_", "GITHUB_", "PYTEST_"))} | {"PYTHONPATH": f"{at}:{once}", "PYTHONDONTWRITEBYTECODE": "1"}

    def run(*a):
        r = subprocess.run([sys.executable, *map(str, a)], cwd=at, env=env, capture_output=True, text=True, timeout=900, check=False)
        return r.returncode, r.stdout + r.stderr

    def git(*a):
        return subprocess.run(["git", *a], cwd=at, capture_output=True, text=True, check=True, timeout=60).stdout.split()
    tools, said = run("tools/fetch_policy_tools.py")
    control = ("-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "tests.dev.conftest", f"--rootdir={once}")
    as_it_is, final = run(*control, once / "test_control.py")[1], run(*control, "-p", "once_only", once / "test_control.py")[1]
    files = [f for f in git("grep", "-l", "needs_timely_decisions", "--", "tests/dev/test_*.py") if f != "tests/dev/test_timely.py"]
    code, text = run("-m", "pytest", "-v", "-p", "no:cacheprovider", "-p", "once_only", f"--basetemp={tmp_path / 'base'}", f"--junitxml={tmp_path / 'once.xml'}", *files)
    checked, verdict = run("-I", "-B", once / "check.py", tmp_path / "once.xml")
    clean = git("rev-parse", "HEAD") == [CANDIDATE] and not git("status", "--porcelain")
    with capfd.disabled():
        print("ONCE BEGIN tools", tools, said[-200:] if tools else "", "control", re.findall(r"^1 \w+", as_it_is, re.MULTILINE), re.findall(r"^1 \w+", final, re.MULTILINE), "exit", code, "clean", clean, flush=True)
        print("\n".join(x for x in text.splitlines() if " PASSED" not in x)[-6000:], "\nONCE END", verdict, flush=True)
    assert (tools, code, checked, clean) == (0, 0, 0, True)
    assert "1 passed" in as_it_is and "1 failed" in final and "ONCE ONLY limit=1 tries=1 " in final
