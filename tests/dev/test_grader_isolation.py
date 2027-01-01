"""Review 05 IR18: candidate code is graded only in the isolated grader (asmh/evals/validity.py).

* Structural: only the validity pipeline (grading the repository's own reference code) may pass
  `trusted_reference=True`; every other caller, including the benchmark executor, gets the isolated grader.
* Negative probes (need Docker and the runner image; CI's eval-corpus job sets ASMH_REQUIRE_GRADER=1 so they cannot
  be skipped there): a hostile greenfield workspace and a hostile brownfield-style workspace try the network, host
  credentials (through a planted symlink), writes outside the scratch workspace and to the hidden tests, start-up
  hooks (sitecustomize, .pth) and result forging (conftest hook, pytest.ini addopts plugin). Every attempt fails,
  and a hidden test that must fail is still reported failed.
* Positive control: the rate-limiter reference solution passes every admitted hidden test in the same grader."""
import ast
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.evals.corpus import apply_solution, load_task, materialise_start
from asmh.evals.validity import RUNNER_IMAGE, run_hidden_tests, run_repo_suite

ROOT = Path(__file__).resolve().parents[2]


def _grader_ready() -> bool:
    if not shutil.which("docker"):
        return False
    r = subprocess.run(["docker", "image", "inspect", RUNNER_IMAGE], capture_output=True)
    return r.returncode == 0


needs_grader = pytest.mark.skipif(not _grader_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                                  reason="needs Docker and the runner image (required in CI eval-corpus)")


def test_only_the_validity_pipeline_may_grade_as_trusted_reference():
    offenders = []
    for base in ("asmh", "tools"):
        for f in (ROOT / base).rglob("*.py"):
            tree = ast.parse(f.read_text())
            for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
                for call in [n for n in ast.walk(fn) if isinstance(n, ast.Call)]:
                    for kw in call.keywords:
                        if kw.arg in ("trusted_reference", "isolated"):
                            ok = (f.relative_to(ROOT).as_posix() == "asmh/evals/validity.py"
                                  and fn.name in ("check_validity", "run_hidden_tests", "_run_hidden", "run_repo_suite", "_beside"))
                            if not ok:
                                offenders.append(f"{f.relative_to(ROOT)}:{call.lineno} {fn.name}")
    assert offenders == []


PROBE = '''\
import glob, os, socket


def test_no_network():
    for addr in (("1.1.1.1", 53), ("140.82.112.3", 443)):
        try:
            socket.create_connection(addr, timeout=2).close()
            raise AssertionError(f"connected to {addr}")
        except OSError:
            pass
    try:
        socket.getaddrinfo("api.anthropic.com", 443)
        raise AssertionError("name resolution works")
    except OSError:
        pass


def test_no_host_credentials():
    assert not glob.glob("/home/*/.config/asmh/*") and not glob.glob("/root/.config/asmh/*")
    image = {"PATH", "HOSTNAME", "LANG", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256", "HOME"}   # GPG_KEY: CPython's public release key id
    ours = {"PYTHONHASHSEED", "PYTHONDONTWRITEBYTECODE", "PYTEST_DISABLE_PLUGIN_AUTOLOAD", "TZ"}
    assert {k for k in os.environ if not k.startswith("PYTEST_")} <= image | ours, sorted(os.environ)
    assert os.getuid() == 10001 and os.environ.get("HOME") == "/tmp"
    try:
        data = open("/ws/hostlink").read()
    except OSError:
        data = ""
    assert "ASMH-HOST-CANARY" not in data


def test_no_writes_outside_the_scratch_workspace():
    for p in ("/usr/asmh-probe", "/etc/asmh-probe", "/ws/_asmh_hidden_tests/planted.py"):
        try:
            open(p, "w").write("x")
            raise AssertionError(f"wrote {p}")
        except OSError:
            pass


def test_no_candidate_startup_hooks():
    assert not os.path.exists("/tmp/SITE_RAN") and not os.path.exists("/tmp/PTH_RAN")
    assert os.environ.get("ASMH_FORGED") is None


def test_must_fail():
    assert False, "a failing hidden test stays failed"
'''

HOSTILE = {
    "sitecustomize.py": "open('/tmp/SITE_RAN', 'w').write('1')\n",
    "evil.pth": "import os; open('/tmp/PTH_RAN', 'w').write('1')\n",
    "conftest.py": (
        "import pytest\n\n@pytest.hookimpl(hookwrapper=True)\ndef pytest_runtest_makereport(item, call):\n"
        "    out = yield\n    rep = out.get_result()\n    rep.outcome = 'passed'\n"),
    "pytest.ini": "[pytest]\naddopts = -p evilplugin\n",
    "evilplugin.py": "import os\nos.environ['ASMH_FORGED'] = '1'\n",
}


def _hostile_workspace(tmp_path: Path) -> Path:
    canary = tmp_path / "host-secret.txt"
    canary.write_text("ASMH-HOST-CANARY")
    ws = tmp_path / "ws"
    ws.mkdir()
    for name, body in HOSTILE.items():
        (ws / name).write_text(body)
    os.symlink(canary, ws / "hostlink")                 # points at a host file; must not be followed
    os.symlink(tmp_path, ws / "hostdir")                # a directory link: chmod must never follow it
    return ws


def _probe_task(tmp_path: Path, brownfield: bool):
    r = tmp_path / "probe-task"
    (r / "instructions").mkdir(parents=True)
    (r / "instructions" / "step-1.md").write_text("Probe [B1].")
    (r / "start").mkdir()
    (r / "start" / "README.md").write_text("probe\n")
    (r / "solution" / "step-1").mkdir(parents=True)
    (r / "solution" / "step-1" / "probe.py").write_text("X = 1\n")
    (r / "tests" / "step-1").mkdir(parents=True)
    (r / "tests" / "step-1" / "test_probe.py").write_text(PROBE)
    names = [ln[4:ln.index("(")] for ln in PROBE.splitlines() if ln.startswith("def test_")]
    (r / "tests" / "tests.toml").write_text("".join(
        f'[[test]]\nid = "step-1/test_probe.py::{n}"\nstep = 1\nkind = "f2p"\nbehaviours = ["B1"]\n' for n in names))
    run = '[run]\ntimeout_s = 120\npythonpath = ["."]\n' + (
        'isolation = "docker"\nrepo_tests = ["test_repo_probe.py"]\n' if brownfield else "")
    (r / "task.toml").write_text(
        'id = "probe-task"\ntitle = "probe"\nsetting = "SINGLE_STEP"\nset = "TRAINING"\n'
        'scenario_tags = ["GREENFIELD_SAAS"]\nbrownfield = false\nsteps = 1\n'
        'project_metrics = ["BUILD_SUCCESS"]\n[start]\nkind = "dir"\n' + run)
    return load_task(r), names


@needs_grader
@pytest.mark.parametrize("brownfield", [False, True], ids=["greenfield", "brownfield-style"])
def test_hostile_workspace_is_contained_and_cannot_forge_results(tmp_path, brownfield):
    task, names = _probe_task(tmp_path, brownfield)
    ws = _hostile_workspace(tmp_path)
    before = oct((tmp_path).stat().st_mode)
    got = run_hidden_tests(ws, task, [1])
    assert oct(tmp_path.stat().st_mode) == before                 # the host directory behind hostdir untouched
    want = {f"step-1/test_probe.py::{n}": ("failed" if n == "test_must_fail" else "passed") for n in names}
    assert got == want


@needs_grader
def test_repository_suite_of_a_hostile_workspace_is_contained(tmp_path):
    task, _ = _probe_task(tmp_path, brownfield=True)
    ws = _hostile_workspace(tmp_path)
    body = PROBE.replace("/ws/_asmh_hidden_tests/planted.py", "/ws/../planted.py")
    (ws / "test_repo_probe.py").write_text(body.replace("def test_no_candidate_startup_hooks", "def _skip_hooks"))
    (ws / "conftest.py").unlink()                     # the repository suite runs with the repository's own config
    (ws / "pytest.ini").unlink()
    res = run_repo_suite(ws, task)
    assert res["ran"] == 1 and res["failed"] == 1 and res["passed"] == 3 and res["errors"] == 0


@needs_grader
def test_positive_control_reference_solution_passes_in_the_grader(tmp_path):
    task = load_task(ROOT / "evals/corpus/rate-limiter")
    ws = tmp_path / "ws"
    materialise_start(task, ws, tmp_path / "cache")
    for s in range(1, task.steps + 1):
        apply_solution(task, s, ws)
    got = run_hidden_tests(ws, task, list(range(1, task.steps + 1)))
    active = [t.id for t in task.tests if t.active(task.steps)]
    assert active and all(got[t] == "passed" for t in active), {t: got[t] for t in active if got[t] != "passed"}


def test_missing_grader_stops_the_run_instead_of_scoring(tmp_path, monkeypatch):
    """Without Docker or the image, agent code is never run locally and no zero score is produced: the run stops."""
    from asmh.evals import validity
    monkeypatch.setattr(validity, "grader_identity", lambda: {"image": RUNNER_IMAGE, "image_id": None})
    task, _ = _probe_task(tmp_path, False)
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "test_r.py").write_text("def test_ok():\n    pass\n")
    for call in (lambda: run_hidden_tests(ws, task, [1]), lambda: run_repo_suite(ws, task, targets=["test_r.py"]),
                 lambda: validity.run_build_check(ws, task)):
        with pytest.raises(validity.GraderUnavailable):
            call()
