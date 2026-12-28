"""CR-0047 (owner speed-up decision 2026-12-24, item 3): a KVM run of an ancestor commit stays valid for the candidate
only when every file that differs is KVM-inert (tools/requirement_execution.py kvm_candidate_equivalent).

Each test builds a small real git repository with a KVM workflow that names a harness file, the harness importing a
helper, and then changes one kind of file between the KVM run's commit and the candidate:
* inert (positives): requirement papers (candidates/, CRs, the ledger), a test module this KVM workflow does not name (even
  one another workflow runs), another workflow's file, Markdown;
* relevant because the tool cannot know (DEC28, CR-0100): any other Python file under tests/ or tools/, and a test module or CR paper
  whose name stands anywhere in the harness's text; and every test module when the harness can load or discover files that nobody names;
* relevant (negatives): production code, this workflow's own file, the rest of .github/, a file the workflow names, a module the harness imports (absolute, relative,
  as a string, a package __init__), a conftest, a data file under tests/, the workflow itself, an unparsable closure
  file, and a commit that is not an ancestor.
CI evidence keeps the exact rule: candidate_equivalent still refuses the same inert change.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tools import requirement_execution as RE

WFP = ".github/workflows/kvm-x.yml"
WF = """name: kvm-x
jobs:
  x:
    runs-on: [self-hosted, linux, kvm, asmh-free]
    steps:
      - run: python -m pytest -p tests.dev.scenario_hits tests/dev/kvm_x.py
      - run: python3 tools/bench_x.py
"""
FILES = {
    ".github/workflows/kvm-x.yml": WF,
    ".github/workflows/ci.yml": "name: ci\n",
    ".github/workflows/kvm-other.yml": "name: kvm-other\nrun: python tests/dev/test_unrelated.py tools/requirement_checklist.py\n",
    "asmh/__init__.py": "",
    "asmh/core.py": "X = 1\n",
    "tests/__init__.py": "",
    "tests/dev/__init__.py": "",
    "tests/dev/conftest.py": "import pytest\n",
    "tests/dev/scenario_hits.py": "HITS = []\n",
    "tests/dev/kvm_x.py": ("from tests.dev import helper\nfrom .rel_helper import R\nimport importlib\n"
                           "M = importlib.import_module('tests.dev.by_string')\nDATA = 'tests/dev/data.json'\n"),
    "tests/dev/helper.py": "from tests.dev.deep import D\n",
    "tests/dev/deep.py": "D = 1\n",
    "tests/dev/rel_helper.py": "R = 1\n",
    "tests/dev/by_string.py": "S = 1\n",
    "tests/dev/data.json": "{}\n",
    "tests/dev/test_unrelated.py": "def test_x():\n    assert 1\n",
    "tools/__init__.py": "",
    "tools/bench_x.py": "B = 1\n",
    "tools/requirement_checklist.py": "C = 1\n",
    "candidates/integration/phase1-requirement-map.json": "{}\n",
    "governance/change-requests/CR-0001.md": "# CR-0001\n",
    "governance/implementation-ledger.json": "{}\n",
    "README.md": "# r\n",
}


def _git(root: Path, *a: str) -> str:
    return subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "t@example.invalid")
    _git(root, "config", "user.name", "t")
    for p, t in FILES.items():
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_text(t)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "kvm run commit")
    return root, _git(root, "rev-parse", "HEAD")


def _change(root: Path, path: str, text: str = "changed = 1\n") -> str:
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text)
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", f"change {path}")
    return _git(root, "rev-parse", "HEAD")


@pytest.mark.parametrize("path", ["candidates/integration/phase1-requirement-map.json",
                                  "governance/change-requests/CR-0001.md", "governance/implementation-ledger.json",
                                  "tests/dev/test_unrelated.py", "tests/dev/sub/test_other.py", "README.md",
                                  "tests/dev/test_new_file.py", ".github/workflows/ci.yml",
                                  ".github/workflows/kvm-other.yml"])
def test_a_kvm_run_stays_valid_across_a_kvm_inert_change(repo, path):
    root, kvm_commit = repo
    cand = _change(root, path)
    assert RE.kvm_candidate_equivalent(kvm_commit, cand, root, WFP) is None        # CR-0047 POSITIVE
    assert RE.candidate_equivalent(kvm_commit, cand, root)                    # CI evidence keeps the exact rule


@pytest.mark.parametrize("path", ["asmh/core.py", "tests/dev/kvm_x.py", "tools/bench_x.py", "tests/dev/helper.py",
                                  "tests/dev/deep.py", "tests/dev/rel_helper.py", "tests/dev/by_string.py",
                                  "tests/dev/conftest.py", "tests/dev/__init__.py", "tests/dev/data.json",
                                  "tests/dev/scenario_hits.py", ".github/workflows/kvm-x.yml",
                                  ".github/actions/setup/action.yml", "uv.lock", "evals/x.md"])
def test_a_kvm_relevant_change_makes_the_kvm_run_stale(repo, path):
    root, kvm_commit = repo
    cand = _change(root, path)
    why = RE.kvm_candidate_equivalent(kvm_commit, cand, root, WFP)                  # CR-0047 NEGATIVE
    assert why and "KVM-relevant" in why and path in why, why


@pytest.mark.parametrize("words", ["import sys\nsys.path.insert(0, 'tools')\nimport by_name\n", "from by_name import probe\n",
                                   "import by_name.part\n", "import subprocess\nimport sys\nsubprocess.run([sys.executable, str(TOOLS / 'by_name.py')])\n"])
@pytest.mark.parametrize("path", ["tools/by_name.py", "tests/dev/by_name.py", "tests/dev/by_name/__init__.py"])
def test_a_harness_file_used_by_its_bare_name_is_relevant(repo, words, path):
    """FR-16-1 (CR-0047 closure): kvm_eval_trial.py puts tools/ on sys.path and imports qualify_slice; its change counted as inert."""
    root, _ = repo
    _change(root, "tests/dev/helper.py", FILES["tests/dev/helper.py"] + words)
    base = _change(root, path, "from only_here import x\n")
    base = _change(root, path.rsplit("/", 1)[0] + "/only_here.py")
    assert path in RE.kvm_candidate_equivalent(base, _change(root, path, "from only_here import y\n"), root, WFP)
    base = _git(root, "rev-parse", "HEAD")
    assert "only_here.py" in RE.kvm_candidate_equivalent(base, _change(root, path.rsplit("/", 1)[0] + "/only_here.py", "x = 2\n"), root, WFP)
    base = _git(root, "rev-parse", "HEAD")
    why = RE.kvm_candidate_equivalent(base, _change(root, "tools/test_not_named.py"), root, WFP)
    assert "helper.py" in why if "subprocess" in words else why is None                    # a started process can load anything


# DEC28 (CR-0100): a dependency that is loaded in a way no import statement shows
INDIRECT = {
    "a copied folder": ("import shutil\nshutil.copytree(HERE / 'sample', out)\n", "tests/dev/sample/run.py"),
    "a name put together": ("import importlib\nimportlib.import_module('tests.dev.' + kind + '_probe')\n", "tests/dev/disk_probe.py"),
    "a listed folder": ("for f in HERE.glob('part_*.py'):\n    exec(f.read_text())\n", "tests/dev/part_1.py"),
    "a shell script": ("import subprocess\nsubprocess.run(['bash', 'tools/go.sh'])\n", "tools/started_by_go.py"),
    "a tool nobody names": ("# a new line\n", "tools/requirement_checklist.py"),
    "a test module in a longer text": ("CMD = 'cd tests/dev && python -m pytest -q test_part.py::test_x'\n", "tests/dev/test_part.py"),
    "a test module by a joined path": ("RUN = '/'.join(('tests', 'dev', 'test_part')) + '.py'\n", "tests/dev/test_part.py"),
    "a schema among the papers": ("S = 'governance/change-requests/CR-0002.schema.json'\n", "governance/change-requests/CR-0002.schema.json"),
}


@pytest.mark.parametrize("how", INDIRECT)
def test_a_change_to_an_indirectly_loaded_harness_dependency_invalidates_the_receipt(repo, how):
    root, _ = repo
    words, path = INDIRECT[how]
    _change(root, "tests/dev/helper.py", FILES["tests/dev/helper.py"] + words)
    base = _change(root, path, "x = 1\n")
    cand = _change(root, path, "x = 2\n")
    assert path not in RE.kvm_closure(root, base, WFP)                              # the closure does not see it
    why = RE.kvm_candidate_equivalent(base, cand, root, WFP)
    assert why and "KVM-relevant" in why and path in why, why
    assert RE.kvm_candidate_equivalent(cand, _change(root, "README.md"), root, WFP) is None                        # fresh evidence counts again


# DEC28 second answer (CR-0100): "The test-module exception applies only where the workflow's dependency closure can be established without
# unresolved dynamic loading or automatic test discovery."
UNRESOLVED = {
    "import_module of a computed name": "import importlib\nM = importlib.import_module(NAME)\n",
    "import_module under another name": "from importlib import import_module\nM = import_module('tests.dev.deep')\n",
    "importlib under another name": "import importlib as i\nM = i.import_module('tests.dev.deep')\n",
    "sys under another name": "import sys\ns = sys\ns.path.append('x')\n",
    "a search path that is computed": "import sys\nsys.path.insert(0, HERE)\n",
    "the table of modules": "import sys\nsys.modules['x'] = 1\n",
    "__import__": "M = __import__(NAME)\n",
    "exec": "exec(SOURCE)\n",
    "eval": "x = eval(SOURCE)\n",
    "a name reached by getattr": "f = getattr(HERE, 'gl' + 'ob')\n",
    "a listed folder": "ALL = sorted(HERE.glob('*.py'))\n",
    "an iterated folder": "ALL = list(HERE.iterdir())\n",
    "os": "import os\nALL = os.listdir('tests')\n",
    "runpy": "import runpy\nrunpy.run_path(NAME)\n",
    "a started process": "import subprocess\nsubprocess.run(CMD)\n",
    "pytest inside": "import pytest\npytest.main(ARGS)\n",
    "a plugin list": "pytest_plugins = PLUGINS\n",
    "a collection hook": "def pytest_collect_file(file_path, parent):\n    return None\n",
    "through the insides of an object": "x = (lambda: 0).__globals__\n",
    "a library": "import some_library\n",
    "the product": "import asmh.core\n",
}


@pytest.mark.parametrize("how", UNRESOLVED)
def test_a_test_module_is_inert_only_when_no_harness_file_can_load_what_nobody_names(repo, how):
    root, closed = repo
    base = _change(root, "tests/dev/helper.py", FILES["tests/dev/helper.py"] + UNRESOLVED[how])
    cand = _change(root, "tests/dev/test_unrelated.py")
    why = RE.kvm_candidate_equivalent(base, cand, root, WFP)
    assert why and "test_unrelated.py" in why and "cannot be established: tests/dev/helper.py" in why, why
    assert RE.kvm_candidate_equivalent(cand, _change(root, "README.md"), root, WFP) is None                        # a paper is no module
    assert RE.kvm_open(root, closed, WFP) is None


STEPS = {
    "pytest on a folder": "python -m pytest tests/dev",
    "pytest without a file": "python -m pytest -q",
    "pytest by a pattern": "python -m pytest tests/dev/kvm_*.py",
    "pytest by an expression": "python -m pytest tests/dev/kvm_x.py -k disk",
    "a file that is not there": "python -m pytest tests/dev/kvm_gone.py",
    "a shell script": "bash tools/go.sh",
    "code in the step": "python -c 'import tests.dev.helper'",
    "a variable": "python -m pytest $TESTS",
    "the product": "python -m asmh.verify.run",
    "two commands": "python tools/bench_x.py && python -m pytest",
}


@pytest.mark.parametrize("how", [*STEPS, "an action of others", "a variable of the workflow", "options in pyproject"])
def test_a_test_module_is_inert_only_when_every_step_names_its_files(repo, how):
    root, _ = repo
    extra = {"an action of others": "      - uses: other/run-tests@v1\n", "options in pyproject": "",
             "a variable of the workflow": "env:\n  PYTEST_ADDOPTS: tests/dev\n"}.get(how) if how not in STEPS else f"      - run: {STEPS[how]}\n"
    if how == "options in pyproject":
        _change(root, "pyproject.toml", '[tool.pytest.ini_options]\naddopts = "-p some.plugin"\n')
    base = _change(root, "tools/deep_tool.py") if not extra else _change(root, WFP, WF + extra)
    why = RE.kvm_candidate_equivalent(base, _change(root, "tests/dev/test_unrelated.py"), root, WFP)
    assert why and "test_unrelated.py" in why and "cannot be established" in why, why


def test_what_the_candidate_loads_counts_too(repo):
    """The harness is closed at the receipt's commit; the exception needs both sides (here asked directly, the change itself is relevant)."""
    root, base = repo
    cand = _change(root, "tests/dev/helper.py", "import subprocess\n")
    assert RE.kvm_open(root, base, WFP) is None and "subprocess" in RE.kvm_open(root, cand, WFP)


def test_no_kvm_workflow_of_this_repository_is_shown_to_be_closed():
    """The honest state today: every one of them starts processes or loads by computed names, so a changed test module repeats the run.
    A workflow that becomes closed may leave this list; it must then be looked at once."""
    root = Path(__file__).resolve().parents[2]
    for wf in RE.KVM_WORKFLOWS:
        assert RE.kvm_open(root, "HEAD", RE.kvm_workflow_path(wf)), wf


def test_a_program_among_the_papers_is_no_paper(repo):
    root, _ = repo
    base = _change(root, "tests/dev/helper.py", "import subprocess\n")
    assert "candidates/x/probe.py" in RE.kvm_candidate_equivalent(base, _change(root, "candidates/x/probe.py"), root, WFP)


def test_the_name_counts_at_either_commit(repo):
    """The harness stops naming the module in the same change that alters it."""
    root, _ = repo
    _change(root, ".github/workflows/kvm-x.yml", WF + "      # test_unrelated\n")
    base = _git(root, "rev-parse", "HEAD")
    assert RE.kvm_named(root, base, WFP, ["tests/dev/test_unrelated.py", "tests/dev/test_new.py"]) == {"tests/dev/test_unrelated.py"}
    assert "test_unrelated.py" in RE.kvm_candidate_equivalent(base, _change(root, "tests/dev/test_unrelated.py"), root, WFP)


def test_a_file_newly_imported_by_the_harness_at_the_candidate_is_relevant(repo):
    """The closure is taken at both commits: a file the candidate's harness starts to import counts."""
    root, kvm_commit = repo
    (root / "tests/dev/kvm_x.py").write_text(FILES["tests/dev/kvm_x.py"] + "from tests.dev import test_unrelated\n")
    _git(root, "commit", "-qam", "harness imports test_unrelated")
    mid = _git(root, "rev-parse", "HEAD")
    assert RE.kvm_candidate_equivalent(kvm_commit, mid, root, WFP)                 # the harness itself changed
    cand = _change(root, "tests/dev/test_unrelated.py")
    assert "tests/dev/test_unrelated.py" in RE.kvm_candidate_equivalent(mid, cand, root, WFP)


def test_an_unparsable_closure_file_makes_every_change_relevant(repo):
    root, kvm_commit = repo
    _change(root, "tests/dev/deep.py", "def broken(:\n")
    base = _git(root, "rev-parse", "HEAD")
    cand = _change(root, "README.md", "# changed\n")
    why = RE.kvm_candidate_equivalent(base, cand, root, WFP)
    assert why and "cannot be read" in why, why


def test_a_commit_that_is_not_an_ancestor_is_stale(repo):
    root, kvm_commit = repo
    _git(root, "checkout", "-qb", "side")
    side = _change(root, "README.md", "# side\n")
    _git(root, "checkout", "-q", "-")
    cand = _change(root, "README.md", "# main\n")
    assert "nor its ancestor" in RE.kvm_candidate_equivalent(side, cand, root, WFP)
    assert RE.kvm_candidate_equivalent(cand, cand, root, WFP) is None
