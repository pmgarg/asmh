"""CR-0047 (owner speed-up decision 2026-12-24, item 3): a KVM run of an ancestor commit stays valid for the candidate
only when every file that differs is KVM-inert (tools/requirement_execution.py kvm_candidate_equivalent).

Each test builds a small real git repository with a KVM workflow that names a harness file, the harness importing a
helper, and then changes one kind of file between the KVM run's commit and the candidate:
* inert (positives): requirement papers (candidates/, CRs, the ledger), a test file this KVM workflow cannot run (even
  one another workflow runs), another workflow's file, Markdown;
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
                                  "tests/dev/test_unrelated.py", "tools/requirement_checklist.py", "README.md",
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
                                   "import by_name.part\n", "subprocess.run([sys.executable, str(TOOLS / 'by_name.py')])\n"])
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
    assert RE.kvm_candidate_equivalent(base, _change(root, "tools/not_named.py"), root, WFP) is None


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
