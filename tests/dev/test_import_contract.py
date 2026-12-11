"""S0.1.1 (NFR-MT-01): the LLD-0.1 import rule is enforced by an import-linter contract; CI fails on a forbidden
cross-module import. Each negative case builds a copy of the package with one injected import and runs the real
`lint-imports` command on it."""
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
LINT = pathlib.Path(sys.executable).with_name("lint-imports")
MODULES = sorted(p.name for p in (ROOT / "asmh").iterdir() if p.is_dir() and (p / "__init__.py").exists())


def _run(tree):
    env = {"PYTHONPATH": f"{tree}:{ROOT}", "PATH": "/usr/bin:/bin"}
    return subprocess.run([str(LINT), "--config", str(tree / ".importlinter"), "--no-cache"], cwd=tree, env=env,
                          capture_output=True, text=True, timeout=120)


@pytest.fixture()
def tree(tmp_path):
    shutil.copytree(ROOT / "asmh", tmp_path / "asmh", ignore=shutil.ignore_patterns("examples", "k5", "__pycache__"))
    shutil.copy(ROOT / ".importlinter", tmp_path / ".importlinter")
    return tmp_path


def test_layout_has_lld_0_1_modules():
    expected = {"core", "sched", "policy", "router", "req", "discovery", "repo", "research", "arch", "adapters", "context",
                "verify", "gates", "release", "ops", "evals", "thread", "security", "knowledge", "api", "schemas"}
    assert set(MODULES) == expected
    for m in expected - {"schemas"}:
        assert (ROOT / "asmh" / m / "api.py").is_file(), m


def test_current_tree_keeps_contract(tree):
    r = _run(tree)
    assert r.returncode == 0, r.stdout + r.stderr


ALLOWED = [
    ("sched", "from asmh.policy import api as policy_api"),
    ("verify", "import asmh.thread.api"),
    ("gates", "from asmh.schemas import k5"),
    ("release", "from asmh.core.interfaces import Conflict"),
    ("ops", "from asmh.core import api as core_api"),
]
FORBIDDEN = [
    ("sched", "from asmh.policy import engine", "policy/engine.py"),               # internal module of another component
    ("verify", "import asmh.thread", None),                                        # package itself, not its api
    ("gates", "from asmh.core import eventlog", "core/eventlog.py"),               # core internals are not core interfaces
    ("api", "import asmh", None),                                                  # root package
    ("schemas", "from asmh.policy import api", None),                              # shared leaf may not depend on components
]


@pytest.mark.parametrize("mod,stmt", ALLOWED)
def test_allowed_imports_pass(tree, mod, stmt):
    (tree / "asmh" / mod / "probe_allowed.py").write_text(stmt + "\n")
    r = _run(tree)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("mod,stmt,make", FORBIDDEN)
def test_forbidden_import_fails(tree, mod, stmt, make):
    if make:
        (tree / "asmh" / make).write_text('"""internal"""\n')
    (tree / "asmh" / mod / "probe_forbidden.py").write_text(stmt + "\n")
    r = _run(tree)
    assert r.returncode != 0, r.stdout
    assert "BROKEN" in r.stdout and "probe_forbidden" in r.stdout


def test_core_interfaces_must_stay_a_leaf(tree):
    (tree / "asmh" / "core" / "interfaces" / "probe_forbidden.py").write_text("from asmh.core import api\n")
    r = _run(tree)
    assert r.returncode != 0 and "probe_forbidden" in r.stdout
