"""Bootstrap step 3: the CI guard rejects builder changes to the baseline, kit, acceptance tests, evidence and
governance verdicts/approvals, and accepts source changes. Runs the real script on a scratch git repository."""
import pathlib
import subprocess
import sys

import pytest

SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "tools" / "check_protected_paths.py"


def _git(cwd, *a):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=cwd, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    for p in ("design/baseline/a.md", "acceptance/t.py", "asmh/x.py", "evidence/e.json", "governance/verdicts/v.json"):
        f = tmp_path / p; f.parent.mkdir(parents=True, exist_ok=True); f.write_text("1\n")
    _git(tmp_path, "add", "-A"); _git(tmp_path, "commit", "-qm", "base"); _git(tmp_path, "checkout", "-qb", "work")
    return tmp_path


def _check(repo, env=None):
    import os
    e = {k: v for k, v in os.environ.items() if k != "ASMH_PROTECTED_CHANGE_APPROVED"}
    e.update(env or {})
    return subprocess.run([sys.executable, "-I", str(SCRIPT), "main", "HEAD"], cwd=repo, capture_output=True, text=True, env=e)


@pytest.mark.parametrize("path", ["design/baseline/a.md", "acceptance/t.py", "evidence/e.json", "governance/verdicts/v.json"])
def test_protected_change_fails(repo, path):
    """Proves AT-FR-VR-22 (variant unauthorized_changes): a builder change to a protected acceptance-test path is rejected by the CI guard."""
    (repo / path).write_text("2\n"); _git(repo, "commit", "-qam", "edit")
    r = _check(repo)
    assert r.returncode == 1 and "PROTECTED PATH CHANGED: " + path in r.stdout  # AT-FR-VR-22: NEGATIVE protected-path-change-fails-ci-guard


def test_source_change_passes(repo):
    (repo / "asmh/x.py").write_text("2\n"); _git(repo, "commit", "-qam", "edit")
    assert _check(repo).returncode == 0
