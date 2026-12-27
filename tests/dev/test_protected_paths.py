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


@pytest.mark.parametrize("path", ["governance/phase-exits/phase-0/exit.json", "governance/heldout-suite-approvals.json",
                                  "governance/archive-chain-checkpoints.json", "governance/reviewers/register.json"])
def test_a_signed_or_owner_record_is_protected_and_only_the_merged_line_approves_it(repo, path):
    """P0C-08: these had no check; and an approved change of a protected file could never pass."""
    f = repo / path; f.parent.mkdir(parents=True, exist_ok=True); f.write_text("mine\n")
    _git(repo, "add", "-A"); _git(repo, "commit", "-qm", "edit")
    assert _check(repo).returncode == 1                                             # no governance line to compare with
    assert _check(repo, {"ASMH_PROTECTED_CHANGE_APPROVED": "1"}).returncode == 1     # no label approves it
    _git(repo, "update-ref", "refs/remotes/origin/governance/self-made", "HEAD")
    assert _check(repo).returncode == 1                                             # a governance branch nobody merged
    _git(repo, "update-ref", "refs/remotes/origin/governance/phase1-controls", "HEAD")
    r = _check(repo)
    assert r.returncode == 0 and "1 as on the merged governance line" in r.stdout
    (repo / path).unlink(); _git(repo, "commit", "-qam", "drop"); _git(repo, "checkout", "-q", "-B", "main", "HEAD~1")
    _git(repo, "checkout", "-q", "-")
    assert _check(repo).returncode == 1                                             # a deletion is never the line's copy


def test_source_change_passes(repo):
    (repo / "asmh/x.py").write_text("2\n"); _git(repo, "commit", "-qam", "edit")
    assert _check(repo).returncode == 0


@pytest.mark.parametrize("old,new", [("acceptance/t.py", "asmh/t.py"), ("evidence/e.json", "docs/e.json")])
def test_moving_a_protected_file_out_fails(repo, old, new):
    """P0EV-03: a move is a removal of the protected file."""
    (repo / new).parent.mkdir(exist_ok=True)
    _git(repo, "mv", old, new); _git(repo, "commit", "-qm", "move")
    r = _check(repo)
    assert r.returncode == 1 and f"PROTECTED PATH CHANGED: {old}" in r.stdout


@pytest.mark.parametrize("name", ["acceptance/t\u00e9.py", 'acceptance/a"b.py', "acceptance/a\nb.py"])
def test_a_protected_name_git_would_quote_fails(repo, name):
    (repo / name).write_text("1\n"); _git(repo, "add", "-A"); _git(repo, "commit", "-qm", "add")
    assert _check(repo).returncode == 1


def test_the_other_readers_of_changed_files_see_moves_and_quoted_names(repo, monkeypatch):
    sys.path.insert(0, str(SCRIPT.parent))
    import check_phase_plan
    import requirement_execution as RE
    base = RE.git(repo, "rev-parse", "HEAD")
    _git(repo, "mv", "asmh/x.py", "governance/x.py")
    (repo / "design/baseline/caf\u00e9.md").write_text("1\n")
    _git(repo, "add", "-A"); _git(repo, "commit", "-qm", "c")
    head = RE.git(repo, "rev-parse", "HEAD")
    want = {"asmh/x.py", "governance/x.py", "design/baseline/caf\u00e9.md"}
    assert set(RE._changed_paths(repo, base, head)) == want
    assert "design/baseline/caf\u00e9.md" in RE._git_blobs(repo, head)
    monkeypatch.setattr(check_phase_plan, "ROOT", repo)
    assert dict(check_phase_plan.changed_files("main", "HEAD")) == {
        "asmh/x.py": "D", "governance/x.py": "A", "design/baseline/caf\u00e9.md": "A"}
    assert "design/baseline/caf\u00e9.md" in check_phase_plan._trees(["HEAD"])["HEAD"]


def test_a_diff_git_cannot_make_is_stale_evidence_not_an_unchanged_tree(repo, monkeypatch):
    sys.path.insert(0, str(SCRIPT.parent))
    import requirement_execution as RE
    base = RE.git(repo, "rev-parse", "HEAD")
    (repo / "asmh/x.py").write_text("2\n"); _git(repo, "commit", "-qam", "c")
    head = RE.git(repo, "rev-parse", "HEAD")
    monkeypatch.setattr(RE, "_changed_paths", lambda *a: None)
    assert "cannot be read" in RE.candidate_equivalent(base, head, repo)
    assert "cannot be read" in RE.kvm_candidate_equivalent(base, head, repo, ".github/workflows/x.yml")
