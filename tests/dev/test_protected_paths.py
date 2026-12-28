"""Bootstrap step 3: the CI guard rejects builder changes to the baseline, kit, acceptance tests, evidence and
the owner's governance records, and accepts source changes. Runs the real script on a scratch git repository."""
import json
import os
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
    for p in ("design/baseline/a.md", "acceptance/t.py", "asmh/x.py", "evidence/e.json", "governance/reviews/v.json"):
        f = tmp_path / p; f.parent.mkdir(parents=True, exist_ok=True); f.write_text("1\n")
    _git(tmp_path, "add", "-A"); _git(tmp_path, "commit", "-qm", "base"); _git(tmp_path, "checkout", "-qb", "work")
    return tmp_path


def _check(repo, base="main"):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), base, "HEAD"], cwd=repo, capture_output=True, text=True,
                          env={**os.environ, "ASMH_PROTECTED_CHANGE_APPROVED": "1"})       # P0C-08: no variable approves anything


@pytest.mark.parametrize("path", ["design/baseline/a.md", "acceptance/t.py", "evidence/e.json", "governance/reviews/v.json"])
def test_protected_change_fails(repo, path):
    """Proves AT-FR-VR-22 (variant unauthorized_changes): a builder change to a protected acceptance-test path is rejected by the CI guard."""
    (repo / path).write_text("2\n"); _git(repo, "commit", "-qam", "edit")
    r = _check(repo)
    assert r.returncode == 1 and "PROTECTED PATH CHANGED: " + path in r.stdout  # AT-FR-VR-22: NEGATIVE protected-path-change-fails-ci-guard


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


def _ref(repo, name, commit="HEAD"):
    _git(repo, "update-ref", f"refs/remotes/origin/{name}", commit)


def test_a_protected_change_counts_once_the_owner_merged_it_and_only_as_merged(repo):
    """P0C-08: an approved change could never pass; P0C-02: a branch the builder pushes itself approves nothing."""
    line = "governance/phase1-controls"
    _ref(repo, line)
    (repo / "acceptance/t.py").write_text("2\n"); _git(repo, "commit", "-qam", "edit")
    _ref(repo, "governance/self-made")
    assert _check(repo).returncode == 1                                        # proposed by the builder, not merged
    into = _check(repo, f"refs/remotes/origin/{line}")
    assert into.returncode == 0 and "FOR THE OWNER TO REVIEW IN THIS PULL REQUEST: acceptance/t.py" in into.stdout
    assert _check(repo, "refs/remotes/origin/governance/self-made~1").returncode == 1       # another base is not the line
    _ref(repo, line)
    assert _check(repo).returncode == 0
    (repo / "acceptance/t.py").write_text("3\n"); _git(repo, "commit", "-qam", "more")
    assert _check(repo).returncode == 1                                        # one byte beyond what was merged
    (repo / "acceptance/t.py").write_text("2\n"); (repo / "acceptance/t.py").chmod(0o755); _git(repo, "commit", "-qam", "mode")
    assert _check(repo).returncode == 1
    _git(repo, "rm", "-qf", "acceptance/t.py"); _git(repo, "commit", "-qm", "gone"); _ref(repo, line)
    assert _check(repo).returncode == 1                                        # a deletion never, even as on the line


def test_a_tag_named_like_the_governance_line_or_like_main_stands_for_neither(repo):
    """V-VB-02: git takes refs/tags/origin/x before refs/remotes/origin/x, and the CI checkout fetches every tag."""
    line = "governance/phase1-controls"
    _ref(repo, line); _ref(repo, "main")
    (repo / "acceptance/t.py").write_text("2\n"); _git(repo, "commit", "-qam", "edit")
    _git(repo, "tag", f"origin/{line}"); _git(repo, "tag", "origin/main")
    r = _check(repo, "refs/remotes/origin/main")
    assert r.returncode == 1 and "PROTECTED PATH CHANGED: acceptance/t.py" in r.stdout
    short = _check(repo, "origin/main")
    assert short.returncode == 1 and "no full name" in short.stdout


def test_a_pull_request_into_another_governance_branch_is_checked(repo):
    """V-VE-05: only the line itself is where the owner reviews."""
    _ref(repo, "governance/phase1-controls"); _ref(repo, "governance/x")
    (repo / "evidence/e.json").write_text("2\n"); _git(repo, "commit", "-qam", "edit")
    assert _check(repo, "refs/remotes/origin/governance/x").returncode == 1


def test_the_signed_records_and_the_check_tools_are_protected_by_both_checks():
    sys.path.insert(0, str(SCRIPT.parent))
    import check_phase_plan
    import check_protected_paths
    root = SCRIPT.parents[1]
    plan = json.loads((root / "governance/plans/phase1-workstreams.json").read_text())
    here = set(check_protected_paths.PROTECTED)
    assert set(plan["protected_paths"]) <= here
    assert here - set(plan["protected_paths"]) == {p for p in here if p.startswith("design/")}     # the plan forbids design/ itself
    assert any("design/".startswith(p) for p in plan["forbidden_paths"])
    # no path that does not exist: acceptance/ and evidence/ are reserved by AGENTS.md, and three files are on one side only until the
    # product takes the governance line in: the first in the product, the other two on that line
    missing = {p for p in here - {"acceptance/", "evidence/"} if not (root / p).exists()}
    assert missing in (set(), {"tools/check_governance_record.py"}, {"tools/check_bundle_digest.sh", "tests/dev/scenario_hits.py"})
    for f in ("governance/phase-exits/phase-0/decision.json", "governance/interpreter-pin.txt", "governance/heldout-suite-approvals.json",
              "governance/acceptance-suites.json", "governance/archive-chain-checkpoints.json", "tools/check_repo_controls.py",
              "tools/run_formal.py", "tools/check_gate_state_writers.py"):
        assert (root / f).is_file() and f.startswith(check_protected_paths.PROTECTED)
        assert check_phase_plan.check_changes(plan, "claude/x", [(f, "M")], "B", "no-such-ref", target="main")
