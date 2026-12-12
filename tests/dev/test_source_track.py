"""S1.17.10 SLSA Source L1/L2 on protected branches (NFR-SE-09). AT-NFR-SE-09 (phase 1): a merge on a protected branch
without the controller's source provenance record is refused. Real git repository; the guard reads ancestry, parents
and tree from git itself."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from asmh.core.interfaces import PolicyDenied, ValidationError, new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import TransitionEngine
from asmh.security.source_track import (INTEGRATION_CONTROLLER, ProtectedBranchGuard, SourceProvenanceLog,
                                        guarded_update)

PRJ = new_id("prj")
CTRL = {"id": INTEGRATION_CONTROLLER, "kind": "service"}
AT = "2026-12-12T00:00:00.000Z"
EVD = [new_id("evd")]


class Repo:
    def __init__(self, path: Path):
        self.p = path
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *a):
        return subprocess.run(["git", "-C", str(self.p), *a], check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, name, branch=None):
        if branch:
            self.git("checkout", "-q", "-B", branch)
        (self.p / name).write_text(name)
        self.git("add", name)
        self.git("commit", "-q", "-m", name)
        return self.git("rev-parse", "HEAD")

    def merge(self, base, other):
        self.git("checkout", "-q", "--detach", base)
        self.git("merge", "-q", "--no-ff", "-m", "merge", other)
        return self.git("rev-parse", "HEAD")

    def is_ancestor(self, a, b):
        return subprocess.run(["git", "-C", str(self.p), "merge-base", "--is-ancestor", a, b]).returncode == 0

    def parents_of(self, c):
        return self.git("rev-list", "--parents", "-n1", c).split()[1:]

    def tree_of(self, c):
        return self.git("rev-parse", f"{c}^{{tree}}")


@pytest.fixture
def env(tmp_path):
    r = Repo(tmp_path / "repo")
    base = r.commit("a")
    feat = r.commit("b", branch="feature")
    merged = r.merge(base, feat)
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    log = SourceProvenanceLog(eng)
    guard = ProtectedBranchGuard(log, {"main"}, is_ancestor=r.is_ancestor, parents_of=r.parents_of,
                                 tree_of=r.tree_of)
    return r, eng, log, guard, base, feat, merged


def rec(log, r, base, merged, **kw):
    args = dict(project_id=PRJ, repo="product", branch="main", old=base, new=merged, tree=r.tree_of(merged),
                parents=r.parents_of(merged), merge_request="mr-1", intent_id=new_id("int"), gate_evidence=EVD,
                actor=CTRL, at=AT)
    args.update(kw)
    return log.record(**args)


def test_merge_with_controller_provenance_is_allowed(env):
    r, eng, log, guard, base, feat, merged = env
    rec(log, r, base, merged)
    moved = []
    out = guarded_update(guard, lambda b, n, o: moved.append((b, n, o)), repo="product", branch="main", new=merged,
                         expected_old=base)
    assert out["source_level"] == ["L1", "L2"] and moved == [("main", merged, base)]


def test_merge_without_provenance_is_refused(env):
    r, eng, log, guard, base, feat, merged = env
    moved = []
    with pytest.raises(PolicyDenied, match="no source provenance"):
        guarded_update(guard, lambda *a: moved.append(a), repo="product", branch="main", new=merged,
                       expected_old=base)
    assert moved == []


def test_only_the_controller_writes_provenance(env):
    r, eng, log, guard, base, feat, merged = env
    with pytest.raises(PolicyDenied):
        rec(log, r, base, merged, actor={"id": "builder-1", "kind": "agent_role"})
    # a record forged through the generic record API by someone else is not accepted by the guard
    eng.put_record("source_provenance", new_id("art"),
                   {"repo": "product", "branch": "main", "old": base, "new": merged, "tree": r.tree_of(merged),
                    "parents": r.parents_of(merged), "controller": INTEGRATION_CONTROLLER},
                   project_id=PRJ, actor={"id": "mallory", "kind": "human"}, idempotency_key="forged")
    with pytest.raises(PolicyDenied, match="not written by the integration controller"):
        guard.check("product", "main", base, merged)


def test_history_must_be_retained(env):
    r, eng, log, guard, base, feat, merged = env
    r.git("checkout", "-q", "--detach", base)
    rewritten = r.commit("c", branch="rewrite")           # not a descendant of `merged`
    with pytest.raises(PolicyDenied, match="history"):
        guard.check("product", "main", merged, rewritten)


def test_record_must_describe_the_pushed_commit(env):
    r, eng, log, guard, base, feat, merged = env
    rec(log, r, base, merged, tree=r.tree_of(base))
    with pytest.raises(PolicyDenied, match="does not describe"):
        guard.check("product", "main", base, merged)


def test_record_validation(env):
    r, eng, log, guard, base, feat, merged = env
    with pytest.raises(ValidationError):
        rec(log, r, base, merged, gate_evidence=[])
    with pytest.raises(ValidationError):
        rec(log, r, feat, merged, parents=[base])           # previous head must be a parent
    with pytest.raises(ValidationError):
        rec(log, r, base, "main")


def test_unprotected_branches_are_not_gated(env):
    r, eng, log, guard, base, feat, merged = env
    assert guard.check("product", "feature", None, feat) is None
