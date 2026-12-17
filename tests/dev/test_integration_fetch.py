"""The builder's candidate commit is brought into the repository host by the integration side (S1.17.1): a builder in a
sandbox without network or repository mount commits only in its workspace clone; the integration worker fetches exactly
the requested commit into the host as the request's source branch before integration verification."""
from __future__ import annotations

import subprocess

import pytest

from asmh.core.api import Conflict, PolicyDenied, ValidationError
from asmh.sched.integration.githost import GitHost
from tests.dev import test_integration_controller as TIC
from tests.dev.test_integration_controller import A, World, task
from tests.dev.test_integration_worker import CLOCK, job
from asmh.sched.integration.worker import IntegrationWorker
from tests.dev.test_verify_service import needs_grader


def workspace(w, tmp, files, name="ws"):
    """The run's workspace clone: a commit that exists only there (never pushed)."""
    ws = tmp / name
    subprocess.run(["git", "clone", "-q", str(w.repo.host.repo), str(ws)], check=True, env=TIC.ENV, capture_output=True)
    TIC.sh(ws, "checkout", "-q", "-B", "work", "origin/main")
    for k, v in files.items():
        (ws / k).parent.mkdir(parents=True, exist_ok=True)
        (ws / k).write_text(v)
    TIC.sh(ws, "add", "-A")
    TIC.sh(ws, "commit", "-q", "-m", "candidate")
    return ws, TIC.sh(ws, "rev-parse", "HEAD")


def request(w, t, sha, branch="task/a"):
    return w.ctl.request(t, {"source_branch": branch, "target_branch": "main", "commit": sha}, requester=TIC.BUILDER)


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def test_fetch_commit_brings_exactly_that_commit_as_a_new_branch(w, tmp_path):
    ws, sha = workspace(w, tmp_path, A)
    h = w.repo.host
    assert not h.is_commit(sha)
    assert h.fetch_commit(ws, sha, "task/a") == {"branch": "task/a", "commit": sha, "created": True}
    assert h.head("task/a") == sha and h.fetch_commit(ws, sha, "task/a")["created"] is False
    TIC.sh(ws, "tag", "evil")
    refs = h._git("for-each-ref", "--format=%(refname)").stdout.split()
    assert "refs/tags/evil" not in refs and "refs/heads/work" not in refs          # nothing else came along
    with pytest.raises(Conflict):
        h.fetch_commit(ws, w.repo.main, "task/a")                                 # the branch exists at another commit
    with pytest.raises(ValidationError):
        h.fetch_commit(ws, "f" * 40, "task/b")                                    # the source does not have it
    with pytest.raises(ValidationError):
        h.fetch_commit(ws, "abc", "task/b")                                       # not a full SHA
    with pytest.raises(ValidationError):
        h.fetch_commit(ws, sha, "bad..name")
    assert h.head("task/b") is None and h.head("main") == w.repo.main


@needs_grader
def test_the_worker_fetches_the_candidate_then_verifies_and_merges(w, tmp_path):
    t = task()
    ws, sha = workspace(w, tmp_path, A)
    mr = request(w, t, sha)
    w.facts.ok(t, sha)
    wk = IntegrationWorker(lambda pid: w.ctl, w.svc, job_of=job, clock=lambda: CLOCK,
                           candidate_source_of=lambda tid: ws if tid == t else None)
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "AUTHORISED", a
    r = w.ctl.requests[mr]
    assert r.fetched == {"branch": "task/a", "commit": sha, "created": True, "source": str(ws)}
    assert r.integration.outcome == "PASS" and w.repo.host.head("task/a") == sha
    w.d.drain()
    assert wk.work(TIC.PRJ)[0]["action"] == "MERGED"


def test_a_wrong_sha_a_ref_collision_or_a_missing_commit_refuses_the_request(w, tmp_path):
    ws, sha = workspace(w, tmp_path, A)
    other_ws, other = workspace(w, tmp_path, {"calc/extra.py": "X = 1\n"}, name="ws2")
    cases = []
    t1 = task()                                     # the workspace does not have the requested commit
    cases.append((request(w, t1, other, branch="task/one"), t1, ws))
    t2 = task()                                     # the branch already exists at another commit
    w.repo.host.fetch_commit(other_ws, other, "task/two")
    with pytest.raises(PolicyDenied, match="already exists"):        # run 29: refused when proposed, the run can fix it
        request(w, t2, sha, branch="task/two")
    with pytest.raises(PolicyDenied, match="branch of its own"):     # a source branch that is the target branch
        request(w, task(), sha, branch="main")
    mr2 = request(w, t2, sha, branch="task/two-b")
    w.repo.host.fetch_commit(other_ws, other, "task/two-b")          # taken between the request and the fetch
    cases.append((mr2, t2, ws))
    src = {t: p for _mr, t, p in cases}
    for _mr, t, _p in cases:
        w.facts.ok(t, sha if t != t1 else other)
    wk = IntegrationWorker(lambda pid: w.ctl, w.svc, job_of=job, clock=lambda: CLOCK, candidate_source_of=src.get)
    acts = {a["merge_request"]: a for a in wk.work(TIC.PRJ)}
    for mr, _t, _p in cases:
        assert acts[mr]["action"] == "REFUSED", acts[mr]
        r = w.ctl.requests[mr]
        assert r.status == "REFUSED" and r.fetched is None and r.integration is None and r.intent is None
    assert "does not provide" in acts[cases[0][0]]["reasons"][0]
    assert "already exists" in acts[cases[1][0]]["reasons"][0]
    assert w.repo.host.head("task/two") == other and w.repo.host.head("main") == w.repo.main
    assert wk.work(TIC.PRJ) == []                   # settled


def test_no_workspace_yet_waits(w, tmp_path):
    t = task()
    _ws, sha = workspace(w, tmp_path, A)
    request(w, t, sha)
    w.facts.ok(t, sha)
    wk = IntegrationWorker(lambda pid: w.ctl, w.svc, job_of=job, clock=lambda: CLOCK, candidate_source_of=lambda tid: None)
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "WAITING" and "no workspace" in a["reason"]
    assert isinstance(w.repo.host, GitHost)
