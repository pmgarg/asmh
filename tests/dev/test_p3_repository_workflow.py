"""tools/repository_workflow.py against the local stand-in of GitHub: the App opens the pull request with the one workflow file, a person merges it.
It counts for no acceptance."""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, PolicyDenied, ValidationError
from tests.dev.fake_github import REPO
from tests.dev.test_p3_connection_check import BOT, g  # noqa: F401 - the fixture
from tools.repository_host_check import Setup
from tools.repository_workflow import BRANCH, FILE, SOURCE, WorkflowFile


@pytest.fixture
def tool(g, tmp_path):  # noqa: F811
    open_ = []

    def make():
        open_.append(WorkflowFile(Setup(REPO, "1", g.key, tmp_path / "own", check="tests", api=g.url, git_url=str(g.repo)), say=g.said.append))
        return open_[-1]
    yield make
    for c in open_:
        c.close()


def test_the_app_opens_one_pull_request_with_exactly_this_file_and_merges_nothing(g, tool):  # noqa: F811
    g.permissions["workflows"] = "write"
    main = g.head("main")
    assert tool().propose() and tool().propose()                # a second start finds the first one's pull request
    (n,) = g.pulls
    assert g.pulls[n]["by"] == BOT and g._pull(n)["head"]["ref"] == BRANCH and g.head("main") == main
    assert g.git("diff", "--name-only", "main", BRANCH).split() == [FILE]
    assert g.git("show", f"{BRANCH}:{FILE}").strip() == SOURCE.read_text().strip()
    assert not [c for c in g.calls if c[0] == "PUT"] and "tok" not in " ".join(g.said).replace("token", "")


def test_without_the_right_nothing_is_written(g, tool):  # noqa: F811
    with pytest.raises(ValidationError, match="may not write workflows"):
        tool().propose()
    assert not g.pulls and not g.git("branch", "--list", BRANCH)


def test_somebody_elses_branch_is_not_overwritten(g, tool):  # noqa: F811
    g.permissions["workflows"] = "write"
    g.git("branch", BRANCH, "main")
    before = g.head(BRANCH)
    with pytest.raises(Conflict, match="with something else"):
        tool().propose()
    assert g.head(BRANCH) == before and not g.pulls


def test_the_harness_itself_still_refuses_such_a_change(g, tool):  # noqa: F811
    g.permissions["workflows"] = "write"
    t = tool()
    _main, c = t._candidate()
    with pytest.raises(PolicyDenied, match="never a candidate"):
        t.host.push_task_branch(t.task, c)
