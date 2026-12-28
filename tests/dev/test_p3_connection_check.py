"""tools/repository_host_check.py against the local stand-in of GitHub: what the owner's connection check does on the real host, step by step. It
counts for no acceptance; the owner's own run on GitHub is the proof."""
from __future__ import annotations

import re
import shutil

import pytest

from asmh.core.api import AsmhError, PolicyDenied, ValidationError
from tests.dev.fake_github import REPO, FakeGitHub
from tests.dev.test_integration_controller import Repo
from tools.repository_host_check import FILE, WANTED, Check, Setup

BOT = "asmh-harness[bot]"
OWNERS = {".github/CODEOWNERS": "* @olivia\n"}


class GitHub(FakeGitHub):
    """The stand-in with the App's own part of the API."""

    def __init__(self, repo):
        super().__init__(repo)
        self.permissions, self.selection, self.elsewhere, self.unruly = dict(WANTED), "selected", set(), False

    def answer(self, m, path, q, b):
        if (m, path) == ("GET", "/app"):
            return 200, {"slug": BOT.removesuffix("[bot]")}
        if m == "GET" and (x := re.fullmatch(r"/repos/(\S+/\S+)/installation", path)):
            return (200, {"id": 5, "permissions": self.permissions, "repository_selection": self.selection}) if x[1] in {REPO, *self.elsewhere} \
                else (404, {"message": "Not Found"})
        if (m, path) == ("POST", "/app/installations/5/access_tokens"):
            return 201, {"token": "tok", "expires_at": "2099-01-01T00:00:00Z"}
        return super().answer(m, path, q, b)


@pytest.fixture
def g(tmp_path):
    from cryptography.hazmat.primitives import serialization as S
    from cryptography.hazmat.primitives.asymmetric import rsa
    repo = Repo(tmp_path)
    repo.commit("main", OWNERS, new=False)
    shutil.copytree(repo.host.repo, tmp_path / "github.git")
    key = tmp_path / "app.pem"
    key.write_bytes(rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        S.Encoding.PEM, S.PrivateFormat.TraditionalOpenSSL, S.NoEncryption()))
    key.chmod(0o600)
    gh = GitHub(tmp_path / "github.git")
    gh.said = []
    open_ = []

    def step(name, *a):
        c = Check(Setup(REPO, "1", key, tmp_path / "state", check="tests", never=("acme/harness",), api=gh.url, git_url=str(gh.repo),
                        wait_s=0, pause_s=0), say=gh.said.append)
        open_.append(c)
        return getattr(c, name)(*a)                         # each step is a program of its own: nothing but --state is kept
    gh.step, gh.key = step, key
    yield gh
    for c in open_:
        c.close()
    gh.close()


def head(g):
    (n,) = g.pulls
    return n, g._pull(n)["head"]["sha"]


def test_the_four_steps_in_order(g):
    assert g.step("check") and not g.pulls and g.said[-1] == "check: all as wanted"
    assert g.step("propose") is False                       # the required check has not run yet
    n, sha = head(g)
    assert g.pulls[n]["by"] == BOT and "did not verify it" in g.pulls[n]["body"] and "verified by the harness" not in g.pulls[n]["body"]
    g.check(sha)
    main = g.head("main")
    assert g.step("propose") and len(g.pulls) == 1 and any("GitHub refused it (405" in x for x in g.said)
    assert g.step("merge") is False and g.head("main") == main and "approval" in g.said[-1]
    g.says(n, "olivia")
    assert g.step("merge") and g.head("main") != main and g.git("cat-file", "-e", f"main:{FILE}") == ""
    assert g.step("merge") and g.step("propose") and g.said[-1].startswith("merged already") and len(g.pulls) == 1
    g.issue(7, "Approve expenses", "Over 100 EUR")
    assert g.step("issue", "7") and g.step("issue", "7") and len(g.comments[7]) == 1
    assert "tok" not in " ".join(g.said) and "PRIVATE" not in " ".join(g.said)


def test_the_start_of_a_new_product_is_looked_at_without_a_write(g):
    """AT-FR-IN-01 on the stand-in: the step `intake` shows the question of CR-0151 on a fit repository, refuses a product, and sends GET only."""
    from asmh.sched.integration import intake
    sent, answer = [], g.answer
    g.answer = lambda m, path, q, b: (sent.append((m, path)), answer(m, path, q, b))[1]

    def put(tree):
        c = g.git("commit-tree", tree, "-p", g.head("main"), "-m", "x")
        g.git("update-ref", "refs/heads/main", c)
        return c
    product = g.git("rev-parse", "main^{tree}")                # the stand-in begins with files of a product
    rules = g.git("mktree", stdin=g.git("ls-tree", "main", ".github") + "\n")
    first = put(rules)
    assert g.step("intake") and g.said[-1] == "intake: the owner would be asked this question"
    asked = "\n".join(g.said)
    assert intake.CONFIRMS in asked and "number 1001" in asked and first in asked and "protection of main: complete" in asked
    whole, g.protection = g.protection, {**g.protection, "enforce_admins": {"enabled": False}}
    assert g.step("intake") is False and any(x.startswith("NOT NOW: ") and "administrators" in x for x in g.said)
    g.protection = whole
    put(product)
    g.said.clear()
    assert g.step("intake") is False and g.said[-1] == "intake: nothing would start"
    assert g.said[0].startswith(f"REFUSED     {g.head('main')} (main now)") and any(f"not at {first}" in x for x in g.said)
    assert {m for m, _p in sent} == {"GET", "POST"} and {p for m, p in sent if m == "POST"} == {"/app/installations/5/access_tokens"}
    c = Check(Setup(REPO, "1", g.key, g.repo.parent / "state", check="tests", api=g.url, git_url=str(g.repo)), say=g.said.append)
    try:
        c.intake()
        with pytest.raises(ValidationError, match="only reads"):
            c.host.client.request("PUT", f"/repos/{REPO}/pulls/1/merge", {})
    finally:
        c.close()


def test_a_merge_whose_answer_was_lost_is_found_by_the_next_try(g):
    g.step("propose")
    n, sha = head(g)
    g.check(sha)
    g.says(n, "olivia")
    g.lose.append(("PUT", "/merge$"))
    with pytest.raises(AsmhError):
        g.step("merge")
    assert g.step("merge") and len([c for c in g.calls if c[0] == "PUT"]) == 1


def test_a_host_that_merges_without_approval_is_reported(g):
    g.step("propose")
    g.check(head(g)[1])
    g.enforce = False
    assert g.step("propose") is False and "does not hold" in g.said[-1]


def test_a_no_of_the_owner_ends_it(g):
    g.step("propose")
    n, _sha = head(g)
    g.pulls[n]["state"] = "closed"
    assert g.step("merge") is False and "said no" in g.said[-1]


@pytest.mark.parametrize("change,says", [
    (lambda g: g.permissions.pop("issues"), "permission issues: none, wanted write"),
    (lambda g: g.permissions.update(workflows="write"), "permission workflows: write is more than wanted (none)"),
    (lambda g: g.permissions.update(administration="write"), "permission administration: write is more than wanted (read)"),
    (lambda g: setattr(g, "selection", "all"), "installed on all repositories"),
    (lambda g: g.elsewhere.add("acme/harness"), "must not be installed on acme/harness"),
    (lambda g: g.protection["enforce_admins"].update(enabled=False), "administrators may pass over the rules")])
def test_what_is_set_up_otherwise_is_named(g, change, says):
    change(g)
    assert g.step("check") is False and any(says in x for x in g.said)
    assert not g.pulls


def test_a_key_file_that_others_can_read_and_a_missing_installation_stop_it(g):
    g.key.chmod(0o644)
    with pytest.raises(PolicyDenied, match="chmod 600"):
        g.step("check")
    g.key.chmod(0o600)
    g.answer = lambda m, path, q, b: (200, {"slug": "x"}) if path == "/app" else (404, {"message": "Not Found"})
    with pytest.raises(ValidationError, match="not installed"):
        g.step("check")
