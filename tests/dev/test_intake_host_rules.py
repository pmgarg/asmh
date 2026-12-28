"""CR-0151 (PROPOSED; FR-CX-05, FR-IN-01): a new product whose repository holds only the rules of its code host starts from that commit, when the
owner says yes to exactly it. Trust: the commit in the plane's own mirror, the code host's answer and the owner's decision, never the discovery
report's word. STAND-IN: the code host is tests/dev/fake_github.py; the adapter that asks it is the product's own."""
from __future__ import annotations

import json
import shutil

import pytest

from asmh.context.warmstart import checkout_baseline
from asmh.core.api import PolicyDenied, PreconditionFailed, ReadView, thaw
from asmh.sched.integration import intake
from asmh.sched.integration.controller import BaselineSources, IntegrationController
from asmh.sched.integration.githost import GitHost
from asmh.sched.integration.worker import IntegrationWorker
from tests.dev import test_integration_flow as IF
from tests.dev.fake_github import REPO, FakeGitHub
from tests.dev.path_on_github import KEPT
from tests.dev.test_intake_baseline import CAPREG, CFG, checks, discovery_approval, git, greenfield_repo
from tests.dev.test_p3_repository_host import RestClient, BOT, HostConfig, RepositoryHostAdapter, SourceTrack
from tools.repository_host_check import FILE, TEXT

RULES = {".github/CODEOWNERS": "* @olivia\n", ".github/workflows/tests.yml": "on: pull_request\n"}
TEST_REPOSITORY = {**RULES, "README.md": "# The test repository\n", FILE: TEXT}          # as the one on GitHub (TEAM's stand-in of it: Town)


class World:
    def __init__(self, tmp, monkeypatch, phase=3, files=RULES, history=()):
        orig = IF.discovery_report

        def greenfield(pid):
            r = orig(pid)
            r["report"].pop("brownfield_baseline", None)
            r["report"] |= {"scope": {"in": ["add"], "out": ["accounts"], "mvp": ["add"]}, "assumptions": [], "open_questions": [],
                            "feasibility": {"technical": "FEASIBLE", "research_needed": [], "notes": "small"}}
            return r
        monkeypatch.setattr(IF, "discovery_report", greenfield)
        self.p = p = IF.Platform(IF.InMemoryStateStore(), enabled_phase=phase)
        IF.to_requirements(p)
        self.repo = greenfield_repo(tmp)
        for before in history:                       # each a commit; None as a text takes the file away
            self.commit(before)
        self.commit(files)
        self.gh = FakeGitHub(self.repo)               # the host has the same history until a test says otherwise
        mirror = GitHost(self.repo)
        cfg = HostConfig(host="github", repository=REPO, release_branch="main", required_checks={"tests": "FUNCTIONALITY"},
                         ci_runner_identities=["app:github-actions"], harness_login=BOT, git_url=str(self.repo))
        self.adapter = RepositoryHostAdapter(
            cfg, RestClient(self.gh.url, lambda: "tok", timeout_s=5), mirror=mirror, engine=p.eng, project_id=p.prj, poll_s=0,
            trusted_runners=lambda: ["app:github-actions"],
            source=SourceTrack.for_host(mirror, p.eng, project_id=p.prj, repo=REPO, protected={"main"}, clock=p.cp.clock.iso))
        self.ctl = IntegrationController(GitHost(self.repo), checks(), engine=p.eng, project_id=p.prj, open_incident=lambda i: None,
                                         baseline=BaselineSources(lambda pid: CFG, lambda pid: CAPREG, lambda t, c: {}))
        self.ctl.waits, self.ctl.repository_host_of = p.cp.waits, lambda pid: self.adapter
        self.worker = IntegrationWorker(lambda pid: self.ctl, None, job_of=lambda t: None, clock=p.cp.clock.iso, waits=p.cp.waits,
                                        repository_host_of=lambda pid: self.adapter)

    def commit(self, files):
        for name, text in files.items():
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).unlink() if text is None else (self.repo / name).write_text(text)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "rules")
        return git(self.repo, "rev-parse", "HEAD")

    def questions(self):
        return [a for a in self.p.listing("approval") if a.data["kind"] == "ESCALATION" and a.state == "REQUESTED"]

    def start(self):
        return self.ctl.record_intake_baseline(discovery_approval(self.p), approvals=self.p.approvals, approval_problems=lambda rec: [])


@pytest.mark.parametrize("files", [RULES, TEST_REPOSITORY], ids=["rules", "test repository"])
def test_the_product_starts_from_the_hosts_rules_once_the_owner_took_them(tmp_path, monkeypatch, phase6_data, files):
    """AT-FR-CX-05, AT-FR-IN-01 (honest case): asked once, answered by the owner, recorded with the owner's approval."""
    w = World(tmp_path, monkeypatch, files=files)
    (said,) = w.worker.work(w.p.prj)
    assert said["action"] == "OWNER_ASKED" and all(name in said["reason"] for name in files)
    assert w.worker.work(w.p.prj) == [] and len(w.questions()) == 1
    with pytest.raises(PolicyDenied, match="has not said yet"):
        w.start()
    (a,) = w.questions()
    w.p.grant(a.entity_id, IF.OWNER)
    b = w.start()
    assert (b["commit"], b["sequence"], b["intake"]) == (git(w.repo, "rev-parse", "HEAD"), 0, intake.KIND)
    assert b["basis"]["intake_approval_id"] == a.entity_id
    assert b["basis"]["repository"] == {"host": "github", "name": REPO, "number": 1001}
    assert w.worker.work(w.p.prj) == []


def test_a_yes_counts_for_the_commit_it_names_only(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05 (NEGATIVE): the branch moved after the yes, so it is asked again and nothing starts."""
    w = World(tmp_path, monkeypatch)
    w.worker.work(w.p.prj)
    w.p.grant(w.questions()[0].entity_id, IF.OWNER)
    w.commit({".github/CODEOWNERS": "* @mallory\n"})
    with pytest.raises(PolicyDenied, match="has not said yet"):
        w.start()
    assert [x["action"] for x in w.worker.work(w.p.prj)] == ["OWNER_ASKED"]


def test_the_yes_binds_the_repository_the_commit_and_the_content(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05, AT-FR-IN-01: the question names them, and the digest the owner's answer binds is about all of them."""
    w = World(tmp_path, monkeypatch, files=TEST_REPOSITORY)
    (said,) = w.worker.work(w.p.prj)
    head = git(w.repo, "rev-parse", "HEAD")
    for part in (f"github repository {REPO}, number 1001", head, git(w.repo, "rev-parse", "HEAD^{tree}"), f"https://github.com/{REPO}/tree/{head}"):
        assert part in said["reason"]
    (a,) = w.questions()
    with w.p.eng.store.read() as u:
        (asked,) = [thaw(r.data) for r in ReadView(u).projections("record:persistent_wait") if r.data["key"].startswith("intake:")]
    esc = asked["escalation"]
    assert esc["reason"] == said["reason"] and len(esc["reason"]) < 1000                       # not cut off
    assert thaw(a.data["binds"])["artifact_digests"] == [esc["digest"]]
    assert esc["details"]["files"] == {n: git(w.repo, "rev-parse", f"HEAD:{n}") for n in TEST_REPOSITORY}
    assert (esc["details"]["repository"]["number"], esc["details"]["commit"]) == (1001, head)


CONFIRMED = ("the permitted files contain only repository administration, documentation, licensing and repository-protection checks, and no "
             "implementation of the requested product or its acceptance-test solutions")
OTHER_WAY = "a repository containing such implementation follows the existing-product intake path"


def test_the_yes_confirms_that_the_files_hold_no_product_and_no_solution_of_its_tests(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05: CR-0151 clause 3. The question says it, the digest that the approval binds holds it, and a longest list cuts none of it."""
    files = {**TEST_REPOSITORY, **{f".github/workflows/a-check-with-a-long-name-{i:02}.yml": "a: 1\n" for i in range(15)}}
    w = World(tmp_path, monkeypatch, files=files, history=[{"server.py": "x = 1\n"}, {"server.py": None}])
    w.worker.work(w.p.prj)
    (a,) = w.questions()
    with w.p.eng.store.read() as u:
        (asked,) = [thaw(r.data)["escalation"] for r in ReadView(u).projections("record:persistent_wait") if r.data["key"].startswith("intake:")]
    assert f"GRANTED starts the product from this commit and confirms that {CONFIRMED}. DENIED starts no builder: {OTHER_WAY}." in asked["reason"]
    assert asked["details"]["owner_confirms"] == CONFIRMED and thaw(a.data["binds"])["artifact_digests"] == [asked["digest"]]


def test_a_yes_to_a_question_without_the_confirmation_starts_nothing(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05 (NEGATIVE): a yes given before the question said it, or to other words, is no yes to this one."""
    w = World(tmp_path, monkeypatch)
    with monkeypatch.context() as m:
        m.setattr(intake, "CONFIRMS", "it holds no product")
        w.worker.work(w.p.prj)
        w.p.grant(w.questions()[0].entity_id, IF.OWNER)
    with pytest.raises(PolicyDenied, match="has not said yet"):
        w.start()
    w.adapter.intake_seen = None
    assert [x["action"] for x in w.worker.work(w.p.prj)] == ["OWNER_ASKED"]


@pytest.mark.parametrize("change", [lambda gh: setattr(gh, "number", 2002), lambda gh: setattr(gh, "name", "acme/other")], ids=["number", "name"])
def test_a_yes_for_one_repository_starts_nothing_in_another(tmp_path, monkeypatch, phase6_data, change):
    """AT-FR-CX-05 (NEGATIVE): the same commit in a repository that was made again under the name, or that was renamed."""
    w = World(tmp_path, monkeypatch)
    w.worker.work(w.p.prj)
    w.p.grant(w.questions()[0].entity_id, IF.OWNER)
    change(w.gh)
    with pytest.raises(PolicyDenied, match="has not said yet|is now called"):
        w.start()


def test_the_protection_is_read_before_the_question_and_again_at_the_start(tmp_path, monkeypatch, phase6_data):
    """AT-FR-IN-01 (NEGATIVE): no question about an open branch, and no start when the protection is gone after the yes."""
    w = World(tmp_path, monkeypatch)
    whole, w.gh.protection = w.gh.protection, None
    (said,) = w.worker.work(w.p.prj)
    assert said["action"] == "WAITING" and "is not protected" in said["reason"] and w.questions() == []
    w.gh.protection = whole
    w.worker.work(w.p.prj)
    w.p.grant(w.questions()[0].entity_id, IF.OWNER)
    w.gh.protection = {**json.loads(json.dumps(whole)), "enforce_admins": {"enabled": False}}
    with pytest.raises(PolicyDenied, match="administrators may pass over the rules"):
        w.start()
    w.gh.protection = whole
    w.gh.down = True
    with pytest.raises(PolicyDenied, match="the code host's answer is missing"):
        w.start()
    w.gh.down = False
    assert w.start()["sequence"] == 0


def test_a_commit_that_somebody_pushed_after_the_yes_stops_the_start(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05 (NEGATIVE): the host is ahead of the plane's own copy; the live branch decides, not the copy."""
    w = World(tmp_path, monkeypatch)
    w.worker.work(w.p.prj)
    w.p.grant(w.questions()[0].entity_id, IF.OWNER)
    shutil.copytree(w.repo, tmp_path / "copy")
    w.ctl.host = GitHost(tmp_path / "copy")
    w.commit({"README.md": "pushed by somebody\n"})
    with pytest.raises(PolicyDenied, match="main of .* is at .*, not at"):
        w.start()


def test_without_a_code_host_nobody_says_which_repository_it_is(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05 (NEGATIVE)."""
    w = World(tmp_path, monkeypatch)
    w.adapter = None
    assert w.worker.work(w.p.prj) == [] and w.questions() == []
    with pytest.raises(PolicyDenied, match="no code host is composed"):
        w.start()


def test_an_earlier_product_in_the_history_is_named_and_no_builder_gets_it(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05: the product of an earlier project was taken off main. The owner reads it, and a builder's checkout holds nothing of it."""
    w = World(tmp_path, monkeypatch, history=[{"server.py": "SECRET = 'the earlier product'\n"}, {"server.py": None}])
    old = git(w.repo, "rev-parse", "HEAD~2:server.py")
    (said,) = w.worker.work(w.p.prj)
    assert "Earlier commits held 1 other file(s)" in said["reason"]
    w.p.grant(w.questions()[0].entity_id, IF.OWNER)
    b = w.start()
    from asmh.sched.api import latest_verified_baseline
    assert latest_verified_baseline(w.p.eng, w.p.prj)["begins"] == b["commit"]
    later = w.commit({"new.py": "x = 1\n"})                   # what a later baseline would be
    assert old in git(w.repo, "rev-list", "--objects", later)
    for at, n in ((b["commit"], 1), (later, 2)):
        ws = tmp_path / f"ws{n}"
        assert checkout_baseline(w.repo, at, ws, begins=b["commit"]) == at
        assert len(git(ws, "log", "--format=%H").split()) == n and git(ws, "status", "--porcelain") == ""
        assert old not in git(ws, "cat-file", "--batch-all-objects", "--batch-check")
    # the builder's commit goes back to the controller as always
    (ws / "more.py").write_text("y = 2\n")
    git(ws, "add", "-A")
    git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-qm", "work")
    made = git(ws, "rev-parse", "HEAD")
    assert w.ctl.host.fetch_commit(ws, made, "task/x")["commit"] == made
    assert w.ctl.host.is_ancestor(b["commit"], made) and old in git(w.repo, "rev-list", "--objects", made)
    with pytest.raises(PreconditionFailed):                    # never a checkout with another beginning than was asked for
        checkout_baseline(w.repo, b["commit"], tmp_path / "ws3", begins=later)
    assert not (tmp_path / "ws3").exists()


def test_the_owners_no_ends_it(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05 (NEGATIVE)."""
    w = World(tmp_path, monkeypatch)
    w.worker.work(w.p.prj)
    a = w.questions()[0]
    w.p.approvals.deny(a.entity_id, dict(IF.OWNER))
    with pytest.raises(PolicyDenied, match=f"refused .*; {OTHER_WAY}"):
        w.start()
    assert w.worker.work(w.p.prj) == []


@pytest.mark.parametrize("files", [{**RULES, "server.py": "x = 1\n"}, {**TEST_REPOSITORY, "tests/test_other.py": ""}, {"README.md": "a"}, {"github/CODEOWNERS": "* @o\n"}, {**RULES, ".githubx/a": "x"},
                                   {**RULES, ".github/app/server.py": "x = 1\n"}, {**RULES, ".github/actions/run/action.yml": "a: 1\n"},
                                   {**RULES, ".github/workflows/server.py": "x = 1\n"}, {".github/workflows/tests.yml": "on: push\n"},
                                   {**RULES, "README.md": "x" * 64_001}, {**RULES, **{f".github/workflows/{i}.yml": "a: 1\n" for i in range(19)}}])
def test_anything_else_in_the_repository_is_no_new_product(tmp_path, monkeypatch, phase6_data, files):
    """AT-FR-CX-05 (NEGATIVE): product code is taken in as an existing product, never by this question."""
    w = World(tmp_path, monkeypatch, files=files)
    assert w.worker.work(w.p.prj) == [] and w.questions() == []
    with pytest.raises(PolicyDenied, match="not the empty initial commit"):
        w.start()


def test_a_link_among_the_rules_is_refused(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05 (NEGATIVE)."""
    w = World(tmp_path, monkeypatch)
    (w.repo / ".github/link").symlink_to("/etc/passwd")
    w.commit({})
    assert w.worker.work(w.p.prj) == []
    with pytest.raises(PolicyDenied, match="not the empty initial commit"):
        w.start()


def test_before_phase_3_nothing_is_asked_and_nothing_starts(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05 (NEGATIVE): CR-0010 as it is."""
    w = World(tmp_path, monkeypatch, phase=2)
    assert w.worker.work(w.p.prj) == [] and w.questions() == []
    with pytest.raises(PolicyDenied, match="not the empty initial commit"):
        w.start()


def test_what_may_stand_beside_the_rules_is_what_a_start_over_leaves():
    """AT-FR-CX-05: the test repository without a product (tests/dev/path_on_github.py) is a starting point, file for file."""
    assert {".github/", *intake.BESIDE} == set(KEPT) and FILE in intake.BESIDE
