"""CR-0151 (PROPOSED; FR-CX-05, FR-IN-02): a new product whose repository holds only the rules of its code host starts from that commit, when the
owner says yes to exactly it. Trust: the commit in the plane's own mirror and the owner's decision, never the discovery report's word."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied
from asmh.sched.integration import intake
from asmh.sched.integration.controller import BaselineSources, IntegrationController
from asmh.sched.integration.githost import GitHost
from asmh.sched.integration.worker import IntegrationWorker
from tests.dev import test_integration_flow as IF
from tests.dev.path_on_github import KEPT
from tests.dev.test_intake_baseline import CAPREG, CFG, checks, discovery_approval, git, greenfield_repo
from tools.repository_host_check import FILE, TEXT

RULES = {".github/CODEOWNERS": "* @olivia\n", ".github/workflows/tests.yml": "on: pull_request\n"}
TEST_REPOSITORY = {**RULES, "README.md": "# The test repository\n", FILE: TEXT}          # as the one on GitHub (TEAM's stand-in of it: Town)


class World:
    def __init__(self, tmp, monkeypatch, phase=3, files=RULES):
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
        self.commit(files)
        self.ctl = IntegrationController(GitHost(self.repo), checks(), engine=p.eng, project_id=p.prj, open_incident=lambda i: None,
                                         baseline=BaselineSources(lambda pid: CFG, lambda pid: CAPREG, lambda t, c: {}))
        self.ctl.waits = p.cp.waits
        self.worker = IntegrationWorker(lambda pid: self.ctl, None, job_of=lambda t: None, clock=p.cp.clock.iso, waits=p.cp.waits)

    def commit(self, files):
        for name, text in files.items():
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_text(text)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "rules")
        return git(self.repo, "rev-parse", "HEAD")

    def questions(self):
        return [a for a in self.p.listing("approval") if a.data["kind"] == "ESCALATION" and a.state == "REQUESTED"]

    def start(self):
        return self.ctl.record_intake_baseline(discovery_approval(self.p), approvals=self.p.approvals, approval_problems=lambda rec: [])


@pytest.mark.parametrize("files", [RULES, TEST_REPOSITORY], ids=["rules", "test repository"])
def test_the_product_starts_from_the_hosts_rules_once_the_owner_took_them(tmp_path, monkeypatch, phase6_data, files):
    """AT-FR-CX-05, AT-FR-IN-02 (honest case): asked once, answered by the owner, recorded with the owner's approval."""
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


def test_the_owners_no_ends_it(tmp_path, monkeypatch, phase6_data):
    """AT-FR-CX-05 (NEGATIVE)."""
    w = World(tmp_path, monkeypatch)
    w.worker.work(w.p.prj)
    a = w.questions()[0]
    w.p.approvals.deny(a.entity_id, dict(IF.OWNER))
    with pytest.raises(PolicyDenied, match="refused"):
        w.start()
    assert w.worker.work(w.p.prj) == []


@pytest.mark.parametrize("files", [{**RULES, "server.py": "x = 1\n"}, {**TEST_REPOSITORY, "tests/test_other.py": ""}, {"README.md": "a"}, {"github/CODEOWNERS": "* @o\n"}, {**RULES, ".githubx/a": "x"}])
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
    assert {intake.RULES, *intake.BESIDE} == set(KEPT) and FILE in intake.BESIDE
