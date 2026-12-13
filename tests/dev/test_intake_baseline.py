"""CR-0010 baseline 0 (S1.17.1 item 2): the integration controller records the owner-accepted intake commit as
`record:verified_baseline` sequence 0, from the project's real GRANTED DISCOVERY approval (B's ApprovalService on A's
checkpoint control plane, C's discovery submission), and refuses once a verified increment baseline exists."""
from __future__ import annotations

import subprocess

import pytest

from asmh.core.api import Conflict, InMemoryStateStore, PolicyDenied, SqliteStateStore, thaw
from asmh.sched.integration.controller import (EMPTY_TREE, BaselineSources, IntegrationController, MergeChecks,
                                               latest_verified_baseline)
from asmh.sched.integration.githost import GitHost
from tests.dev import test_integration_flow as IF

CFG, CAPREG = "sha256:" + "c" * 64, "sha256:" + "d" * 64


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@x", *a], check=True,
                          capture_output=True, text=True).stdout.strip()


def greenfield_repo(tmp):
    r = tmp / "product"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "commit", "-q", "--allow-empty", "-m", "control plane: empty initial commit")
    return r


def checks():
    n = lambda *a: None  # noqa: E731
    return MergeChecks(task=n, obligations=n, evidence=n, trajectory_open=n, undeclared_dependencies=n,
                       constraint_graph=n, product_validation=n, policy_allows=n, policy_version=n)


def discovery_approval(p):
    with p.store.read() as u:
        (a,) = [x for x in u.projections.list("approval") if x.data.get("kind") == "DISCOVERY"
                and x.data.get("project_id") == p.prj]
    return a.entity_id


@pytest.fixture(params=["memory", "sqlite"])
def world(request, tmp_path, monkeypatch):
    st = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    orig = IF.discovery_report

    def greenfield_report(pid):                   # the example report is brownfield: a greenfield project has none
        r = orig(pid)
        r["report"].pop("brownfield_baseline", None)
        return r
    monkeypatch.setattr(IF, "discovery_report", greenfield_report)
    p = IF.Platform(st)
    IF.to_requirements(p)                         # DISCOVERY approval GRANTED by the owner, P02 fired
    repo = greenfield_repo(tmp_path)
    ctl = IntegrationController(GitHost(repo), checks(), engine=p.eng, project_id=p.prj, open_incident=lambda i: None,
                                baseline=BaselineSources(lambda pid: CFG, lambda pid: CAPREG, lambda t, c: {}))
    yield p, ctl, repo
    st.close()


def test_greenfield_baseline_0_is_the_empty_initial_commit_bound_by_the_owners_discovery_approval(world):
    p, ctl, repo = world
    apr = discovery_approval(p)
    b = ctl.record_intake_baseline(apr, approvals=p.approvals, approval_problems=lambda rec: [])
    head = git(repo, "rev-parse", "HEAD")
    assert b["sequence"] == 0 and b["commit"] == b["verified_commit"] == head and b["tree"] == EMPTY_TREE
    assert b["evidence"] == [] and b["basis"]["kind"] == "OWNER_ACCEPTED_INTAKE" and b["basis"]["approval_id"] == apr
    assert b["basis"]["discovery_report_digest"] == p.proj("project", p.prj).data["discovery_report_digest"]
    assert (b["config_digest"], b["capability_register_digest"], b["intake"]) == (CFG, CAPREG,
                                                                                 "GREENFIELD_EMPTY_INITIAL_COMMIT")
    assert latest_verified_baseline(p.eng, p.prj)["sequence"] == 0
    with p.store.read() as u:
        evs = [e for e in u.events.since(0) if e.envelope["subject"]["type"] == "record:verified_baseline"]
    assert len(evs) == 1 and dict(evs[0].envelope["actor"])["id"] == "asmh-integration-controller"
    again = ctl.record_intake_baseline(apr, approvals=p.approvals, approval_problems=lambda rec: [])
    assert again["commit"] == b["commit"]
    with p.store.read() as u:
        assert len(list(u.projections.list("record:verified_baseline"))) == 1          # idempotent


def test_baseline_0_is_refused_once_a_verified_increment_baseline_exists(world):
    p, ctl, _ = world
    apr = discovery_approval(p)
    ctl.record_intake_baseline(apr, approvals=p.approvals, approval_problems=lambda rec: [])
    p.eng.put_record("verified_baseline", "art_01J00000000000000000000001",
                     {"commit": "a" * 40, "sequence": 1, "evidence": ["evd_01J00000000000000000000001"]},
                     project_id=p.prj, actor={"id": "asmh-integration-controller", "kind": "service"},
                     idempotency_key="k")
    with pytest.raises(Conflict, match="baseline 0 can no longer be written"):
        ctl.record_intake_baseline(apr, approvals=p.approvals, approval_problems=lambda rec: [])


class Approvals:
    def __init__(self, real, **over):
        self.real, self.over = real, over

    def record(self, rid):
        return {**thaw(self.real.record(rid)), **self.over}


@pytest.mark.parametrize("over,why", [
    ({"state": "REQUESTED"}, "not a GRANTED DISCOVERY"),
    ({"kind": "SPEC"}, "not a GRANTED DISCOVERY"),
    ({"project_id": "prj_01J00000000000000000000009"}, "another project"),
    ({"approver": {"id": "bot", "kind": "service"}}, "not decided by a human"),
    ({"binds": {"artifact_digests": ["sha256:" + "0" * 64]}}, "does not bind the current discovery report"),
    ({"binds_digest": "sha256:" + "0" * 64}, "binds_digest does not match")])
def test_baseline_0_needs_this_projects_granted_human_discovery_approval_of_the_current_report(world, over, why):
    p, ctl, _ = world
    apr = discovery_approval(p)
    with pytest.raises(PolicyDenied) as exc:
        ctl.record_intake_baseline(apr, approvals=Approvals(p.approvals, **over), approval_problems=lambda rec: [])
    assert why in str(exc.value.extensions["issues"])
    assert latest_verified_baseline(p.eng, p.prj) is None


def test_baseline_0_refused_when_the_approval_is_not_current_or_the_greenfield_head_is_not_empty(world):
    p, ctl, repo = world
    apr = discovery_approval(p)
    with pytest.raises(PolicyDenied):
        ctl.record_intake_baseline(apr, approvals=p.approvals, approval_problems=lambda rec: ["expired"])
    (repo / "x.py").write_text("x = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "not empty")
    with pytest.raises(PolicyDenied, match="not the empty initial commit"):
        ctl.record_intake_baseline(apr, approvals=p.approvals, approval_problems=lambda rec: [])
    assert latest_verified_baseline(p.eng, p.prj) is None


def test_brownfield_baseline_0_is_the_bound_repository_baseline_commit(world, tmp_path):
    """Brownfield: the commit named by the discovery report's brownfield_baseline (bound through the report digest the
    DISCOVERY approval binds); a commit missing from the repository is refused."""
    p, ctl, repo = world
    (repo / "app.py").write_text("print(1)\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "existing product")
    commit = git(repo, "rev-parse", "HEAD")
    apr = discovery_approval(p)
    pj = p.proj("project", p.prj)
    report = thaw(pj.data["discovery_report"])
    from asmh.core.api import record_digest
    for c, ok in (("f" * 40, False), (commit, True)):
        rep = {**report, "brownfield_baseline": {"repo_commit": c, "index_ref": {"artifact_id": "art_01J00000000000000000000002",
                                                                                 "digest": "sha256:" + "1" * 64}}}
        d = record_digest(rep)
        cur = p.proj("project", p.prj)
        p.eng.record_data("project", p.prj, {"discovery_report": rep, "discovery_report_digest": d},
                          expected_version=cur.version, project_id=p.prj, actor=IF.SVC, note="test: brownfield report")
        from asmh.policy.api import binds_digest
        b = {"artifact_digests": [d]}
        approvals = Approvals(p.approvals, binds=b, binds_digest=binds_digest(b))
        if not ok:
            with pytest.raises(PolicyDenied, match="not found"):
                ctl.record_intake_baseline(apr, approvals=approvals, approval_problems=lambda rec: [])
            continue
        out = ctl.record_intake_baseline(apr, approvals=approvals, approval_problems=lambda rec: [])
        assert out["commit"] == commit and out["intake"] == "BROWNFIELD_BASELINE_INDEX"
        assert out["tree"] == git(repo, "rev-parse", "HEAD^{tree}")
