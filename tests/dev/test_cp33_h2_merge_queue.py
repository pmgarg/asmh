"""Internal review of phases 0 to 2: the merge queue. SW2-05 (one request or task never blocks the others), SW2-07
(file names that are not UTF-8), SW3-04 (the owner's GRANT of a stopped request moves it on) and CORE2-10 (a conflict with
an outside commit is the owner's to solve, not three builds')."""
from __future__ import annotations

import dataclasses
import subprocess
from types import SimpleNamespace as N

import pytest

from asmh.core.api import Conflict, PolicyDenied, ValidationError, new_id
from asmh.sched.integration.controller import INTEGRATION_CONTROLLER, MAX_ABORTED_INTENTS, IntegrationController
from asmh.sched.integration.githost import init_bare
from asmh.sched.integration.worker import MAX_INTEGRATION_RETURNS, RETURN_RECORD, IntegrationWorker
from asmh.verify.api import ExecutorUnavailable
from tests.dev import test_integration_controller as TIC
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import OWNER, SVC
from tests.dev.test_run29_merge_and_verify_paths import b, host_with  # noqa: F401
from tests.dev.test_verify_service import needs_grader


# ------------------------------------------------------------------------------------------------------------ SW2-05
def _queue(exc):
    driven, seen = [], []
    mrs = {k: N(task=f"t_{k}", status="AWAITING_VERIFICATION") for k in ("mr_a", "mr_b")}
    w = IntegrationWorker(lambda p: N(engine=None, project_requests=lambda: mrs), None, job_of=lambda t: None, clock=None,
                          waits=N(held=lambda *a: False, clear=lambda *a: None,
                                  observe=lambda *a, **k: seen.append(a) or {"action": "WAIT_COUNTED"}))

    def integrate(ctl, pid, mr_id, mr):
        if mr_id == "mr_a":
            raise exc
        driven.append(mr_id)
        return {"action": "AUTHORISED"}
    w._integrate = integrate
    return w, driven, seen


@pytest.mark.parametrize("exc", [ValidationError("tree changed"), Conflict("stale"), PolicyDenied("no tool"), ValueError("NaN")])
def test_sw2_05_a_refused_request_never_blocks_the_next_and_its_wait_is_counted(exc):
    w, driven, seen = _queue(exc)
    out = w.work("p")
    assert driven == ["mr_b"] and [a["action"] for a in out] == ["WAITING", "AUTHORISED"]
    assert type(exc).__name__ in out[0]["reason"] and len(seen) == 1 and seen[0][1] == "merge:mr_a"


def test_sw2_05_an_outage_reaches_the_caller_after_the_others_had_their_round_and_is_no_wait_of_the_request():
    w, driven, seen = _queue(ExecutorUnavailable("docker restarts"))
    with pytest.raises(ExecutorUnavailable):
        w.work("p")
    assert driven == ["mr_b"] and seen == []


@needs_grader
@pytest.mark.parametrize("exc,action", [(ValueError("NaN"), "WAITING"), (ExecutorUnavailable("docker"), None)])
def test_sw2_05_one_tasks_verification_never_blocks_the_next(b, monkeypatch, exc, action):  # noqa: F811
    b.design()
    pid, vc = b.p.prj, b.vc
    asked = []
    monkeypatch.setattr(vc, "settled_unfinished", lambda p: ["tsk_first"])
    real = vc.complete
    monkeypatch.setattr(vc, "complete", lambda t, **kw: (_ for _ in ()).throw(exc) if t == "tsk_first" else real(t, **kw))
    monkeypatch.setattr(vc, "waits", N(held=lambda *a: False, clear=lambda *a: None,
                                       observe=lambda *a, **k: asked.append(a[1]) or {"action": "WAIT_COUNTED"}))
    if action is None:
        with pytest.raises(ExecutorUnavailable):
            vc.work(pid, build_job=b.jobs())
        assert asked == []
    else:
        out = vc.work(pid, build_job=b.jobs())
        assert out[0]["action"] == "ERROR" and asked == ["task-verification:tsk_first"]
    assert b.p.state("task", b.task) == "SUCCEEDED"


@needs_grader
def test_sw2_05_an_input_that_raises_in_every_verification_is_bounded_and_ends_at_the_owner(b, monkeypatch):  # noqa: F811
    from asmh.verify.flow import MAX_VERIFY_ERRORS
    b.design()

    def bad(*a, **k):
        raise UnicodeDecodeError("utf-8", b"\xe9", 0, 1, "bad")
    monkeypatch.setattr(b.vc, "verify_task", bad)
    acts = [b.vc.work(b.p.prj, build_job=b.jobs())[0]["action"] for _ in range(MAX_VERIFY_ERRORS)]
    assert acts == ["WAITING"] * (MAX_VERIFY_ERRORS - 1) + ["T10"]
    assert b.p.state("task", b.task) == "FAILED_TERMINAL"


# ------------------------------------------------------------------------------------------------------------ SW2-07
def test_sw2_07_a_file_name_that_is_not_utf8_is_read_not_raised(tmp_path):
    host = init_bare(tmp_path / "h.git")

    def git(*a, stdin=None):
        return subprocess.run(["git", "-C", str(host.repo), *a], input=stdin, capture_output=True, check=True,
                              env=TIC.ENV).stdout.strip().decode()
    blob = git("hash-object", "-w", "--stdin", stdin=b"{}")
    empty = git("mktree", stdin=b"")
    sub = git("mktree", stdin=f"100644 blob {blob}\tasmh.deps.json\n".encode())
    tree = git("mktree", "-z", stdin=f"100644 blob {blob}\t".encode() + b"caf\xe9.txt\0" + f"040000 tree {sub}\t".encode()
               + b"d\xe9\0")
    base = git("commit-tree", empty, "-m", "base")
    head = git("commit-tree", tree, "-p", base, "-m", "names")
    assert host.tree_paths(tree) == ["caf\\xe9.txt", "d\\xe9/asmh.deps.json"]
    assert host.changed_paths(base, head) == host.tree_paths(tree)
    from asmh.sched.integration.controller import is_dependency_manifest
    assert [is_dependency_manifest(p) for p in host.tree_paths(tree)] == [False, True]      # still found where it hides


# ----------------------------------------------------------------------------------------------------------- V-RD-04
def test_v_rd_04_a_candidate_with_such_a_name_is_frozen_recorded_and_still_watched(tmp_path):
    import os

    from asmh.adapters.tools import run_tool
    from asmh.core.api import canonical_json, shown_path
    from asmh.verify.service import candidate_view, freeze, snapshot_problems, tree_view_problems
    odd = os.fsdecode(b"caf\xe9.txt")
    assert [shown_path(p) for p in (odd, "caf\u00e9.txt", "a\\b")] == ["caf\\xe9.txt", "caf\u00e9.txt", "a\\b"]
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / odd).write_text("menu\n")
    os.symlink(odd, repo / "link")
    for a in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "names"]):
        subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, env=TIC.ENV)
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    fc = freeze(repo, sha, tmp_path / "frozen")
    assert sorted(fc.files) == ["caf\\xe9.txt", "link"] and fc.digest and canonical_json(dict(fc.files))
    view, want = candidate_view(fc, tmp_path / "view")
    assert snapshot_problems(fc) == [] and tree_view_problems(view, want) == []
    (view / odd).write_text("changed\n")
    (problem,) = tree_view_problems(view, want)
    assert "caf\\xe9.txt" in problem and problem.encode()
    assert "caf\\xe9.txt" in run_tool(repo, "search", {"term": "menu"})["results"]
    (view / "caf\\xe9.txt").write_text("hides behind the other name\n")
    with pytest.raises(ValidationError, match="both named"):
        tree_view_problems(view, want)


# ------------------------------------------------------------------------------------------------- SW3-04 / CORE2-10
def _stopped(b, tmp_path, *, returns=MAX_INTEGRATION_RETURNS):  # noqa: F811
    """A SUCCEEDED task whose merge request cannot be brought in, on the composed plane's waits."""
    b.design()
    b.vc.work(b.p.prj, build_job=b.jobs())
    p, pid = b.p, b.p.prj
    assert p.state("task", b.task) == "SUCCEEDED"
    for i in range(returns):
        p.eng.put_record(RETURN_RECORD, new_id("art"), {"project_id": pid, "merge_request": f"art_{i}", "task": "tsk_x",
                                                         "reasons": []},
                         project_id=pid, actor=dict(INTEGRATION_CONTROLLER), idempotency_key=f"r{i}")
    incidents = []
    ctl = IntegrationController(host_with(tmp_path, b), TIC.Facts().checks(), engine=p.eng, project_id=pid,
                                open_incident=incidents.append)
    ctl.checks = dataclasses.replace(ctl.checks, task=lambda tid: {"state": p.state("task", tid)})
    empty = tmp_path / "empty"
    subprocess.run(["git", "init", "-q", str(empty)], check=True, capture_output=True)
    wk = IntegrationWorker(lambda x: ctl, b.verifier, job_of=lambda t: None, clock=p.clock.iso,
                           candidate_source_of=lambda t: empty, waits=p.cp.waits)
    mr = ctl.request(b.task, {"source_branch": "task/x", "target_branch": "main", "commit": "e" * 40},
                     requester=TIC.BUILDER)
    return p, pid, ctl, wk, mr, incidents


def _decide(p, pid, apr, grant=True):
    a = p.proj("approval", apr)
    (p.approvals.grant if grant else p.approvals.deny)(apr, dict(OWNER), *([a.data["binds_digest"]] if grant else []))
    prj = p.proj("project", pid)
    if prj.data.get("on_hold"):
        p.cp.lifecycle.release_hold(pid, actor=SVC, expected_version=prj.version)


def _asks(p):
    return [x.entity_id for x in p.listing("approval") if x.state == "REQUESTED" and x.data["kind"] == "ESCALATION"]


@needs_grader
def test_sw3_04_the_owners_grant_returns_the_refused_task_to_planning_once(b, tmp_path):  # noqa: F811
    p, pid, ctl, wk, mr, _ = _stopped(b, tmp_path)
    (a,) = wk.work(pid)
    assert a["action"] == "ESCALATION_NEEDED" and wk.work(pid) == []           # asked once, then it waits
    _decide(p, pid, a["escalation"])
    (g,) = wk.work(pid)
    assert g["action"] == "RETURNED_TO_PLANNING", g
    assert p.state("task", b.task) == "INVALIDATED" and p.tasks("PLANNING")
    with p.eng.store.read() as u:
        rec = [r.data for r in u.projections.list(f"record:{RETURN_RECORD}") if r.data.get("merge_request") == mr]
    assert [r["owner_approval"] for r in rec] == [a["escalation"]]
    assert wk.work(pid) == [] and _asks(p) == []


@needs_grader
def test_sw3_04_a_denial_is_durable_listed_and_drives_nothing(b, tmp_path):  # noqa: F811
    p, pid, ctl, wk, mr, _ = _stopped(b, tmp_path)
    (a,) = wk.work(pid)
    _decide(p, pid, a["escalation"], grant=False)
    assert wk.work(pid) == [] and p.state("task", b.task) == "SUCCEEDED"
    assert [d["key"] for d in p.cp.waits.denied(pid)] == [f"merge:{mr}"]


@needs_grader
def test_sw3_04_a_stop_between_the_refusal_and_the_ask_asks_afterwards(b, tmp_path):  # noqa: F811
    p, pid, ctl, wk, mr, _ = _stopped(b, tmp_path)
    r = ctl._get(mr)
    r.status, r.refusal = "REFUSED", ["the process stopped here"]
    ctl._put(r, "refused")
    (a,) = wk.work(pid)
    assert a["action"] == "ESCALATION_NEEDED" and _asks(p) == [a["escalation"]]


@needs_grader
def test_sw3_04_a_refused_request_of_an_earlier_candidate_is_history(b, tmp_path):  # noqa: F811
    p, pid, ctl, wk, mr, _ = _stopped(b, tmp_path)
    r = ctl._get(mr)
    r.status, r.refusal = "REFUSED", ["old"]
    ctl._put(r, "refused")
    ctl.checks = dataclasses.replace(ctl.checks, task=lambda tid: {"state": "SUCCEEDED", "candidate": "f" * 40})
    assert wk.work(pid) == [] and _asks(p) == []


@needs_grader
def test_sw3_04_the_grant_after_aborted_intents_integrates_again_with_a_new_bound(b, tmp_path, monkeypatch):  # noqa: F811
    p, pid, ctl, wk, mr, _ = _stopped(b, tmp_path, returns=0)
    from asmh.sched.waits import integration_incident_wait_key
    keys = []

    def incident(inc):
        keys.append(integration_incident_wait_key(inc))
        p.cp.waits.escalate(pid, keys[-1], "incident")
    ctl.open_incident = incident
    monkeypatch.setattr(ctl, "aborted_intents", lambda m: ["i"] * MAX_ABORTED_INTENTS)
    r = ctl._get(mr)
    r.status, r.intent = "AUTHORISED", new_id("int")
    ctl._put(r, "authorised")
    assert ctl.intent_aborted(mr)["action"] == "ESCALATED" and wk.work(pid) == []
    (apr,) = _asks(p)
    _decide(p, pid, apr)
    (g,) = wk.work(pid)
    r = ctl._get(mr)
    assert g["action"] == "OPENED_AGAIN" and r.status == "AWAITING_VERIFICATION" and r.intent is None and r.owner_rounds == 1
    r.status, r.intent = "AUTHORISED", new_id("int")
    ctl._put(r, "authorised-2")
    assert ctl.intent_aborted(mr)["action"] == "REAUTHORISE"                   # the new round has a bound of its own


def _outside(b, ctl, p, pid, monkeypatch):  # noqa: F811
    """The merge request CONFLICTs with a commit on main that is no baseline and no merge of the project."""
    head = ctl.host.head("main")
    p.eng.put_record("verified_baseline", new_id("art"), {"commit": ctl.host.parents_of(head)[0] if
                     ctl.host.parents_of(head) else "1" * 40, "sequence": 0, "target_branch": "main"}, project_id=pid,
                     actor=dict(INTEGRATION_CONTROLLER), idempotency_key="zero")
    return head


def _conflicted(ctl, mr):
    from asmh.verify.integration import IntegrationVerification
    r = ctl._get(mr)
    r.status, r.refusal = "REFUSED", ["J03_FAILED: CONFLICT"]
    r.integration = IntegrationVerification({"outcome": "CONFLICT", "tree": None, "target_revision": "x"}, "ERROR")
    ctl._put(r, "refused")


@needs_grader
def test_core2_10_a_conflict_with_an_outside_commit_asks_the_owner_first_and_the_grant_tries_the_same_candidate(
        b, tmp_path, monkeypatch):  # noqa: F811
    p, pid, ctl, wk, mr, _ = _stopped(b, tmp_path, returns=0)
    head = _outside(b, ctl, p, pid, monkeypatch)
    assert ctl.outside_commit(ctl._get(mr)) == head
    _conflicted(ctl, mr)
    (a,) = wk.work(pid)
    assert a["action"] == "ESCALATION_NEEDED" and head[:12] in a["reason"] and "outside" in a["reason"]
    assert p.state("task", b.task) == "SUCCEEDED"                              # no build that cannot succeed was ordered
    _decide(p, pid, a["escalation"])
    (g,) = wk.work(pid)
    assert g["action"] == "OPENED_AGAIN" and ctl._get(mr).integration is None
    assert p.state("task", b.task) == "SUCCEEDED"


@needs_grader
def test_core2_10_a_conflict_with_the_projects_own_merge_still_goes_back_to_planning(b, tmp_path):  # noqa: F811
    p, pid, ctl, wk, mr, _ = _stopped(b, tmp_path, returns=0)
    p.eng.put_record("verified_baseline", new_id("art"), {"commit": ctl.host.head("main"), "sequence": 1,
                     "target_branch": "main"}, project_id=pid, actor=dict(INTEGRATION_CONTROLLER), idempotency_key="one")
    _conflicted(ctl, mr)
    (a,) = wk.work(pid)
    assert a["action"] == "RETURNED_TO_PLANNING"
