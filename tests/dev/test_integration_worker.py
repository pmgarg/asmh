"""Merge path on committed state (S1.17.1, S1.17.12): IntegrationWorker rounds against a real Git host, the isolated
executor and A's side-effect executor; merge_checks built from the composed control plane's committed state."""
from __future__ import annotations

import pytest

from asmh.sched.integration.controller import IntegrationController
from asmh.sched.integration.worker import IntegrationWorker, is_dependency_manifest, merge_checks
from asmh.thread.api import evidence_status
from asmh.core.api import thaw
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.service import VerificationPlan
from tests.dev import test_integration_controller as TIC
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_controller import A, CONFLICT, B as B_CHANGE, World, task
from tests.dev.test_verify_build_jobs import POLICY, Build
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation

CLOCK = "2026-12-13T12:00:00Z"


def job(t):
    return {"plan": VerificationPlan(task_id=t, task_kind="IMPLEMENTATION", risk_class="MEDIUM", criteria=(),
                                     build_command=("python", "-m", "compileall", "-q", "."), timeout_s=60),
            "builder": TIC.BUILDER, "candidate_run": "run_b"}


def worker(w, job_of=job):
    return IntegrationWorker(lambda pid: w.ctl if pid == TIC.PRJ else None, w.svc, job_of=job_of, clock=lambda: CLOCK)


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


# ------------------------------------------------------------------ worker rounds
@needs_grader
def test_rounds_verify_authorise_execute_and_reconcile_then_settle(w):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    wk = worker(w)
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "AUTHORISED" and a["merge_request"] == mr, a
    r = w.ctl.requests[mr]
    assert r.integration.outcome == "PASS" and r.binding["tree"] == r.integration.record["tree"]
    (a2,) = wk.work(TIC.PRJ)                                    # the executor has not run yet
    assert a2["action"] == "WAITING" and "INTENDED" in a2["reason"]
    w.d.drain()                                                 # A's side-effect executor: I01 recheck, merge
    (a3,) = wk.work(TIC.PRJ)
    assert a3["action"] == "MERGED" and a3["merge_commit"] == w.repo.host.head("main"), a3
    assert w.ctl.requests[mr].status == "MERGED" and not w.incidents
    assert wk.work(TIC.PRJ) == []                               # settled: a repeated round changes nothing
    assert worker(w).work("prj_01J00000000000000000000099")[0]["action"] == "WAITING"


def test_an_unverified_task_or_missing_inputs_wait_with_nothing_recorded(w):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.facts.tasks[t]["state"] = "VERIFYING"
    (a,) = worker(w).work(TIC.PRJ)
    assert a["action"] == "WAITING" and "not SUCCEEDED" in a["reason"]
    w.facts.tasks[t]["state"] = "SUCCEEDED"
    (a,) = worker(w, job_of=lambda t: None).work(TIC.PRJ)
    assert a["action"] == "WAITING" and "no verification inputs" in a["reason"]
    r = w.ctl.requests[mr]
    assert r.status == "AWAITING_VERIFICATION" and r.integration is None and r.intent is None


def test_a_conflicting_merge_tree_is_recorded_and_refused(w):
    t = task()
    w.repo.commit("main", CONFLICT, new=False)
    # the candidate branches from the old main and changes the same line main changed
    TIC.sh(w.repo.wc, "checkout", "-q", "-B", "c", w.repo.main)
    (w.repo.wc / "calc/config.py").write_text("SCALE = 4\n")
    TIC.sh(w.repo.wc, "commit", "-qam", "c")
    TIC.sh(w.repo.wc, "push", "-q", "-f", "origin", "c:c")
    ca = TIC.sh(w.repo.wc, "rev-parse", "HEAD")
    mr = w.request(t, ca, "c")
    w.facts.ok(t, ca)
    (a,) = worker(w).work(TIC.PRJ)
    assert a["action"] == "REFUSED" and any("CONFLICT" in x for x in a["reasons"]), a
    r = w.ctl.requests[mr]
    assert r.status == "REFUSED" and r.integration.outcome == "CONFLICT" and r.intent is None
    assert worker(w).work(TIC.PRJ) == []


@needs_grader
def test_a_target_that_moved_after_the_request_is_judged_on_the_new_head(w):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.repo.commit("main", B_CHANGE, new=False)                  # someone else's merge lands first
    (a,) = worker(w).work(TIC.PRJ)
    # cp21: the worker re-integrates on the moved head; together with B's change the merge tree FAILs (J03)
    assert a["action"] == "REFUSED" and any("J03" in x and "FAIL" in x for x in a["reasons"]), a
    assert w.ctl.requests[mr].integration.record["target_revision"] == w.repo.host.head("main")
    assert w.ctl.requests[mr].intent is None


@needs_grader
def test_an_aborted_intent_is_not_reconciled_and_the_request_is_authorised_again(w):
    t = task()
    ca = w.repo.commit("a", A)
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    wk = worker(w)
    assert wk.work(TIC.PRJ)[0]["action"] == "AUTHORISED"
    w.facts.evidence[t][0]["current"] = False                   # evidence retired before the I01 claim
    w.d.drain()
    (a,) = wk.work(TIC.PRJ)
    # cp22 Fverify-02: nothing merged and nothing is reconciled; the request is not left AUTHORISED on the dead intent
    # but goes back to be authorised again under a new intent (bounded), which waits while the evidence is retired
    assert a["action"] == "REAUTHORISE" and w.ctl.requests[mr].status == "AWAITING_VERIFICATION", a
    assert w.ctl.requests[mr].intent is None
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "WAITING" and "evidence" in a["reason"].lower(), a
    assert w.repo.host.head("main") == w.repo.main


def test_changed_paths_and_dependency_manifests(w):
    ca = w.repo.commit("a", dict(A, **{"requirements.txt": "requests==2.32.3\n"}))
    assert w.repo.host.changed_paths(w.repo.main, ca) == ["calc/__init__.py", "requirements.txt", "tests/test_double.py"]
    assert [p for p in w.repo.host.changed_paths(w.repo.main, ca) if is_dependency_manifest(p)] == ["requirements.txt"]
    assert is_dependency_manifest("web/package.json") and is_dependency_manifest("requirements-dev.txt")
    assert not is_dependency_manifest("docs/requirements.md")


# ------------------------------------------------------------------ merge_checks on committed state
@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def checks(b, **over):
    kw = dict(evidence_store_of=lambda pid: b.evidence.store(pid), evidence_status=evidence_status,
              current_versions_of=b.versions, policy_allows=lambda kind, branch: True,
              policy_version=lambda: POLICY["version"], protected_store_of=lambda pid: b.store)
    kw.update(over)
    return merge_checks(b.p.eng, **kw)


@needs_grader
def test_merge_checks_read_the_verified_task_from_committed_state(b):
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED", act
    c = checks(b, undeclared_dependencies_of=lambda t, cand: [],
               product_validation_of=lambda pid: (lambda t, tree: (True, "", {"session": "s"})))
    assert c.missing() == []
    assert c.task(b.task) == {"state": "SUCCEEDED", "candidate": b.sha}
    ob = c.obligations(b.task)
    assert ob.outcome == "PASS", ob.reasons
    ev = c.evidence(b.task)
    assert ev and all(e["current"] and e["outcome"] == "PASS" and e["candidate"] == b.sha for e in ev), ev
    assert {e["obligation_id"] for e in ev} == {"TO-ADD"}
    assert c.trajectory_open(b.task) == [] and c.undeclared_dependencies(b.task) == []
    assert c.constraint_graph(b.task, "t" * 40, "c" * 40, "b" * 40) is None
    assert c.product_validation(b.task, "t" * 40) == (True, "", {"session": "s"})

    # a protected suite changed since the run: the same evidence is no longer current, obligations fail
    rec = TVS.ptest(b.crit, b"def test_more():\n    assert True\n", "TO-ADD")
    rec.update(project_id=b.p.prj, requirement={"id": b.rid, "version": 1})
    b.store.admit(CONTROLLER, rec, b"def test_more():\n    assert True\n", critical=False, approved_criteria=[b.crit],
                  obligation={"id": "TO-ADD", "criteria": [b.crit], "contract": {"polarity": "POSITIVE"}})
    assert checks(b).obligations(b.task).outcome != "PASS"
    assert not any(e["current"] for e in checks(b).evidence(b.task))


def test_merge_checks_fail_closed_on_what_they_cannot_read(b):
    b.design()
    c = checks(b)
    t = b.task                                       # VERIFYING, no obligation set, no verification job yet
    assert c.task(t)["candidate"] is None and c.obligations(t).outcome == "FAIL" and c.evidence(t) == []
    assert c.undeclared_dependencies(t) and "fail closed" in c.undeclared_dependencies(t)[0]
    ok, why, ref = c.product_validation(t, "t" * 40)  # the design declares interfaces, no product validation composed
    assert not ok and "fail closed" in why and ref is None
    unknown = "tsk_01J00000000000000000000077"
    assert c.task(unknown) == {} and c.obligations(unknown).outcome == "FAIL" and c.trajectory_open(unknown)
    # no evidence store: nothing resolves
    assert checks(b, evidence_store_of=lambda pid: None).obligations(t).outcome == "FAIL"


def test_merge_checks_report_monitor_findings_and_a_library_only_design(b):
    p = b.p.proj("task", b.task)
    log = list(thaw(p.data.get("monitor_audit")) or [])            # the controller's PASS audit of the current run kept
    b.p.eng.record_data("task", b.task, {"monitor_audit": [*log, {"run_id": "run_x", "pattern_set": "ps-1", "outcome": "FAIL"}]},
                        expected_version=p.version, project_id=b.p.prj, actor=dict(CONTROLLER), note="monitor")
    c = checks(b)
    assert c.trajectory_open(b.task) == ["run_x: ps-1 FAIL"]
    ok, why, _ = c.product_validation(b.task, "t" * 40)               # no design record at all
    assert not ok and "fail closed" in why
    comp = compilation(b.p.prj, b.rid, [("TO-ADD", 2, [b.crit])])
    # CP23 setup: the shared template's interface is now an HTTP operation (routable); this check needs the K5
    # example's UI view, so the design declares it here
    comp["interfaces"] = [dict(i, kind="UI_VIEW") for i in comp["interfaces"]]
    IF.manual_design(b.p, comp, review=False)
    ok, why, _ = c.product_validation(b.task, "t" * 40)               # the example design has a UI view
    assert not ok and "UI_VIEW" in why
    comp = compilation(b.p.prj, b.rid, [("TO-ADD", 2, [b.crit])])
    comp["interfaces"] = [dict(i, kind="LIBRARY_API") for i in comp["interfaces"]]
    IF.manual_design(b.p, comp, review=False)
    ok, why, _ = c.product_validation(b.task, "t" * 40)
    assert ok and "no product interface" in why


def test_a_controller_composed_with_merge_checks_refuses_an_unverified_task(b, tmp_path):
    repo = TIC.Repo(tmp_path / "h")
    ctl = IntegrationController(repo.host, checks(b), engine=b.p.eng, project_id=b.p.prj, open_incident=list().append)
    sha = repo.commit("work", {"calc/x.py": "X = 1\n"})
    mr = ctl.request(b.task, {"source_branch": "task/x", "target_branch": "main", "commit": sha}, requester=TIC.BUILDER)
    E, _ = ctl.merge_decision(mr)
    assert any("not SUCCEEDED" in e for e in E) and any("frozen" in e for e in E) and any("J03" in e for e in E)
    assert ctl.project_requests().keys() == {mr}
