"""A's fourth cold review of checkpoint 21, workstream D findings.

N4-03 (P2): several merge requests per task are allowed and the worker walks them in id order. An older request whose
commit is no longer the task's candidate was refused (the commit is not the frozen candidate, or its branch moved) and
`_refused` ran T20 on the task, which by then held a NEW verified candidate, using one of the integration returns. Now
such a request is SUPERSEDED (closed with the reason, no T20, no return counted); only a refusal of the task's CURRENT
candidate goes back to planning. And refusal_kind reads each reason's code, never its wording.

N4-04 (P3): criteria_texts is required by every routing call (None is refused, {} says there are none), and every
D gate passes the approved texts: product qualification, the CR-0024 analysis (analyse / analyse_test) and the
protected_test.submit committer (criteria_texts_of port). asmh.verify.api exports criteria_texts.

N4-07 (P3): record_vacuity bound the result to the body digest only and VacuityRun.result was writable. Now the job
carries the binding of the test it was made for (record and body) and a single-use ticket of the store that issued it;
run() keeps the port, launch settings and executor; result is read-only; the store writes the binding."""
from __future__ import annotations

import ast
import json
import pickle
from dataclasses import replace
from pathlib import Path

import pytest

from asmh.core.api import Conflict, PolicyDenied, Unavailable, thaw
from asmh.sched.integration.controller import (PLAN, REASON_KINDS, WAIT, MergeSuperseded, refusal_kind)
from asmh.verify import api as verify_api
from asmh.verify.api import Reason
from asmh.verify.capabilities import design_routes, obligation_route, route_problem_for_test, unroutable
from asmh.verify.protected_store import CONTROLLER, VacuityRun
from asmh.verify.service import ExecutorUnavailable
from tests.dev import test_verify_protected_store as PS
from tests.dev.test_cp20_capability_routes_complete import comp, ob
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_controller import A, BUILDER, PRJ, Facts, IntegrationController, Repo, task
from tests.dev.test_merge_path_integrated import m  # noqa: F401 (fixture)
from tests.dev.test_verify_proposals import Ports, submit
from tests.dev.test_verify_service import needs_grader
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS  # CP23 setup: approved, needless criterion texts

ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------------------------------- N4-03
def _world(tmp_path):
    repo, facts = Repo(tmp_path), Facts()
    ctl = IntegrationController(repo.host, facts.checks(), engine=None, project_id=PRJ, open_incident=list().append)
    t = task()
    ca = repo.commit("a", A)
    mr = ctl.request(t, {"source_branch": "a", "target_branch": "main", "commit": ca}, requester=BUILDER)
    return ctl, facts, t, ca, mr


def test_a_request_for_a_commit_that_is_no_longer_the_task_candidate_is_superseded_not_refused(tmp_path):
    ctl, facts, t, ca, mr = _world(tmp_path)
    facts.tasks[t] = {"state": "SUCCEEDED", "candidate": "f" * 40}          # a rebuild produced a newer candidate
    assert "current candidate is ffffffffffff" in ctl.superseded(mr)
    with pytest.raises(MergeSuperseded) as e:
        ctl.authorise(mr)
    assert isinstance(e.value, PolicyDenied)
    r = ctl.requests[mr]
    assert r.status == "SUPERSEDED" and r.intent is None and "current candidate" in r.refusal[0]


@pytest.mark.parametrize("state", ["CANCELLED", "INVALIDATED", "FAILED_TERMINAL"])
def test_a_request_of_a_task_that_ended_unmerged_is_superseded(tmp_path, state):
    ctl, facts, t, ca, mr = _world(tmp_path)
    facts.tasks[t] = {"state": state, "candidate": ca}
    with pytest.raises(MergeSuperseded):
        ctl.authorise(mr)
    assert ctl.requests[mr].status == "SUPERSEDED"


def test_a_request_of_the_current_candidate_or_of_a_task_without_one_is_not_superseded(tmp_path):
    ctl, facts, t, ca, mr = _world(tmp_path)
    facts.tasks[t] = {"state": "SUCCEEDED", "candidate": ca}
    assert ctl.superseded(mr) is None
    facts.tasks[t] = {"state": "RUNNING", "candidate": None}                  # rebuilding: not decided yet
    assert ctl.superseded(mr) is None
    ctl.supersede(mr, "x")
    assert ctl.requests[mr].status == "SUPERSEDED"
    ctl.supersede(mr, "again")                                               # only an open request is closed
    assert ctl.requests[mr].refusal == ["x"]


@needs_grader
def test_the_worker_closes_a_superseded_request_without_returning_the_task_to_planning(m):  # noqa: F811
    real = m.ctl.checks.task
    m.ctl.checks = replace(m.ctl.checks, task=lambda t: dict(real(t) or {}, candidate="f" * 40))
    (a,) = m.round()
    assert a["action"] == "SUPERSEDED" and "current candidate" in a["reasons"][0], a
    assert m.ctl.requests[m.mr].status == "SUPERSEDED"
    t = m.b.p.proj("task", m.b.task)
    assert t.state == "SUCCEEDED" and "integration_refusal" not in thaw(t.data)
    with m.b.p.store.read() as u:
        assert list(u.projections.list("record:integration_return")) == []
    assert m.round() == []                                                   # closed: not walked again


def _reason_codes(path: Path) -> set[str]:
    out = set()
    for n in ast.walk(ast.parse(path.read_text())):
        if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "Reason":
            for a in n.args[:1]:
                if isinstance(a, ast.Constant):
                    out.add(a.value)
                elif isinstance(a, ast.IfExp):
                    out |= {x.value for x in (a.body, a.orelse) if isinstance(x, ast.Constant)}
                elif isinstance(a, ast.BoolOp):
                    out |= {x.value for x in a.values if isinstance(x, ast.Constant)}
    return out


def test_every_reason_code_the_merge_decision_can_meet_is_classified():
    """A new code must be classified on purpose (a missing one would silently WAIT)."""
    files = ["asmh/sched/integration/controller.py", "asmh/verify/integration.py", "asmh/verify/product_validation.py",
             "asmh/verify/product_loop.py", "asmh/sched/phase2_gates.py", "asmh/release/merge_licences.py"]
    codes = set().union(*(_reason_codes(ROOT / f) for f in files)) - {"J03_CURRENT"}
    assert codes and codes <= set(REASON_KINDS), sorted(codes - set(REASON_KINDS))
    # what the repository host says (HOST_*) is held by test_p3_merge_path_host.py
    assert {k for k, v in REASON_KINDS.items() if v == PLAN and not k.startswith("HOST_")} == {
        "OBLIGATIONS_FAIL", "J03_FAILED", "UNDECLARED_DEPENDENCIES", "DEPENDENCIES_NOT_ADMITTED",
        "CONSTRAINT_GRAPH_FAIL", "PV_SESSION_FAILED", "EVIDENCE_NOT_PASS",
        "QUALITY_TARGET_MISSED",                                   # S2.2.3 (phase 2): a measured target the candidate misses
        "QUALITY_TREE_NOT_MEASURABLE", "CONSTRAINT_TREE_UNREADABLE",       # phase 2: a tree only the builder can make readable
        "LICENSED_CODE_COPIED",                                    # S4.5.4 (phase 4): the candidate holds a copy of licensed code
        "ARCHITECTURE_RULE_BROKEN"}                                # CR-0078: this change breaks an accepted architecture rule


def test_a_reason_is_its_text_everywhere_but_keeps_its_code_in_process():
    r = Reason("J03_FAILED", "J03: integration verification of the merge tree is FAIL")
    assert r == "J03: integration verification of the merge tree is FAIL" and json.dumps([r]) == json.dumps([str(r)])
    assert pickle.loads(pickle.dumps(r)).code == "J03_FAILED" and refusal_kind(r) == PLAN
    assert refusal_kind(Reason("J03_FAILED", "reworded")) == PLAN and refusal_kind(str(r)) == WAIT


# ---------------------------------------------------------------------------------------------------- N4-04
RESTART = {"then": "after the product restarts the item is still listed"}


@pytest.mark.parametrize("call", [
    lambda: obligation_route(ob(), comp()),
    lambda: obligation_route(ob(), comp(), criteria_texts=None),
    lambda: design_routes({"interfaces": comp()["interfaces"], "test_obligations": [ob()]}),
    lambda: unroutable({"interfaces": comp()["interfaces"], "test_obligations": [ob()]}, criteria_texts=None),
    lambda: route_problem_for_test({"mode": "BLACK_BOX"}, ob(), comp()),
])
def test_routing_without_criteria_texts_is_refused(call):
    with pytest.raises(TypeError):
        call()


def test_the_criteria_texts_reader_is_exported():
    assert "criteria_texts" in verify_api.__all__ and callable(verify_api.criteria_texts)


def test_the_cr0024_analysis_routes_with_the_criteria_texts():
    from asmh.verify import test_analysis as TA
    o = ob()
    texts = {c: RESTART for c in o.get("criteria") or ()}
    assert texts, "fixture obligation covers no criterion"
    rec = {"mode": "BLACK_BOX", "obligation_id": o["id"]}
    body = b"def test_x():\n    assert 1 == 1\n"
    with pytest.raises(TypeError):
        TA.analyse(rec, body, o, comp())
    ok = TA.analyse(rec, body, o, comp(), criteria_texts=NEUTRAL_TEXTS)["checks"]["route"]
    bad = TA.analyse(rec, body, o, comp(), criteria_texts=texts)["checks"]["route"]
    assert ok["ok"] is True and bad["ok"] is False and "restart" in bad["detail"]


def test_the_store_analysis_needs_the_criteria_texts():
    s = PS.store()
    h = PS.admit(s)
    with pytest.raises(TypeError):
        s.analyse_test(CONTROLLER, h, obligation=PS.obligation(), compilation={"interfaces": []})


def _submit_comp():
    return {"interfaces": [], "test_obligations": [dict(PS.obligation(), tier=1)]}


def test_submit_with_a_compilation_and_no_criteria_texts_port_is_refused_fail_closed():
    with pytest.raises(Unavailable):
        submit(Ports(), compilation_of=lambda pid: _submit_comp())
    with pytest.raises(Unavailable):
        submit(Ports(), compilation_of=lambda pid: _submit_comp(), criteria_texts_of=lambda pid: None)


def test_submit_routes_with_the_approved_criteria_texts():
    ack = submit(Ports(), compilation_of=lambda pid: _submit_comp(), criteria_texts_of=lambda pid: {})
    assert ack
    with pytest.raises(PolicyDenied, match="restart"):
        submit(Ports(), compilation_of=lambda pid: _submit_comp(),
               criteria_texts_of=lambda pid: {PS.CRIT: RESTART, PS.CRIT2: RESTART, PS.CRIT_B: RESTART})


# ---------------------------------------------------------------------------------------------------- N4-07
class _Unavailable:
    def identity(self):
        raise ExecutorUnavailable("no sandbox here")

    def blackbox(self, *a, **kw):
        raise ExecutorUnavailable("no sandbox here")

    pytest = blackbox


class _Named(_Unavailable):
    def identity(self):
        return {"image": "runner", "image_id": "sha256:" + "1" * 64}


def test_the_result_is_bound_to_the_test_port_and_executor_and_is_read_only():
    s = PS.store()
    h = PS.admit(s, PS.ptest(mode="BLACK_BOX"))
    job = s.vacuity_job(CONTROLLER, h)
    assert isinstance(job, VacuityRun)
    with pytest.raises(AttributeError):
        job.result = {"status": "OK"}
    job.run(_Named(), port=9090, launch_env={"PORT": "9090"})
    got = s.record_vacuity(CONTROLLER, job)
    b = got["binding"]
    assert b["test"] == job.binding and b["port"] == 9090 and b["launch_env"] == {"PORT": "9090"}
    assert b["executor"]["identity"]["image_id"].startswith("sha256:") and b["executor_digest"].startswith("sha256:")
    assert b["result_digest"].startswith("sha256:") and got["status"] == "UNAVAILABLE"
    assert s._tests[h].notes["vacuity"] == got


def test_a_changed_record_since_the_job_is_refused_even_with_the_same_body():
    s = PS.store()
    h = PS.admit(s, PS.ptest(mode="BLACK_BOX"))
    job = s.vacuity_job(CONTROLLER, h)
    job.run(_Unavailable(), port=8080)
    s._tests[h].record = dict(s._tests[h].record, launch={"settings": {"PORT": "9090"}})   # same body, other test
    with pytest.raises(Conflict, match="record or body changed"):
        s.record_vacuity(CONTROLLER, job)
    assert "vacuity" not in s._tests[h].notes


def test_a_job_of_another_store_or_used_twice_is_refused():
    s1, s2 = PS.store(), PS.store()
    h1 = PS.admit(s1)
    PS.admit(s2)
    job = s1.vacuity_job(CONTROLLER, h1)
    job.run(_Unavailable(), port=8080)
    with pytest.raises(Conflict, match="not issued by this store"):
        s2.record_vacuity(CONTROLLER, job)
    job2 = s1.vacuity_job(CONTROLLER, h1)
    job2.run(_Unavailable(), port=8080)
    s1.record_vacuity(CONTROLLER, job2)
    with pytest.raises(Conflict):
        s1.record_vacuity(CONTROLLER, job2)
