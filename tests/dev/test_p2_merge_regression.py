"""S2.8.2 through the integration controller (phase 2; FR-VR-37, K04): two branches of a real product each pass alone, and the
combination regresses. The IntegrationWorker verifies the exact merge tree, runs the MERGE_CANDIDATE session of that tree in the
Docker product sandbox with the browser adapter (journeys, checks, exploratory job) and the controller refuses the merge; the
target branch does not move and the defect becomes a persisted ticket with its regression scenario. A clean branch merges.

TRUST ANCHORS: the session is bound to the merge tree the controller computed on the host, never a tree a branch names; the
refusal is read again from the persisted session. Probe ABSENT: before a manifest is registered nothing is authorised."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

from asmh.core.api import new_id
from asmh.sched.integration.worker import IntegrationWorker
from asmh.verify.phase2_product import Phase2Product
from asmh.verify.product_loop import ProductValidation
from tests.dev import test_integration_controller as TIC
from tests.dev import test_product_validation as TPV
from tests.dev.test_integration_controller import World, task
from tests.dev.test_integration_worker import job
from tests.dev.test_verify_test_jobs import compilation

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_merge_tree_regression import repository  # noqa: E402
from test_product_runtime import SERVICES, git, needs_grader  # noqa: E402
from tests.dev.seeded_archive import write_case  # noqa: E402

CLOCK = "2026-12-24T08:00:00Z"
REQ = "req_01J00000000000000000000001"


def world(tmp_path):
    w = World(tmp_path)
    r = repository(tmp_path / "product")
    for ref in ("a:main", "b:b", "c:c"):                    # a is merged already; b and c are candidates made from the old main
        src, dst = ref.split(":")
        git(r["repo"], "push", "-q", "-f", str(w.repo.host.repo), f"{r[src]}:refs/heads/{dst}")
    comp = compilation(TIC.PRJ, REQ, [("TO-ADD", 2, [f"{REQ}.AC1"])])
    comp["interfaces"] = [dict(i, kind="UI_VIEW") for i in comp["interfaces"]]
    w.engine.put_record("design_compilation", new_id("art"), {"project_id": TIC.PRJ, "content": comp}, project_id=TIC.PRJ,
                        actor={"id": "designer", "kind": "human"}, idempotency_key=new_id("evt"))
    roles = lambda i: TPV.ROLES.get(i, ())  # noqa: E731
    pv = ProductValidation(w.engine, lambda: CLOCK, services_of=lambda pid: SERVICES, human_roles=roles, workdir=tmp_path,
                           phase2=Phase2Product(w.engine, lambda: CLOCK, human_roles=roles))
    w.ctl.checks.product_validation = lambda t, tree: pv.merge_check(TIC.PRJ)(t, tree)
    return w, r, pv, IntegrationWorker(lambda pid: w.ctl, w.svc, job_of=job, clock=lambda: CLOCK, product=pv)


def register(pv):
    m = copy.deepcopy(TPV.real_manifest())
    for j in m["journeys"] + m["checks"]:
        j["criteria"] = []                                  # this world has no requirement entities
    reg = pv.registry(TIC.PRJ)
    reg.attest_obligations(m["journeys"] + m["checks"], TPV.QA)
    reg.register(m, pv.requirements(TIC.PRJ), produced_by=TPV.AGENT)


@needs_grader
@pytest.mark.parametrize("branch, action", [("b", "REFUSED"), ("c", "MERGED")])
def test_the_controller_decides_on_the_running_merge_tree(tmp_path, branch, action):
    w, r, pv, wk = world(tmp_path)
    t = task()
    mr = w.request(t, r[branch], branch)
    w.facts.ok(t, r[branch])
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "WAITING" and "QA registers" in a["reason"], a
    assert w.ctl.requests[mr].integration.outcome == "PASS"            # the compile and unit side of the merge tree is green
    register(pv)
    (a,) = wk.work(TIC.PRJ)
    tree = w.ctl.requests[mr].integration.record["tree"]
    assert tree == r[f"tree_{branch}"]
    s = pv.current_merge_session(TIC.PRJ, tree)
    svc = pv.service(TIC.PRJ)
    assert s.record["comparisons"]["candidate_alone"]["verdict"] == "PASS"                    # the branch passes alone
    write_case("regression_after_integration" if action == "REFUSED" else "control-clean-merge", service=svc, session=s,
               engine=w.engine, repo=r["repo"])
    if action == "REFUSED":
        assert a["action"] == "REFUSED" and any("K04" in x and "FAIL" in x for x in a["reasons"]), a
        assert "REGRESSION_AFTER_INTEGRATION" in {svc.tickets[x].record["class"] for x in s.record["defect_tickets"]}
        suite = pv.phase2.suite(TIC.PRJ)
        assert {svc.tickets[x].record["regression_test"] for x in s.record["defect_tickets"]} <= set(suite.entries)
        assert w.repo.host.head("main") == r["a"] and w.ctl.requests[mr].intent is None
        return
    assert a["action"] == "AUTHORISED", (a, s.record["reasons"])
    w.d.drain()
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "MERGED" and w.repo.host.tree_of(w.repo.host.head("main")) == tree
