"""CR-0013 at C's K1 boundaries (workstream A's overlay; S1.6.6): a task_graph.update whose body carries the
planner's capability list and SR-24 candidates passes the run endpoint's and the shim's message checks (frozen
envelope without those members + the full body against the overlay, asmh.sched.api.split_planning_proposal); a body
the overlay refuses (a capability claiming VERIFIED) is refused at both, and every other message is checked as
before."""
import json
from pathlib import Path

import pytest

from asmh.adapters.api import RunEndpoints, Shim, ShimConfig
from asmh.core.api import InMemoryStateStore, ValidationError, new_id
from tests.dev.k1_support import Clock, Decider, Runs, Sink
from tests.dev.test_k1_shim import Wire

ROOT = Path(__file__).resolve().parents[2]
SIG = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
       "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}


def body(status=None):
    b = json.loads((ROOT / "asmh/schemas/examples/proposals/task-graph-update/valid-min.json").read_text())
    cap = {"id": "CAP-1", "name": "approve expense", "requirement_refs": [{"id": new_id("req"), "version": 1}]}
    if status:
        cap["status"] = status
    return {**b, "capabilities": [cap], "planning_cycle": {"candidates": [
        {"objective": "o1", "class": "GROWTH", "capability": "CAP-1", "signals": dict(SIG)}]}}


@pytest.fixture
def env(tmp_path):
    clock = Clock()
    runs = Runs(clock)
    v = runs.add()
    sink = Sink()
    ep = RunEndpoints(store=InMemoryStateStore(), runs=runs, sink=sink, policy=Decider(), clock=clock)
    cfg = ShimConfig(run_id=v.run_id, task_id=v.task_id, project_id=v.project_id, lease_id=v.lease_id,
                     fencing_token=v.fencing_token, workspace=tmp_path, idle_s=60, absolute_s=600,
                     output_cap_tokens=50)
    yield {"v": v, "ep": ep, "sink": sink, "shim": Shim(cfg, Wire(ep, f"tok-{v.run_id}"), stop_runtime=lambda: None)}
    ep.close()


def message(v, b, kind="task_graph.update"):
    return {"proposal_id": new_id("prp"), "run_id": v.run_id, "lease_id": v.lease_id,
            "fencing_token": v.fencing_token, "idempotency_key": f"{v.run_id}:{new_id('evt')}",
            "task_id": v.task_id, "kind": kind, "target": {"entity": "task"}, "body": b}


def test_planning_members_pass_the_endpoint_and_a_verified_claim_is_refused_there(env):
    v, ep = env["v"], env["ep"]
    ok = message(v, body())
    r = ep.handle("proposals", v.run_id, token=f"tok-{v.run_id}", idempotency_key=ok["idempotency_key"], body=ok)
    assert r.status == 202 and r.body["status"] == "ACCEPTED", r.body
    bad = message(v, body(status="VERIFIED"))
    r = ep.handle("proposals", v.run_id, token=f"tok-{v.run_id}", idempotency_key=bad["idempotency_key"], body=bad)
    assert r.status == 400, r.body
    assert any(i.get("keyword") == "cr-0013" and "DESCOPED" in i["message"] for i in r.body["issues"]), r.body
    # the frozen envelope still applies to everything else: an unknown body member of another kind is refused
    other = message(v, {"capabilities": []}, kind="memory.propose")
    r = ep.handle("proposals", v.run_id, token=f"tok-{v.run_id}", idempotency_key=other["idempotency_key"], body=other)
    assert r.status == 400
    assert [c[2] for c in env["sink"].calls if c[0] == "proposal"] == [ok["proposal_id"]]


def test_the_shim_sends_planning_members_and_refuses_a_verified_claim_locally(env):
    ack = env["shim"].propose("task_graph.update", {"entity": "task"}, body())
    assert ack["status"] == "ACCEPTED"
    with pytest.raises(ValidationError) as e:
        env["shim"].propose("task_graph.update", {"entity": "task"}, body(status="VERIFIED"))
    assert any(i["keyword"] == "cr-0013" for i in e.value.extensions["issues"])
    assert len([c for c in env["sink"].calls if c[0] == "proposal"]) == 1


def test_the_sandbox_side_check_agrees_with_workstream_a_split():
    """The shim cannot import the control plane in the sandbox, so C's check is self-contained; it must judge every
    message as A's split_planning_proposal does."""
    from asmh.adapters.sdk import PLANNING_MEMBERS, message_issues, proposal_message_issues
    from asmh.sched.api import PLANNING_MEMBERS as A_MEMBERS
    from asmh.sched.api import split_planning_proposal
    assert tuple(PLANNING_MEMBERS) == tuple(A_MEMBERS)
    run = "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"
    for b in (body(), body(status="VERIFIED"), {**body(), "capabilities": "x"},
              {k: v for k, v in body().items() if k != "planning_cycle"}):
        msg = {"proposal_id": "prp_01ARZ3NDEKTSV4RRFFQ69G5FAV", "run_id": run, "lease_id": "l", "fencing_token": 1,
               "idempotency_key": run + ":k", "task_id": "tsk_01ARZ3NDEKTSV4RRFFQ69G5FAV", "kind": "task_graph.update",
               "target": {"entity": "task"}, "body": b}
        env, extra = split_planning_proposal(msg)
        mine = proposal_message_issues("events/proposal", msg)
        theirs = message_issues("events/proposal", env) + list(extra)
        assert bool(mine) == bool(theirs), (b, mine, theirs)
        assert sorted(i["message"] for i in mine if i.get("keyword") == "cr-0013") == sorted(extra)
