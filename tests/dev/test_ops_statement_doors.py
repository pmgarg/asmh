"""How a person states which test shows that a reported vulnerability is gone (S6.2.3, FR-OP-07): through the API as a request, and as a signed answer in the
signing round. Both end in the same call, Operations.state_test, which reads the role from the plane's directory.

STAND-INS, by name: the release path and the protected tests of tests/dev/ops_world.py; the design in force is a list of obligation ids."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, ReadView, new_id, thaw
from asmh.ops import api as ops
from asmh.policy.api import Directory, HumanToken
from asmh.sched.phase2_statements import Statements
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_statements_composed as SC
from tests.dev.k5_fixtures import k5_entity, k5_project
from tests.dev.ops_world import SVC, StandInRelease, StandInTests
from tests.dev.test_p2_internal_review_round_routes import OWNER, Round

SAID = {"obligation_id": "TO-9", "reason": "it reads another user's sum"}


@pytest.fixture
def plane(phase6_data):
    people = {**{k: dict(v) for k, v in IF.DIRECTORY.principals.items()}, "quinn": {"kind": "human", "roles": ["contributor", "qa"]},
              "carl": {"kind": "human", "roles": ["contributor"]}, OWNER: {"kind": "human", "roles": ["owner", "reviewer"]}}
    p = IF.Platform(InMemoryStateStore(), directory=Directory(people), enabled_phase=6)
    p.prj = new_id("prj")
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c", data=k5_project(request_accepted=True, owner="olivia", risk_class="LOW"))
    tests, facts = StandInTests(), StandInRelease(p.clock)
    tests.now["TO-9"] = {"text": "a user sees only their own", "tests": ["t1"]}
    p.cp.compose_operations(ops.Operations(p.eng, facts=facts, evidence=None, clock=p.clock, waits=p.cp.waits, approvals=p.cp.approvals, tests=tests,
                                           roles=p.cp.directory.human_roles))
    p.cp._compilation = lambda pid: {"test_obligations": [{"id": "TO-8"}, {"id": "TO-9"}]}
    p.item = p.cp.operations.report_vulnerability(p.prj, reporter="a user", summary="sums can be read", severity="HIGH")
    return p


def record(p):
    with p.store.read() as u:
        return thaw(ReadView(u).projection("record:maintenance_item", p.item).data)


def test_the_api_takes_the_statement_of_a_person_in_the_role_qa_and_of_nobody_else(plane, monkeypatch):
    """AT-FR-OP-07."""
    monkeypatch.setitem(SC.TOKEN_ROLES, "quinn", {"contributor"})
    monkeypatch.setitem(SC.TOKEN_ROLES, "carl", {"contributor", "qa"})      # the token says so, the directory does not
    p, h = plane, SC.People(plane)
    st = p.cp.phase2.statements
    try:
        for who, item, body, why in (("carl", p.item, SAID, "role qa"), ("olivia", p.item, SAID, "role qa"), ("quinn", p.prj, SAID, "no maintenance item"),
                                     ("quinn", p.item, {**SAID, "obligation_id": "TO-8"}, "no test obligation"), ("quinn", p.item, [], "is an object")):
            code, r = h.run(who, "vulnerabilities", "test", p.prj, item, "--body", json.dumps(body))
            assert code == 0, r
            st.step(p.prj)
            state, said = h.result(r["id"])
            assert state == "REFUSED" and why in said, (who, said)
        assert "shown_by" not in record(p) and SC.asks(p) == []             # nobody is asked to approve another person's statement
        code, r = h.run("quinn", "vulnerabilities", "test", p.prj, p.item, "--body", json.dumps(SAID))
        st.step(p.prj)
        assert h.result(r["id"]) == ("APPLIED", "recorded as the statement of quinn")
        assert record(p)["shown_by"]["by"] == {"id": "quinn", "kind": "human"} and record(p)["shown_by"]["obligation"] == "TO-9"
    finally:
        h.close()


def test_the_signing_round_takes_it_as_a_signed_answer(plane, tmp_path):
    """AT-FR-OP-07: the question is put once the repair is planned; the signer's role qa is read from the directory, not from the key."""
    p = plane
    p.cp.operations.maintenance.round(p.prj)
    (task,) = record(p)["tasks"]
    p.eng.create("task", new_id("tsk"), project_id=p.prj, actor=SVC, idempotency_key="repair",
                 data=k5_entity("task", {"kind": "REPAIR", "role": "builder", "created_by": {"id": task, "kind": "agent_role"}}))
    p.cp.operations.maintenance.round(p.prj)
    r = Round(p, tmp_path)
    r.turn()
    assert r.asked()["REPORTED_VULNERABILITY_TEST"]["signer_roles"]
    r.answer("STATE it reads another user's sum", "2")
    r.turn()
    assert r.port.refused and "role qa" in r.port.refused[-1]["reason"] and "shown_by" not in record(p)
    p.cp.directory.principals[OWNER]["roles"] = ["owner", "reviewer", "qa"]
    r.answer("STATE it reads another user's sum", "7", "2")
    r.turn()
    said = record(p)["shown_by"]
    assert said["obligation"] == "TO-9" and said["by"]["id"] == OWNER and "(signed decision sha256:" in said["reason"]
    assert "REPORTED_VULNERABILITY_TEST" not in r.asked()
    p.cp.operations.maintenance.round(p.prj)
    assert p.cp.waits.record(p.prj, ops.REPORTED_TEST_WAIT)["status"] != "ESCALATED"


def test_a_plane_without_operations_refuses_and_asks_nothing():
    st = Statements(SimpleNamespace(operations=None))
    with pytest.raises(Exception, match="no operations component"):
        st._reported("prj", "art", SAID, {"id": "quinn", "kind": "human"})
