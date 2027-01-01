"""Decision 11 (SEC-08; FR-IN-03, FR-POL-10): the K4 API and the `asmh` CLI on the composed control plane do what the
frozen contract says, per role and per command. Every success is also checked against the operation's K5 schema by
k4_conformance.py (on for the whole suite)."""
from __future__ import annotations

import io
import json

import pytest

from asmh.api.cli import COMMANDS, main as cli
from asmh.api.http import serve_in_thread
from asmh.api.server import human_operations
from asmh.core.api import new_id, thaw
from asmh.policy.api import ApiAuthorizer, HumanToken, openapi
from tests.dev import test_integration_flow as IF
from tests.dev.k4_conformance import expected, problems
from tests.dev.test_api_authz import KEY, concrete
from tests.dev.test_integration_flow import evidence, producer, signer, store, verifier  # noqa: F401

HUMAN = human_operations()
PRJ = "prj_01J00000000000000000000000"
ORG = {"org_admin", "auditor", "operator"}


@pytest.mark.parametrize("role", sorted(openapi()["x-asmh-roles"]))
def test_every_role_reaches_exactly_the_operations_the_contract_gives_it(role):
    from asmh.core.api import ValidationError
    from asmh.policy.api import Forbidden
    az = ApiAuthorizer(current_fencing=lambda r: None, record_role=lambda *a: "security_approver")
    tok = HumanToken("pat", frozenset({role}), {PRJ: frozenset({role})})
    for op in HUMAN:
        try:
            az.authorize(op.method, concrete(op), tok, headers=KEY, body={})
            admitted = True
        except ValidationError:                                  # the body is read only after the role was admitted
            admitted = True
        except Forbidden:
            admitted = False
        asked = op.roles or {"security_approver"}                # the role the approval itself names
        assert admitted is (role in asked), (op.method, op.path)


class Desk:
    """The CLI of one person on a composed plane, over HTTP."""

    def __init__(self, p, roles=("owner",)):
        self.p, self.tokens = p, {}
        self.token("t-olivia", IF.OWNER["id"], *roles)
        self.app = p.cp.api(verify_token=self.tokens.get)
        self.srv, self.url = serve_in_thread(self.app)

    def token(self, name, who, *roles):
        self.tokens[name] = HumanToken(who, project_roles={self.p.prj: frozenset(roles)})

    def __call__(self, *argv, body=None, token="t-olivia", ok=True):
        out = io.StringIO()
        code = cli(["--url", self.url, "--token", token, *argv, *(["--body", json.dumps(body)] if body is not None else [])],
                   out=out)
        got = json.loads(out.getvalue())
        assert (code == 0) is ok, got
        return got

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def desk(store, evidence):  # noqa: F811
    p = IF.Platform(store, evidence=evidence)
    p.rid, p.impl = IF.to_implementation(p)
    p.tick()
    tok = IF.run_task(p, p.impl)
    p.fire("task", p.impl, "T06", IF.RUNTIME, token=tok)
    IF.verify(p, p.impl, "PASS", candidate=IF.C2)
    p.fire("task", p.impl, "T12", IF.VERIFIER)
    d = Desk(p)
    yield d
    d.close()


def test_a_person_reads_the_whole_project_from_the_command_line(desk):
    d, p = desk, desk.p
    assert [x["id"] for x in d("projects", "list")] == [p.prj]
    project = d("projects", "get", p.prj)
    assert project["lifecycle_state"] == "IMPLEMENTATION"
    (req,) = d("requirements", "list", p.prj)
    assert d("requirements", "get", p.prj, p.rid, str(req["version"])) == req
    tasks = {t["id"]: t for t in d("tasks", "list", p.prj)}
    assert tasks[p.impl] == d("tasks", "get", p.prj, p.impl) and tasks[p.impl]["state"] == "SUCCEEDED"
    raw = thaw(p.proj("task", p.impl).data)
    assert {"lease_token", "obligation_set"} & set(raw) and not {"lease_token", "obligation_set"} & set(tasks[p.impl])
    run = d("runs", "get", p.prj, raw["current_run_id"])
    assert run["id"] == raw["current_run_id"] and "lease_token" not in run
    asked = d("approvals", "list", p.prj)
    assert {"SPEC", "REVIEW"} <= {a["kind"] for a in asked} and not any("decision_binding" in a for a in asked)


def test_the_evidence_and_the_trace_of_a_requirement_are_read_and_validated(desk):
    d, p = desk, desk.p
    p.cp.trace_maintainer().step(p.prj)
    eid = p.proj("task", p.impl).data["obligation_set"]["observed"][0]["evidence_id"]
    assert d("evidence", "get", p.prj, eid)["result"]["outcome"] == "PASS"                    # before: 503, never wired
    assert d("evidence", "get", p.prj, new_id("evd"), ok=False)["status"] == 404
    whole = d("trace", "query", p.prj)
    assert whole["links"] and all(lk["status"] in ("VALIDATED", "PROPOSED", "STALE", "REJECTED") for lk in whole["links"])
    crit = f"{p.rid}.AC1"
    up = d("trace", "query", p.prj, "--query", f"from=CRITERION:{crit}", "--query", "direction=upstream")
    assert eid in {n["id"] for n in up["nodes"]} and up["nodes"] != []                        # the evidence verifies it
    down = d("trace", "query", p.prj, "--query", f"from=CRITERION:{crit}", "--query", "direction=downstream")
    assert eid not in {n["id"] for n in down["nodes"]}
    assert d("trace", "query", p.prj, "--query", "from=CRITERION:none", ok=False)["status"] == 404
    assert d("trace", "query", p.prj, "--query", "direction=upstream", ok=False)["status"] == 400
    assert d("trace", "query", p.prj, "--query", f"from=CRITERION:{crit}", "--query", "direction=up", ok=False)["status"] == 400
    # the independent report (S2.5.2, composed from phase 2): none was made here, which is said, never a half-filled report. One that
    # was made is read over the same route in test_p2_lane_b_composed
    late = d("trace", "validation", p.prj, ok=False)
    assert late["status"] == 404 and "no integrated, verified product tree" in late["detail"], late


def test_what_an_approval_is_about_is_read_as_the_artifact_it_binds(desk):
    d, p = desk, desk.p
    seen = set()
    for a in d("approvals", "list", p.prj):
        kind, _, aid = a["scope"]["target"].partition("/")
        if a["kind"] == "REVIEW" and kind == "artifact":
            art = d("artifacts", "get", p.prj, aid)                                           # before: 404
            assert art["artifact_digest"] in a["binds"]["artifact_digests"] and art["kind"] == "TYPED_RECORD"
            seen.add(art["artifact_schema"].rsplit("/", 1)[1])
    assert "design-compilation.schema.json" in seen
    link = d("requirements", "list", p.prj)[0].get("elicitation_report")
    if link:
        assert d("artifacts", "get", p.prj, link["artifact_id"])["artifact_digest"] == link["digest"]
    ref = d("projects", "get", p.prj)["request_ref"]
    assert d("artifacts", "get", p.prj, ref["artifact_id"])["artifact_digest"] == ref["digest"]
    # a record that is no artifact for people, or another project's, stays unknown
    with p.cp.store.read() as u:
        other = [x for x in u.projections.list() if x.entity_type.startswith("record:") and x.data.get("project_id") == p.prj
                 and x.entity_type in ("record:trace_link", "record:gate_status", "record:run_context", "record:sandbox")]
    for x in other[:3]:
        if x.entity_id.replace("_", "").replace("-", "").isalnum():
            assert d("artifacts", "get", p.prj, x.entity_id, ok=False)["status"] == 404


def test_events_continue_after_the_last_one_read_and_an_unknown_parameter_is_refused(desk):
    d, p = desk, desk.p
    evs = d("events", "list", p.prj)
    assert [e["seq"] for e in evs] == sorted(e["seq"] for e in evs) and len(evs) > 10
    from asmh.core.eventlog import event_hash
    assert all(event_hash(e) == e["hash"] for e in evs)               # whole, so that the reader can check the chain
    cut = evs[-3]["seq"]
    assert [e["seq"] for e in d("events", "list", p.prj, "--query", f"afterSeq={cut}")] == [e["seq"] for e in evs[-2:]]
    assert d("events", "list", p.prj, "--query", "afterSeq=x", ok=False)["status"] == 400
    # before: `after` was read and the contract's afterSeq ignored, so every page was the first one
    assert "no query parameter after" in d("events", "list", p.prj, "--query", "after=5", ok=False)["detail"]
    d.token("t-carl", "carl", "contributor")
    assert d("events", "list", p.prj, token="t-carl", ok=False)["status"] == 403


def test_a_command_value_reaches_the_api_as_it_was_typed(desk):
    """A `&` or `#` in a query value was sent as it stood: the value was cut, or named another parameter."""
    d, p = desk, desk.p
    assert "CRITERION:a&direction=downstream" in d("trace", "query", p.prj, "--query", "from=CRITERION:a&direction=downstream",
                                                   ok=False)["detail"]


def test_the_check_itself_sees_a_wrong_status_shape_and_field():
    path = "/v1/projects/{projectId}/tasks"
    assert problems("GET", path, 200, []) == []
    assert problems("GET", path, 202, []) and problems("GET", path, 200, {"items": []}) and problems("GET", path, 200, [{"id": 1}])
    for op in HUMAN:
        assert expected(op.method, op.path), op.path
    assert len(COMMANDS) == len(HUMAN)
