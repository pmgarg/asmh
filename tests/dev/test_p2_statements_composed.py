"""The human routes of phase 2 on the composed plane, through the real CLI and the HTTP API: the environment registry (S2.7.2)
and the review of a regression scenario (S2.8.3).

What they trust: the request record the API wrote for the authenticated caller, and the plane's own directory for the role.
Probed: a caller without the role, a token claiming a role the directory does not give, a denied and a self-approved
statement, a statement altered after the review was asked, one written past the API in somebody's name, malformed content, an
older statement after a newer registry, and accepting a statement as a product request."""
from __future__ import annotations

import io
import json

import pytest

from asmh.api.cli import main as cli
from asmh.api.http import serve_in_thread
from asmh.core.api import Conflict, InMemoryStateStore, PreconditionFailed, new_id, thaw
from asmh.policy.api import Directory, HumanToken
from asmh.sched.phase2_product import ProductDefects
from asmh.sched.phase2_trajectory import RegistryMissing
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_verify_service import needs_grader

V1 = "1" * 40  # the builds: a session names a full source commit

DIR = Directory({**{k: dict(v) for k, v in IF.DIRECTORY.principals.items()},
                 "carl": {"kind": "human", "roles": ["contributor"]}, "rita2": {"kind": "human", "roles": ["reviewer"]}})
TOKEN_ROLES = {"olivia": {"owner"}, "carl": {"contributor"}, "rita2": {"reviewer"}, "mallory": {"owner"}}
RULE = ("LAYERING", {"layers": [{"name": "core", "modules": ["app.core"]}, {"name": "web", "modules": ["app.web"]}]})
NO_PROD = [{"name": "production", "kind": "PRODUCTION", "production": "NONE"}]
PROD = [{"name": "production", "kind": "PRODUCTION", "hosts": ["app.example.com"]}]


class People:
    """Registered people and an authenticated stranger at the terminal, against the plane's own API."""

    def __init__(self, p):
        self.p = p
        tokens = {n: HumanToken(n, project_roles={p.prj: frozenset(r)}) for n, r in TOKEN_ROLES.items()}
        self.srv, self.url = serve_in_thread(p.cp.api(verify_token=tokens.get))

    def run(self, who, *argv):
        out = io.StringIO()
        code = cli(["--url", self.url, "--token", who, *argv], out=out)
        return code, json.loads(out.getvalue())

    def state(self, who, body):
        code, r = self.run(who, "environments", "state", self.p.prj, "--body", json.dumps(body))
        assert code == 0, r
        return r["id"]

    def result(self, rid):
        code, r = self.run("olivia", "requests", "status", self.p.prj, rid)
        assert code == 0, r
        return r["status"], r.get("result")

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def people():
    made = []

    def make(p):
        made.append(People(p))
        return made[-1]
    yield make
    for m in made:
        m.close()


def maintain(p):
    jobs = p.cp.maintenance(p.prj)
    p.clock.advance(hours=1)
    return jobs.run_due()


def asks(p, state="REQUESTED"):
    return [a for a in p.listing("approval") if a.state == state and a.data["subject"]["type"] == "human_statement"]


@pytest.fixture
def plane():
    p = IF.Platform(InMemoryStateStore(), directory=DIR, deployed_phase=2)
    real = p.cp.phase2.trajectory.register_environments                    # the fixture's owner states nothing here
    p.cp.phase2.trajectory.register_environments = lambda *a, **k: None
    IF.to_requirements(p)
    p.cp.phase2.trajectory.register_environments = real
    return p


# ---------------------------------------------------------------------------------------------------- environments
@needs_grader
def test_the_wait_of_t12_names_the_command_and_the_owners_command_ends_it(flow, people):  # noqa: F811
    f = flow(environments=None, tool_calls=[["bash", "-c", "ls"]])
    h = people(f.p)
    (a,) = f.verify()
    assert a["action"] == "AWAITING_HUMAN_REVIEW" and f"asmh environments state {f.p.prj} --body" in a["reason"]
    f.maintain()
    (w,) = [x for x in f.rows("persistent_wait") if x["key"] == "environment-registry"]
    assert "asmh environments state" in w["escalation"]["reason"] and "production\\\": \\\"NONE" not in w["escalation"]["reason"]
    said = a["reason"].split("--body '")[1].split("'")[0]                          # exactly what the text tells the owner to type
    code, r = h.run("olivia", "environments", "state", f.p.prj, "--body", said)
    assert code == 0 and h.result(r["id"]) == ("SUBMITTED", None)
    assert f.verify()[0]["action"] == "AWAITING_HUMAN_REVIEW"                       # not before the plane applied it
    f.maintain()
    assert h.result(r["id"])[0] == "APPLIED"
    (reg,) = f.rows("environment_registry")
    assert reg["recorded_by"] == {"id": "olivia", "kind": "human"}
    assert f.p.cp.phase2.trajectory.production_hosts(f.p.prj) == ["app.example.com"]
    f.maintain()
    assert [x for x in f.rows("persistent_wait") if x["key"] == "environment-registry"][0]["status"] == "CLEARED"
    assert f.verify()[0]["action"] == "T12"


def test_only_the_owners_own_statement_or_grant_records_the_environments(plane, people):
    p, h = plane, people(plane)
    tr = p.cp.phase2.trajectory
    code, r = h.run("rita2", "environments", "state", p.prj, "--body", json.dumps(NO_PROD))
    assert code == 1 and r["status"] == 403                                         # K4: a reviewer submits no request
    rid = h.state("mallory", NO_PROD)                                               # the token says owner, the directory does not
    maintain(p)
    (ask,) = asks(p)
    assert ask.data["required_role"] == "owner" and h.result(rid) == ("SUBMITTED", None)
    with pytest.raises(RegistryMissing):
        tr.production_hosts(p.prj)
    code, r = h.run("mallory", "approvals", "grant", p.prj, ask.entity_id, "--body",
                    json.dumps({"expected_binds_digest": ask.data["binds_digest"]}))
    assert code == 1 and asks(p)
    code, _ = h.run("olivia", "approvals", "deny", p.prj, ask.entity_id, "--body", json.dumps({"reason": "not our environments"}))
    assert code == 0
    maintain(p)
    assert h.result(rid)[0] == "REFUSED"
    with pytest.raises(RegistryMissing):
        tr.production_hosts(p.prj)
    # ---- a contributor's statement, granted by the owner, is the owner's
    rid = h.state("carl", PROD)
    maintain(p)
    (ask,) = asks(p)
    code, r = h.run("olivia", "approvals", "grant", p.prj, ask.entity_id, "--body",
                    json.dumps({"expected_binds_digest": ask.data["binds_digest"]}))
    assert code == 0, r
    maintain(p)
    assert h.result(rid) == ("APPLIED", "recorded as the statement of olivia") and tr.production_hosts(p.prj) == ["app.example.com"]


def test_malformed_older_and_forged_statements_change_nothing(plane, people):
    p, h = plane, people(plane)
    tr = p.cp.phase2.trajectory
    for bad in ([], [{"name": "test", "kind": "TEST", "hosts": ["t"]}], {"production": "NONE"}, "NONE"):
        rid = h.state("olivia", bad)
        maintain(p)
        assert h.result(rid)[0] == "REFUSED" and h.result(rid)[1]
    code, r = h.run("olivia", "requests", "submit", p.prj, "--body", json.dumps({"change_of": "environment_registry", "text": "none"}))
    maintain(p)
    assert h.result(r["id"])[0] == "REFUSED"                                         # not JSON
    # ---- written past the API in the owner's name
    fid = new_id("art")
    p.eng.put_record("project_request", fid, {"artifact_type": "PROJECT_REQUEST", "project_id": p.prj, "status": "SUBMITTED",
                                              "submitted_by": {"id": "olivia", "kind": "human"},
                                              "change_of": "environment_registry", "text": json.dumps(NO_PROD)},
                     project_id=p.prj, actor={"id": "builder-1", "kind": "agent_role"}, idempotency_key="forged")
    maintain(p)
    assert h.result(fid) == ("REFUSED", "the statement was not written by the person it names")
    with pytest.raises(RegistryMissing):
        tr.production_hosts(p.prj)
    # ---- a statement altered while its review was open: the ask binds the old text, and the altered record is nobody's
    rid = h.state("carl", NO_PROD)
    maintain(p)
    (ask,) = asks(p)
    cur = p.proj("record:project_request", rid)
    p.eng.put_record("project_request", rid, {**thaw(cur.data), "text": json.dumps(PROD)}, project_id=p.prj,
                     actor={"id": "carl", "kind": "human"}, idempotency_key="alter", expected_version=cur.version)
    with pytest.raises((PreconditionFailed, Conflict)):
        p.grant(ask.entity_id, IF.OWNER)
    maintain(p)
    assert h.result(rid)[0] == "REFUSED"
    # ---- older than the registry in force
    rid = h.state("carl", NO_PROD)
    maintain(p)
    tr.register_environments(p.prj, PROD, actor=IF.OWNER)
    p.grant([a for a in asks(p) if a.data["subject"]["id"] == rid][0].entity_id, IF.OWNER)
    maintain(p)
    assert h.result(rid)[0] == "REFUSED" and "newer" in h.result(rid)[1] and tr.production_hosts(p.prj) == ["app.example.com"]
    # ---- a statement is no product request
    rid = h.state("olivia", NO_PROD)
    code, r = h.run("olivia", "requests", "accept", p.prj, rid, "--body", "{}")
    assert code == 1 and r["status"] == 409 and "statement" in r["detail"]
    maintain(p)
    assert h.result(rid)[0] == "APPLIED" and tr.production_hosts(p.prj) == []


# ---------------------------------------------------------------------------------------------------- architecture (review N4)
def test_the_architecture_basis_and_rule_specs_are_stated_at_the_terminal(plane, people):
    from asmh.arch.api import ARCH_DIMENSIONS
    from asmh.sched.phase2_constraints import derived
    from asmh.sched.phase2_design import BASIS
    from asmh.sched.phase2_gates import RULE_SPEC
    p, h = plane, people(plane)
    rid, apr = IF.approved_requirement(p, p.task_of("ELICITATION"))
    p.grant(apr, IF.OWNER)
    p.fire("requirement", rid, "Q02")

    def say(who, verb, body):
        code, r = h.run(who, "architecture", verb, p.prj, "--body", json.dumps(body))
        assert code == 0, r
        maintain(p)
        return r["id"]

    def basis():
        return [thaw(x.data) for x in p.listing(f"record:{BASIS}")]

    def spec(ref):
        r = p.proj(f"record:{RULE_SPEC}", derived("art", RULE_SPEC, p.prj, ref))
        return None if r is None else thaw(r.data)
    zero = {k: 0 for k in ARCH_DIMENSIONS}
    for bad in ([], {}, {"weights": [1]}, {"constraints": "none"}, {"weights": zero, "by": "olivia"},
                {"constraints": [{"id": "ACYCLIC-CALLS", "statement": "mine"}]}):
        assert h.result(say("olivia", "basis", bad))[0] == "REFUSED", bad
    assert basis() == []
    mine = say("olivia", "basis", {"weights": {**zero, "COST": 1}})
    assert h.result(mine)[0] == "APPLIED", h.result(mine)
    assert basis()[0]["weights"]["COST"] == 1 and basis()[0]["weights"]["SECURITY"] == 0
    # ---- a contributor's older statement, granted after the owner stated a newer one, changes nothing
    old = say("carl", "basis", {"weights": {**zero, "SECURITY": 1}})
    (ask,) = asks(p)
    assert ask.data["required_role"] == "owner" and basis()[0]["weights"]["COST"] == 1
    assert h.result(say("olivia", "basis", {"weights": {**zero, "PERFORMANCE": 1}}))[0] == "APPLIED"
    p.grant(ask.entity_id, IF.OWNER)
    maintain(p)
    assert h.result(old)[0] == "REFUSED" and "newer" in h.result(old)[1] and basis()[0]["weights"]["PERFORMANCE"] == 1
    # ---- the spec an accepted decision's check names
    rule = {"ref": "layers", "kind": RULE[0], "spec": RULE[1]}
    for bad in ({**rule, "kind": "NO_SUCH_KIND"}, {"ref": "layers"}, {**rule, "ref": "json:{}"}, {**rule, "spec": {"x": 1}}, {**rule, "spec": "none"},
                {**rule, "ref": ["layers"]}):
        assert h.result(say("olivia", "rule", bad))[0] == "REFUSED", bad
    assert spec("layers") is None
    assert h.result(say("olivia", "rule", rule))[0] == "APPLIED"
    assert spec("layers")["spec"] == RULE[1] and spec("layers")["recorded_by"] == {"id": "olivia", "kind": "human"}


# ---------------------------------------------------------------------------------------------------- regression scenarios
def test_a_reviewer_decides_a_regression_scenario_at_the_terminal(people):
    from tests.dev import test_p2_product_defects as TD
    p = TD.world(InMemoryStateStore())
    p.cp.directory.principals.update({k: dict(v) for k, v in DIR.principals.items() if k not in p.cp.directory.principals})
    s = TD.service(p, {V1: ["DEAD_CONTROL:add-expense", "BROKEN_OP:list_expenses"]})
    s.validate(TPV.Snap(V1), "INCREMENT", TD.REQV, environment=TD.ENV)
    h = people(p)

    def suite():
        return ProductDefects(p.cp, p.prj).phase2.suite(p.prj)
    maintain(p)
    first, second, *_ = sorted(suite().entries)
    wait = [x.data for x in p.listing("record:persistent_wait") if x.data["key"] == "regression-scenario-review"][0]
    assert first in wait["escalation"]["reason"] and "asmh regressions review" in wait["escalation"]["reason"]
    # ---- the reviewer reads it with the bindings it can take; a contributor learns nothing
    code, views = h.run("rita2", "regressions", "list", p.prj)
    assert code == 0, views
    (view,) = [v for v in views["items"] if v["id"] == first]
    assert view["status"] == "PROPOSED" and view["scenario"]["id"] == first and view["defect"]
    assert TD.binding(p) in view["bindings"]
    code, r = h.run("carl", "regressions", "list", p.prj)
    assert code == 1 and first not in json.dumps(r)
    code, r = h.run("rita2", "artifacts", "get", p.prj, first)                       # it is no K5 artifact (decision 11)
    assert code == 1 and r["status"] == 404
    code, r = h.run("olivia", "requests", "status", p.prj, "art_none")
    assert code == 1 and r["status"] == 404

    def review(who, sid, **body):
        code, r = h.run(who, "regressions", "review", p.prj, sid, "--body", json.dumps(body))
        assert code == 0, r
        maintain(p)
        return r["id"]
    # ---- unknown criterion, no reason, unknown scenario: refused, still PROPOSED
    ok = {"decision": "ACCEPT", "reason": "a defect of this criterion", **view["bindings"][0]}
    for sid, bad in ((first, {**ok, "criterion": "req_other.AC1"}), (first, {**ok, "reason": " "}), (first, {**ok, "by": "olivia"}),
                     ("nothing", ok)):
        assert h.result(review("olivia", sid, **bad))[0] == "REFUSED"
    assert suite().entries[first].status == "PROPOSED"
    # ---- a contributor's proposal counts only as the reviewer's decision
    rid = review("carl", first, **ok)
    assert suite().entries[first].status == "PROPOSED"
    (ask,) = asks(p)
    assert ask.data["required_role"] == "reviewer"
    code, r = h.run("rita2", "approvals", "grant", p.prj, ask.entity_id, "--body",
                    json.dumps({"expected_binds_digest": ask.data["binds_digest"]}))
    assert code == 0, r
    maintain(p)
    e = suite().entries[first]
    assert h.result(rid)[0] == "APPLIED" and e.review["by"]["id"] == "rita2" and e.review["criterion"] == ok["criterion"]
    maintain(p)
    assert suite().entries[first].status == "SUBMITTED"                             # and goes on to its protected-test review
    # ---- the owner decides directly; a decided scenario is not decided again
    rid = review("olivia", second, decision="SPEC_GAP", reason="the requirement does not say this")
    assert h.result(rid)[0] == "APPLIED" and suite().entries[second].review["by"]["id"] == "olivia"
    assert h.result(review("olivia", second, **ok))[0] == "REFUSED" and suite().entries[second].status == "REJECTED"


def test_phase_1_has_no_statements(people):
    p = IF.Platform(InMemoryStateStore(), directory=DIR, deployed_phase=1)
    IF.to_requirements(p)
    h = people(p)
    rid = h.state("olivia", NO_PROD)
    maintain(p)
    assert h.result(rid) == ("SUBMITTED", None)
