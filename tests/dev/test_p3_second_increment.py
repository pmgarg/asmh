"""The second increment through P15 (CR-0121; FR-RQ-14, FR-RQ-05, LLD C07.3) on the plane of the path test: a product is built, released and
served, its owner accepts another request over the plane's API, and the same project builds, verifies, accepts and releases the change.

Nothing here writes the plane's state: what moves the project are its own API, its own proposals endpoint, its approval service, the owner's
operations and its own rounds. STAND-INS, none of which counts for an acceptance: those of tests/dev/path_world.py (the agents and the persons
are scripts, the data-admission profile and the test keys of the policy bundle)."""
from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from asmh.api.api import serve_in_thread
from asmh.api.cli import main as cli
from asmh.core.api import ADMISSION_RECORD, ReadView, sign_data_statement, thaw
from asmh.discovery.api import EVALUATION, SUBJECT, UPDATE
from asmh.policy.api import HumanToken
from tests.dev import test_integration_flow as IF
from tests.dev import test_p5_parallel_composed as TPC
from tests.dev.k5_fixtures import SYNTHETIC_DATASET, trust_synthetic_owner, typed_phrase
from tests.dev.path_world import FIRST_BUILD, SCRIPT, Agents, PathWorld, bound, discovery, elicitation, operations, write
from tests.dev.test_verify_service import needs_grader

OWNER = IF.OWNER
MORE = "The answer of GET /add also says whether the sum is even, in the JSON field even."
EASY = {"criterion": "a client adds two numbers with one address and reads the sum", "journey_ids": ["J1"]}
PARITY = {"criterion": "a client reads from the same answer whether the sum is even", "journey_ids": ["J1"]}
PLAN = {"acceptance_roles": ["product owner"], "accessibility": [], "usability": [EASY],
        "outcome_measures": [{"id": "O1", "metric_id": "M1", "owner": "product owner", "baseline": "3 days", "reading_window_days": 30}]}
SIGNED = {"decided_by": OWNER["id"], "authorization": "sha256:" + "a" * 64}


@pytest.fixture
def named_address(monkeypatch):
    """QA's manifest names the address each time."""
    monkeypatch.setattr(IF, "trial_manifest", lambda criteria, plain=IF.trial_manifest: bound(plain(criteria)))


# ------------------------------------------------------------------------------------------------ the scripted agents
def first_report(p: Any, t: Any) -> list:
    ((kind, target, body),) = discovery(p, t)
    r = body["report"]
    r["stakeholders"] = [{"id": "S1", "role": "product owner", "interest": "correct sums", "contact_ref": OWNER["id"]}]
    return [(kind, target, {"report": {**r, "product_validation_plan": PLAN}})]


def requirements(p: Any, t: Any) -> list:
    """The first round's requirements; after another request, the one it asks for."""
    if len(p.tasks("ELICITATION")) == 1:
        return elicitation(p, t)
    from asmh.req.api import request_parts, request_statements
    parts = [x["id"] for x in (*request_parts(MORE), *request_statements(MORE))]
    return [("requirement.draft", "artifact", {
        "title": "Even sums", "statement": "The answer of GET /add says whether the sum is even.", "kind": "FUNCTIONAL", "priority": "MANDATORY",
        "acceptance_criteria": [IF._gwt("the service is running", "a client sends GET /add?a=2&b=2", 'the response is HTTP 200 with JSON body {"sum": 4, "even": true}'),
                                IF._gwt("the service is running", "a client sends GET /add?a=2&b=3", 'the response is HTTP 200 with JSON body {"sum": 5, "even": false}')],
        "source_refs": IF._cite(p, *dict.fromkeys(parts)), "assumption_ids": []}),
        ("elicitation_report.submit", "artifact", {"report": IF.elicitation_report(p.prj)})]


def design(p: Any, t: Any) -> list:
    """Both rounds: one interface for each operation and script, with every approved criterion. The architecture decision of the first stays."""
    from tests.dev.phase2_trial import trial_design
    if len(p.tasks("DESIGN")) == 1:
        return SCRIPT["DESIGN"](p, t)
    out = trial_design(p, t)
    for i in out[0][2]["compilation"]["interfaces"]:
        if i["kind"] == "CLI_COMMAND":
            i["signature"]["exit_codes"] = [0]                       # as in the first round: no criterion names another end (CR-0111)
    return out


def new_criteria(p: Any) -> list[str]:
    return sorted(c for r in p.listing("requirement") if r.state == "APPROVED" and r.data["title"] == "Even sums" for c in thaw(r.data)["criteria"])


def planning(p: Any, t: Any) -> list:
    """The second round: the new requirement joins the capability, which is REGRESSED until every criterion is verified against the tests in force."""
    if not new_criteria(p):
        return SCRIPT["PLANNING"](p, t)
    if any(set(new_criteria(p)) <= set(thaw(x.data["acceptance_criteria_refs"])) for x in p.tasks("IMPLEMENTATION")):
        return []
    refs = thaw(max(p.tasks("DESIGN"), key=lambda x: str(x.data["created_at"])).data["requirement_refs"])
    item = dict(IF.build_item(refs[0]["id"], p.task_budget), client_ref="even", objective="o1", requirement_refs=refs, acceptance_criteria_refs=sorted(p.criteria()),
                completion_check="the protected tests of its obligations pass", depends_on=[])
    return [("task_graph.update", "task", {"objectives": ["o1"], "add_tasks": [item], "remove_task_ids": [], "capabilities": [
        {"id": "CAP-1", "name": "add service", "requirement_refs": refs}], "planning_cycle": {"candidates": [
            {"objective": "o1", "class": "REPAIR", "capability": "CAP-1", "signals": TPC.SIGNALS}]}})]


EVEN = FIRST_BUILD["server.py"].replace('"result": n}', '"result": n, "even": n % 2 == 0}')


def build(p: Any, t: Any) -> list:
    if new_criteria(p):
        return write(p, t, {"server.py": EVEN}, "say whether the sum is even")
    return SCRIPT["IMPLEMENTATION"](p, t)


AGENTS = {**SCRIPT, "DISCOVERY": first_report, "ELICITATION": requirements, "DESIGN": design, "PLANNING": planning, "IMPLEMENTATION": build, "OPERATIONS": operations}


class World(PathWorld):
    """The path's world with an owner who asks for more. What CR-0121 asks of the persons: IF.validation_people."""

    def __init__(self, at: Path, *, policy_registry: Any):
        super().__init__(at, policy_registry=policy_registry, on_github=False)

    def product(self, **more: Any) -> Any:
        return super().product(script=AGENTS, **more)

    def by_owner(self, *argv: str) -> tuple[int, Any]:
        """The owner's own command against the plane's API."""
        token = HumanToken(OWNER["id"], project_roles={self.pid: frozenset({"owner"})})
        srv, url = serve_in_thread(self.p.cp.api(verify_token={"t-owner": token}.get))
        try:
            out = io.StringIO()
            code = cli(["--url", url, "--token", "t-owner", *argv], out=out)
            return code, json.loads(out.getvalue())
        finally:
            srv.shutdown()
            srv.server_close()

    def asks_for_more(self) -> str:
        code, r = self.by_owner("requests", "submit", self.pid, "--body", json.dumps({"text": MORE}))
        assert code == 0, r
        IF.REQUEST_TEXT[self.pid] = MORE                             # what the scripted agents read
        code, p = self.by_owner("requests", "accept", self.pid, r["id"], "--body", "{}")
        assert code == 0, p
        return r["id"]

    def signs_the_data_statement(self) -> None:
        """The owner's signed statement where the data of the accepted request come from (CR-0029), as for the first request, with a test key."""
        packet = self.p.cp.data_admission_packet(self.pid, provenance="SYNTHETIC_FIXTURE", dataset=SYNTHETIC_DATASET)
        self.p.cp.admit_project_data(self.pid, sign_data_statement(packet, trust_synthetic_owner(self.p.cp, OWNER["id"]), typed_phrase))

    def pvp(self, release: str) -> tuple[str, str]:
        with self.p.store.read() as u:
            return self.p.cp.late.acceptance_check(ReadView(u), self.pid, release)

    def deployed(self, turns: int = 60) -> Any:
        said = self.until(lambda: (r := self.newest()) is not None and r.state in ("DEPLOYED", "ROLLED_BACK", "FAILED", "REFUSED"), turns=turns)
        r = self.newest()
        assert r is not None and r.state == "DEPLOYED", (r and r.state, said[-2:], self.record.errors[-3:])
        return r


@needs_grader
@pytest.mark.usefixtures("phase6_data", "named_address")
def test_a_second_increment_goes_through_p15_with_an_updated_report_to_its_own_release(phase4_registry, tmp_path):
    w = World(tmp_path, policy_registry=phase4_registry)
    try:
        second_increment(w)
    finally:
        w.close()
        if (target := getattr(w, "target", None)) is not None:
            target.remove()


def first_release(w: World) -> str:
    w.product()
    assert (w.record.outcome, w.record.final_state) == ("DONE", "VERIFICATION"), (w.record.outcome, w.record.blockers, w.record.errors[-3:])
    w.releases()
    w.declared()
    return w.deployed().entity_id


def second_increment(w: World) -> None:
    first = first_release(w)
    project = lambda: w.p.proj("project", w.pid)                                                    # noqa: E731
    w.until(lambda: "discovery_outcomes" in project().data, turns=60)                              # the plane's own job, after the release
    assert project().state == "OPERATIONS" and [i["measure_id"] for i in project().data["discovery_outcomes"]["open"]] == ["O1"]
    request = w.asks_for_more()
    now = project()
    change = w.p.proj("record:change_request", now.data["change_request"])
    assert now.state == "REQUIREMENTS" and change.data["request_ref"]["artifact_id"] == request and change.data["accepted_by"]["id"] == OWNER["id"]
    q = w.p.cp.late.questions(w.pid)["discovery_report"]
    assert q["request"] == MORE and q["outcomes"]["open"][0]["measure_id"] == "O1"
    w.p.cp.late.validation.decide(w.pid, "report_stands", {**q["target"], "scope": "valid", "stakeholders": "valid", "assumptions": "valid",
                                                           "validation_plan": "changed", "reason": "the parity is new for the client"}, SIGNED)
    start = q["update"]["start_from"]
    report = {**start, "product_validation_plan": {**PLAN, "usability": [EASY, PARITY]}}
    w.p.cp.late.validation.decide(w.pid, "report_update", {**q["update"]["target"], "report": json.dumps(report)}, SIGNED)
    asked = w.p.cp.late.questions(w.pid)["data_statement"]
    assert asked["change_request"] == change.entity_id
    w.until(lambda: False, turns=3)
    (waits,) = [t for t in w.p.tasks("ELICITATION") if t.state != "SUCCEEDED"]                     # nothing runs before the owner's own statement
    assert waits.state in ("PENDING", "BLOCKED") and not waits.data["attempt"]
    w.signs_the_data_statement()
    assert {r.entity_id for r in w.p.listing("record:" + ADMISSION_RECORD)} == {w.pid, change.entity_id}
    w.until(lambda: any("SEC-RSK-1" in str(a.get("scope")) for a in w.p.conductor.open_approvals()), turns=200)
    assert w.newest().state == "PRE_STAGING_CHECKS" and w.newest().entity_id != first               # the first look at the risks does not cover the change
    w.risks_assessed()
    for a in w.p.conductor.open_approvals():
        if "SEC-RSK-1" in str(a.get("scope")):
            w.p.cp.approvals.grant(a["id"], dict(OWNER), a["binds_digest"])
    w.until(lambda: w.newest().state in ("DEPLOYED", "ROLLED_BACK", "FAILED", "REFUSED"), turns=400)
    second = w.newest()
    assert second.entity_id != first and second.state == "DEPLOYED", (project().state, w.record.errors[-3:], w.agents.acks[-6:])
    after = project()
    assert after.state == "OPERATIONS" and after.data["discovery_report"]["version"] == 2
    assert any(a.data["kind"] == "DISCOVERY" and a.data["subject"]["type"] == UPDATE and a.state == "GRANTED" for a in w.p.listing("approval"))
    evaluated = [thaw(r.data) for r in w.p.listing("record:" + EVALUATION)]
    assert sorted((e["release"] == first, e["obligation"]["what"]) for e in evaluated) == sorted(
        [(True, EASY["criterion"]), (False, EASY["criterion"]), (False, PARITY["criterion"])])
    assert [r.data["release"] for r in w.p.listing("record:" + SUBJECT)].count(second.entity_id) == 1
    import urllib.request
    with urllib.request.urlopen(f"http://127.0.0.1:{w.door()}/add?a=2&b=2", timeout=10) as r:
        assert json.loads(r.read())["even"] is True
