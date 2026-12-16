"""C02.9 proposal validation pipeline (S1.1.2 FR-CP-01, S1.6.6 FR-RT-14; A-PRN-1; K6 section 7).

A proposal commits only when every check passes, in order: K5 envelope and body, the run's identity and CURRENT
lease token, the (role, task kind) pair listed in proposal-kinds.yaml, a composed owner committer, an ALLOW from the
policy decision point and the owner's own semantic checks. Any failure is a REJECTED ack with reasons and commits
nothing (fail closed). A's own committers (task graph, design-stage records) are exercised here; owners test theirs.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, SqliteStateStore, new_id, record_digest, thaw
from asmh.schemas import k5
from asmh.sched import design_stage as DS
from asmh.sched.proposals import (Committed, ProposalPipeline, agent_of, design_committers, planner_committers)
from tests.dev.test_planner_admission import World


@pytest.fixture(autouse=True)
def _no_request_in_these_fixtures(monkeypatch):
    """These unit fixtures build projects without an accepted request, so CR-0021's approved-set coverage (P03/P04,
    P07, the design committer) would fail closed on every one. They test the other rules with the coverage pass off;
    tests/dev/test_run41_approved_coverage.py and the scripted trials test the gates with it on."""
    import asmh.req.coverage as cov
    monkeypatch.setattr(cov, "REQUEST_COVERAGE", False)


ROOT = Path(__file__).resolve().parents[2]
EX = ROOT / "asmh/schemas/examples"
NOW = datetime(2026, 12, 13, 10, 0, tzinfo=timezone.utc)


@dataclass(frozen=True)
class RunView:                                  # C's RunView shape (asmh.adapters.runflow)
    run_id: str
    task_id: str
    project_id: str
    lease_id: str
    fencing_token: int
    expires_at: datetime
    revoked: bool = False
    policy_bundle: dict | None = None


class Decider:
    """B's PolicyEngine.decide stand-in that also checks every input against K5 policy/decision-input."""

    def __init__(self, answer="ALLOW", fail=False):
        self.answer, self.fail, self.inputs = answer, fail, []
        self.validator = k5().validator("policy/decision-input.schema.json")

    def __call__(self, inp):
        assert not list(self.validator.iter_errors(inp)), list(self.validator.iter_errors(inp))
        self.inputs.append(inp)
        if self.fail:
            raise RuntimeError("decision point unreachable")
        return {"decision": self.answer, "reasons": ["proposal_kind_permitted" if self.answer == "ALLOW" else "x"]}


def live_run(w):
    t = w.proj("task", w.planner)
    run = t.data["current_run_id"]
    w.set("execution_run", run, "RUNNING")
    return RunView(run, w.planner, w.prj, str(t.data.get("lease_id") or ""), t.data["lease_token"],
                   NOW + timedelta(minutes=5))


def proposal(run, kind, body, **over):
    p = {"proposal_id": new_id("evt"), "run_id": run.run_id, "lease_id": run.lease_id,
         "fencing_token": run.fencing_token, "idempotency_key": new_id("evt"), "task_id": run.task_id, "kind": kind,
         "target": {"entity": {"task_graph.update": "task"}.get(kind, "artifact")}, "body": body}
    p.update(over)
    return p


def pipeline(w, decide=None, **committers):
    cs = planner_committers(w.eng, w.leases)
    cs.update(design_committers(w.eng, lambda: NOW))
    cs.update(committers)
    return ProposalPipeline(w.store, committers=cs, decide=decide or Decider(), clock=lambda: NOW)


def graph(w, *items):
    return {"objectives": ["o1"], "add_tasks": [w.item(i) for i in items] or [w.item("a")], "remove_task_ids": []}


def compilation(pid, world=None):
    """The K5 example compilation for `pid`; with the world, compiled against its APPROVED requirement versions."""
    c = json.loads((EX / "artifacts/design-compilation/valid-min.json").read_text())
    c["project_id"] = pid
    if world is not None:
        from asmh.core.api import ReadView
        with world.store.read() as u:
            c["requirement_versions"] = [{"id": k, "version": v} for k, v in
                                         sorted(DS.approved_requirement_versions(ReadView(u), pid).items())]
    return c


@pytest.fixture(params=["memory", "sqlite"])
def w(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield World(s)
    s.close()


@pytest.fixture(params=["memory", "sqlite"])
def wd(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield World(s, planner_kind="DESIGN")
    s.close()


def errors(ack):
    assert ack["status"] == "REJECTED", ack
    assert not list(k5().validator("runtime/proposal-ack.schema.json").iter_errors(ack))
    return " ".join(e["message"] for e in ack["errors"])


# ------------------------------------------------------------------------------------------------ accepted


def test_an_accepted_task_graph_commits_through_the_planner_admission_and_names_what_it_committed(w):
    run, d = live_run(w), Decider()
    before = set(w.tasks())
    ack = pipeline(w, d).accept(run, proposal(run, "task_graph.update", graph(w, "a", "b")))
    assert ack["status"] == "ACCEPTED" and not list(k5().validator("runtime/proposal-ack.schema.json").iter_errors(ack))
    new = set(w.tasks()) - before
    assert len(new) == 2 and ack["committed"]["entity"] == "task" and ack["committed"]["id"] in new
    (inp,) = d.inputs                                            # one K6 proposal.commit decision, valid input
    assert inp["action"]["type"] == "proposal.commit" and inp["action"]["params"] == {"kind": "task_graph.update"}
    assert inp["action"]["params_digest"] == record_digest(inp["action"]["params"])     # B's engine re-checks it
    assert inp["subject"] == {"kind": "agent_role", "principal": f"planner:{run.run_id}", "role": "planner",
                              "run_id": run.run_id, "task_id": run.task_id, "task_kind": "PLANNING",
                              "fencing_token": run.fencing_token}
    assert inp["project"]["lifecycle_state"] == "DESIGN" and inp["project"]["risk_class"] == "LOW"


# ------------------------------------------------------------------------------------------------ refused


def test_a_schema_invalid_envelope_or_body_is_rejected_before_anything_else(w):
    run, d = live_run(w), Decider()
    p = pipeline(w, d)
    before = set(w.tasks())
    assert "schema" in errors(p.accept(run, {**proposal(run, "task_graph.update", graph(w)), "extra": 1}))
    bad = graph(w)
    bad["add_tasks"][0]["surprise"] = True                       # body validated against its kind's schema
    assert "schema" in errors(p.accept(run, proposal(run, "task_graph.update", bad)))
    assert "schema" in errors(p.accept(run, proposal(run, "no.such_kind", {})))
    assert set(w.tasks()) == before and d.inputs == []


@pytest.mark.parametrize("field,value", [("run_id", "run_01J00000000000000000000000"),
                                         ("task_id", "tsk_01J00000000000000000000000"),
                                         ("lease_id", "lease-other"), ("fencing_token", 999)])
def test_a_proposal_that_is_not_the_runs_own_is_rejected(w, field, value):
    run = live_run(w)
    before = set(w.tasks())
    assert field in errors(pipeline(w).accept(run, proposal(run, "task_graph.update", graph(w), **{field: value})))
    assert set(w.tasks()) == before


def test_a_revoked_run_a_dead_run_or_a_superseded_lease_token_commits_nothing(w):
    run = live_run(w)
    p = pipeline(w)
    before = set(w.tasks())
    assert "not live" in errors(p.accept(replace(run, revoked=True), proposal(run, "task_graph.update", graph(w))))
    w.set("execution_run", run.run_id, "COMPLETED")
    assert "not the task's live run" in errors(p.accept(run, proposal(run, "task_graph.update", graph(w))))
    w.set("execution_run", run.run_id, "RUNNING")
    w.set("task", w.planner, lease_token=run.fencing_token + 1)    # the lease moved on (expiry, re-lease)
    assert "current lease token" in errors(p.accept(run, proposal(run, "task_graph.update", graph(w))))
    assert set(w.tasks()) == before


def test_a_kind_not_listed_for_the_role_and_task_kind_is_rejected(w):
    run = live_run(w)                                             # planner on a PLANNING task
    ack = pipeline(w).accept(run, proposal(run, "design_compilation.submit", {"compilation": compilation(w.prj, w)}))
    assert "not permitted for role 'planner' on a PLANNING task" in errors(ack)


def test_a_kind_without_a_composed_committer_is_rejected_never_accepted_as_a_no_op(wd):
    run = live_run(wd)
    body = json.loads((EX / "proposals/constraint-add/valid-min.json").read_text())
    assert "no committer is composed" in errors(pipeline(wd).accept(run, proposal(run, "constraint.add", body)))


@pytest.mark.parametrize("decide", [Decider("DENY"), Decider("ASK"), Decider(fail=True),
                                    lambda inp: {"no": "decision"}])
def test_only_a_policy_allow_commits(w, decide):
    run = live_run(w)
    before = set(w.tasks())
    assert "policy" in errors(pipeline(w, decide).accept(run, proposal(run, "task_graph.update", graph(w))))
    assert set(w.tasks()) == before


def test_the_owners_semantic_refusal_is_the_rejection_and_commits_nothing(w):
    run = live_run(w)
    before = set(w.tasks())
    cyclic = {"objectives": ["o1"], "add_tasks": [w.item("a", deps=["b"]), w.item("b", deps=["a"])],
              "remove_task_ids": []}
    assert "cycle" in errors(pipeline(w).accept(run, proposal(run, "task_graph.update", cyclic))).lower()
    assert set(w.tasks()) == before


def test_a_committer_that_returns_no_reference_is_refused(w):
    run = live_run(w)
    ack = pipeline(w, **{"task_graph.update": lambda ctx: None}).accept(
        run, proposal(run, "task_graph.update", graph(w)))
    assert "no committed reference" in errors(ack)


def test_an_owner_committer_may_answer_with_a_plain_reference(w):
    run = live_run(w)
    ack = pipeline(w, **{"task_graph.update": lambda ctx: {"entity": "task", "id": ctx.run.task_id, "version": 3}}
                   ).accept(run, proposal(run, "task_graph.update", graph(w)))
    assert ack["status"] == "ACCEPTED" and ack["committed"] == {"entity": "task", "id": run.task_id, "version": 3}


def test_committers_only_for_kinds_the_contract_lists():
    with pytest.raises(ValueError, match="does not list"):
        ProposalPipeline(InMemoryStateStore(), committers={"task.delete": lambda c: Committed("task", "x", 1)},
                         decide=Decider(), clock=lambda: NOW)


# ------------------------------------------------------------------------------------------------ design stage


def test_a_design_compilation_is_one_versioned_record_authored_by_the_run_and_decides_nothing(wd):
    run = live_run(wd)
    p = pipeline(wd)
    first = p.accept(run, proposal(run, "design_compilation.submit", {"compilation": compilation(wd.prj, wd)}))
    assert first["status"] == "ACCEPTED" and first["committed"]["entity"] == "record:design_compilation"
    again = p.accept(run, proposal(run, "design_compilation.submit", {"compilation": compilation(wd.prj, wd)}))
    assert again["committed"]["id"] == first["committed"]["id"] and again["committed"]["version"] == 2
    rec = wd.proj("record:design_compilation", first["committed"]["id"])
    ev = [e.envelope for e in wd.store.iter_events() if e.envelope["subject"]["id"] == rec.entity_id][-1]
    assert thaw(ev["actor"]) == {"id": f"planner:{run.run_id}", "kind": "agent_role"}
    other = compilation("prj_01J00000000000000000000000")
    assert "another project" in errors(p.accept(run, proposal(run, "design_compilation.submit",
                                                              {"compilation": other})))


def test_an_adr_draft_is_stored_proposed_and_only_accept_adr_can_accept_it(wd):
    run = live_run(wd)
    led = json.loads((EX / "artifacts/claim-ledger/valid-full.json").read_text())
    led["project_id"] = wd.prj
    led["claims"] = [dict(led["claims"][0], id="CLM-1", status="SUPPORTED")]
    stored = DS.put_artifact(wd.eng, DS.CLAIM_LEDGER, led, project_id=wd.prj, actor={"id": "erin", "kind": "human"},
                             idempotency_key="ledger")
    body = json.loads((EX / "proposals/adr-draft/valid-min.json").read_text())
    body["options"] = [dict(body["options"][0], name="sqlite", evidence_claims=["CLM-1"]),
                       dict(body["options"][1], name="postgres")]
    body.update(choice="sqlite", evidence_refs=[{"id": stored.entity_id, "version": stored.version}])
    ack = pipeline(wd).accept(run, proposal(run, "adr.draft", body))
    assert ack["status"] == "ACCEPTED"                 # the ledger's review is still pending: curable, so stored
    adr = wd.proj(f"record:{DS.ADR}", ack["committed"]["id"])
    assert adr.data["status"] == "PROPOSED" and thaw(adr.data["created_by"])["kind"] == "agent_role"
    assert adr.data["project_id"] == wd.prj


def test_an_adr_draft_that_no_later_step_could_accept_is_refused_in_run_with_its_findings(wd):
    """Real-model run 49504066819 stalled at P07 on two PROPOSED ADRs that cited no claim (phase 1 has no claim
    ledger producer). The agent now hears it while it can still correct: every SR-04 error only the author can fix."""
    run = live_run(wd)
    p = pipeline(wd)
    body = json.loads((EX / "proposals/adr-draft/valid-min.json").read_text())     # duplicate names, no claims
    msg = errors(p.accept(run, proposal(run, "adr.draft", body)))
    for f in ("duplicate option names", "no option cites a claim", "without evidence_refs",
              "claims in the project's ledgers now: none", "do not submit an ADR"):
        assert f in msg, (f, msg)
    cited = dict(body, choice="a", options=[dict(body["options"][0], name="a", evidence_claims=["CLM-7"]),
                                            dict(body["options"][1], name="b")],
                 evidence_refs=[{"id": new_id("art"), "version": 1}])
    msg = errors(p.accept(run, proposal(run, "adr.draft", cited)))
    assert "cited claims not SUPPORTED: ['CLM-7']" in msg and "is not a stored artifact version" in msg
    with wd.store.read() as u:
        assert not list(u.projections.list(f"record:{DS.ADR}"))                       # nothing stored


def test_a_research_plan_needs_a_research_run(wd):
    run = live_run(wd)
    plan = json.loads((EX / "artifacts/research-plan/valid-min.json").read_text())
    plan["project_id"] = wd.prj
    p = pipeline(wd)
    assert "not permitted" in errors(p.accept(run, proposal(run, "research_plan.update", {"plan": plan})))
    wd.set("task", wd.planner, role="research", kind="RESEARCH")
    ack = p.accept(run, proposal(run, "research_plan.update", {"plan": plan}))
    assert ack["status"] == "ACCEPTED" and ack["committed"]["entity"] == f"record:{DS.RESEARCH_PLAN}"


def test_agent_principal_names_the_role_and_run():
    class R:
        run_id = "run_1"

    class C:
        run, task = R(), {"role": "builder"}
    assert agent_of(C()) == {"id": "builder:run_1", "kind": "agent_role"}



# ------------------------------------------------------------------------------------------------ CR-0013
SIG = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
       "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}


@pytest.fixture(params=["memory", "sqlite"])
def wu(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield World(s, planned=False)
    s.close()


def planning_pipeline(w, with_caps=True):
    from asmh.sched.convergence import ProjectCapabilities
    caps = ProjectCapabilities(w.eng, criterion_results=lambda v, p, c: {}) if with_caps else None
    cs = planner_committers(w.eng, w.leases, caps)
    return ProposalPipeline(w.store, committers=cs, decide=Decider(), clock=lambda: NOW), caps


def planning_body(w, objectives=("o1",), status=None):
    cap = {"id": "CAP-1", "name": "approve expense", "requirement_refs": [{"id": w.req, "version": 2}]}
    if status:
        cap["status"] = status
    return {**graph(w, "a"), "objectives": list(objectives), "capabilities": [cap],
            "planning_cycle": {"candidates": [{"objective": "o1", "class": "GROWTH", "capability": "CAP-1",
                                               "signals": dict(SIG)}]}}


def test_cr_0013_the_planner_sends_its_capabilities_and_candidates_with_the_task_graph(wu):
    """CR-0013: one task_graph.update carries the capability list and the SR-24 candidates; A records the list
    (statuses derived), runs the planning cycle (selection derived) and then admits the build task against it."""
    pipe, caps = planning_pipeline(wu)
    run = live_run(wu)
    before = set(wu.tasks())
    ack = pipe.accept(run, proposal(run, "task_graph.update", planning_body(wu)))
    assert ack["status"] == "ACCEPTED", ack
    reg = caps.register(wu.prj)
    assert [c["id"] for c in reg["capabilities"]] == ["CAP-1"] and reg["capabilities"][0]["status"] == "NOT_STARTED"
    assert len(set(wu.tasks()) - before) == 1


def test_cr_0013_a_declared_status_other_than_descoped_is_refused_by_the_overlay(wu):
    pipe, caps = planning_pipeline(wu)
    run = live_run(wu)
    before = caps.register(wu.prj)
    ack = pipe.accept(run, proposal(run, "task_graph.update", planning_body(wu, status="VERIFIED")))
    assert "'DESCOPED' was expected" in errors(ack) and caps.register(wu.prj) == before     # nothing recorded


def test_cr_0013_without_a_composed_register_the_planning_members_are_refused(wu):
    pipe, _ = planning_pipeline(wu, with_caps=False)
    run = live_run(wu)
    assert "not composed" in errors(pipe.accept(run, proposal(run, "task_graph.update", planning_body(wu))))


def test_cr_0013_objectives_must_match_the_derived_selection(wu):
    """The planner's own selection is ignored (SR-24): objectives naming anything else are refused at admission, the
    cycle stays recorded with no admitted task (CR-0013 ordering)."""
    pipe, caps = planning_pipeline(wu)
    run = live_run(wu)
    before = set(wu.tasks())
    ack = pipe.accept(run, proposal(run, "task_graph.update", planning_body(wu, objectives=("o2",))))
    assert ack["status"] == "REJECTED" and set(wu.tasks()) == before
    assert caps.register(wu.prj)["planning"]["candidates"][0]["objective"] == "o1"


def test_cr_0013_a_body_without_planning_members_still_validates_against_the_frozen_schema(w):
    from asmh.sched.admission import body_problems
    assert body_problems(graph(w, "a")) == []
    assert body_problems({**graph(w, "a"), "extra": 1})            # frozen schema: unknown members refused


def test_cr_0013_overlay_is_the_governance_text():
    import hashlib
    from importlib import resources
    packaged = resources.files("asmh.sched").joinpath("contracts", "task-graph-update.cr-0013.schema.json").read_bytes()
    gov = ROOT / "governance/change-requests/CR-0013.task-graph-update.schema.json"
    if gov.exists():                                              # integration and main carry the governance file
        assert gov.read_bytes() == packaged
    assert hashlib.sha256(packaged).hexdigest() == PINNED_CR_0013


PINNED_CR_0013 = "f7df79b2de42755d040f8d6f5976aaff10df38cae5279a0fea582f264ec671cd"


def test_cr_0013_k1_validators_split_the_planning_members_off_the_envelope(wu):
    """CR-0013 for every K1 proposal validator (C's run endpoint too): the frozen events/proposal envelope sees the body
    without the planning members; the full body is checked against the overlay; other messages pass through unchanged."""
    from asmh.sched.api import split_planning_proposal
    msg = {"kind": "task_graph.update", "body": planning_body(wu)}
    env, problems = split_planning_proposal(msg)
    assert problems == [] and not set(env["body"]) & {"capabilities", "planning_cycle"}
    assert list(k5().validator("proposals/task-graph-update.schema.json").iter_errors(env["body"])) == []
    bad = {"kind": "task_graph.update", "body": planning_body(wu, status="VERIFIED")}
    assert any("'DESCOPED' was expected" in p for p in split_planning_proposal(bad)[1])
    other = {"kind": "requirement.draft", "body": {"capabilities": []}}
    assert split_planning_proposal(other) == (other, [])


def test_an_interface_contract_that_differs_from_the_compilation_is_refused_in_run(wd):
    """Real-model run 49555651867 stalled at P07: four interface contracts differed from the design compilation's own
    definition of their interfaces, so each needed a REVIEW nothing requests. The agent now hears it in run."""
    run = live_run(wd)
    p = pipeline(wd)
    comp = compilation(wd.prj, wd)
    contract = json.loads((EX / "artifacts/interface-contract/valid-min.json").read_text())
    contract["project_id"] = wd.prj
    same = comp["interfaces"][0]
    # run 49580153320: before any compilation is accepted, a contract is refused (it would be a second source)
    msg = errors(p.accept(run, proposal(run, "interface_contract.update", {"contract": dict(contract, interface=same)})))
    assert "no design compilation of this project is accepted yet" in msg
    assert p.accept(run, proposal(run, "design_compilation.submit", {"compilation": comp}))["status"] == "ACCEPTED"
    changed = dict(same, signature={"key0": "y"})
    msg = errors(p.accept(run, proposal(run, "interface_contract.update", {"contract": dict(contract, interface=changed)})))
    assert f"interface {same['id']}" in msg and "['signature']" in msg and "revised design_compilation" in msg
    with wd.store.read() as u:
        assert not list(u.projections.list(f"record:{DS.INTERFACE_CONTRACT}"))        # nothing stored
    msg = errors(p.accept(run, proposal(run, "interface_contract.update",
                                        {"contract": dict(contract, interface=dict(same, id="IF-NEW"))})))
    assert "defines no interface with this id" in msg                                 # not in the compilation
    ack = p.accept(run, proposal(run, "interface_contract.update", {"contract": dict(contract, interface=same)}))
    assert ack["status"] == "ACCEPTED", ack                                           # identical: accepted


def test_a_design_compilation_must_bind_exactly_the_approved_requirement_versions(wd):
    """Phase 2 w2 finding: P07 never compared the versions a design claims to be compiled from. The author is told in
    run: a missing, older or unapproved requirement version is refused, nothing is stored."""
    run = live_run(wd)
    p = pipeline(wd)
    good = compilation(wd.prj, wd)
    (ref,) = good["requirement_versions"]
    for bad, why in ((dict(good, requirement_versions=[dict(ref, version=ref["version"] - 1)]), "the APPROVED version is"),
                     (dict(good, requirement_versions=[{"id": "req_01J00000000000000000000009", "version": 1}]),
                      "not an APPROVED requirement"),
                     (compilation(wd.prj), "omits APPROVED requirement")):
        assert why in errors(p.accept(run, proposal(run, "design_compilation.submit", {"compilation": bad})))
    with wd.store.read() as u:
        assert not list(u.projections.list("record:design_compilation"))
    assert p.accept(run, proposal(run, "design_compilation.submit", {"compilation": good}))["status"] == "ACCEPTED"

