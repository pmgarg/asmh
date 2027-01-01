"""Internal review of phases 0 to 2 (2026-12-26), area P2A: designs, repositories and research a real project brings.
Each test names its finding."""
from __future__ import annotations

from dataclasses import replace

import pytest

from asmh.adapters.proposal_tool import envelope_ids
from asmh.core.api import ReadView, Unavailable, ValidationError, thaw
from asmh.research import api as R
from asmh.sched import design_stage as DS
from tests.dev.methods_signed import sign_methods
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_research_world import PG_DOC
from tests.dev.phase2_trial import api, cli, iface, submission
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_phase2_design import current, designing, p07, submit
from tests.dev.test_phase2_research import plane, spike_plan  # noqa: F401

NOTE = {"given": "a stored note 7 with text Milk", "when": "the client sends GET /notes/7",
        "then": "the response is HTTP 200 with JSON body {\"text\": \"Milk\"}"}
ENTITY = ("DATA_ENTITY", {"entity": "Note", "attributes": {"id": "integer", "text": "string"}})
CONFIG = ("CONFIG_SCHEMA", {"schema": {"type": "object"}})
VIEW = ("UI_VIEW", {"layout_ref": "index.html", "events_out": ["x"], "events_in": ["y"]})
JOB = ("JOB", {"trigger": "daily", "operation": "purge"})


def gaps(p, comp):
    with p.store.read() as u:
        v = ReadView(u)
        return DS.capability_gaps(comp, criteria_texts=DS.approved_criterion_texts(v, p.prj), phase=2)


# ------------------------------------------------------------------------------------------------ P2A-01
@pytest.mark.parametrize("inside", [[ENTITY], [CONFIG], [ENTITY, CONFIG]], ids=["entity", "configuration", "both"])
def test_p2a_01_a_design_that_names_its_data_or_configuration_leaves_the_design_stage(inside):
    p, c = designing(NOTE)
    # ids that sort before the operation's: the test is still aimed at the operation
    submit(p, submission(p, [api("IF-GET", "GET /notes/{id}", [c]),
                             *(iface(f"IF-A{n}", k, s, [c]) for n, (k, s) in enumerate(inside))]))
    comp = thaw(current(p).data)["content"]
    (joint,) = [o for o in comp["test_obligations"] if o["tier"] == 2]
    assert sorted(joint["interfaces"]) == sorted(i["id"] for i in comp["interfaces"])      # nothing is left untested
    assert joint["contract"]["trigger"] == {"kind": "CALL", "ref": "GET /notes/{id}"}
    assert gaps(p, comp) == []
    p.cp.design_stage.step(p.prj)
    assert p.listing("record:verifier_capability_gap") == []
    IF.protected_tests(p, comp)
    p.cp.design_stage.step(p.prj)
    assert sign_methods(p.store, p.approvals, p.prj)                                     # every criterion has a way that a person can confirm
    assert not [x for x in p07(p) if "capability gap" in x or "coverage" in x]


def test_p2a_01_several_operations_keep_an_obligation_each_beside_the_joint_one():
    p, c = designing(NOTE)
    submit(p, submission(p, [api("IF-GET", "GET /notes/{id}", [c]), api("IF-PUT", "PUT /notes/{id}", [c]),
                             iface("IF-NOTE", *ENTITY, [c])]))
    comp = thaw(current(p).data)["content"]
    assert sorted(sorted(o["interfaces"]) for o in comp["test_obligations"] if o["tier"] == 2) == [
        ["IF-GET"], ["IF-GET", "IF-NOTE", "IF-PUT"], ["IF-PUT"]]
    assert gaps(p, comp) == []


@pytest.mark.parametrize("extra", [VIEW, JOB], ids=["view", "job"])
def test_p2a_01_a_kind_nothing_can_observe_is_told_in_the_run_when_an_operation_shows_the_criterion(extra):
    p, c = designing(NOTE)
    with pytest.raises(ValidationError) as e:
        submit(p, submission(p, [api("IF-GET", "GET /notes/{id}", [c]), iface("IF-X", *extra, [c])]))
    assert f"no test can observe IF-X ({extra[0]}: needs" in str(e.value) and "['IF-GET'] show this criterion" in str(e.value)
    assert current(p) is None and p.listing("record:verifier_capability_gap") == []


def test_p2a_01_stored_data_beside_a_command_is_told_in_the_run():
    p, c = designing(NOTE)
    with pytest.raises(ValidationError, match=r"IF-NOTE \(DATA_ENTITY: needs an API_OPERATION beside it\), but \['IF-CLI'\]"):
        submit(p, submission(p, [cli("IF-CLI", "notes.py", [c]), iface("IF-NOTE", *ENTITY, [c])]))


def test_p2a_01_a_command_beside_an_operation_is_told_in_the_run():
    p, c = designing(NOTE)
    with pytest.raises(ValidationError, match=r"IF-CLI \(CLI_COMMAND: needs a criterion of its own.*\['IF-GET'\] show this criterion"):
        submit(p, submission(p, [api("IF-GET", "GET /notes/{id}", [c]), cli("IF-CLI", "notes.py", [c])]))
    assert current(p) is None and p.listing("record:verifier_capability_gap") == []


def test_p2a_01_a_criterion_only_stored_data_realises_is_told_in_the_run_when_the_design_has_an_operation():
    p, c = designing(NOTE, more=[("MANDATORY", {"given": "a note exists", "when": "the service is asked for it", "then": "HTTP 200 and its text is returned"})])
    (d,) = p.more
    with pytest.raises(ValidationError, match=rf"{d}: only \['IF-NOTE'\] realise this criterion.*the design has \['IF-GET'\]"):
        submit(p, submission(p, [api("IF-GET", "GET /notes/{id}", [c]), iface("IF-NOTE", *ENTITY, [d])]))
    submit(p, submission(p, [api("IF-GET", "GET /notes/{id}", [c, d]), iface("IF-NOTE", *ENTITY, [d])]))
    p.cp.design_stage.step(p.prj)
    assert current(p) is not None and p.listing("record:verifier_capability_gap") == []


def test_p2a_01_a_criterion_only_such_a_kind_realises_stays_the_owners_question():
    """CR-0090: once back to the author, then the owner's; the approved criterion stays as it is."""
    p, c = designing(NOTE)
    blind = submission(p, [iface("IF-X", *VIEW, [c])])
    with pytest.raises(ValidationError, match=rf"{c}: no verifier route can observe it: .*Try once to show the SAME criterion.*the owner is then asked"):
        submit(p, blind)
    p.cp.design_stage.step(p.prj)
    assert current(p) is None and p.listing("record:verifier_capability_gap") == []            # nobody was asked yet
    assert [t.data["criterion"] for t in p.listing("record:verifier_gap_attempt")] == [c]
    before = [thaw(r.data) for r in p.listing("requirement")]
    # a real agent's call is named by what it carries: the same one again is a repeat and is told the same, a rationale makes it a new one
    key = lambda why: envelope_ids("run_1", "design_compilation.submit", {}, {"compilation": blind}, why)[1]  # noqa: E731
    assert key(None) == key(None) != key("the product has no interface that shows it")
    with pytest.raises(ValidationError, match="with a `rationale` that says why"):
        submit(p, blind)
    assert current(p) is None and len(p.listing("record:verifier_gap_attempt")) == 1
    submit(p, blind, "again")                                                                   # no other way: the same design again
    p.cp.design_stage.step(p.prj)
    assert len(p.listing("record:verifier_capability_gap")) == 1 and len(p.listing("record:verifier_gap_attempt")) == 1
    assert [thaw(r.data) for r in p.listing("requirement")] == before


def test_p2a_01_the_one_attempt_can_find_a_route_and_then_nobody_is_asked():
    p, c = designing(NOTE)
    with pytest.raises(ValidationError, match="Try once"):
        submit(p, submission(p, [iface("IF-X", *VIEW, [c])]))
    submit(p, submission(p, [api("IF-GET", "GET /notes/{id}", [c])]))
    p.cp.design_stage.step(p.prj)
    assert current(p) is not None and p.listing("record:verifier_capability_gap") == []


def test_p2a_01_the_author_is_told_the_kinds_before_the_design():
    from asmh.context.task_context import deliverables
    assert "Nothing can observe a UI_VIEW" in deliverables(2)["DESIGN"] and "UI_VIEW" not in deliverables(1)["DESIGN"]


# ------------------------------------------------------------------------------------------------ P2A-05
def test_p2a_05_a_page_that_cannot_be_read_and_no_claim_needs_leaves_the_plans_review_to_decide(plane):
    f = plane()
    tid = f.new_product()
    f.step()
    run, tok = f.start(tid)
    with pytest.raises(Unavailable):
        f.research.fetch(run, tok, PG_DOC.replace("16", "15"))
    plan = f.by_run(run, {**spike_plan(f), "project_id": f.prj})
    assert f.propose(tid, run, tok, "research_plan.update", {"plan": plan})["status"] == "ACCEPTED"
    assert f.finish(tid, run, tok) == "SUCCEEDED"
    f.step()
    assert f.cp.research.outcome(f.prj, tid) == "EXPERT_REVIEW_REQUIRED"
    (ask,) = [a for a in f.p.listing("approval") if a.state == "REQUESTED" and a.data["kind"] == "REVIEW"]
    shown, _ = f.research.review_content(f.prj, thaw(ask.data))
    (page,) = shown[f"research/{tid}"]["pages_not_read"]                       # the reviewer is told what was not read
    assert page["page"] == PG_DOC.replace("16", "15") and page["why"].startswith("UNAVAILABLE")
    f.p.grant(ask.entity_id, IF.REVIEWER)
    IF.fire_project(f.p.eng, f.prj, "P05", actor=IF.SVC, key="p5")
    assert f.p.state("project", f.prj) == "DESIGN"


def unread(plane):
    """Level 1 research none of whose pages could be read, ended without a claim: (plane, research task, its dependant)."""
    f = plane()
    res, build = f.brownfield()
    f.step()
    run, tok = f.start(res)
    with pytest.raises(Unavailable):
        f.research.fetch(run, tok, PG_DOC.replace("16", "15"))
    with f.p.store.transaction() as u:                                         # the run is lost: the task has ended with nothing
        t = u.projections.get("task", res)
        u.projections.put(replace(t, state="FAILED_TERMINAL", version=t.version + 1))
    f.step()
    assert f.cp.research.outcome(f.prj, res) == "SOURCE_UNAVAILABLE" and f.state(build) == "BLOCKED"
    (ask,) = [a for a in f.p.listing("approval") if a.state == "REQUESTED" and a.data["kind"] == "ASK"]
    assert ask.data["required_role"] == "owner" and "pages_not_read" in f.research.review_content(f.prj, thaw(ask.data))[0][f"research/{res}"]
    return f, res, build, ask


def test_p2a_05_a_source_the_owner_supplies_is_researched_again_and_unblocks_what_waits(plane):
    f, res, build, ask = unread(plane)
    f.p.grant(ask.entity_id, IF.OWNER)
    f.step()
    f.step()
    (again,) = [t for t in f.p.tasks("RESEARCH") if t.data.get("repeats") == res]
    assert again.data["objective"] == f.data(res)["objective"] and f.state(build) == "BLOCKED"
    with f.p.store.read() as u:
        assert R.research_task_ids(ReadView(u), f.prj) == [again.entity_id]
    f.research_run(again.entity_id)
    f.step()
    f.check_run(again.entity_id)
    f.step()
    assert f.cp.research.outcome(f.prj, again.entity_id) == "SUFFICIENT" and f.state(build) == "LEASED"
    # VIR-05: the builder waits for the first task by its id and is given what the repeating one found
    assert [ref for ref, _text in f.research.findings({**f.data(build), "id": build})] == [f"research-findings/{again.entity_id}"]
    assert len([t for t in f.p.tasks("RESEARCH") if t.data.get("repeats")]) == 1


def test_p2a_05_a_refused_source_is_named_as_the_owners_scope_decision_and_never_resolves(plane):
    f, res, build, ask = unread(plane)
    f.p.approvals.deny(ask.entity_id, IF.OWNER)
    f.step()
    (need,) = [n for n in f.research.human_needs(f.prj) if n["kind"] == "RESEARCH_SOURCE_DENIED"]
    assert need["task_id"] == res and f.state(build) == "BLOCKED"
    assert not [t for t in f.p.tasks("RESEARCH") if t.data.get("repeats")]
