"""E2E-05: a design whose test obligation is written in a form its verification route does not take (a build script's
obligation triggered by CALL, a trigger ref naming none of its interfaces, no assertion) is refused at
design_compilation.submit with the reason, so the design agent corrects it in the same run. A capability no route has is
still accepted at submit and escalated to the owner (CR-0022 condition 12)."""
from __future__ import annotations

import copy
import json

import pytest

from asmh.sched import design_stage as DS
from asmh.verify.api import design_defect, design_routes, route_reason_kind
from tests.dev.cp23_neutral_texts import NeutralTexts
from tests.dev.test_design_stage import World, _no_request_in_these_fixtures  # noqa: F401
from tests.dev.test_proposals import compilation, errors, live_run, pipeline, proposal, wd  # noqa: F401


def contract(c, **change):
    c = copy.deepcopy(c)
    ob = c["test_obligations"][0]
    ob["contract"] = {**ob["contract"], **change}
    return c


def design(wd):  # noqa: F811
    """The fixture's design with its one obligation about the approved criterion, on an HTTP operation."""
    from asmh.core.api import ReadView
    c = compilation(wd.prj, wd)
    with wd.store.read() as u:
        (cid,) = DS.approved_criterion_texts(ReadView(u), wd.prj)
    c = json.loads(json.dumps(c).replace(c["test_obligations"][0]["criteria"][0], cid))
    c["interfaces"] = [dict(c["interfaces"][0], id="IF-1", kind="API_OPERATION", name="GET /expenses", signature={"operation": "GET /expenses"})]
    c["test_obligations"][0]["interfaces"] = ["IF-1"]
    return contract(c, trigger={"kind": "CALL", "ref": "IF-1"})


SLIPS = {"kind": ({"trigger": {"kind": "CLI", "ref": "IF-1"}}, "trigger CLI cannot be performed "),
         "unknown ref": ({"trigger": {"kind": "CALL", "ref": "the submit step"}}, "names no interface of the obligation")}


@pytest.mark.parametrize("name", SLIPS)
def test_the_design_submit_refuses_a_contract_slip_and_takes_the_corrected_design(wd, name):  # noqa: F811
    run, p = live_run(wd), pipeline(wd)
    good = design(wd)
    change, says = SLIPS[name]
    said = errors(p.accept(run, proposal(run, "design_compilation.submit", {"compilation": contract(good, **change)})))
    assert says in said and "correct this obligation's contract" in said, said
    ack = p.accept(run, proposal(run, "design_compilation.submit", {"compilation": good}))
    assert ack["status"] == "ACCEPTED", ack


def test_a_build_obligation_triggered_by_call_is_a_slip_and_an_obligation_without_assertion_too():
    w = World()
    c = w.compilation()
    crit = c["test_obligations"][0]["criteria"]
    c["interfaces"] = [dict(i, realises=[]) for i in c["interfaces"]] + [
        {"id": "IF-BUILD", "kind": "CLI_COMMAND", "name": "build.sh", "signature": {"argv": "build.sh"}, "realises": list(crit)}]
    c["test_obligations"][0]["interfaces"] = ["IF-BUILD"]
    call = contract(c, trigger={"kind": "CALL", "ref": "build.sh"})
    (why,) = DS.contract_slips(call, criteria_texts=NeutralTexts.bound(call))
    assert "trigger CALL cannot be performed by the PRODUCT_JOURNEY route" in why and "runs CLI commands (CLI)" in why
    cli = contract(c, trigger={"kind": "CLI", "ref": "build.sh"},
                   assertions=[{"subject": "dist/product.tar.gz", "operator": "CONTAINS", "expected": "server.py"}])
    assert DS.contract_slips(cli, criteria_texts=NeutralTexts.bound(cli)) == []
    bare = contract(w.compilation(), assertions=[])
    (why,) = DS.contract_slips(bare, criteria_texts=NeutralTexts.bound(bare))
    assert "it states no assertion" in why
    assert DS.contract_slips(None, criteria_texts={}) == []


def test_a_command_beside_a_served_operation_in_one_obligation_is_a_slip(wd):  # noqa: F811
    """One obligation has one route: the author splits it; before, the owner was asked for a verifier capability."""
    run, p = live_run(wd), pipeline(wd)
    c = design(wd)
    c["interfaces"].append(dict(c["interfaces"][0], id="IF-BUILD", kind="CLI_COMMAND", name="build.sh", signature={"argv": "build.sh"}))
    c["test_obligations"][0]["interfaces"] = ["IF-1", "IF-BUILD"]
    for ref in ("IF-1", "IF-BUILD"):
        said = errors(p.accept(run, proposal(run, "design_compilation.submit", {"compilation": contract(
            c, trigger={"kind": "CALL", "ref": ref})})))
        assert "one obligation is verified by one route" in said and "['IF-1']" in said, said


def test_a_served_operation_triggered_by_cli_is_a_slip_that_names_the_right_trigger():
    from asmh.verify import capabilities as CAP
    rid = "req_01J00000000000000000000001"
    crit = {"id": f"{rid}.AC1", "given": "the service runs", "when": "a client sends GET /units", "then": "the response is HTTP 200"}
    tx = {crit["id"]: CAP.criterion_text_entry(crit, rid, 1, {"kind": "FUNCTIONAL", "statement": "It lists the units."})}
    c = {"interfaces": [{"id": "IF-1", "kind": "API_OPERATION", "name": "units", "signature": {"operation": "GET /units"}, "realises": [crit["id"]]}],
         "requirement_versions": [{"id": rid, "version": 1}],
         "test_obligations": [{"id": "TO-1", "tier": 2, "level": "SYSTEM", "criteria": [crit["id"]], "interfaces": ["IF-1"], "contract": {
             "trigger": {"kind": "CLI", "ref": "IF-1"}, "assertions": [{"subject": "status", "operator": "EQUALS", "expected": 200}]}}]}
    (why,) = DS.contract_slips(c, criteria_texts=tx)
    assert "['IF-1'], which is served over the network interface; write the trigger CALL" in why
    c["test_obligations"][0]["contract"]["trigger"]["kind"] = "CALL"
    assert DS.contract_slips(c, criteria_texts=tx) == [] == DS.capability_gaps(c, criteria_texts=tx)


def test_a_real_gap_is_accepted_at_submit_and_stays_the_owners(wd):  # noqa: F811
    run, p = live_run(wd), pipeline(wd)
    gap = contract(design(wd), trigger={"kind": "EVENT", "ref": "expense.submitted"})
    ack = p.accept(run, proposal(run, "design_compilation.submit", {"compilation": gap}))
    assert ack["status"] == "ACCEPTED", ack
    tx = NeutralTexts.bound(gap)
    assert DS.contract_slips(gap, criteria_texts=tx) == [] and DS.capability_gaps(gap, criteria_texts=tx)


def test_a_slip_recorded_before_this_check_is_still_never_routed_and_still_escalated():
    c = contract(World().compilation(), trigger={"kind": "CALL", "ref": "names no interface of the design"})
    tx = NeutralTexts.bound(c)
    ((route, why),) = [x for k, x in design_routes(c, criteria_texts=tx).items() if k == c["test_obligations"][0]["id"]]
    assert route is None and route_reason_kind(why) == "CONTRACT_SLIP" and not design_defect(why)
    assert DS.capability_gaps(c, criteria_texts=tx)
