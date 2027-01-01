"""CR-0018 (owner card 2026-12-15 22:17 UTC "Product validation journey"), workstream D's part.

A criterion whose realising interfaces in the APPROVED design are all CLI_COMMAND interfaces the running service does not
expose (packaging, build and install scripts) is verified by a mandatory, QA-attested product-validation journey (a
declared ``cli`` step, then the file it writes), never by a protected test:

* no TEST_AUTHORING job is ordered for it (P07 does not wait for a test that no phase-1 mode can observe);
* its obligations are not in a build task's T12 expected set and level 2 neither looks for nor credits a claim on it, so
  it never makes T12 pass by itself (a task with only such criteria has an empty set, which INV-14 refuses);
* the runtime manifest registers only with such a journey for every such criterion, and may not serve the interface;
* a network-reachable interface re-labelled CLI_COMMAND is not CLI-only: it keeps its protected test;
* a journey whose command writes nothing or the wrong content does not PASS, so the merge-tree session cannot PASS.
"""
from __future__ import annotations

import pytest

from asmh.core.api import ValidationError, new_id
from asmh.verify.build_jobs import task_expected
from asmh.verify.journeys import derive_product_verdict
from asmh.verify.manifest import RequirementsView, cli_only_errors, runs_cli_then_file
from asmh.verify.obligations import cli_only_criteria, cli_only_obligation, served_over_network
from tests.dev import test_installer_state as IS
from tests.dev import test_integration_flow as IF
from tests.dev.methods_signed import sign_methods
from tests.dev.test_verify_test_jobs import Plane, compilation
from tests.dev.test_verify_protected_store import store as protected_store

C_API, C_PKG = IS.C1.replace("AC1", "AC2"), IS.C1        # C_PKG is the criterion the installer journey names


def itf(name, kind, realises, signature=None, operation="x"):
    return {"id": f"IF-{name.upper().replace(' ', '-').replace('/', '')}", "kind": kind, "name": name, "location": "x",
            "realises": list(realises), "consumes": [], "produces": [], "requirement_nodes": ["x"],
            "reuse": {"decision": "NEW"}, "status": "PROPOSED", "signature": signature or {"argv": "x"},
            "semantics": {"errors": [], "idempotent": False, "operation": operation, "postconditions": ["x"],
                          "state_effects": [], "version": "x"}}


API = itf("submit", "API_OPERATION", [C_API], {"method": "POST", "path": "/expenses"}, "POST /expenses")
PKG = itf("install", "CLI_COMMAND", [C_PKG], {"argv": "install.sh ARTIFACT TARGET"}, "install")


# ------------------------------------------------------------------ which criteria are CLI-only
def test_only_criteria_realised_solely_by_unserved_cli_commands_are_cli_only():
    assert cli_only_criteria([API, PKG]) == {C_PKG}
    assert cli_only_criteria([API, PKG, itf("health", "API_OPERATION", [C_PKG], {"method": "GET", "path": "/h"})]) == set()
    assert cli_only_criteria(None) == set() and cli_only_criteria([]) == set()


@pytest.mark.parametrize("relabelled", [
    itf("submit", "CLI_COMMAND", [C_PKG], {"method": "POST", "path": "/expenses"}),
    itf("submit", "CLI_COMMAND", [C_PKG], {"route": "/expenses"}),
    itf("submit", "CLI_COMMAND", [C_PKG], {"argv": "x"}, "POST /expenses"),
    itf("GET /report", "CLI_COMMAND", [C_PKG]),
    dict(itf("submit", "CLI_COMMAND", [C_PKG]), http={"port": 8080}),
])
def test_a_network_reachable_interface_relabelled_cli_command_is_not_cli_only(relabelled):
    assert served_over_network(relabelled) and cli_only_criteria([relabelled]) == set()


def test_an_obligation_is_cli_only_only_when_all_its_criteria_are():
    assert cli_only_obligation({"criteria": [C_PKG]}, {C_PKG})
    assert not cli_only_obligation({"criteria": [C_PKG, C_API]}, {C_PKG})
    assert not cli_only_obligation({"criteria": []}, {C_PKG})


# ------------------------------------------------------------------ P07: no protected-test order for a CLI-only criterion
def test_no_authoring_job_is_ordered_for_a_cli_only_criterion():
    pl = Plane()
    api, pkg = f"{pl.rid}.AC1", f"{pl.rid}.AC2"
    c = compilation(pl.p.prj, pl.rid, [("TO-API", 2, [api]), ("TO-PKG", 2, [pkg]), ("TO-PKG-UNIT", 1, [pkg])])
    c["interfaces"] = [itf("submit", "API_OPERATION", [api], {"method": "POST", "path": "/e"}),
                       itf("install", "CLI_COMMAND", [pkg])]
    IS_design(pl, c)
    pl.stores[pl.p.prj] = protected_store()
    acts = pl.jobs.order_missing(pl.p.prj)
    assert [(a["obligation"], a["action"]) for a in acts] == [("TO-API", "ORDERED")]
    assert [t.data["test_order"]["obligation_id"] for t in pl.authoring_tasks()] == ["TO-API"]


def test_a_relabelled_network_interface_still_gets_its_protected_test():
    pl = Plane()
    crit = f"{pl.rid}.AC1"
    c = compilation(pl.p.prj, pl.rid, [("TO-SUBMIT", 2, [crit])])
    c["interfaces"] = [itf("submit", "CLI_COMMAND", [crit], {"method": "POST", "path": "/e"})]
    IS_design(pl, c)
    pl.stores[pl.p.prj] = protected_store()
    assert [(a["obligation"], a["action"]) for a in pl.jobs.order_missing(pl.p.prj)] == [("TO-SUBMIT", "ORDERED")]


def realised(c):
    """Each obligation names the interface that realises its criterion, and what calls it, as a design that a person can sign does."""
    for o in c["test_obligations"]:
        (i,) = [i for i in c["interfaces"] if set(o["criteria"]) & set(i["realises"])]
        served = "method" in i["signature"]
        o["interfaces"] = [i["id"]]
        o["contract"]["trigger"] = {**o["contract"]["trigger"], "kind": "CALL" if served else "CLI",
                                    "ref": f"{i['signature']['method']} {i['signature']['path']}" if served else "install.sh ARTIFACT TARGET"}
    return c


def IS_design(pl, c):
    """The design-compilation record only (A's put_record): order_missing reads it and the protected store it is given;
    IF.manual_design would also admit a test per tier-2 obligation, which is what this test must show is not ordered."""
    IF.review_design(pl.p, pl.p.eng.put_record(
        "design_compilation", new_id("art"), {"project_id": pl.p.prj, "content": realised(c)}, project_id=pl.p.prj,
        actor=IF.DESIGNER, idempotency_key=new_id("evt"), expected_version=0))
    sign_methods(pl.p.store, pl.p.approvals, pl.p.prj)                # how each criterion is verified: confirmed by a person


# ------------------------------------------------------------------ T12: a CLI-only criterion never decides a build task
class NoTasks:
    def projections(self, _kind):
        return []


def comp(*obligations):
    return {"interfaces": [API, PKG],
            "test_obligations": [{"id": oid, "tier": tier, "criteria": crit, "level": "UNIT"} for oid, tier, crit in obligations]}


def task(*criteria):
    return {"project_id": IS.PROJECT, "kind": "IMPLEMENTATION", "acceptance_criteria_refs": list(criteria)}


def test_cli_only_obligations_are_not_in_the_expected_set():
    c = comp(("TO-API", 2, [C_API]), ("TO-PKG", 1, [C_PKG]), ("TO-BOTH", 2, [C_API, C_PKG]))
    got = {e["id"] for e in task_expected(NoTasks(), c, "tsk_1", task(C_API, C_PKG))}
    assert got == {"TO-API", "TO-BOTH"}                       # an obligation that also covers a served criterion stays


def test_a_task_with_only_cli_only_criteria_has_nothing_that_can_pass_it():
    c = comp(("TO-API", 2, [C_API]), ("TO-PKG", 1, [C_PKG]))
    assert task_expected(NoTasks(), c, "tsk_1", task(C_PKG)) == []      # INV-14: an empty build set never settles T12


# ------------------------------------------------------------------ registration of the QA manifest
def view(design=(API, PKG), mandatory=(C_PKG,)):
    return RequirementsView("sha256:" + "1" * 64, tuple(mandatory), frozenset({C_PKG, C_API}), (), tuple(design))


def register(m, req):
    r = IS.registry()
    r.attest_obligations(m["checks"] + m["journeys"], IS.QA)
    return r.register(m, req, produced_by=IS.AGENT)


def test_manifest_with_the_cli_then_file_journey_registers():
    assert register(IS.manifest(), view()).status == "ACTIVE"


@pytest.mark.parametrize("journeys,match", [
    ([dict(IS.journey(), criteria=[C_API])], "CLI-only criteria"),                       # no journey names it
    ([dict(IS.journey(), mandatory=False), dict(IS.journey(), id="other", criteria=[C_API],
                                                 steps=[{"do": "api", "operation": "x"}, IS.fexp(contains="y")])],
     "CLI-only criteria"),                                                               # only an optional journey
    ([dict(IS.journey(), steps=[IS.fexp(contains="configured=yes"), {"do": "restart"},
                                {"do": "cli", "command": "configure"}])], "CLI-only criteria"),   # file checked before it ran
    ([dict(IS.journey(), steps=[{"do": "cli", "command": "configure"}, {"do": "restart"},
                                {"do": "expect_listed", "entity": "x"}])], "CLI-only criteria"),  # no file check at all
])
def test_a_cli_only_criterion_without_its_journey_is_refused(journeys, match):
    with pytest.raises(ValidationError, match=match):
        register(IS.manifest(journeys), view(mandatory=()))


def test_an_unattested_journey_does_not_cover_it():
    m = IS.manifest()
    r = IS.registry()                                         # no QA attestation of the journey
    with pytest.raises(ValidationError, match="CLI-only criteria"):
        r.register(m, view(mandatory=()), produced_by=IS.AGENT)


def test_the_service_may_not_serve_an_interface_the_design_declares_cli_only():
    m = IS.manifest()
    m["interfaces"]["api"] = [{"name": "install"}]
    with pytest.raises(ValidationError, match="serves them in interfaces.api"):
        register(m, view())


def test_rule_needs_an_approved_design_and_cli_only_criteria():
    attested = lambda j: True  # noqa: E731
    assert cli_only_errors(IS.manifest([]), None, attested) == []
    assert cli_only_errors(IS.manifest([]), (API,), attested) == []
    assert cli_only_errors(IS.manifest([]), (API, PKG), attested)
    assert runs_cli_then_file(IS.journey(), IS.manifest())
    assert not runs_cli_then_file(IS.journey(), IS.manifest(cli=[]))            # undeclared command


# ------------------------------------------------------------------ the journey decides: wrong or missing output fails
PHASES_OK = {"BUILD": "PASS", "INSTALL": "PASS", "START": "PASS", "READY": "PASS", "HEALTH": "PASS", "DEPENDENCIES": "PASS",
             "SHUTDOWN": "PASS"}


@pytest.mark.parametrize("verdict", ["FAIL", "UNVERIFIABLE"])
def test_a_cli_only_journey_that_does_not_pass_blocks_the_product_verdict(verdict):
    from asmh.verify.journeys import PHASES
    obs = {"phases": {p: "PASS" for p in PHASES},
           "journeys": [{"id": "configure", "criteria": [C_PKG], "verdict": verdict, "reason": "file state.txt: missing"}],
           "checks": [], "exploration": {"completed": True, "trajectory": []}}
    v = derive_product_verdict(obs, IS.manifest())
    assert v["verdict"] != "PASS" and any("journey configure" in r for r in v["reasons"])
