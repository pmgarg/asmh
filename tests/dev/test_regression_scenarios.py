"""S2.8.3: executable regression scenarios from defect tickets, review into the protected suite, root-cause routing (FR-VR-38;
AT-FR-VR-38: APV-21 to APV-23, K-09-same-defect, K-09-fixed). Contract tests use the reference kernel's simulated product; the
replay of real tickets on a fixed and an unfixed build runs the real sample product in the Docker product sandbox."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.verify.explorer_job import ExplorationJob, job_inputs
from asmh.verify.product_runtime import ProductSandbox, run_lifecycle
from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore
from asmh.verify.regression_scenarios import (ROUTE_OWNERS, RegressionSuite, replay, route_work_item, scenario_from_ticket)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "design" / "baseline" / "tools"))
from asmh_ref import product_validation as RPV  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_explorer_job import SIM_FAULTS, real_snapshot, sim  # noqa: E402
from test_product_runtime import SERVICES, needs_grader  # noqa: E402
from test_product_validation import SIM_MANIFEST, real_manifest  # noqa: E402
from test_verify_protected_store import review as granted_review  # noqa: E402

PROJECT = "prj_01J00000000000000000000001"
REQ = "req_01J00000000000000000000001"
C1 = f"{REQ}.AC1"
QA = {"kind": "human", "id": "qa-1"}
DEV = {"kind": "human", "id": "dev-1"}
AGENT = {"kind": "agent_role", "id": "builder"}
ROLES = {"qa-1": {"qa"}, "dev-1": {"developer"}}
CLOCK = lambda: "2026-12-14T10:00:00Z"  # noqa: E731


def ticket_from(finding, n=1):
    return {"class": finding["class"], "where": finding["where"], "reproduction": finding["reproduction"],
            "regression_test": f"RT-ses-{n}", "defect_key": "sha256:" + "a" * 64, "route": finding["route"], "mandatory": True}


def sim_ticket(fault):
    r = ExplorationJob(sim(fault).act, job_inputs(SIM_MANIFEST)).run()
    f = next(x for x in r["findings"] if x["class"] == SIM_FAULTS[fault])
    return ticket_from(f)


# ------------------------------------------------------------------ scenarios and replay
def test_scenario_keeps_public_actions_only_and_is_tamper_evident():
    t = sim_ticket("NO_PERSIST")
    sc = scenario_from_ticket(t)
    assert sc["id"] == "RT-ses-1" and sc["steps"] and {s["op"] for s in sc["steps"]} <= {"page", "click", "api", "restart"}
    assert all("observation" not in s for s in sc["steps"])
    bad = copy.deepcopy(sc)
    bad["steps"] = bad["steps"][:1]
    with pytest.raises(ValidationError):
        replay(bad, sim().act, job_inputs(SIM_MANIFEST))


def test_a_remark_that_blocks_nothing_becomes_no_scenario_for_a_person_to_admit():
    """V-ZE-06: "it shows only some records" is a remark, not a defect. As a scenario it kept a finished project waiting for an admission."""
    from asmh.verify.phase2_product import Phase2Product
    p2 = Phase2Product(None, CLOCK)
    p2.suite = lambda _pid, kept=RegressionSuite(PROJECT, CLOCK): kept
    t = sim_ticket("NO_PERSIST")
    assert p2.propose(PROJECT, [{**t, "mandatory": False}]) == [] and not p2.suite(PROJECT).entries
    assert p2.propose(PROJECT, [t]) == ["RT-ses-1"] and p2.propose(PROJECT, [t]) == []


def test_unreplayable_classes_and_empty_reproductions_are_refused():
    with pytest.raises(ValidationError):
        scenario_from_ticket({"class": "PACKAGING_DIFFERENCE", "where": "x", "reproduction": [], "regression_test": "RT-1"})
    with pytest.raises(ValidationError):
        scenario_from_ticket({"class": "CRASH", "where": "x", "reproduction": [{"op": "probe"}], "regression_test": "RT-1"})


@pytest.mark.parametrize("fault", list(SIM_FAULTS))
def test_replay_recurs_on_the_defective_build_and_not_on_a_fixed_one(fault):
    sc = scenario_from_ticket(sim_ticket(fault))
    s = job_inputs(SIM_MANIFEST)
    assert replay(sc, sim(fault).act, s)["outcome"] == "RECURRED"
    fixed = replay(sc, sim().act, s)
    assert fixed["outcome"] == "NOT_RECURRED", fixed


def test_a_removed_surface_is_not_checked_never_fixed():
    sc = scenario_from_ticket(sim_ticket("DEAD_CONTROL:add-expense"))
    spec = copy.deepcopy(RPV.SAMPLE_PRODUCT)
    spec["interfaces"]["pages"] = {"expenses": []}             # the new build no longer has the control
    p = RPV.SimProduct(spec, set())
    run_lifecycle(p.act, SIM_MANIFEST)
    assert replay(sc, p.act, job_inputs(SIM_MANIFEST))["outcome"] == "NOT_CHECKED"


def test_a_click_recorded_without_its_page_reads_the_form_of_the_new_build_before_it_judges():
    """Phase 2 review N9: a phase 1 ticket records only the click with the old field names. The replay opens the page that
    declares the control and fills the fields this build shows; the correct product is never reported as recurring."""
    body = {"amount": 5, "who": "x"}
    sc = {"id": "RT-ses-1", "defect_key": "sha256:" + "a" * 64, "class": "INTERFACE_MISMATCH", "where": "add-expense",
          "steps": [{"op": "click", "control": "add-expense", "body": body}],
          "assertion": {"oracle": "DEFECT_ABSENT", "class": "INTERFACE_MISMATCH", "where": "add-expense"}}
    from asmh.verify.regression_scenarios import _digest
    sc["digest"] = _digest(sc)
    s, sent = job_inputs(SIM_MANIFEST), []

    def act(shown):
        def run(a):
            sent.append(a)
            if a["op"] == "page":
                return {"status": "PASS", "controls": [{"id": "add-expense", "fields": shown}] if shown else []}
            if a["op"] == "click":
                bad = "who" in a["body"]
                return {"status": "FAIL" if bad else "PASS", "code": 400 if bad else 201, "ui": True,
                        "network": [{"code": 400 if bad else 201}]}
            return {"status": "PASS"}
        return run
    assert replay(sc, act(["amount", "description"]), s)["outcome"] == "NOT_RECURRED"
    assert set(next(a for a in sent if a["op"] == "click")["body"]) == {"amount", "description"}
    assert replay(sc, act(["amount", "who"]), s)["outcome"] == "RECURRED"            # the defective build still is
    sent.clear()
    assert replay(sc, act(None), s)["outcome"] == "NOT_CHECKED"                      # form unreadable: no verdict
    assert not [a for a in sent if a["op"] == "click"]


class Shop:
    """One form ("save" on page "new") and its operation, answered by ``handler(body)``."""
    def __init__(self, fields, handler):
        self.fields, self.handler = fields, handler
        self.surfaces = {"pages": {"new": ["save"]}, "page_views": {}, "channels": ["BROWSER", "API"], "api": [
            {"name": "create_order", "kind": "create", "entity": "order", "required": list(fields)}]}

    def act(self, a):
        if a["op"] == "page":
            return {"status": "PASS", "code": 200, "rows": [], "controls": [
                {"id": "save", "op": "create_order", "fields": list(self.fields)}]}
        if a["op"] in ("click", "api"):
            r = self.handler({k: v for k, v in (a.get("body") or {}).items() if k in self.fields})
            return {"status": "PASS", "network": [{"op": "create_order", "code": r}], "response": {"code": r}} \
                if a["op"] == "click" else {"code": r}
        return {"status": "PASS"}


def bad_amount(where, op):
    body = {"amount": "12.5abc"}
    step = {"op": "click", "control": "save", "body": body} if op == "click" else {"op": "api", "name": "create_order", "body": body}
    return scenario_from_ticket({"class": "SERVER_ERROR", "where": where, "regression_test": "RT-1", "defect_key": "k",
                                 "reproduction": [{"action": {"op": "page", "page": "new"}}, {"action": step}]})


def answers(field, bad):
    """201 for a number, ``bad`` for anything else in ``field``; 400 when the field is missing."""
    return lambda b: 400 if field not in b else 201 if isinstance(b[field], (int, float)) else bad


@pytest.mark.parametrize("where, op", [("save (invalid input)", "click"), ("create_order (invalid input)", "api")])
def test_an_invalid_input_finding_can_be_repaired_and_a_renamed_field_does_not_hide_it(where, op):
    """Phase 2 review 3, F2 and F3."""
    sc, run = bad_amount(where, op), lambda *f, **h: replay(sc, (s := Shop(f, h["h"])).act, s.surfaces)["outcome"]
    assert run("amount", h=answers("amount", 500)) == "RECURRED"
    assert run("amount", h=answers("amount", 400)) == "NOT_RECURRED"                 # the repair: refused as a bad request
    assert run("total", h=answers("total", 500)) == "RECURRED"                       # only the name of the field changed
    assert run("total", h=answers("total", 400)) == "NOT_RECURRED"
    assert run("note", "total", h=answers("total", 500)) == "RECURRED"               # whichever of the new fields it is


def test_a_defects_own_input_that_can_no_longer_be_given_is_not_checked():
    sc = bad_amount("save (invalid input)", "click")
    s = Shop((), lambda b: 201)
    assert replay(sc, s.act, s.surfaces)["outcome"] == "NOT_CHECKED"                 # no field left that could take it


@pytest.mark.parametrize("code, want", [(500, "RECURRED"), (200, "NOT_RECURRED"), (404, "NOT_CHECKED"), (410, "NOT_CHECKED")])
def test_a_page_that_is_gone_says_nothing_about_its_defect(code, want):
    """Review 4, CV7: the page may have another name now and still fail."""
    sc = scenario_from_ticket({"class": "SERVER_ERROR", "where": "new", "regression_test": "RT-1", "defect_key": "k",
                               "reproduction": [{"action": {"op": "page", "page": "new"}}]})
    act = lambda a: {"status": "PASS" if code < 400 else "FAIL", "code": code, "controls": []} if a["op"] == "page" else {"status": "PASS"}  # noqa: E731
    assert replay(sc, act, {"pages": {"new": []}, "api": [], "channels": ["BROWSER"]})["outcome"] == want


@pytest.mark.parametrize("path, code, want", [
    ("/orders", 404, "NOT_CHECKED"), ("/orders", 405, "NOT_CHECKED"), ("/orders/{id}", 404, "NOT_RECURRED"), ("/orders/{id}", 405, "NOT_CHECKED"),
    ("/orders", 400, "NOT_RECURRED"), ("/orders/{id}", 500, "RECURRED")])
def test_a_missing_route_is_not_checked_and_a_missing_record_is_an_answer(path, code, want):
    sc = bad_amount("create_order (invalid input)", "api")
    s = Shop(("amount",), lambda b: code)
    s.surfaces["api"][0]["http"] = {"method": "POST", "path": path}
    assert replay(sc, s.act, s.surfaces)["outcome"] == want


def test_a_bad_value_whose_field_became_optional_under_another_name_is_not_checked():
    """Review 4, CV7: the server ignores the old name, so its answer says nothing; the manifest names required fields only."""
    sc, s = bad_amount("create_order (invalid input)", "api"), Shop(("total",), lambda b: 500 if "total" in b else 201)
    s.surfaces["api"][0]["required"] = []
    assert replay(sc, s.act, s.surfaces)["outcome"] == "NOT_CHECKED"
    s = Shop(("amount",), lambda b: 500 if "amount" in b else 201)                     # the old name is optional now and still fails
    s.surfaces["api"][0]["required"] = []
    assert replay(sc, s.act, s.surfaces)["outcome"] == "RECURRED"


def test_a_write_the_new_build_refuses_is_not_checked():
    sc = scenario_from_ticket(sim_ticket("LOST_ON_RESTART"))
    p = sim("BROKEN_OP:create_expense")                         # every write now fails: persistence was never exercised
    assert replay(sc, p.act, job_inputs(SIM_MANIFEST))["outcome"] == "NOT_CHECKED"


# ------------------------------------------------------------------ review into the protected suite
def suite():
    return RegressionSuite(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))


def test_only_a_qa_human_with_a_reason_reviews():
    rs = suite()
    sc = rs.propose(sim_ticket("CRASH_ON:create_expense"))
    for who in (AGENT, DEV, {"kind": "service", "id": "asmh-verification-controller"}):
        with pytest.raises(PolicyDenied):
            rs.review(sc["id"], who, decision="ACCEPT", reason="r", criterion=C1, obligation_id="TO-ADD",
                      requirement={"id": REQ, "version": 1})
    with pytest.raises(ValidationError):
        rs.review(sc["id"], QA, decision="ACCEPT", reason=" ", criterion=C1, obligation_id="TO-ADD",
                  requirement={"id": REQ, "version": 1})
    with pytest.raises(ValidationError):
        rs.review(sc["id"], QA, decision="ACCEPT", reason="crash on add")
    with pytest.raises(ValidationError):
        rs.protected_test(sc["id"])                              # not reviewed yet


def test_reviewed_scenario_is_admitted_with_a_granted_granted_review():
    rs = suite()
    sc = rs.propose(sim_ticket("CRASH_ON:create_expense"))
    rs.review(sc["id"], QA, decision="ACCEPT", reason="crash when adding an expense", criterion=C1, obligation_id="TO-ADD",
              requirement={"id": REQ, "version": 1})
    rec, body = rs.protected_test(sc["id"])
    assert rec["authoring"]["saw_candidate"] is False and rec["mode"] == "BLACK_BOX" and rec["status"] == "PROPOSED"
    store = ProtectedTestStore(PROJECT, CLOCK, human_roles=lambda i: {"usr_alice": {"qa"}}.get(i, ()))
    obl = {"id": "TO-ADD", "criteria": [C1], "contract": {"polarity": "POSITIVE"}}
    h_probe = "t_000000000000"
    with pytest.raises(PolicyDenied):                            # an approval of another body is refused
        rs.admit_reviewed(store, sc["id"], granted_review(h_probe, body=b"other", req=REQ), obligation=obl, approved_criteria=[C1])
    rs2 = suite()
    sc2 = rs2.propose(sim_ticket("CRASH_ON:create_expense"))
    rs2.review(sc2["id"], QA, decision="ACCEPT", reason="crash when adding an expense", criterion=C1, obligation_id="TO-ADD",
               requirement={"id": REQ, "version": 1})
    _rec, body2 = rs2.protected_test(sc2["id"])
    store2 = ProtectedTestStore(PROJECT, CLOCK, human_roles=lambda i: {"usr_alice": {"qa"}}.get(i, ()))
    h = rs2.admit_reviewed(store2, sc2["id"], granted_review(None, body=body2, req=REQ), obligation=obl, approved_criteria=[C1])
    assert store2.status(h) == "ACCEPTED" and rs2.admitted(sc2["id"], store2)
    with pytest.raises(PolicyDenied):                            # agents never read the scenario body
        store2.read_body(AGENT, h, purpose="look")
    assert store2.read_body(CONTROLLER, h, purpose="replay") == body2


def test_spec_gap_review_routes_to_requirement_clarification():
    rs = suite()
    t = sim_ticket("DEAD_CONTROL:add-expense")
    sc = rs.propose(t)
    rs.review(sc["id"], QA, decision="SPEC_GAP", reason="no requirement says what this control should do")
    tri = rs.triage(sc["id"])
    assert tri["class"] == "SPEC_GAP" and tri["by"] == QA
    assert route_work_item(t)["owner"] == "builder"
    assert route_work_item(t, triage=tri)["route"] == "REQUIREMENT_CLARIFICATION"


def test_every_route_has_one_owner():
    for route, (owner, step) in ROUTE_OWNERS.items():
        w = route_work_item({"route": route, "class": "X", "where": "w", "regression_test": "RT-1"})
        assert w["owner"] == owner and w["step"] == step
    with pytest.raises(ValidationError):
        route_work_item({"route": "PASSING_TESTS"})


# ------------------------------------------------------------------ real product: replay on the defective and the fixed build
def real_ticket(tmp: Path, variant: str, cls: set):
    m = real_manifest()
    with ProductSandbox(real_snapshot(tmp / "bad", variant), m, SERVICES, packaged=True) as sb:
        run_lifecycle(sb.act, m)
        r = ExplorationJob(sb.act, job_inputs(m)).run()
    f = next(x for x in r["findings"] if x["class"] in cls)
    return ticket_from(f)


def real_replay(tmp: Path, variant: str | None, sc):
    m = real_manifest()
    with ProductSandbox(real_snapshot(tmp, variant), m, SERVICES, packaged=True) as sb:
        assert run_lifecycle(sb.act, m)["HEALTH"] == "PASS"
        return replay(sc, sb.act, job_inputs(m))


@needs_grader
@pytest.mark.parametrize("variant,cls", [("fe_be_mismatch", {"INTERFACE_MISMATCH"}),
                                         ("state_lost_on_restart", {"STATE_LOST_ON_RESTART"}),
                                         ("unicode_input", {"SERVER_ERROR", "CRASH"})])
def test_real_ticket_replays_on_the_unfixed_and_the_fixed_build(tmp_path, variant, cls):
    sc = scenario_from_ticket(real_ticket(tmp_path, variant, cls))
    assert real_replay(tmp_path / "again", variant, sc)["outcome"] == "RECURRED"
    fixed = real_replay(tmp_path / "fixed", None, sc)
    assert fixed["outcome"] == "NOT_RECURRED", fixed
