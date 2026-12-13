"""S1.16.6 (FR-TG-10, AT-FR-TG-10; SR-24; LLD C03.6): risk-sensitive priority selection.

* `asmh.sched.planning.derive_priorities` against the reference kernel `semantic.derive_priorities` (oracle) on
  generated candidate sets and on the kernel's own scenarios (change scenario, RX2-A8 budget fit 0);
* `ProjectCapabilities.plan_cycle`: the selection is derived, never taken from the planner; the repair streak comes
  from the cycle history; the result validates against K5 capability-register `planning`;
* `task_graph.update` admission: no IMPLEMENTATION/REPAIR before a planning cycle (reviewer 3 AT3-05), only derived
  priorities, only criteria of the selected capability or of a requirement that supersedes one of its requirements
  (reviewer 2 A8)."""
from __future__ import annotations

import copy
import math
import pathlib
import sys

import pytest
from hypothesis import given, settings, strategies as st

from asmh.core.api import InMemoryStateStore, ValidationError, new_id
from asmh.sched.admission import Rejected
from asmh.sched.planning import (DEFAULT_WEIGHTS, GROWTH_FLOOR_STREAK, SIGNALS, derive_priorities, repair_streak,
                                 weights_digest)
from asmh.schemas import k5

from tests.dev.test_planner_admission import SVC, World

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "design" / "baseline" / "tools"))
from asmh_ref import semantic as REF  # noqa: E402  (read-only executable specification)


def sig(imp=0.5, sev=0.0, gain=0.5, unc=0.1, fit=1, reg=0.0):
    return {"importance": imp, "severity": sev, "dependency_criticality": 0.5, "repair_cost": 0.3,
            "regression_history": reg, "budget_fit": fit, "expected_gain": gain, "evidence_uncertainty": unc}


def ref(cands, status, streak):
    return REF.derive_priorities(copy.deepcopy(cands), status, {"repair_streak": streak})


# ------------------------------------------------------------------------------------------------ oracle
def test_weights_and_class_order_are_the_reference_ones():
    assert DEFAULT_WEIGHTS == REF.DEFAULT_WEIGHTS and set(SIGNALS) == set(REF.DEFAULT_WEIGHTS)
    assert weights_digest().startswith("sha256:")


unit = st.sampled_from([0.0, 0.1, 0.3, 0.5, 0.59, 0.6, 0.7, 0.79, 0.8, 0.9, 1.0])
candidate = st.fixed_dictionaries({
    "class": st.sampled_from(["REPAIR", "PRESERVATION", "INVESTIGATION", "GROWTH"]),
    "capability": st.sampled_from(["a", "b", "c", "d"]),
    "signals": st.fixed_dictionaries({k: (st.sampled_from([0, 1]) if k == "budget_fit" else unit) for k in SIGNALS})})


@settings(max_examples=400, deadline=None)
@given(st.lists(candidate, min_size=1, max_size=7),
       st.dictionaries(st.sampled_from(["a", "b", "c", "d"]),
                       st.sampled_from(["NOT_STARTED", "IN_PROGRESS", "VERIFIED", "REGRESSED"])),
       st.integers(0, 5))
def test_derivation_equals_the_reference_kernel(cands, status, streak):
    cands = [{**c, "objective": f"o{i}"} for i, c in enumerate(cands)]
    assert derive_priorities(copy.deepcopy(cands), status, streak) == ref(cands, status, streak)


def test_change_scenario_repairs_the_regressed_capability_before_the_new_feature():
    """Reference scenario.py (P15 change): the regressed settle-up capability is selected before CSV export."""
    cands = [{"objective": "Add CSV export", "class": "GROWTH", "capability": "export", "signals": sig(0.9, 0.1, 0.9, reg=0.2)},
             {"objective": "Restore settle-up for multi-currency", "class": "REPAIR", "capability": "settle",
              "signals": sig(0.7, 0.6, 0.4, reg=0.2)},
             {"objective": "Keep expense recording green", "class": "PRESERVATION", "capability": "expenses",
              "signals": sig(0.8, 0.0, 0.0, reg=0.2)},
             {"objective": "Add receipts OCR", "class": "GROWTH", "capability": "ocr", "signals": sig(0.5, 0.0, 0.8, reg=0.2)}]
    status = {"settle": "REGRESSED", "expenses": "VERIFIED"}
    sel, errs = derive_priorities(cands, status, 0)
    assert (sel, errs) == ref(cands, status, 0)
    assert sel == ["Restore settle-up for multi-currency", "Keep expense recording green", "Add CSV export"]


def test_budget_fit_zero_is_never_selected_and_at_most_three():
    cands = [{"objective": f"g{i}", "class": "GROWTH", "capability": "a", "signals": sig(gain=i / 10)} for i in range(6)]
    cands.append({"objective": "unaffordable", "class": "GROWTH", "capability": "a", "signals": sig(1, 0, 1, fit=0)})
    sel, _ = derive_priorities(cands, {}, 0)
    assert len(sel) == 3 and "unaffordable" not in sel


def test_growth_slot_is_reserved_after_three_repair_only_cycles():
    cands = [{"objective": f"r{i}", "class": "REPAIR", "capability": "a", "signals": sig(sev=0.9)} for i in range(4)]
    cands.append({"objective": "grow", "class": "GROWTH", "capability": "b", "signals": sig()})
    assert "grow" not in derive_priorities(cands, {}, GROWTH_FLOOR_STREAK - 1)[0]
    sel, _ = derive_priorities(cands, {}, GROWTH_FLOOR_STREAK)
    assert sel[-1] == "grow" and len(sel) == 3


def test_declared_class_that_differs_from_the_derived_class_is_reported():
    _, errs = derive_priorities([{"objective": "o", "class": "GROWTH", "capability": "a", "signals": sig()}],
                                {"a": "REGRESSED"}, 0)
    assert errs and "derived REPAIR" in errs[0]
    _, errs = derive_priorities([{"objective": "o", "class": "GROWTH", "signals": sig(unc=0.7)}], {}, 0)
    assert "derived INVESTIGATION" in errs[0]


def test_repair_streak_counts_trailing_repair_only_cycles():
    rep = {"mix": {"growth": 0, "repair": 1, "preservation": 1}}
    assert repair_streak([rep, rep, rep]) == 3
    assert repair_streak([rep, {"mix": {"growth": 1, "repair": 1, "preservation": 0}}, rep]) == 1
    assert repair_streak([rep, {}]) == 0                                  # no mix recorded: the streak ends
    assert repair_streak([{"mix": {"growth": 0, "repair": 0, "preservation": 2}}]) == 0


# ------------------------------------------------------------------------------------------------ plan_cycle
@pytest.fixture
def w():
    s = InMemoryStateStore()
    yield World(s, planned=False)
    s.close()


def test_the_planners_choice_is_ignored_and_the_register_validates_against_k5(w):
    cands = [{"objective": "g", "class": "GROWTH", "capability": "CAP-1", "signals": sig(gain=0.2), "score": 99,
              "selected": True},
             {"objective": "p", "class": "PRESERVATION", "capability": "core", "signals": sig(), "selected": False}]
    assert w.caps.plan_cycle(w.prj, cands, actor=SVC, idempotency_key="p1") == ["p", "g"]
    reg = w.caps.register(w.prj)
    pl = reg["planning"]
    assert {c["objective"]: c["score"] for c in pl["candidates"]}["g"] != 99
    assert pl["policy"]["repair_streak"] == 0 and pl["policy"]["weights_digest"] == weights_digest()
    public = {k: v for k, v in reg.items() if not k.startswith("_")}
    public["capabilities"] = [{k: v for k, v in c.items() if not k.startswith("_")} for c in reg["capabilities"]]
    k5().validate("artifacts/capability-register.schema.json", public)


@pytest.mark.parametrize("bad, why", [
    ({"objective": "x", "class": "GROWTH", "capability": "CAP-9", "signals": sig()}, "not in the project's capability"),
    ({"objective": "x", "class": "BOLD", "signals": sig()}, "class"),
    ({"objective": "x", "class": "GROWTH", "signals": {**sig(), "importance": math.nan}}, "finite"),
    ({"objective": "x", "class": "GROWTH", "signals": {**sig(), "budget_fit": 2}}, "from 0 to 1"),
    ({"objective": "x", "class": "GROWTH", "signals": {**sig(), "budget_fit": True}}, "finite"),
    ({"objective": "x", "class": "GROWTH", "signals": {k: v for k, v in sig().items() if k != "severity"}}, "exactly"),
    ({"objective": " ", "class": "GROWTH", "signals": sig()}, "no objective"),
])
def test_malformed_candidates_are_refused(w, bad, why):
    with pytest.raises(ValidationError, match=why):
        w.caps.plan_cycle(w.prj, [bad], actor=SVC, idempotency_key=new_id("evt"))
    assert "planning" not in w.caps.register(w.prj)


def test_duplicate_objectives_and_a_project_without_register_are_refused(w):
    c = {"objective": "x", "class": "GROWTH", "signals": sig()}
    with pytest.raises(ValidationError, match="duplicate"):
        w.caps.plan_cycle(w.prj, [c, c], actor=SVC, idempotency_key="d")
    with pytest.raises(Exception, match="no capability register"):
        w.caps.plan_cycle(new_id("prj"), [c], actor=SVC, idempotency_key="n")


def test_the_repair_streak_is_derived_from_the_cycle_history(w):
    rep = {"objective": "fix", "class": "REPAIR", "capability": "CAP-1", "signals": sig(sev=0.9)}
    grow = {"objective": "grow", "class": "GROWTH", "signals": sig()}
    others = [{"objective": f"fix{i}", "class": "REPAIR", "signals": sig(sev=0.85)} for i in range(2)]
    held = []                                                    # nothing verifies: convergence stalls (C03.6)
    w.caps.hold, w.caps.escalate = (lambda pid, why: held.append(why)), (lambda pid, payload: None)
    for i in range(GROWTH_FLOOR_STREAK):
        sel = w.caps.plan_cycle(w.prj, [rep, grow, *others], actor=SVC, idempotency_key=f"p{i}")
        assert "grow" not in sel
        w.caps.close_cycle(w.prj, objectives=sel, open_defects=1, spend_usd=0.0, idempotency_key=f"c{i}")
    assert [c["mix"] for c in w.caps.register(w.prj)["cycles"]] == [{"growth": 0, "repair": 3, "preservation": 0}] * 3
    assert "CONVERGENCE_STALLED" in held
    sel = w.caps.plan_cycle(w.prj, [rep, grow, *others], actor=SVC, idempotency_key="p-floor")
    assert sel[-1] == "grow" and w.caps.register(w.prj)["planning"]["policy"]["repair_streak"] == 3


# ------------------------------------------------------------------------------------------------ admission
def test_no_build_work_before_a_planning_cycle_at3_05(w):
    before = set(w.tasks())
    with pytest.raises(Rejected, match="only after the controller derived a planning cycle"):
        w.submit([w.item("a")])
    assert set(w.tasks()) == before
    w.submit([w.item("d", kind="DESIGN")])                      # non-build work needs no plan


def test_only_derived_priorities_are_admitted(w):
    w.plan(["o1"])
    with pytest.raises(Rejected, match="not one of the derived priorities"):
        w.submit([w.item("a", objective="o2")], objectives=["o2"])
    with pytest.raises(Rejected, match="not one of the derived priorities"):
        w.submit([w.item("r", kind="REPAIR", objective="o2")], objectives=["o2"])
    assert w.submit([w.item("a", objective="o1")])


def test_build_criteria_must_belong_to_the_selected_capability_rx2_a8(w):
    other = w.new("requirement", "APPROVED", version=1, stale=False)
    w.set("requirement", other, criteria=[f"{other}.AC1"])
    w.caps.define(w.prj, [{"id": "CAP-1", "name": "core", "requirement_refs": [{"id": w.req, "version": 2}]},
                          {"id": "CAP-2", "name": "other", "requirement_refs": [{"id": other, "version": 1}]}],
                  actor=SVC, idempotency_key="caps-2")
    w.plan(["o1"])                                               # o1 -> CAP-1 (w.req)
    item = w.item("a", requirement_refs=[{"id": other, "version": 1}], acceptance_criteria_refs=[f"{other}.AC1"])
    with pytest.raises(Rejected, match="outside its selected capability"):
        w.submit([item])


def test_a_superseding_requirement_stays_within_its_capability(w):
    w.plan(["o1"])
    new = w.new("requirement", "APPROVED", version=1, stale=False, supersedes=w.req)
    w.set("requirement", new, criteria=[f"{new}.AC1"])
    item = w.item("a", requirement_refs=[{"id": new, "version": 1}], acceptance_criteria_refs=[f"{new}.AC1"])
    assert w.submit([item])
