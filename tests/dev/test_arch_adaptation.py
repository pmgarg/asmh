"""FR-AC-08 second clause (C10.13 Alg. 2): the nearest affected ancestor decision, as a pure function of the compiled design."""
from __future__ import annotations

import copy

import pytest

from asmh.arch.adaptation import adaptation_decisions, adaptation_problems, levels, target_changed


def iface(iid, node, realises, op=None, version="1.0"):
    return {"id": iid, "kind": "API_OPERATION", "name": iid.lower(), "location": iid, "requirement_nodes": [node], "realises": realises,
            "consumes": [], "produces": [], "signature": {"event_in": f"{iid}.in", "operation": op or f"GET /{iid}", "event_out": "o"},
            "semantics": {"operation": iid, "postconditions": ["answers"], "version": version}}


def design(ifaces, edges=(), parents=None, reqs="ABCD", flows=(), modes=()):
    """One requirement node per letter; parents: child letter -> parent letter."""
    nodes = {r: {"id": f"RN-{r}", "requirement": {"id": f"req_{r}", "version": 1}, "depends_on": [],
                 "children": [f"RN-{c}" for c, p in (parents or {}).items() if p == r],
                 "scenarios": [{"criterion": f"req_{r}.AC1"}, {"criterion": f"req_{r}.AC2"}]} for r in reqs}
    obls = [{"id": f"TO-{i['id']}-{c}", "tier": 2, "interfaces": [i["id"]], "criteria": [c], "contract": {"expected": {}, "sequence": ["x"]}}
            for i in ifaces for c in i["realises"]]
    return {"nodes": list(nodes.values()), "interfaces": ifaces, "call_edges": [list(e) for e in edges], "test_obligations": obls,
            "data_flows": [{"event": "e", "producer": a, "consumer": b} for a, b in flows], "domain_profile": "GENERIC",
            **({"realisation_modes": list(modes)} if modes else {})}


# UI calls API calls DB; PDF stands alone; PARENT holds the interface of the requirement A is derived from
A, B, C = "req_A.AC1", "req_B.AC1", "req_C.AC1"


def product(**kw):
    return design([iface("IF-UI", "RN-B", [B]), iface("IF-API", "RN-A", [A]), iface("IF-DB", "RN-A", ["req_A.AC2"]),
                   iface("IF-PDF", "RN-C", [C]), iface("IF-PARENT", "RN-D", ["req_D.AC1"])],
                  [("IF-UI", "IF-API"), ("IF-API", "IF-DB")], {"A": "D"}, **kw)


def named(comp, *targets):
    return [(d["root"], d["interfaces"]) for d in adaptation_decisions(comp, targets)]


def test_levels_climb_callers_and_the_nearest_parent_requirement():
    c = product()
    assert levels(c, interface="IF-DB") == [["IF-DB"], ["IF-API", "IF-PARENT"], ["IF-UI"]]
    assert levels(c, criterion=C) == [["IF-PDF"]]
    assert levels(c, interface="IF-GONE") == levels(c, criterion="req_X.AC1") == []


def test_a_parent_without_interfaces_is_passed_over_and_a_criterion_nothing_realises_starts_at_its_ancestor():
    c = design([iface("IF-TOP", "RN-A", [A]), iface("IF-C", "RN-C", [C])], (), {"C": "B", "B": "A"})
    assert levels(c, interface="IF-C") == [["IF-C"], ["IF-TOP"]]
    assert levels(c, criterion=B) == [["IF-TOP"]]
    assert levels(c, criterion="req_D.AC1") == []                        # another root, which holds nothing


def test_a_call_cycle_and_a_requirement_cycle_end():
    c = design([iface("IF-1", "RN-A", [A]), iface("IF-2", "RN-B", [B]), iface("IF-3", "RN-C", [C])],
               [("IF-1", "IF-2"), ("IF-2", "IF-3"), ("IF-3", "IF-1")], {"A": "B", "B": "A"})
    assert levels(c, interface="IF-1") == [["IF-1"], ["IF-2", "IF-3"]]
    assert levels(design([iface("IF-3", "RN-C", [C])], (), {"A": "B", "B": "A"}), criterion=A) == []


def test_one_decision_per_independent_group_and_the_common_one_when_they_meet():
    c = product()
    assert named(c, {"criterion": A, "step": 0}, {"criterion": C, "step": 0}) == [(False, ["IF-API"]), (False, ["IF-PDF"])]
    both = design([iface("IF-1", "RN-A", [A, B]), iface("IF-2", "RN-A", [A]), iface("IF-3", "RN-B", [B])])
    (d,) = adaptation_decisions(both, [{"criterion": A}, {"criterion": B}])
    assert d["interfaces"] == ["IF-1"] and d["open"] == ["IF-2", "IF-3"] and d["criteria"] == [A, B]
    # one level up two independent defects meet in their common caller
    fork = design([iface("IF-TOP", "RN-C", [C]), iface("IF-1", "RN-A", [A]), iface("IF-2", "RN-B", [B])],
                  [("IF-TOP", "IF-1"), ("IF-TOP", "IF-2")])
    assert len(adaptation_decisions(fork, [{"criterion": A}, {"criterion": B}])) == 2
    (d,) = adaptation_decisions(fork, [{"criterion": A, "step": 1}, {"criterion": B, "step": 1}])
    assert d["interfaces"] == ["IF-TOP"] and d["open"] == ["IF-1", "IF-2"]


def test_a_chain_of_overlapping_targets_is_one_group_that_names_them_all():
    c = design([iface("IF-1", "RN-A", [A]), iface("IF-2", "RN-A", [A, B]), iface("IF-3", "RN-B", [B, C]), iface("IF-4", "RN-C", [C])])
    (d,) = adaptation_decisions(c, [{"criterion": x} for x in (A, B, C)])
    assert d["interfaces"] == ["IF-1", "IF-2", "IF-3", "IF-4"]
    new = change(c, "IF-1")
    assert any("leaves the decision" in x for x in adaptation_problems(c, new, [d]))        # C was not answered
    assert adaptation_problems(c, change(new, "IF-3"), [d]) == []


@pytest.mark.parametrize("targets", [[{"criterion": C, "step": 1}], [{}], [{"interface": "IF-GONE"}],
                                     [{"criterion": A, "step": 0}, {"criterion": "req_X.AC1", "step": 0}], [{"interface": "IF-DB", "step": 9}]])
def test_past_the_last_ancestor_or_unnamed_the_whole_design_is_open(targets):
    (d,) = adaptation_decisions(product(), targets)
    assert d["root"] and d["interfaces"] == []


def test_the_order_of_the_input_does_not_matter():
    c, t = product(), [{"criterion": A, "step": 0}, {"criterion": C, "step": 0}, {"interface": "IF-DB", "step": 1}]
    turned = {**c, "interfaces": c["interfaces"][::-1], "call_edges": c["call_edges"][::-1], "nodes": c["nodes"][::-1]}
    assert adaptation_decisions(c, t) == adaptation_decisions(turned, t[::-1])


def test_an_alternative_starts_at_the_selected_realiser():
    c = design([iface("IF-1", "RN-A", [A]), iface("IF-2", "RN-A", [A])],
               modes=[{"criterion": A, "mode": "ALTERNATIVE", "selected": ["IF-2"]}])
    assert levels(c, criterion=A) == [["IF-2"]]


# ---------------------------------------------------------------------------------------------- the redesign
def change(comp, iid, **kw):
    new = copy.deepcopy(comp)
    i = next(x for x in new["interfaces"] if x["id"] == iid)
    i["signature"]["operation"] = "PUT /changed"
    i.update(kw)
    return new


def test_only_the_named_decision_and_what_follows_it_may_change():
    c = product()
    ds = adaptation_decisions(c, [{"criterion": A, "step": 0}])
    assert adaptation_problems(c, change(c, "IF-API"), ds) == []
    assert adaptation_problems(c, change(change(c, "IF-API"), "IF-UI"), ds) == []            # its caller follows
    assert adaptation_problems(c, change(change(c, "IF-API"), "IF-DB"), ds) == []            # and its callee
    (one,) = adaptation_problems(c, change(change(c, "IF-API"), "IF-PDF"), ds)
    assert one.startswith("IF-PDF is neither")
    two = adaptation_problems(c, change(c, "IF-UI"), ds)                                     # a dependant alone is not the decision
    assert len(two) == 2 and "unchanged: change IF-API" in two[0] and two[1].startswith("IF-UI is neither")


def test_a_new_name_version_or_wording_is_no_adaptation():
    c = product()
    ds = adaptation_decisions(c, [{"criterion": A, "step": 0}])
    assert len(adaptation_problems(c, copy.deepcopy(c), ds)) == 1
    new = copy.deepcopy(c)
    i = next(x for x in new["interfaces"] if x["id"] == "IF-API")
    i.update(name="other")
    i["semantics"]["version"], i["semantics"]["breaking_change_policy"] = "2.0", "NEW_VERSION"
    assert "unchanged" in adaptation_problems(c, new, ds)[0]
    i["id"] = "IF-API-2"
    assert "unchanged" in adaptation_problems(c, new, ds)[0]


def test_removing_adding_and_remapping_stay_inside_the_decision():
    c = product()
    ds = adaptation_decisions(c, [{"criterion": A, "step": 0}])
    less = change(c, "IF-API")
    less["interfaces"] = [i for i in less["interfaces"] if i["id"] != "IF-PDF"]
    assert "IF-PDF is not part of the decision" in adaptation_problems(c, less, ds)[0]
    more = change(c, "IF-API")
    more["interfaces"].append(iface("IF-NEW", "RN-A", [A]))
    assert adaptation_problems(c, more, ds) == []
    more["interfaces"][-1]["realises"] = [A, C]
    assert "IF-NEW realises req_C.AC1" in adaptation_problems(c, more, ds)[0]
    moved = change(c, "IF-API")
    next(i for i in moved["interfaces"] if i["id"] == "IF-PDF")["realises"] = [B]
    assert "IF-PDF no longer answers" in adaptation_problems(c, moved, ds)[0]
    split = copy.deepcopy(c)                                                                  # the criterion gets a second realiser
    split["interfaces"].append(iface("IF-NEW", "RN-A", [A]))
    assert adaptation_problems(c, split, ds) == []


def test_the_stated_behaviour_of_the_affected_criterion_is_part_of_the_decision_and_no_other():
    c = product()
    ds = adaptation_decisions(c, [{"criterion": A, "step": 0}])

    def say(crit):
        new = copy.deepcopy(c)
        next(o for o in new["test_obligations"] if o["criteria"] == [crit])["contract"]["expected"] = {"state_changes": ["A -> B"]}
        return new
    assert adaptation_problems(c, say(A), ds) == []
    assert ["unchanged" in x for x in adaptation_problems(c, say(C), ds)] == [True, False]
    up = adaptation_decisions(c, [{"criterion": A, "step": 1}])
    assert up[0]["interfaces"] == ["IF-PARENT", "IF-UI"] and "unchanged" in adaptation_problems(c, say(A), up)[0]


def test_at_the_root_anything_may_change_but_something_must():
    c = product()
    ds = adaptation_decisions(c, [{"criterion": C, "step": 1}])
    assert len(adaptation_problems(c, copy.deepcopy(c), ds)) == 1
    assert adaptation_problems(c, change(c, "IF-UI"), ds) == []


def test_a_requirement_that_changed_since_has_to_be_designed():
    c = product()
    new = change(change(c, "IF-API"), "IF-PDF")
    next(n for n in new["nodes"] if n["id"] == "RN-C")["requirement"]["version"] = 2
    assert adaptation_problems(c, new, adaptation_decisions(c, [{"criterion": A}])) == []


def test_target_changed_reads_the_step_it_stood_at():
    c = product()
    d = adaptation_decisions(c, [{"criterion": A, "step": 1}])[0]["targets"][0]
    assert not target_changed(c, change(c, "IF-API"), d) and target_changed(c, change(c, "IF-UI"), d)
