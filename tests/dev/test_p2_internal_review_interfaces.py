"""Internal review of phases 0 to 2 (2026-12-26), P2A-02 and P2A-03: two different interfaces of one design are never made one, and an
ordinary signature is accepted as it is."""
from __future__ import annotations

import copy

import pytest

from asmh.arch import compiler as C
from asmh.arch.profiles import profile
from asmh.arch.semantic import sr08_interface
from asmh.core.api import ValidationError, new_id, thaw
from tests.dev.phase2_trial import iface, submission
from tests.dev.test_phase2_design import current, designing, problem, submit

NUMERIC = {"inputs": ["xs: list of number"], "outputs": ["result: number"], "units": "dimensionless", "tolerance": 1e-9}
MACHINE = {"states": ["OPEN", "DONE"], "transitions": [["OPEN", "DONE"]]}
STAGE = {"inputs": ["orders.csv"], "outputs": ["orders.csv"], "schedule": "daily"}
CONFIG = {"schema": {"type": "object"}}
EVENT = {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}


def two(kind, sig, **sem):
    """A design's first and second interface, the same but for their names, operations and postconditions."""
    return iface("IF-MEAN", kind, sig, ["C1"], **sem), iface("IF-MEDIAN", kind, sig, ["C2"], **sem)


def compiled(*interfaces, catalogue=(), split=False):
    """One requirement with two criteria, or (`split`) two requirements with one each."""
    a, b = new_id("req"), new_id("req")
    names = {"C1": f"{a}.AC1", "C2": f"{b}.AC1" if split else f"{a}.AC2"}

    def crit(k):
        return {"id": names[k], "given": "a list", "when": f"the caller asks for {k}", "then": "the answer is listed"}
    reqs = [{"id": a, "version": 1, "state": "APPROVED", "acceptance_criteria": [crit("C1")] + ([] if split else [crit("C2")])}]
    reqs += [{"id": b, "version": 1, "state": "APPROVED", "acceptance_criteria": [crit("C2")]}] if split else []
    g = C.requirement_graph(reqs)
    per: dict[str, list] = {}
    for i in copy.deepcopy(list(interfaces)):
        i["realises"] = [names[c] for c in i["realises"]]
        for rid in {c.rsplit(".", 1)[0] for c in i["realises"]}:
            per.setdefault(g.by_requirement[rid], []).append(
                dict(i, requirement_nodes=[g.by_requirement[rid]], realises=[c for c in i["realises"] if c.startswith(rid)]))
    return C.compile_design(g, profile("GENERIC"), C.ProposedSynthesizer(per), project_id=new_id("prj"), catalogue=list(catalogue))


def owned(i, **change):
    """An interface of an earlier design of the project."""
    return dict(copy.deepcopy(i), **{"requirement_nodes": [], "realises": [], **change})


# ------------------------------------------------------------------------------------------------ P2A-02
@pytest.mark.parametrize("split", [False, True], ids=["one-requirement", "two-requirements"])
@pytest.mark.parametrize("kind,sig", [("NUMERIC_ROUTINE", NUMERIC), ("STATE_MACHINE", MACHINE), ("DATA_PIPELINE_STAGE", STAGE),
                                      ("CONFIG_SCHEMA", CONFIG)])
def test_p2a_02_two_things_with_one_signature_are_refused_by_name_never_merged(kind, sig, split):
    one, other = two(kind, sig)
    (why,) = compiled(one, other, split=split).problems
    assert "IF-MEAN" in why and "IF-MEDIAN" in why and "name and operation and postconditions" in why and '"symbol"' in why
    # what the refusal says to do is accepted: a key that says which it is, or one interface for both criteria
    named = [dict(i, signature={**sig, "symbol": i["name"]}) for i in (one, other)]
    r = compiled(*named, split=split)
    assert r.problems == [] and {i["id"] for i in r.compilation["interfaces"]} == {"IF-MEAN", "IF-MEDIAN"}
    r = compiled(dict(one, realises=["C1", "C2"]), split=split)
    assert r.problems == [] and len(r.compilation["interfaces"][0]["realises"]) == 2


@pytest.mark.parametrize("part", ["name", "operation", "postconditions"])
def test_p2a_02_one_part_that_differs_is_enough_and_none_is_still_one_interface(part):
    one, _ = two("NUMERIC_ROUTINE", NUMERIC)
    twin = dict(copy.deepcopy(one), id="IF-TWIN", realises=["C2"])
    r = compiled(one, twin)                                                    # truly the same: one interface, as before
    assert r.problems == [] and [(i["id"], len(i["realises"])) for i in r.compilation["interfaces"]] == [("IF-MEAN", 2)]
    if part == "name":
        twin["name"] = "median"
    else:
        twin["semantics"][part] = "median" if part == "operation" else ["returns the middle value"]
    (why,) = compiled(one, twin).problems
    assert f"IF-TWIN duplicates IF-MEAN (same normalised signature), but another {part}:" in why


def test_p2a_02_reuse_of_the_projects_interface_never_loses_what_the_new_one_says():
    one, other = two("NUMERIC_ROUTINE", NUMERIC)
    same = dict(copy.deepcopy(one), id="IF-AGAIN")
    r = compiled(same, catalogue=[owned(one)])                                 # real reuse
    assert r.problems == [] and [(i["id"], i["reuse"]) for i in r.compilation["interfaces"]] == [
        ("IF-MEAN", {"decision": "REUSED", "of": "IF-MEAN"})]
    # the one that also says the same is the one reused, wherever it stands in the catalogue
    r = compiled(same, catalogue=[owned(other), owned(one)])
    assert r.problems == [] and [d["existing"] for d in r.reuse_decisions] == ["IF-MEAN"]
    (why,) = compiled(other, catalogue=[owned(one)]).problems
    assert why.startswith("SR-27: IF-MEDIAN has the signature of IF-MEAN") and "use the id IF-MEAN" in why and '"symbol"' in why
    # under the project's id a change of what it promises is a change of that interface, which a person reviews
    changed = dict(copy.deepcopy(other), id="IF-MEAN", semantics={**other["semantics"], "version": "2.0"})
    r = compiled(changed, catalogue=[owned(one)])
    assert r.problems == [] and [p["interface"] for p in r.pending_reviews] == ["IF-MEAN"]


def test_p2a_02_an_operation_read_from_a_specification_is_reused_in_other_words_which_are_kept():
    """Nobody promised the words of a specification's summary: the planner's are in the decision's evidence, and two interfaces of the
    design itself that say different things about that operation are refused by the names the author gave them."""
    sig = {"event_in": "a", "operation": "POST /orders", "event_out": "b"}
    spec = owned(iface("IF-SPEC-ORDERS-0A1B2C3D", "API_OPERATION", sig, []))
    one, other = two("API_OPERATION", sig)
    r = compiled(one, catalogue=[spec])
    assert r.problems == [] and [i["id"] for i in r.compilation["interfaces"]] == [spec["id"]]
    assert r.reuse_decisions[0]["evidence"]["differs"]["postconditions"] == one["semantics"]["postconditions"]
    (why,) = compiled(one, other, catalogue=[spec]).problems
    assert "IF-MEDIAN duplicates IF-MEAN" in why and "signature.operation" in why


def test_p2a_02_a_new_interface_with_the_older_form_of_a_changed_one_is_not_merged_into_it():
    old = owned(iface("IF-MEAN", "NUMERIC_ROUTINE", NUMERIC, []))
    now = iface("IF-MEAN", "NUMERIC_ROUTINE", {**NUMERIC, "tolerance": 1e-6}, ["C1"], version="2.0")
    fresh = dict(copy.deepcopy(old), id="IF-OLD", realises=["C2"])             # says what the project's IF-MEAN said before this design
    r = compiled(now, fresh, catalogue=[old])
    assert {i["id"]: i["signature"]["tolerance"] for i in r.compilation["interfaces"]} == {"IF-MEAN": 1e-6, "IF-OLD": 1e-9}


def test_p2a_02_the_author_is_told_in_the_run():
    """The reviewer's reproduction: mean and median through the planner's submission."""
    p, c = designing({"given": "a list of numbers xs", "when": "the caller calls mean(xs)", "then": "the result is the mean of xs within 1e-9"},
                     more=[("MANDATORY", {"given": "a list of numbers xs", "when": "the caller calls median(xs)",
                                          "then": "the result is the median of xs within 1e-9"})])
    ids = [c, *p.more]
    pair = [dict(iface(f"IF-{n.upper()}", "NUMERIC_ROUTINE", NUMERIC, [x], postconditions=[post]), name=n)
            for n, x, post in (("mean", ids[0], "returns the sum divided by the count"), ("median", ids[1], "returns the middle value"))]
    with pytest.raises(ValidationError, match="IF-MEDIAN duplicates IF-MEAN .* if they are two things, name each in its signature"):
        submit(p, submission(p, pair, "SCIENTIFIC_COMPUTING"))


# ------------------------------------------------------------------------------------------------ P2A-03
@pytest.mark.parametrize("kind,sig", [
    ("CLI_COMMAND", {"command": "hello", "arguments": [], "exit_codes": [0]}),
    ("LIBRARY_API", {"symbol": "pkg.version", "parameters": {}, "returns": "string"}),
    ("UI_VIEW", {"layout_ref": "about.html", "events_out": [], "events_in": []}),
    ("NUMERIC_ROUTINE", {**NUMERIC, "tolerance": 0}),
    ("LIBRARY_API", {"symbol": "Map<String, Int>.clear()", "parameters": [], "returns": []}),                          # types, no argument (V-ZA-07)
    ("LIBRARY_API", {"symbol": "Stack::pop(&mut self)", "parameters": [], "returns": "item"}),
    ("LIBRARY_API", {"symbol": "tick(void)", "parameters": [], "returns": []}),
    ("CLI_COMMAND", {"command": "python -m app status", "arguments": [], "exit_codes": [0]}),
    ("CLI_COMMAND", {"command": "PORT=80 app export csv", "arguments": [], "exit_codes": [0]}),
    ("NUMERIC_ROUTINE", {"inputs": [], "outputs": ["pi"], "units": [], "tolerance": 0}),
    ("NUMERIC_ROUTINE", {"inputs": [], "outputs": ["v: number"], "units": {"v": "m/s"}, "tolerance": {"relative": 1e-6}}),
    ("NUMERIC_ROUTINE", {"inputs": [], "outputs": [{"name": "v"}], "units": {"v": "m/s"}, "tolerance": "1e-6 relative"}),
    *(("NUMERIC_ROUTINE", {**NUMERIC, "tolerance": t}) for t in ({"y": 0}, [0.1, 0], {"y": {"abs": 0, "rel": 1e-6}}, "0", {"y": "1e-6"}))])
def test_p2a_03_an_ordinary_signature_is_complete(kind, sig):
    assert compiled(iface("IF-X", kind, sig, ["C1", "C2"])).problems == []


@pytest.mark.parametrize("kind,sig,lacks", [
    ("CLI_COMMAND", {"command": "", "arguments": [], "exit_codes": [0]}, "command"),
    ("CLI_COMMAND", {"command": "hello", "arguments": None, "exit_codes": [0]}, "arguments"),
    ("CLI_COMMAND", {"command": "hello", "exit_codes": [0]}, "arguments"),
    ("CLI_COMMAND", {"command": "hello", "arguments": [], "exit_codes": []}, "exit_codes"),
    ("STATE_MACHINE", {"states": [], "transitions": [{"from": "A", "to": "B"}]}, "states"),
    ("DATA_ENTITY", {"entity": "Order", "attributes": []}, "attributes"),
    ("EVENT_MESSAGE", {"name": "order.shipped", "payload_schema": {}}, "payload_schema"),
    ("UI_VIEW", {"layout_ref": {}, "events_out": [], "events_in": []}, "layout_ref")])
def test_p2a_03_a_signature_that_says_nothing_is_still_refused(kind, sig, lacks):
    said = f"SR-08: IF-X signature lacks {[lacks]} for kind {kind}"
    assert [x for x in compiled(iface("IF-X", kind, sig, ["C1", "C2"])).problems if x.split(" (if there are none")[0] == said]


@pytest.mark.parametrize("kind,sig,lacks,why", [
    *(("CLI_COMMAND", {"command": c, "arguments": [], "exit_codes": [0]}, "arguments", f"shows '{piece}'") for c, piece in (
        ("wc <file>", "<file>"), ("cp SRC DST", "SRC"), ("export --format=csv --out FILE", "FILE"), ("kill $PID", "$PID"), ("rm [paths]", "[paths]"))),
    *(("LIBRARY_API", {"symbol": s, "parameters": [], "returns": "x"}, "parameters", f"shows '{piece}'") for s, piece in (
        ("mean(values)", "(values)"), ("vector<int>::push_back(const T& v)", "(const T& v)"))),
    ("NUMERIC_ROUTINE", {**NUMERIC, "units": {}}, "units", "only where there are no inputs"),
    ("NUMERIC_ROUTINE", {**NUMERIC, "inputs": [], "units": {"mass": "kg", "result": "m"}}, "inputs", "units name ['mass']"),
    *(("NUMERIC_ROUTINE", {**NUMERIC, "tolerance": t}, "tolerance", "0 or more and finite") for t in (
        float("nan"), float("inf"), -1, "-1", "nan", {"absolute": -1e-9},
        # V-XDD-05: nothing stated is nothing stated, also inside an object and in words
        {"y": None}, {"y": "x"}, {"y": ""}, {"y": True}, {"y": 0.1, "z": None}, {"y": {}}, {"y": {"abs": None}}, [0.1, None], [[]], "none", "n/a", " ",
        True))])
def test_none_is_refused_where_the_signature_itself_shows_something(kind, sig, lacks, why):
    """V-ZA-07, the owner's condition on CR-0076: a declared absence does not leave out what is needed. The refusal says what it read."""
    (said,) = sr08_interface(iface("IF-X", kind, sig, ["C1", "C2"]))
    assert said.startswith(f"SR-08: IF-X signature lacks {[lacks]} for kind {kind}") and why in said, said


@pytest.mark.parametrize("kind,sig", [
    ("CLI_COMMAND", {"command": "hello", "arguments": [], "exit_codes": [0]}),
    ("LIBRARY_API", {"symbol": "pkg.version", "parameters": {}, "returns": "string"}),
    ("UI_VIEW", {"layout_ref": "about.html", "events_out": [], "events_in": []})])
@pytest.mark.parametrize("post", [[], None, "absent"])
def test_a_declared_absence_of_arguments_leaves_nothing_else_out(kind, sig, post):
    """The owner's condition on CR-0076 (clause 7): `arguments: []` answers that key only; an interface that states no postcondition is refused."""
    i = iface("IF-X", kind, sig, ["C1", "C2"])
    i["semantics"]["postconditions"] = post
    if post == "absent":
        del i["semantics"]["postconditions"]
    assert any("IF-X" in p and "postcondition" in p for p in compiled(i).problems), compiled(i).problems


def test_p2a_03_two_events_with_one_payload_are_two_events():
    def event(iid, name, crit):
        return iface(iid, "EVENT_MESSAGE", {"name": name, "payload_schema": EVENT}, [crit])
    for a, b in (("order.shipped", "order.cancelled"), ("order:shipped", "order:cancelled")):
        r = compiled(event("IF-E1", a, "C1"), event("IF-E2", b, "C2"))
        assert r.problems == [] and r.pending_reviews == [] and len(r.compilation["interfaces"]) == 2
    (why,) = compiled(event("IF-E1", "order.shipped", "C1"), event("IF-E2", "Order.Shipped", "C2")).problems
    assert "IF-E2 duplicates IF-E1" in why and "signature.name" in why
    twice = compiled(event("IF-E1", "order.shipped", "C1"), event("IF-E1", "order.shipped", "C2"))         # CR-0076: the same event again
    assert twice.problems == [] and [(i["id"], len(i["realises"])) for i in twice.compilation["interfaces"]] == [("IF-E1", 2)]


def test_p2a_03_two_functions_of_one_file_or_namespace_are_two_functions():
    """The same fault for symbols: `stats.py::mean` was read as a route with a parameter, so every function of the file was one."""
    def fn(iid, symbol, crit, **par):
        return iface(iid, "LIBRARY_API", {"symbol": symbol, "parameters": par, "returns": "number"}, [crit])
    for a, b in (("stats.py::mean", "stats.py::median"), ("numlib::mean", "numlib::median")):
        for par in ({}, {"xs": "array"}):
            r = compiled(fn("IF-A", a, "C1"), fn("IF-B", b, "C2", **par))
            assert (r.problems, r.pending_reviews, len(r.compilation["interfaces"])) == ([], [], 2)
        assert compiled(fn("IF-A", a, "C1"), fn("IF-B", a, "C2", xs="array")).pending_reviews          # one symbol, two signatures


def test_p2a_03_a_command_without_arguments_passes_the_design_stage():
    p, c = designing({"given": "the tool is installed", "when": "the user runs hello", "then": "the output is Hello and the exit code is 0"})
    submit(p, submission(p, [iface("IF-HELLO", "CLI_COMMAND", {"command": "hello", "arguments": [], "exit_codes": [0]}, [c])]))
    assert thaw(current(p).data)["content"]["interfaces"][0]["signature"]["arguments"] == []
    p.cp.design_stage.step(p.prj)
    assert problem(p) is None
