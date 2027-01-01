"""Phase 2 w1, C10 (S2.4.1-S2.4.4, S2.6.3, S2.6.4, S2.7.1, S2.7.8, S2.7.9): design compiler, coverage, interface
semantics, domain profiles and architecture comparison. Semantics and coverage are checked differentially against the
frozen reference kernel (design/baseline/tools/asmh_ref) and the phase 1 copies in asmh/sched, and on the audit cases
AU7-H04, AU7-H10, FA-J01, FA-J02 and FA-J06."""
from __future__ import annotations

import copy
import random
import sys
from pathlib import Path

import pytest

from asmh.arch import api_spec
from asmh.arch import architecture as A
from asmh.arch import compat as AC
from asmh.arch import compiler as C
from asmh.arch import coverage as COV
from asmh.arch import semantic as S
from asmh.arch.profiles import PROFILES, check_profile_record, profile
from asmh.core.api import ValidationError, new_id, record_digest
from asmh.schemas.registry import k5
from tests.dev.kernel_differences import left_out

ROOT = Path(__file__).resolve().parents[2]
DC = "artifacts/design-compilation.schema.json"


def _ref():
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    from asmh_ref import compat as RC, semantic as RS          # noqa: PLC0415
    return RS, RC


def sem(op="op", post="done", **kw):
    return dict({"operation": op, "postconditions": [post], "errors": [], "state_effects": [], "idempotent": False,
                 "version": "1.0"}, **kw)


def obj(**props):
    return {"type": "object", "properties": {k: {"type": v} for k, v in props.items()}, "additionalProperties": False}


# ------------------------------------------------------------------------------------------------ fixtures
class Notes:
    """A small web product: create a note (UI -> API -> entity) and delete it (child requirement)."""

    def __init__(self):
        self.prj = new_id("prj")
        self.r1, self.r2 = new_id("req"), new_id("req")
        self.c1, self.c2, self.c3 = f"{self.r1}.AC1", f"{self.r1}.AC2", f"{self.r2}.AC1"
        self.reqs = [
            {"id": self.r1, "version": 1, "state": "APPROVED", "acceptance_criteria": [
                {"id": self.c1, "given": "a signed-in user", "when": "they submit a note", "then": "the note is stored"},
                {"id": self.c2, "given": "a signed-in user", "when": "they submit an empty note",
                 "then": "an error is shown and nothing is stored"}]},
            {"id": self.r2, "version": 1, "state": "APPROVED", "parent": {"id": self.r1}, "acceptance_criteria": [
                {"id": self.c3, "given": "a stored note", "when": "the owner deletes it",
                 "then": "the note becomes deleted"}]}]
        self.payload = obj(text="string")
        self.ui = {"id": "IF-NOTE-VIEW", "kind": "UI_VIEW", "name": "NoteView", "location": "web/notes",
                   "signature": {"layout_ref": "layouts/notes", "events_out": ["note.submit"],
                                 "events_in": ["note.saved"],
                                 "event_schemas": {"note.submit": self.payload}},
                   "produces": ["note.submit"], "consumes": [], "realises": [self.c1, self.c2],
                   "semantics": sem("show notes"), "binding": {"language": "TYPESCRIPT", "encoding": "JSON"}}
        self.api = {"id": "IF-NOTE-CREATE", "kind": "API_OPERATION", "name": "createNote", "location": "api/notes",
                    "signature": {"event_in": "note.submit", "operation": "POST /notes", "event_out": "note.saved",
                                  "event_schemas": {"note.submit": self.payload}},
                    "consumes": ["note.submit"], "produces": [], "realises": [self.c1, self.c2],
                    "semantics": sem("create"), "binding": {"language": "PYTHON", "encoding": "JSON"}}
        self.ent = {"id": "IF-NOTE", "kind": "DATA_ENTITY", "name": "Note", "location": "db/notes",
                    "signature": {"entity": "Note", "attributes": {"text": "string", "deleted": "boolean"}},
                    "realises": [self.c1, self.c3], "semantics": sem("persist"),
                    "binding": {"language": "PYTHON", "encoding": "SQL"}}
        self.dele = {"id": "IF-NOTE-DELETE", "kind": "API_OPERATION", "name": "deleteNote", "location": "api/notes",
                     "signature": {"event_in": "note.delete", "operation": "DELETE /notes/{id}",
                                   "event_out": "note.deleted"},
                     "realises": [self.c3], "semantics": sem("delete"),
                     "binding": {"language": "PYTHON", "encoding": "JSON"}}

    def graph(self, sources=None):
        return C.requirement_graph(self.reqs, sources)

    def compile(self, **kw):
        g = self.graph(kw.pop("sources", None))
        syn = self.proposed([self.ui, self.api, self.ent], [self.dele])
        return C.compile_design(g, profile("WEB_SAAS"), kw.pop("syn", syn), project_id=self.prj, **kw)

    def rn(self, rid):
        return self.graph().by_requirement[rid]

    def proposed(self, parent, child):
        return C.ProposedSynthesizer({self.rn(self.r1): parent, self.rn(self.r2): child})

    @property
    def criteria(self):
        return [self.c1, self.c2, self.c3]


# ------------------------------------------------------------------------------------------------ S2.4.1
def test_graph_children_and_dependencies():
    n = Notes()
    reqs = n.reqs + [{"id": new_id("req"), "version": 2, "state": "APPROVED", "depends_on": [{"id": n.r2}],
                      "acceptance_criteria": []}]
    g = C.requirement_graph(reqs)
    rn1, rn2 = g.by_requirement[n.r1], g.by_requirement[n.r2]
    assert g.nodes[rn1].children == [rn2] and g.ancestors(rn2) == [rn1]
    rn3 = g.by_requirement[reqs[2]["id"]]
    assert g.nodes[rn3].depends_on == [rn2] and rn3 in g.roots and rn2 not in g.roots


def test_unapproved_requirement_refused():
    n = Notes()
    n.reqs[1]["state"] = "IN_REVIEW"
    with pytest.raises(ValidationError):
        n.graph()


def test_dependency_cycle_is_consultation_error():
    n = Notes()
    n.reqs[0]["depends_on"] = [{"id": n.r2}]
    n.reqs[1].pop("parent")
    n.reqs[1]["depends_on"] = [{"id": n.r1}]
    with pytest.raises(C.CycleError) as e:
        n.compile()
    assert len(e.value.cycle) == 3 and e.value.cycle[0] == e.value.cycle[-1]


def test_low_confidence_extractions_become_questions():
    n = Notes()
    src = {n.r1: [{"source_id": "SRC-sketch", "modality": "IMAGE", "extraction": "a list with a + button",
                   "confidence": 0.42},
                  {"source_id": "SRC-text", "modality": "TEXT", "extraction": "notes app", "confidence": 0.95}],
           n.r2: [{"source_id": "SRC-pdf", "modality": "PDF", "confidence": 0.0}]}
    r = n.compile(sources=src)
    low = r.compilation["low_confidence_extractions"]
    assert sorted(x["source_id"] for x in low) == ["SRC-pdf", "SRC-sketch"]
    qs = C.elicitation_questions(r.compilation)
    assert all(q["blocking"] and q["kind"] == "EXTRACTION_CONFIRMATION" for q in qs) and len(qs) == 2
    assert "nothing could be extracted" in next(x for x in low if x["source_id"] == "SRC-pdf")["question"]


# ------------------------------------------------------------------------------------------------ S2.4.2
def test_compilation_is_schema_valid_and_complete():
    n = Notes()
    r = n.compile()
    assert r.problems == [] and r.needs_decomposition == []
    k5().validate(DC, r.compilation)
    cov = COV.derive_coverage(r.compilation, n.criteria)
    assert cov["verdict"] == "COMPLETE", {k: v for k, v in cov.items() if v and k != "verdict"}
    assert all(nd["design_state"] == "DESIGNED" and nd["implementation_state"] == "NOT_STARTED"
               for nd in r.compilation["nodes"])
    assert all(i["status"] == "PROPOSED" for i in r.compilation["interfaces"])


def test_events_flows_and_call_edges_are_derived():
    r = Notes().compile().compilation
    assert r["events"] == [{"name": "note.submit", "payload_schema": obj(text="string")}]
    assert r["data_flows"] == [{"event": "note.submit", "producer": "IF-NOTE-VIEW", "consumer": "IF-NOTE-CREATE",
                                "compatibility": "COMPATIBLE"}]
    assert r["call_edges"] == [["IF-NOTE-VIEW", "IF-NOTE-CREATE"]]


def test_incompatible_flow_is_a_problem_and_unknown_flow_gets_contract_obligation():
    n = Notes()
    n.api["signature"]["event_schemas"] = {"note.submit": obj(text="integer")}
    assert any("INCOMPATIBLE" in p for p in n.compile().problems)
    n = Notes()
    del n.api["signature"]["event_schemas"]
    r = n.compile()
    assert r.problems == []
    f = r.compilation["data_flows"][0]
    assert f["compatibility"] == "UNKNOWN"
    contract = [o for o in r.compilation["test_obligations"] if o["id"].startswith("TO-C-")]
    assert len(contract) == 1 and contract[0]["level"] == "CONTRACT" and contract[0]["interfaces"] == [
        "IF-NOTE-VIEW", "IF-NOTE-CREATE"]


def test_event_without_schema_is_a_problem():
    n = Notes()
    n.ui["signature"].pop("event_schemas")
    del n.api["signature"]["event_schemas"]
    assert any("no declared payload schema" in p for p in n.compile().problems)


def test_obligations_carry_executable_contracts_from_criteria():
    n = Notes()
    obls = n.compile().compilation["test_obligations"]
    t2 = [o for o in obls if o["tier"] == 2]
    neg = [o for o in t2 if n.c2 in o["criteria"]]
    assert neg and all(o["contract"]["polarity"] == "NEGATIVE" and o["contract"]["assertions"][0]["operator"] == "RAISES"
                       for o in neg)
    joint = [o for o in t2 if n.c1 in o["criteria"] and len(o["interfaces"]) == 3]
    assert len(joint) == 1 and joint[0]["level"] == "END_TO_END"
    assert joint[0]["contract"]["trigger"] == {"kind": "UI_ACTION", "ref": "IF-NOTE-VIEW"}
    child = [o for o in t2 if n.c3 in o["criteria"]]
    assert child and all(o["fixtures_from"] for o in child)           # ancestor obligations are fixtures
    assert {o["interfaces"][0] for o in obls if o["tier"] == 1} == {"IF-NOTE-VIEW", "IF-NOTE-CREATE", "IF-NOTE",
                                                                     "IF-NOTE-DELETE"}
    # SR-10: every obligation is executable (trigger, expected, at least one assertion)
    assert all(o["contract"]["trigger"]["ref"] and o["contract"]["assertions"] for o in obls)


def test_bottom_up_order_and_task_plan():
    c = Notes().compile().compilation
    steps = [s["interfaces"] for s in c["implementation_order"]]
    flat = [x for s in steps for x in s]
    assert flat.index("IF-NOTE") < flat.index("IF-NOTE-CREATE") < flat.index("IF-NOTE-VIEW")
    plan = C.planning_tasks(c)
    view = next(t for t in plan if "IF-NOTE-VIEW" in t["interfaces"])
    api = next(t for t in plan if "IF-NOTE-CREATE" in t["interfaces"])
    assert api["step"] in view["depends_on_steps"] and view["realised_dependencies"] == ["IF-NOTE-CREATE"]
    order = [t["step"] for t in plan]
    assert C.order_respected(c, order)
    assert not C.order_respected(c, list(reversed(order)))


def test_too_many_interfaces_needs_decomposition():
    n = Notes()
    many = [dict(copy.deepcopy(n.dele), id=f"IF-OP-{k}", name=f"op{k}",
                 signature={"event_in": f"e{k}", "operation": f"POST /op{k}", "event_out": f"o{k}"},
                 realises=[n.c1]) for k in range(8)]
    r = C.compile_design(n.graph(), profile("WEB_SAAS"), n.proposed(many, []), project_id=n.prj)
    assert r.needs_decomposition == [n.rn(n.r1)]


def test_sr08_missing_signature_keys_and_kind_outside_profile():
    n = Notes()
    del n.api["signature"]["operation"]
    n.ent["kind"] = "HARDWARE_INTERFACE"
    probs = n.compile().problems
    assert any("SR-08" in p and "IF-NOTE-CREATE" in p for p in probs)
    assert any("C10.9" in p and "IF-NOTE" in p for p in probs)


def test_agent_status_and_verification_are_not_trusted():
    n = Notes()
    n.api["status"] = "VERIFIED"
    n.api["verification"] = {"obligations": ["TO-X"]}
    c = n.compile().compilation
    i = next(x for x in c["interfaces"] if x["id"] == "IF-NOTE-CREATE")
    assert i["status"] == "PROPOSED" and "verification" not in i


def test_resume_does_not_resynthesise_designed_nodes():
    n = Notes()
    first = n.compile().compilation

    class Fail:
        def synthesize(self, node, adapted, prof):
            raise AssertionError(f"synthesised {node.id} again")
    again = C.compile_design(n.graph(), profile("WEB_SAAS"), Fail(), project_id=n.prj, previous=first,
                             now=None).compilation
    assert [i["id"] for i in again["interfaces"]] == [i["id"] for i in first["interfaces"]]
    n.reqs[1]["version"] = 2                                      # a changed requirement is designed again
    calls = []

    class Count:
        def synthesize(self, node, adapted, prof):
            calls.append(node.id)
            return [copy.deepcopy(n.dele)]
    C.compile_design(n.graph(), profile("WEB_SAAS"), Count(), project_id=n.prj, previous=first)
    assert calls == [n.rn(n.r2)]


# ------------------------------------------------------------------------------------------------ reuse (S2.7.1, AU7-H10)
def test_reuse_of_brownfield_interface_under_new_id():
    n = Notes()
    legacy = dict(copy.deepcopy(n.api), id="IF-LEGACY-CREATE", realises=[], requirement_nodes=[])
    renamed = dict(copy.deepcopy(n.api), id="IF-NEWNAME")
    r = C.compile_design(n.graph(), profile("WEB_SAAS"),
                         n.proposed([n.ui, renamed, n.ent], [n.dele]),
                         project_id=n.prj, catalogue=[legacy])
    ids = {i["id"] for i in r.compilation["interfaces"]}
    assert "IF-NEWNAME" not in ids and "IF-LEGACY-CREATE" in ids
    reused = next(i for i in r.compilation["interfaces"] if i["id"] == "IF-LEGACY-CREATE")
    assert reused["reuse"] == {"decision": "REUSED", "of": "IF-LEGACY-CREATE"} and n.c1 in reused["realises"]
    assert any(d["decision"] == "REUSE" and d["existing"] == "IF-LEGACY-CREATE" for d in r.reuse_decisions)
    k5().validate(DC, r.compilation)


def test_adapt_and_adapt_needing_review():
    n = Notes()
    closed = {"type": "object", "properties": {"text": {"type": "string"}}, "additionalProperties": False}
    legacy = dict(copy.deepcopy(n.api), id="IF-LEGACY", signature=dict(n.api["signature"], parameters=closed))
    ext = dict(copy.deepcopy(n.api), signature=dict(n.api["signature"], parameters=obj(text="string", tag="string")))
    r = C.compile_design(n.graph(), profile("WEB_SAAS"),
                         n.proposed([n.ui, ext, n.ent], [n.dele]),
                         project_id=n.prj, catalogue=[legacy])
    i = next(x for x in r.compilation["interfaces"] if x["id"] == "IF-NOTE-CREATE")
    assert i["reuse"]["decision"] == "ADAPTED" and i["reuse"]["of"] == "IF-LEGACY" and r.pending_reviews == []
    brk = dict(copy.deepcopy(n.api), signature=dict(n.api["signature"], parameters=obj(text="integer")))
    r = C.compile_design(n.graph(), profile("WEB_SAAS"),
                         n.proposed([n.ui, brk, n.ent], [n.dele]),
                         project_id=n.prj, catalogue=[legacy])
    assert [p["interface"] for p in r.pending_reviews] == ["IF-NOTE-CREATE"]


def test_duplicate_signature_within_compilation_is_refused():
    n = Notes()
    twin = dict(copy.deepcopy(n.dele), id="IF-NOTE-DELETE-2")
    r = C.compile_design(n.graph(), profile("WEB_SAAS"),
                         n.proposed([n.ui, n.api, n.ent], [n.dele, twin]),
                         project_id=n.prj)
    # the second is REUSE of the first (same normalised signature): one interface, both nodes
    assert [i["id"] for i in r.compilation["interfaces"]].count("IF-NOTE-DELETE") == 1
    assert "IF-NOTE-DELETE-2" not in {i["id"] for i in r.compilation["interfaces"]}


def test_au7_h10_reuse_cases_match_reference():
    RS, _ = _ref()
    old = {"id": "IF-AUTH", "kind": "HTTP_ENDPOINT", "signature": {"operation": "POST /login", "payload_schema": {
        "type": "object", "properties": {"user": {"type": "string"}}, "additionalProperties": False}}}
    dup = copy.deepcopy(old)
    dup.update(id="IF-AUTH2")
    dup["signature"]["operation"] = "post /login "
    ext = copy.deepcopy(old)
    ext["id"] = "IF-AUTH3"
    ext["signature"]["payload_schema"]["properties"]["otp"] = {"type": "string"}
    new = {"id": "IF-PAY", "kind": "HTTP_ENDPOINT", "signature": {"operation": "POST /pay"}}
    assert S.derive_interface_reuse(dup, [old])[0] == "REUSE"
    assert (S.derive_interface_reuse(ext, [old])[0], S.derive_interface_reuse(new, [old])[0]) == ("ADAPT", "CREATE")
    for x in (dup, ext, new):
        mine, ref = S.derive_interface_reuse(x, [old]), RS.derive_interface_reuse(x, [old])
        assert mine[:2] == ref[:2]


# ------------------------------------------------------------------------------------------------ semantics (S2.7.8, FA-J01)
def _schemas(rng, depth=0):
    t = rng.choice(["string", "integer", "number", "boolean", "object", "array", "enum"])
    if t == "enum":
        return {"enum": rng.sample(["A", "B", "C", "D"], rng.randint(1, 3))}
    if t == "object" and depth < 2:
        props = {k: _schemas(rng, depth + 1) for k in rng.sample(["a", "b", "c"], rng.randint(0, 3))}
        s = {"type": "object", "properties": props}
        if rng.random() < 0.5:
            s["additionalProperties"] = False
        if props and rng.random() < 0.5:
            s["required"] = rng.sample(sorted(props), 1)
        return s
    if t == "array" and depth < 2:
        return {"type": "array", "items": _schemas(rng, depth + 1)}
    return {"type": t if t not in ("object", "array") else "string"}


def test_schema_compat_differential_vs_reference_and_sched_copy():
    from asmh.sched import schema_compat as SC
    RS, RC = _ref()
    rng = random.Random(20261214)
    for _ in range(1500):
        a, b = _schemas(rng), _schemas(rng)
        d = rng.choice(["INPUT", "OUTPUT"])
        mine = AC.compare(a, b, d)
        assert mine == RC.compare(a, b, d) == SC.compare(a, b, d), (a, b, d)
        assert S.schema_compat(a, b, d) == RS.schema_compat(a, b, d)


def test_fa_j01_breaking_changes_are_never_compatible():
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    from asmh_ref.final_audit_cases import J01            # noqa: PLC0415
    assert J01
    for cid, why, old, new, d in J01:
        v, w = AC.compare(old, new, d)
        assert v != "COMPATIBLE", (cid, why)
    widened = AC.compare({"type": "object", "properties": {"cur": {"enum": ["EUR"]}}},
                         {"type": "object", "properties": {"cur": {"enum": ["EUR", "USD"]}}}, "INPUT")
    assert widened[0] == "COMPATIBLE"                          # J01-p1


def test_interface_change_version_rule():
    old = {"id": "IF-X", "kind": "API_OPERATION",
           "signature": {"event_in": "x", "operation": "POST /x", "event_out": "y", "parameters": {"type": "object"}},
           "semantics": sem("x")}
    new = copy.deepcopy(old)
    new["signature"]["parameters"] = {"type": "object", "properties": {"x": {"type": "string"}}}
    v, err = S.interface_change(old, new)
    assert "COMPATIBLE" != v[0] or err                         # J01-a at the same version: refused
    assert err and "higher" in err
    new["semantics"]["version"] = "2.0"
    assert S.interface_change(old, new)[1] is None             # J01-p2
    new["semantics"]["breaking_change_policy"] = "FORBIDDEN"
    assert "FORBIDDEN" in S.interface_change(old, new)[1]


def test_signature_and_part_verdicts_match_reference():
    RS, _ = _ref()
    n = Notes()
    cases = []
    for k in ("ui", "api", "ent", "dele"):
        a = getattr(n, k)
        b = copy.deepcopy(a)
        b["semantics"]["postconditions"] = ["something else"]
        c = copy.deepcopy(a)
        c["signature"]["extra"] = {"type": "string"}
        cases += [(a, a), (a, b), (a, c), (c, a)]
    for a, b in cases:
        assert S.signature_change_verdicts(a["signature"], b["signature"], a["kind"]) == \
            RS.signature_change_verdicts(a["signature"], b["signature"], a["kind"])
        assert S.interface_part_verdicts(a, b) == RS.interface_part_verdicts(a, b)
        assert S.sr08_interface(a) == RS.sr08_interface(a)


def test_sr08_differs_from_the_reference_only_where_none_is_declared_and_allowed():
    """DEV-AR-1, CR-0076: every required key of every kind with every value; the reference refuses each falsy one. Only an empty list or
    object of a key that may be none is an answer (units only of a routine without inputs), and the tolerance 0; `true` and "x" are no
    tolerance. A missing key is missing for every kind."""
    RS, _ = _ref()
    assert S.SIGNATURE_KEYS == RS.SIGNATURE_KEYS
    may = {("UI_VIEW", "events_out"), ("UI_VIEW", "events_in"), ("PROTOCOL_MESSAGE", "fields"), ("NUMERIC_ROUTINE", "inputs"),
           ("NUMERIC_ROUTINE", "units"), ("CLI_COMMAND", "arguments"), ("LIBRARY_API", "parameters"), ("LIBRARY_API", "returns"),
           ("HARDWARE_INTERFACE", "registers"), ("DATA_PIPELINE_STAGE", "inputs"), ("DATA_PIPELINE_STAGE", "outputs")}
    deviations = set()
    for kind, keys in S.SIGNATURE_KEYS.items():
        for key in keys:
            for v in ("x", ["x"], {"x": 1}, 1, True, None, "", [], {}, 0, 0.0, False, "ABSENT"):
                sig = {**{k: 1e-6 if k == "tolerance" else "x" for k in keys}, **({"inputs": []} if key == "units" and v in ([], {}) else {}), key: v}
                if v == "ABSENT":
                    del sig[key]
                i = {"id": "IF-X", "kind": kind, "signature": sig, "semantics": sem()}
                mine, ref = S.sr08_interface(i), RS.sr08_interface(i)
                if left_out("signature_key_that_is_none", v in ([], {}) and (kind, key) in may or key == "tolerance" and v == 0 and v is not False):
                    assert (mine, len(ref)) == ([], 1), (kind, key, v)
                    deviations.add((kind, key))
                elif left_out("signature_key_that_is_none", key == "tolerance" and (v is True or v in ("x", ["x"]))):
                    assert ref == [] and "0 or more and finite" in mine[0]
                else:
                    assert [m.split(" (if there are none")[0] for m in mine] == ref, (kind, key, v)
                    assert ("empty list" in " ".join(mine)) == (bool(ref) and (kind, key) in may and v in (None, "", "ABSENT")), (kind, key, v)
    assert deviations == may | {("NUMERIC_ROUTINE", "tolerance")}


@pytest.mark.parametrize("kind, sig, lacks", [
    ("CLI_COMMAND", {"command": "wc <file>", "arguments": [], "exit_codes": [0]}, "arguments"),
    ("CLI_COMMAND", {"command": "tool [--all]", "arguments": [], "exit_codes": [0]}, "arguments"),
    ("LIBRARY_API", {"symbol": "stats.mean(values)", "parameters": {}, "returns": "number"}, "parameters"),
    ("LIBRARY_API", {"symbol": "stats.now()", "parameters": {}, "returns": "number"}, None),
    ("LIBRARY_API", {"symbol": "int now( void )", "parameters": [], "returns": "int"}, None),
    ("DATA_PIPELINE_STAGE", {"inputs": [], "outputs": [], "schedule": "daily"}, "outputs"),
    ("DATA_PIPELINE_STAGE", {"inputs": [], "outputs": ["rows"], "schedule": "daily"}, None)])
def test_none_is_no_answer_where_the_interface_itself_says_otherwise(kind, sig, lacks):
    said = S.sr08_interface({"id": "IF-X", "kind": kind, "signature": sig, "semantics": sem()})
    assert bool(said) == (lacks is not None) and (lacks is None or f"'{lacks}'" in said[0]), said


def test_the_duplicate_guard_differs_from_the_reference_only_in_the_name_of_the_thing():
    """DEV-AR-2: without a kind the normal form is the reference's; with one, the key that names a symbol, entity, message or event is kept
    as a name. A key of that name deeper in the signature is still dropped, and a kind without such a key is compared as before."""
    RS, _ = _ref()
    schema = {"type": "object", "properties": {"id": {"type": "string", "title": "Id"}}}
    base = {"EVENT_MESSAGE": {"name": "order:shipped", "payload_schema": schema},
            "DATA_ENTITY": {"entity": "Order", "attributes": [{"name": "id", "type": "int"}]},
            "PROTOCOL_MESSAGE": {"message": "Ping", "fields": [{"name": "id", "tag": 1}], "encoding": "JSON"},
            "LIBRARY_API": {"symbol": "stats.py::mean", "parameters": {}, "returns": "number"},
            "API_OPERATION": {"event_in": "a", "operation": "GET /orders/{id}", "event_out": "b", "name": "x"},
            "STATE_MACHINE": {"states": ["A"], "transitions": [], "name": "x"}}
    other = {"EVENT_MESSAGE": {"name": "order:cancelled"}, "LIBRARY_API": {"symbol": "stats.py::median"}}
    for kind, sig in base.items():
        assert S.normalise_signature(sig) == RS.normalise_signature(sig)
        deep = {**sig, "extra": {"name": "a"}}
        assert S.normalise_signature(deep, kind) == S.normalise_signature({**deep, "extra": {"name": "b"}}, kind)
        renamed = {**sig, **other.get(kind, {"name": "y"})}
        assert RS.normalise_signature(sig) == RS.normalise_signature(renamed)                   # the reference: always duplicates
        assert (S.normalise_signature(sig, kind) != S.normalise_signature(renamed, kind)) == left_out("name_of_the_thing", kind in other)
    assert S.normalise_signature({"name": " Order.Shipped "}, "EVENT_MESSAGE") == S.normalise_signature({"name": "order.shipped"}, "EVENT_MESSAGE")


# ------------------------------------------------------------------------------------------------ coverage (S2.4.3, H04, J06)
CT = {"trigger": {}, "expected": {}, "assertions": [{"operator": "EQUALS"}]}


def test_au7_h04_crossed_graph_is_incomplete_and_report_claim_refused():
    RS, _ = _ref()
    comp = {"interfaces": [{"id": "IA", "realises": ["C1"]}, {"id": "IB", "realises": ["C2"]}],
            "test_obligations": [{"id": "T1", "tier": 2, "criteria": ["C1"], "interfaces": ["IB"], "contract": CT},
                                 {"id": "T2", "tier": 2, "criteria": ["C2"], "interfaces": ["IA", "IGHOST"],
                                  "contract": CT}],
            "implementation_order": [{"interfaces": ["IA"]}]}
    d = COV.derive_coverage(comp, ["C1", "C2"])
    assert d["verdict"] == "INCOMPLETE" and d == RS.derive_coverage(comp, ["C1", "C2"])
    dup = copy.deepcopy(comp)
    dup["interfaces"].append({"id": "IA", "realises": ["C1"]})
    assert COV.derive_coverage(dup, ["C1", "C2"])["duplicate_ids"]
    claim = dict(d, verdict="COMPLETE", criterion_test_interface_mismatch=[])
    assert COV.check_submitted_report(claim, comp, ["C1", "C2"])
    good = {"interfaces": [{"id": "IA", "realises": ["C1"]}, {"id": "IB", "realises": ["C2"]}],
            "test_obligations": [{"id": "T1", "tier": 2, "criteria": ["C1"], "interfaces": ["IA"], "contract": CT},
                                 {"id": "T2", "tier": 2, "criteria": ["C2"], "interfaces": ["IB"], "contract": CT}],
            "implementation_order": [{"interfaces": ["IB"]}, {"interfaces": ["IA"]}]}
    assert COV.derive_coverage(good, ["C1", "C2"])["verdict"] == "COMPLETE"


def _j06(obls, modes=None):
    c = {"interfaces": [{"id": "IF-A", "realises": ["C1"]}, {"id": "IF-B", "realises": ["C1", "C2"]}],
         "test_obligations": [dict({"tier": 2, "level": "CONTRACT", "contract": {"assertions": ["a"]}}, **o)
                              for o in obls],
         "implementation_order": [{"step": 1, "interfaces": ["IF-A", "IF-B"]}], "events": [], "call_edges": [],
         "data_flows": []}
    if modes:
        c["realisation_modes"] = modes
    return c


def test_fa_j06_joint_and_alternative_coverage():
    RS, _ = _ref()
    base = [{"id": "TO-1", "criteria": ["C1"], "interfaces": ["IF-A"]},
            {"id": "TO-2", "criteria": ["C2"], "interfaces": ["IF-B"]}]
    alt = [{"criterion": "C1", "mode": "ALTERNATIVE", "selected": ["IF-A"]}]
    cases = [(_j06(base), False, "INCOMPLETE"),
             (_j06(base + [{"id": "TO-3", "criteria": ["C1"], "interfaces": ["IF-A", "IF-B"],
                            "level": "INTEGRATION"}]), False, "COMPLETE"),
             (_j06(base, alt), False, "INCOMPLETE"), (_j06(base, alt), True, "COMPLETE"),
             (_j06(base, [{"criterion": "C1", "mode": "ALTERNATIVE", "selected": ["IF-Z"]}]), True, "INCOMPLETE"),
             (_j06(base + [{"id": "TO-1", "criteria": ["C1"], "interfaces": ["IF-B"]}]), False, "INCOMPLETE"),
             (_j06(base + [{"id": "TO-4", "criteria": ["C1"], "interfaces": ["IF-GONE"]}]), False, "INCOMPLETE")]
    for comp, approved, want in cases:
        d = COV.derive_coverage(comp, ["C1", "C2"], alternatives_approved=approved)
        assert d["verdict"] == want and d == RS.derive_coverage(comp, ["C1", "C2"], alternatives_approved=approved)


def test_joint_criterion_over_ui_and_api_at_end_to_end_is_complete():
    """Owner decision 5: END_TO_END, the K5 spelling of the reference's E2E, counts as joint coverage. It trusts only the
    approved compilation's own obligations; a tier 1 obligation or one that misses a realiser still leaves the gap."""
    RS, _ = _ref()

    def comp(**kw):
        c = _j06([dict({"id": "TO-1", "criteria": ["C1"], "interfaces": ["IF-A", "IF-B"], "level": "END_TO_END"}, **kw),
                  {"id": "TO-2", "criteria": ["C2"], "interfaces": ["IF-B"]}])
        c["interfaces"][0]["kind"], c["interfaces"][1]["kind"] = "UI_VIEW", "API_OPERATION"
        return c
    d = COV.derive_coverage(comp(), ["C1", "C2"])
    assert d["verdict"] == "COMPLETE" and d["criterion_responsibility_uncovered"] == []
    assert d == RS.derive_coverage(comp(level="E2E"), ["C1", "C2"]) == COV.derive_coverage(comp(level="E2E"), ["C1", "C2"])
    assert left_out("end_to_end_level", d != RS.derive_coverage(comp(), ["C1", "C2"]))                 # the kernel knows the level as E2E only
    assert COV.derive_coverage(comp(tier=1), ["C1", "C2"])["verdict"] == "INCOMPLETE"
    assert COV.derive_coverage(comp(interfaces=["IF-A"]), ["C1", "C2"])["criterion_responsibility_uncovered"] == ["C1:IF-B"]


@pytest.mark.parametrize("level", ["SYSTEM", "integration-ish", "PROTOCOL_CONFORMANCE", "END-TO-END", "UNIT", "", None])
def test_rv13_j06_a_other_levels_are_still_not_joint(level):
    """RV13-J06-a: nothing but the K5 spelling was added; every other level is INCOMPLETE as in the reference."""
    RS, _ = _ref()
    c = _j06([{"id": "TO-1", "criteria": ["C1"], "interfaces": ["IF-A", "IF-B"], "level": level},
              {"id": "TO-2", "criteria": ["C2"], "interfaces": ["IF-B"]}])
    d = COV.derive_coverage(c, ["C1", "C2"])
    assert d["criterion_responsibility_uncovered"] == ["C1:IF-A", "C1:IF-B"] and d == RS.derive_coverage(c, ["C1", "C2"])


def test_single_interface_end_to_end_obligation_is_as_in_the_reference():
    RS, _ = _ref()
    c = _j06([{"id": "TO-1", "criteria": ["C1"], "interfaces": [i], "level": "END_TO_END"} for i in ("IF-A",)]
             + [{"id": "TO-2", "criteria": ["C1", "C2"], "interfaces": ["IF-B"], "level": "END_TO_END"}])
    d = COV.derive_coverage(c, ["C1", "C2"])
    assert d["verdict"] == "COMPLETE" and d == RS.derive_coverage(c, ["C1", "C2"])


def test_coverage_report_is_k5_valid_bound_and_detects_seeded_gaps():
    n = Notes()
    comp = n.compile().compilation
    ref = {"artifact_id": new_id("art"), "digest": record_digest(comp)}
    rep, findings = COV.coverage_report(comp, n.criteria, project_id=n.prj, version=1, compilation_ref=ref)
    k5().validate("artifacts/design-coverage-report.schema.json", rep)
    assert rep["verdict"] == "COMPLETE" and not any(findings.values())
    with pytest.raises(ValidationError):
        COV.coverage_report(comp, n.criteria, project_id=n.prj, version=1, compilation_ref=dict(ref, digest="sha256:" + "0" * 64))
    gaps = copy.deepcopy(comp)                       # seeded gap: the delete criterion loses its acceptance test
    gaps["test_obligations"] = [o for o in gaps["test_obligations"] if not (o["tier"] == 2 and n.c3 in o["criteria"])]
    ref2 = dict(ref, digest=record_digest(gaps))
    rep2, _ = COV.coverage_report(gaps, n.criteria, project_id=n.prj, version=1, compilation_ref=ref2)
    assert rep2["verdict"] == "INCOMPLETE"
    newcrit = n.criteria + [f"{n.r2}.AC9"]           # a newly approved criterion without an interface
    assert COV.derive_coverage(comp, newcrit)["criteria_without_interface"] == [f"{n.r2}.AC9"]


# ------------------------------------------------------------------------------------------------ profiles (S2.4.4)
def test_profiles_are_k5_valid_and_never_remove_core_controls():
    for p in PROFILES.values():
        rec = p.record(project_id=new_id("prj"))
        k5().validate("artifacts/profile-definition.schema.json", rec)
        assert check_profile_record(rec) == []
    bad = PROFILES["WEB_SAAS"].record(project_id=new_id("prj"))
    bad["removes_core_control"] = True
    assert check_profile_record(bad)


def test_protocol_profile_compiles_from_proto_without_a_model():
    prj, rid = new_id("prj"), new_id("req")
    proto = """syntax = "proto3";
    message AttachRequest { string imsi = 1; repeated string bearers = 2; }
    message AttachAccept { string guti = 1; uint32 timer = 2; }
    message Unused { bool x = 1; }"""
    reqs = [{"id": rid, "version": 1, "state": "APPROVED", "acceptance_criteria": [
        {"id": f"{rid}.AC1", "given": "an idle UE", "when": "it sends AttachRequest", "then": "the network replies AttachAccept"},
        {"id": f"{rid}.AC2", "given": "an AttachRequest", "when": "it is encoded and decoded",
         "then": "an invalid field number is rejected"}]}]
    src = {rid: [{"source_id": "SRC-proto", "modality": "API_SPEC", "confidence": 1.0, "document": proto}]}
    r = C.compile_design(C.requirement_graph(reqs, src), profile("TELECOM_PROTOCOL"), C.SpecSynthesizer(),
                         project_id=prj)
    assert r.problems == []
    k5().validate(DC, r.compilation)
    ids = sorted(i["id"] for i in r.compilation["interfaces"])
    assert ids == ["IF-ATTACHACCEPT", "IF-ATTACHREQUEST"]
    req = next(i for i in r.compilation["interfaces"] if i["id"] == "IF-ATTACHREQUEST")
    assert req["signature"]["fields"][1] == {"name": "bearers", "type": "string", "number": 2, "repeated": True}
    levels = {o["level"] for o in r.compilation["test_obligations"]}
    assert levels <= set(profile("TELECOM_PROTOCOL").test_levels) and "PROTOCOL_CONFORMANCE" in levels
    assert COV.derive_coverage(r.compilation, [f"{rid}.AC1", f"{rid}.AC2"])["verdict"] == "COMPLETE"


def test_numeric_profile_compiles_with_numerical_obligations():
    prj, rid = new_id("prj"), new_id("req")
    crit = f"{rid}.AC1"
    reqs = [{"id": rid, "version": 1, "state": "APPROVED", "acceptance_criteria": [
        {"id": crit, "given": "a 3x3 matrix A", "when": "expm(A) is computed",
         "then": "the result is within relative tolerance 1e-12 of the reference"}]}]
    expm = {"id": "IF-EXPM", "kind": "NUMERIC_ROUTINE", "name": "expm", "location": "lib/expm",
            "signature": {"inputs": {"A": "float64[n,n]"}, "outputs": {"E": "float64[n,n]"}, "units": "dimensionless",
                          "tolerance": {"rel": 1e-12}},
            "realises": [crit], "semantics": sem("matrix exponential", pure=True),
            "binding": {"language": "PYTHON", "encoding": "OTHER"}}
    r = C.compile_design(C.requirement_graph(reqs), profile("SCIENTIFIC_COMPUTING"),
                         C.ProposedSynthesizer({"RN-1": [expm]}), project_id=prj)
    assert r.problems == []
    k5().validate(DC, r.compilation)
    t2 = [o for o in r.compilation["test_obligations"] if o["tier"] == 2]
    assert t2[0]["level"] == "NUMERICAL" and t2[0]["contract"]["assertions"][0]["operator"] == "WITHIN_TOLERANCE"
    assert COV.derive_coverage(r.compilation, [crit])["verdict"] == "COMPLETE"


@pytest.mark.parametrize("stated,want", [
    (1e-12, {"abs": 1e-12}), ("1e-12", {"abs": 1e-12}), ({"rel": 1e-9}, {"rel": 1e-9}), ({"abs": 1, "rel": 0}, {"abs": 1, "rel": 0}),
    ("close enough", None), (True, None), (-1, None), (float("nan"), None), ("inf", None), ({"about": 1}, None), ({"abs": "x"}, None), ([1], None)])
def test_an_assertion_within_a_tolerance_states_it_or_the_design_is_refused(stated, want):
    """C10.14: "assertions (operator, expected value, and a tolerance for WITHIN_TOLERANCE)"; the routine's signature holds it (SR-08)."""
    rid = new_id("req")
    g = C.requirement_graph([{"id": rid, "version": 1, "state": "APPROVED", "acceptance_criteria": [
        {"id": f"{rid}.AC1", "given": "1 and 3", "when": "mean is called", "then": "the result is 2 within the tolerance"}]}])
    routine = {"id": "IF-MEAN", "kind": "NUMERIC_ROUTINE", "name": "mean", "location": "lib/mean", "realises": [f"{rid}.AC1"],
               "signature": {"inputs": ["xs"], "outputs": ["m"], "units": "1", "tolerance": stated}, "semantics": sem(post="the mean")}
    res = C.compile_design(g, profile("SCIENTIFIC_COMPUTING"), C.ProposedSynthesizer({"RN-1": [routine]}), project_id=new_id("prj"))
    (o,) = [o for o in res.compilation["test_obligations"] if o["tier"] == 2]
    assert o["contract"]["assertions"][0]["tolerance"] == (want or {})
    said = [p for p in res.problems if not p.startswith("SR-08: IF-MEAN signature lacks ['tolerance']")]        # one that bounds nothing is refused twice
    assert [p for p in said if p.startswith("C10.14")] == said and bool(said) is (want is None), res.problems


def test_a_blank_postcondition_gives_no_expected_value():
    n = Notes()
    n.ui["semantics"]["postconditions"] = ["shown", " "]
    assert "C10.14: IF-NOTE-VIEW has a blank postcondition, which no test can expect" in n.compile().problems


def test_openapi_spec_synthesizer_and_fallback():
    n = Notes()
    doc = {"openapi": "3.1.0", "info": {"version": "1.2"}, "paths": {"/notes": {"post": {
        "operationId": "createNote", "summary": "creates a note",
        "requestBody": {"content": {"application/json": {"schema": obj(text="string")}}},
        "responses": {"201": {"description": "created"}, "422": {"description": "empty note"}}}}}}
    n.reqs[0]["acceptance_criteria"][0]["when"] = "they POST /notes"
    src = {n.r1: [{"source_id": "SRC-openapi", "modality": "API_SPEC", "confidence": 1.0, "document": doc}]}
    calls = []

    class Planner:
        def synthesize(self, node, adapted, prof):
            calls.append((node.id, sorted(i["id"] for i in adapted)))
            return [copy.deepcopy(n.dele)] if node.id == n.rn(n.r2) else [copy.deepcopy(n.ent)]
    r = C.compile_design(n.graph(src), profile("WEB_SAAS"), C.SpecSynthesizer(fallback=Planner()), project_id=n.prj)
    op = next(i for i in r.compilation["interfaces"] if i["id"] == "IF-CREATENOTE")
    assert op["realises"] == [n.c1] and op["semantics"]["errors"] == [{"code": "422", "condition": "empty note"}]
    assert op["semantics"]["version"] == "1.2"
    first = next(c for c in calls if c[0] == n.rn(n.r1))
    assert "IF-CREATENOTE" in first[1]  # the planner sees what the spec already covers


# ------------------------------------------------------------------------------------------------ architecture (S2.6.3, S2.7.9, FA-J02)
def _dims(perf_ref, other_ref, vals=(0, 0.8, 0.8, 0.7, 0.6, 0.6, 0.5, 0.9)):
    return [{"dimension": d, "value": v, "evidence": [perf_ref] if d == "PERFORMANCE" else [other_ref],
             "method": "MEASURED" if d == "PERFORMANCE" else "ESTIMATED"} for d, v in zip(A.ARCH_DIMENSIONS, vals)]


class Arch:
    def __init__(self):
        self.n = Notes()
        self.comp = self.n.compile().compilation
        self.comp2 = copy.deepcopy(self.comp)
        self.comp2["interfaces"][0]["location"] = "web/notes-v2"
        self.basis = A.freeze_basis([{"id": "ENC-AT-REST"},
                                     {"id": "P95-LATENCY", "established_by": ["SUB-1"],
                                      "target": {"metric": "p95_ms", "op": "<=", "value": 200}},
                                     {"id": "NICE-TO-HAVE", "mandatory": False}], self.n.criteria)
        self.bd = record_digest(self.basis)
        self.held = A.HeldArtifacts(other={"ADR-1"})
        self.held.spikes["SPK-1"] = {"status": "REPLAYED_CONSISTENT", "record": {
            "subtask_id": "SUB-1", "metrics": [{"name": "p95_ms", "value": 150}],
            "replay": {"metrics": [{"name": "p95_ms", "value": 160}]}}}

    def check(self, cid, outcome, comp, cid_ref):
        rec = A.feasibility_check(self.basis, cid, outcome, "probe", comp)
        self.held.checks.append({"id": cid_ref, "record": rec})
        return cid_ref

    def alt(self, name, comp, feas, vals=(0, 0.8, 0.8, 0.7, 0.6, 0.6, 0.5, 0.9)):
        return {"name": name, "compilation": comp, "feasibility": feas, "dimensions": _dims("SPK-1", "ADR-1", vals)}

    def compare(self, alts, **kw):
        return A.compare_architectures(alts, self.basis, self.bd, self.bd, self.n.criteria, self.held, **kw)


def test_basis_freeze_refuses_bad_definitions():
    crit = ["c"]
    for bad in ([], [{"id": " X"}], [{"id": "X"}, {"id": "X"}], [{"id": 5}],
                [{"id": "X", "target": {"metric": "m", "op": "<=", "value": float("inf")}}]):
        with pytest.raises(ValidationError):
            A.freeze_basis(bad, crit)
    with pytest.raises(ValidationError):
        A.freeze_basis([{"id": "X"}], crit, weights={"COST": 1})


def test_fa_j02_infeasible_top_scorer_is_never_selected():
    w = Arch()
    ok = w.check("ENC-AT-REST", "PASS", w.comp, "FC-1")
    bad = w.check("ENC-AT-REST", "FAIL", w.comp2, "FC-2")
    feas = lambda ref: [{"constraint_id": "ENC-AT-REST", "verdict": "PASS", "evidence": [ref]},     # noqa: E731
                        {"constraint_id": "P95-LATENCY", "verdict": "PASS", "evidence": ["SPK-1"]}]
    top = w.alt("top", w.comp2, feas(bad), vals=(0, 1, 1, 1, 1, 1, 1, 1))
    low = w.alt("low", w.comp, feas(ok))
    r = w.compare([top, low])
    assert r["selected"] == "low" and r["outcome"] == "SELECTED" and r["review_required"]
    t = next(a for a in r["alternatives"] if a["name"] == "top")
    assert not t["eligible"] and any("ENC-AT-REST is FAIL" in x for x in t["ineligible_reasons"])
    assert r["problems"] == []


def test_fa_j02_adr_or_unbound_evidence_is_not_feasibility():
    w = Arch()
    alt = w.alt("a", w.comp, [{"constraint_id": "ENC-AT-REST", "verdict": "PASS", "evidence": ["ADR-1"]},
                              {"constraint_id": "P95-LATENCY", "verdict": "PASS", "evidence": ["SPK-1"]}])
    r = w.compare([alt])
    assert r["outcome"] == "NO_ELIGIBLE_ALTERNATIVE" and r["selected"] is None
    # a check run on another design never counts; a newer FAIL supersedes an earlier PASS
    other = w.check("ENC-AT-REST", "PASS", w.comp2, "FC-OTHER")
    alt["feasibility"][0]["evidence"] = [other]
    assert w.compare([alt])["outcome"] == "NO_ELIGIBLE_ALTERNATIVE"
    p = w.check("ENC-AT-REST", "PASS", w.comp, "FC-P")
    alt["feasibility"][0]["evidence"] = [p]
    assert w.compare([alt])["selected"] == "a"
    w.check("ENC-AT-REST", "FAIL", w.comp, "FC-F")
    assert w.compare([alt])["outcome"] == "NO_ELIGIBLE_ALTERNATIVE"


def test_fa_j02_spike_counts_only_against_a_met_target():
    w = Arch()
    w.check("ENC-AT-REST", "PASS", w.comp, "FC-1")
    c = next(x for x in w.basis["constraints"] if x["id"] == "P95-LATENCY")
    decl = {"constraint_id": "P95-LATENCY", "verdict": "PASS", "evidence": ["SPK-1"]}
    assert A.feasibility_verdict(decl, c, w.basis, w.comp, w.held) == "PASS"
    w.held.spikes["SPK-1"]["record"]["replay"]["metrics"][0]["value"] = 250
    assert A.feasibility_verdict(decl, c, w.basis, w.comp, w.held) == "FAIL"
    w.held.spikes["SPK-1"]["status"] = "REPLAY_FAILED"
    assert A.feasibility_verdict(decl, c, w.basis, w.comp, w.held) == "FAIL"
    assert A.feasibility_verdict(dict(decl, verdict="FAIL"), c, w.basis, w.comp, w.held) == "FAIL"
    assert A.feasibility_verdict(None, c, w.basis, w.comp, w.held) == "MISSING"


def test_design_fingerprint_binds_resubmitted_design():
    w = Arch()
    ref = w.check("ENC-AT-REST", "PASS", w.comp, "FC-1")
    again = dict(copy.deepcopy(w.comp), created_at="2027-01-01T00:00:00.000Z", version=7)
    c = w.basis["constraints"][0]
    assert A.feasibility_verdict({"evidence": [ref]}, c, w.basis, again, w.held) == "PASS"


def test_sr25_agent_selection_and_satisfaction_claims_are_rejected():
    w = Arch()
    ok = w.check("ENC-AT-REST", "PASS", w.comp, "FC-1")
    feas = [{"constraint_id": "ENC-AT-REST", "verdict": "PASS", "evidence": [ok]},
            {"constraint_id": "P95-LATENCY", "verdict": "PASS", "evidence": ["SPK-1"]}]
    gap = copy.deepcopy(w.comp)                      # an alternative not covering every approved criterion
    for i in gap["interfaces"]:
        i["realises"] = [x for x in i["realises"] if x != w.n.c3]
    gap["interfaces"] = [i for i in gap["interfaces"] if i["realises"]]
    good, partial = w.alt("good", w.comp, feas), w.alt("partial", gap, feas, vals=(1, 1, 1, 1, 1, 1, 1, 1))
    d = w.compare([good, partial])
    assert d["selected"] == "good" and d["satisfaction"]["partial"] < 1
    sub = {"selected": "partial", "alternatives": [{"name": "partial", "eligible": True, "dimensions": [
        {"dimension": "REQUIREMENT_SATISFACTION", "value": 1.0}]}]}
    probs = A.comparison_problems(sub, d)
    assert any("selected 'partial'" in p for p in probs) and any("eligibility" in p for p in probs) \
        and any("recomputed" in p for p in probs)
    assert A.comparison_problems({"selected": "good"}, d) == []


def test_sr25_basis_must_be_current_and_weights_frozen():
    w = Arch()
    with pytest.raises(ValidationError):
        A.compare_architectures([], w.basis, w.bd, "sha256:" + "1" * 64, w.n.criteria, w.held)
    with pytest.raises(ValidationError):
        A.compare_architectures([], w.basis, w.bd, w.bd, w.n.criteria + ["x.AC1"], w.held)
    with pytest.raises(ValidationError):
        w.compare([], weights={d: 2 for d in A.ARCH_DIMENSIONS})


def test_sr25_unheld_dimension_evidence_and_unreplayed_measurement():
    w = Arch()
    ok = w.check("ENC-AT-REST", "PASS", w.comp, "FC-1")
    a = w.alt("a", w.comp, [{"constraint_id": "ENC-AT-REST", "verdict": "PASS", "evidence": [ok]},
                            {"constraint_id": "P95-LATENCY", "verdict": "PASS", "evidence": ["SPK-1"]}])
    a["dimensions"][2]["evidence"] = ["NOT-HELD"]
    a["dimensions"][1]["evidence"] = ["ADR-1"]
    probs = w.compare([a])["problems"]
    assert any("does not hold" in p for p in probs) and any("MEASURED without a replayed spike" in p for p in probs)


def test_p07_recheck_detects_changed_compilation_or_basis():
    w = Arch()
    ok = w.check("ENC-AT-REST", "PASS", w.comp, "FC-1")
    r = w.compare([w.alt("a", w.comp, [{"constraint_id": "ENC-AT-REST", "verdict": "PASS", "evidence": [ok]},
                                       {"constraint_id": "P95-LATENCY", "verdict": "PASS", "evidence": ["SPK-1"]}])])
    assert A.still_current(r, w.bd, {"a": w.comp}) == []
    assert A.still_current(r, "sha256:" + "2" * 64, {"a": w.comp})
    assert A.still_current(r, w.bd, {"a": w.comp2})


# ------------------------------------------------------------------------------------------------ final review: FR-14-1, FR-14-2, FR-15-1, FR-15-2
def test_a_parent_that_leads_back_is_a_cycle_and_ends():
    """FR-15-1: the walk to the top never ended and took all the memory of the plane."""
    n = Notes()
    n.reqs[0]["parent"] = {"id": n.r2}
    with pytest.raises(C.CycleError) as e:
        C.requirement_graph(n.reqs).ancestors(n.rn(n.r1))
    assert e.value.cycle[0] == e.value.cycle[-1]
    with pytest.raises(C.CycleError):
        n.compile()


def _spec(servers=None, **ops):
    return {"openapi": "3.1.0", "info": {"version": "1.0"}, **({"servers": servers} if servers is not None else {}),
            "paths": {"/notes": {m: {"operationId": i, "responses": {"200": {"description": "ok"}}} for m, i in ops.items()}}}


def _made(doc, when):
    n = Notes()
    n.reqs[0]["acceptance_criteria"][0]["when"] = when
    node = next(x for x in n.graph({n.r1: [{"source_id": "a.yaml", "modality": "API_SPEC", "confidence": 1.0, "document": doc}]}).nodes.values() if x.requirement["id"] == n.r1)
    return C.SpecSynthesizer().synthesize(node, [], profile("GENERIC"))


@pytest.mark.parametrize("servers,base,sure", [
    ([{"url": "https://x.example/api/v1/"}], "/api/v1", True), ([{"url": "/api/v1"}], "/api/v1", True), ([{"url": "https://{host}/api/v1", "variables": {"host": {"default": "a"}}}], "/api/v1", True),
    ([{"url": "https://a.example/v1"}, {"url": "https://b.example/v1"}], "/v1", True), (None, "", True), ([{"url": "/"}], "", True),
    ([{"url": "https://a/v1"}, {"url": "https://a/v2"}], "", False), ([{"url": "https://a/{v}", "variables": {"v": {"default": "v2"}}}], "/v2", False), (["x"], "", False), ("x", "", False)])
def test_an_operation_of_a_specification_has_the_path_of_its_server(servers, base, sure):
    """FR-14-1: LLD C10.2, C10.4."""
    ops, doubts = api_spec.openapi(_spec(servers, get="listNotes"))
    assert ops[0]["signature"]["operation"] == f"GET {base}/notes" and ops[0]["location"] == f"api:{base}/notes"
    assert (not doubts) == sure
    for when in ("the client calls listNotes", "GET /notes is called", f"GET {base}/notes is called"):
        assert [i["semantics"]["operation"] for i in _made(_spec(servers, get="listNotes"), when)] == [f"GET {base}/notes"], when
    assert _made(_spec(servers, get="listNotes"), "GET /other/notes is called") == []


@pytest.mark.parametrize("a,b", [
    ("items_api_v1_organizations__organization_id__projects__project_id__items_get", "items_api_v1_organizations__organization_id__projects__project_id__items_delete"),
    ("listNotes", "listnotes"), ("list.notes", "list-notes")])
def test_two_operations_never_share_an_interface_id(a, b):
    """FR-14-2: one operation became the other, and each keeps its id whichever criterion asks for it."""
    doc = _spec(get=a, delete=b)
    got = {i["name"]: i["id"] for i in C.spec_catalogue(doc)}
    assert set(got) == {a, b} and got[a] != got[b] and all(len(i) <= 63 and i.startswith("IF-") for i in got.values())
    for name in (a, b):
        assert got[name] in {i["id"] for i in _made(doc, f"the client calls {name}")}
    n = Notes()
    k5().validate(DC, dict(n.compile().compilation, interfaces=[dict(i, realises=[n.c1], requirement_nodes=["RN-1"]) for i in C.spec_catalogue(doc)]))
    assert [i["id"] for i in C.spec_catalogue(_spec(get="listNotes"))] == ["IF-LISTNOTES"]                       # an ordinary name stays as it is


def test_two_calls_of_a_proto_file_never_share_an_interface_id():
    text = 'syntax = "proto3"; message Ping {} message ping {} service S { rpc Get (Ping) returns (ping); rpc get (Ping) returns (ping); }'
    ids = [i["id"] for i in C.spec_catalogue(text)]
    assert len(ids) == 4 == len(set(ids))


@pytest.mark.parametrize("said", [[{"event": "note.submit"}], None, {"note.submit": None}, "note.submit", {"note.submit": ["a"]}])
def test_event_schemas_of_another_form_are_named_and_never_an_error_of_the_plane(said):
    """FR-15-2: C10.5."""
    n = Notes()
    n.api["signature"]["event_schemas"] = said
    (why,) = n.compile().problems
    assert "IF-NOTE-CREATE signature.event_schemas is not readable" in why and "map from the name of each event to the JSON schema" in why
    n.ui["signature"]["event_schemas"] = said
    assert any("event note.submit has no declared payload schema: state it once in events[]" in p for p in n.compile().problems)
