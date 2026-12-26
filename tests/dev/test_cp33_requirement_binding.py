"""Independent review CP33-IR03 (FR-GT-05, FR-RQ-13): a SPEC approval and the signed requirement review bind every field that
says what a requirement means, and the reviewer is shown each of them. One mutation per field; a new field nobody placed in
one of the two lists fails here."""
from __future__ import annotations

import copy
import inspect

import pytest

from asmh.core.api import ValidationError, thaw
from asmh.req import records as R
from asmh.req import signed_review as SR
from asmh.req.api import review_decision_body, spec_binding
from asmh.req.review import set_digest
from tests.dev.test_cp23_fix_review import _submitted, p as review_plane  # noqa: F401 (fixture)
from tests.dev.test_cp23_fix_review import keys  # noqa: F401 (fixture)
from tools import reviewer_cli

BASE = {
    "id": "req_1", "version": 1, "data_class": "SPEC", "title": "Add", "statement": "The service adds.", "kind": "FUNCTIONAL",
    "priority": "MANDATORY", "critical": True,
    "acceptance_criteria": [{"id": "req_1.AC1", "given": "g", "when": "w", "then": "t", "verification_method": "TEST"}],
    "criteria": ["req_1.AC1"], "prohibitions": [{"id": "req_1.PR1", "rule": "write no file"}],
    "quality_characteristic": "reliability", "target": "no lost sum",
    "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1", "excerpt_digest": "sha256:" + "a" * 64}],
    "assumption_ids": ["asm_1"], "parent": {"id": "req_0", "version": 1}, "depends_on": ["req_2"], "supersedes": "req_old",
    "clarifications": [{"consultation": "con_1", "answer": "only integers", "text": "a and b are integers", "criterion": None,
                        "by_task": "tsk_1"}],
    "rationale": "split from its parent",
    "derived_from": {"parent": {"id": "req_0", "version": 1}, "design_task": "tsk_2", "adds_behaviour": False,
                     "criterion_trace": [{"child_criterion": "req_1.AC1", "parent_criteria": ["req_0.AC1"]}]}}
MUTATED = {
    "id": "req_9", "version": 2, "data_class": "RESTRICTED", "title": "Sum", "statement": "The service multiplies.", "kind": "BUSINESS",
    "priority": "OPTIONAL", "critical": False,
    "acceptance_criteria": [{**BASE["acceptance_criteria"][0], "then": "u"}], "criteria": ["req_1.AC1", "req_1.AC2"],
    "prohibitions": [{"id": "req_1.PR1", "rule": "write no temporary file"}], "quality_characteristic": "security",
    "target": "at most one lost sum", "source_refs": [{**BASE["source_refs"][0], "value": "S2"}], "assumption_ids": ["asm_2"],
    "parent": {"id": "req_0", "version": 2}, "depends_on": ["req_3"], "supersedes": "req_older",
    "clarifications": [{**BASE["clarifications"][0], "text": "a and b are numbers"}], "rationale": "another",
    "derived_from": {**BASE["derived_from"], "criterion_trace": [{"child_criterion": "req_1.AC1", "parent_criteria": ["req_0.AC2"]}]}}
ASSUMED = [{"id": "asm_1", "statement": "no login is wanted", "validation_status": "UNVALIDATED"}]


def _packet(data=BASE, assumptions=ASSUMED):
    entry = {"id": data["id"], "version": data["version"], "spec_binding": spec_binding(data), "authors": ["tsk_1"],
             "assumptions": copy.deepcopy(assumptions)}
    review = {"project_id": "prj_1", "set": [entry], "stakeholder_map_digest": None, "set_digest": set_digest([entry], None),
              "items": ["req_1:clear"]}
    return SR.build_packet("rv_1", review, {data["id"]: data}, "b", ask="apr_1")


def _body(packet):
    return review_decision_body(packet, {"req_1:clear": {"verdict": "PASS", "evidence": "read"}}, identity="o",
                                role="INDEPENDENT_VERIFIER", key_id="k")


def test_every_bound_field_is_mutated_below():
    assert set(BASE) == set(MUTATED) == set(R.SPEC_CONTENT) and not set(R.SPEC_CONTENT) & set(R.SPEC_NOT_CONTENT)


@pytest.mark.parametrize("field", R.SPEC_CONTENT)
def test_a_change_of_one_field_is_new_content(field):
    assert spec_binding({**BASE, field: MUTATED[field]}) != spec_binding(BASE)
    assert spec_binding({k: v for k, v in BASE.items() if k != field}) != spec_binding(BASE)


@pytest.mark.parametrize("field", R.SPEC_NOT_CONTENT)
def test_what_is_not_content_leaves_the_binding(field):
    assert spec_binding({**BASE, field: "changed"}) == spec_binding(BASE)


def test_the_scope_reviews_own_outcome_is_not_content():
    assert spec_binding({**BASE, "derived_from": {**BASE["derived_from"], "adds_behaviour": True}}) == spec_binding(BASE)


def test_no_field_a_draft_or_a_derived_child_carries_is_left_out():
    """The two constructors' own dictionaries, read from their source: a field added to one of them must be placed."""
    import ast
    import textwrap
    placed = set(R.SPEC_CONTENT) | set(R.SPEC_NOT_CONTENT)
    for fn in (R.requirement_draft, R.requirement_derive):
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        data = next(n.value for n in ast.walk(tree) if isinstance(n, ast.AnnAssign) and n.target.id == "data")
        keys = {k.value for k in data.keys} | {
            t.slice.value for n in ast.walk(tree) if isinstance(n, ast.Assign) for t in n.targets
            if isinstance(t, ast.Subscript) and getattr(t.value, "id", "") == "data" and isinstance(t.slice, ast.Constant)}
        assert len(keys) > 15 and keys <= placed
    assert set(R.K5_FIELDS) <= placed


@pytest.mark.parametrize("field", R.SPEC_CONTENT)
def test_the_packet_and_the_signing_terminal_show_every_bound_field(field):
    shown = _packet()["requirements"][0]
    want = R.spec_content(BASE)[field]
    assert shown[field] == want
    lines = "\n".join(reviewer_cli._requirement_lines(shown))
    changed = _packet({**BASE, field: MUTATED[field]})["requirements"][0]
    if field in ("criteria", "assumption_ids"):       # ids of the criteria printed above it, of the records printed below
        assert "Criterion req_1.AC1" in lines and "Assumes asm_1: no login is wanted (UNVALIDATED)" in lines
    else:
        assert "\n".join(reviewer_cli._requirement_lines(changed)) != lines


def test_a_decision_is_refused_for_a_packet_that_shows_other_content():
    assert _body(_packet())["set_digest"] == _packet()["set_digest"]
    for change in ({"kind": "BUSINESS"}, {"clarifications": []}, {"source_refs": []}, {"spec_binding": "sha256:" + "0" * 64},
                   {"assumptions": [{**ASSUMED[0], "statement": "a login is wanted"}]}, {"authors": []}):
        packet = _packet()
        packet["requirements"][0].update(change)
        with pytest.raises(ValidationError, match="does not show what a decision would sign"):
            _body(packet)
    hidden = _packet()
    hidden["requirements"] = []
    with pytest.raises(ValidationError, match="does not show"):
        _body(hidden)


def test_a_change_after_the_review_opened_stales_the_packet_and_the_approval(review_plane):  # noqa: F811
    """On the plane: the projection changes (as a clarification would), the set digest and the SPEC binds follow."""
    p = review_plane                                                            # noqa: F811
    _elic, (rid,) = _submitted(p)
    packet = p.req.quality_review_packet(p.prj)
    assert SR.packet_problems(packet) == []
    data = thaw(p.proj("requirement", rid).data)
    from asmh.core.api import ReadView
    with p.store.read() as u:
        before = R.requirement_binds(ReadView(u), rid)
        assert before is not None and spec_binding(data) in before["artifact_digests"]
    p.req._put("requirement", rid, {"kind": "BUSINESS"}, "a kind nobody reviewed")
    with p.store.read() as u:
        assert R.requirement_binds(ReadView(u), rid) != before
        assert R.current_review_set(ReadView(u), p.prj)[2] != packet["set_digest"]


def test_a_cited_assumption_is_bound_by_its_text(review_plane):  # noqa: F811
    class Rec:
        def __init__(self, eid, data):
            self.entity_id, self.data, self.state = eid, data, None

    class View:
        def __init__(self, *recs):
            self.recs = {r.entity_id: r for r in recs}

        def projections(self, kind):
            return list(self.recs.values())

        def projection(self, kind, i):
            return self.recs.get(i)

    def report(eid, text, seq):
        return Rec(eid, {"project_id": "prj_1", "submitted_seq": seq, "report": {"assumptions": [{"id": "asm_1", "statement": text}]}})
    linked = {"project_id": "prj_1", "assumption_ids": ["asm_1"], "elicitation_report": {"artifact_id": "art_1"}}
    view = View(report("art_1", "one", 1), report("art_2", "two", 2))
    assert R.cited_assumptions(view, linked) == [{"id": "asm_1", "statement": "one"}]                  # the report it links
    assert R.cited_assumptions(view, {**linked, "elicitation_report": None})[0]["statement"] == "two"   # else the latest
    assert R.cited_assumptions(view, {**linked, "assumption_ids": ["asm_9"]}) == [{"id": "asm_9", "statement": None}]
    assert R.cited_assumptions(view, {"assumption_ids": []}) == []
