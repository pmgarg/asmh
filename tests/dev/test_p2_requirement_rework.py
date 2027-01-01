"""Paid run 51946599942, rounds 2 to 4: what a requirement rework could not correct and what its review did not show.

* a failed title: a draft was found by its title only, so a corrected title made a second requirement;
* title, prohibitions and quality target were not bound: a rework of only one of them was the denied content again;
* the signed review packet left the prohibitions and the target out of what the owner signs for."""
from __future__ import annotations

import pytest

from asmh.core.api import ValidationError, thaw
from asmh.req.api import spec_binding
from asmh.req.signed_review import build_packet
from tests.dev.test_cp23_fix_review import _submitted, p as review_plane  # noqa: F401 (fixture)
from tests.dev.test_cp23_fix_review import keys  # noqa: F401 (fixture)
from tests.dev.test_req_proposals import ctx, draft_body, p, store, to_requirements  # noqa: F401 (fixtures)


def _ref(rid):
    return {"source_id": "draft", "kind": "SECTION", "value": rid}


def _send(p, elic, key, **kw):  # noqa: F811
    return p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(**kw), key=key))["id"]


def _drafts(p):  # noqa: F811
    with p.store.read() as u:
        return sorted(r.entity_id for r in u.projections.list("requirement") if r.data.get("title", "").endswith("expense"))


def test_a_rework_that_names_the_draft_corrects_its_title(p):  # noqa: F811
    elic = to_requirements(p).entity_id
    a = _send(p, elic, "d1")
    refs = draft_body()["source_refs"]
    before = thaw(p.proj("requirement", a).data)
    assert _send(p, elic, "d2", title="Accept expense", source_refs=[*refs, _ref(a)]) == a
    now = thaw(p.proj("requirement", a).data)
    assert now["title"] == "Accept expense" and _drafts(p) == [a]
    assert now["source_refs"] == before["source_refs"]                         # an address, never recorded as a source
    assert spec_binding(now) != spec_binding(before)                           # new content: reviewed again


def test_naming_a_draft_never_reaches_anything_else(p):  # noqa: F811
    elic = to_requirements(p).entity_id
    a = _send(p, elic, "d1")
    b = _send(p, elic, "d2", title="Reject expense", statement="A manager can reject a pending expense.")
    refs, was = draft_body()["source_refs"], {i: thaw(p.proj("requirement", i).data) for i in (a, b)}
    for n, (bad, why) in enumerate((([*refs, _ref("req_" + "0" * 26)], "not a DRAFT requirement of this project"),
                                    ([*refs, _ref(a), _ref(b)], "revises one draft"), ([_ref(a)], "unsourced|source_refs"))):
        with pytest.raises(ValidationError, match=why):
            _send(p, elic, f"x{n}", title="Accept expense", source_refs=bad, assumption_ids=[])
    with pytest.raises(ValidationError, match="same title"):                    # the title of another draft
        _send(p, elic, "x9", title="Reject expense", source_refs=[*refs, _ref(a)])
    assert {i: thaw(p.proj("requirement", i).data) for i in (a, b)} == was and _drafts(p) == sorted((a, b))


@pytest.mark.parametrize("change", [{"title": "Another"}, {"target": "p95 response time <= 200 ms"},
                                    {"prohibitions": [{"id": "r.PR1", "rule": "no write outside its folder"}]},
                                    {"quality_characteristic": "performance"}])
def test_an_approval_binds_everything_the_person_approves(change):
    base = {"id": "r", "version": 1, "title": "One", "statement": "s", "priority": "MANDATORY", "acceptance_criteria": []}
    assert spec_binding({**base, **change}) != spec_binding(base)


def test_the_signed_packet_shows_the_prohibitions_and_the_target(review_plane):  # noqa: F811
    p = review_plane                                                            # noqa: F811
    _elic, (rid,) = _submitted(p)
    packet = p.req.quality_review_packet(p.prj)
    assert not {"prohibitions", "target"} & set(packet["requirements"][0])      # none stated, none shown
    data = {**thaw(p.proj("requirement", rid).data), "prohibitions": [{"id": f"{rid}.PR1", "rule": "no write"}], "target": "x"}
    rec = {**thaw(p.proj("record:requirement_review", packet["review_id"]).data)}
    (shown,) = build_packet(packet["review_id"], rec, {rid: data}, packet["binding"])["requirements"]
    assert shown["prohibitions"] == data["prohibitions"] and shown["target"] == "x"


def test_a_requirement_that_closes_a_loop_is_its_authors_to_correct(p):  # noqa: F811
    """FR-15-1: approved, two requirements that are each other's parent stopped the plane in the first design (a walk without an end), and a
    loop in depends_on was refused to the designer, who can change no requirement."""
    elic, refs = to_requirements(p).entity_id, draft_body()["source_refs"]
    a = _send(p, elic, "d1")
    to = lambda rid: {"id": rid, "version": 1}                                                # noqa: E731
    b = _send(p, elic, "d2", title="Reject expense", parent=to(a))
    c = _send(p, elic, "d3", title="List expense", depends_on=[to(b)])
    was = {i: thaw(p.proj("requirement", i).data) for i in (a, b, c)}
    bad = [{"parent": to(a)}, {"depends_on": [to(a)]}, {"parent": to(b)}, {"parent": to(b), "depends_on": []}]
    for n, links in enumerate(bad):
        with pytest.raises(ValidationError, match="this requirement .*is a loop.*Leave out"):
            _send(p, elic, f"x{n}", source_refs=[*refs, _ref(a)], **links)
    with pytest.raises(ValidationError, match="names its parent only"):                       # a part that also depends on its whole
        _send(p, elic, "x8", title="Export expense", parent=to(a), depends_on=[to(a)])
    with pytest.raises(ValidationError, match=f"{c}.* is a loop"):                            # over two steps: c waits for b, a part of a
        _send(p, elic, "x9", title="Reject expense", source_refs=[*refs, _ref(b)], parent=to(a), depends_on=[to(c)])
    assert {i: thaw(p.proj("requirement", i).data) for i in (a, b, c)} == was
    assert _send(p, elic, "y1", source_refs=[*refs, _ref(a)], statement="A manager can accept one expense.") == a         # the way on
    assert _send(p, elic, "y2", title="List expense", source_refs=[*refs, _ref(c)], depends_on=[to(b), to(a)]) == c       # two ways to one, no loop
