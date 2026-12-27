"""V-P1B-04 (FR-TG-08, SR-17, SR-24): after a new requirement version the capability register reads the approved one, however many versions
came in between; a ref that stands for no approved requirement keeps its capability from VERIFIED."""
import pytest

from asmh.core.api import ReadView, ValidationError
from asmh.sched.planning import capability_criteria
from asmh.sched.triggers import TriggerRouter
from tests.dev.test_project_capabilities import SVC, World, cap, k5_requirement, new_id


def _next(w, old, state="APPROVED"):
    new = new_id("req")
    w.eng.create("requirement", new, project_id=w.prj, actor=SVC, idempotency_key="c",
                 data=k5_requirement(**{"version": 2, "supersedes": old, "criteria": [f"{new}.AC1"]}))
    w.set("requirement", new, state)
    if state == "APPROVED":
        w.set("requirement", old, "SUPERSEDED")
    return new


def _now(w):
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    return w.status("CAP-1")["status"]


def _p10(w):
    with w.store.read() as u:
        view = ReadView(u)
        ctx = type("C", (), {"machine": "project", "entity": view.projection("project", w.prj), "view": view})
        return w.caps.capabilities_verified(ctx)


@pytest.mark.parametrize("versions", [1, 2, 3])
def test_the_evidence_of_the_newest_approved_version_verifies(versions):
    w = World()
    first, other = w.requirement(n_criteria=1), w.requirement(n_criteria=1)
    c = cap(1, first)
    c["requirement_refs"].append({"id": other, "version": 1})
    w.define(c)
    w.pass_(first, 1), w.pass_(other, 1)
    assert _now(w) == "VERIFIED"
    last = first
    for _ in range(versions):
        last = _next(w, last)
    assert _now(w) == "REGRESSED" and not _p10(w)[0]                  # the old version's evidence and the other's do not verify it
    with w.store.read() as u:
        assert f"{last}.AC1" in capability_criteria(ReadView(u), w.status("CAP-1"))      # and its work is admitted
    w.pass_(last, 1)
    assert _now(w) == "VERIFIED" and _p10(w)[0]


def test_a_version_that_is_only_proposed_changes_nothing():
    w = World()
    r = w.requirement(n_criteria=1)
    w.define(cap(1, r))
    w.pass_(r, 1)
    _next(w, r, "PROPOSED")
    assert _now(w) == "VERIFIED"


def test_a_ref_without_an_approved_requirement_is_missing_and_a_withdrawn_one_asks_for_nothing():
    w = World()
    r, gone = w.requirement(n_criteria=1), w.requirement(n_criteria=1)
    c = cap(1, r)
    c["requirement_refs"].append({"id": gone, "version": 1})
    w.define(c)
    w.pass_(r, 1)
    assert _now(w) == "IN_PROGRESS"
    w.set("requirement", gone, version=7)                               # another version than the one named, and no successor
    assert _now(w) == "IN_PROGRESS"
    w.set("requirement", gone, "WITHDRAWN", version=1)
    assert _now(w) == "VERIFIED"


def test_the_planner_is_told_at_once_what_could_never_be_verified():
    w = World()
    draft, gone = w.requirement(state="DRAFT"), w.requirement(state="WITHDRAWN")
    for refs in ([{"id": draft, "version": 1}], [{"id": new_id("req"), "version": 1}], [{"id": w.requirement(), "version": 9}]):
        with pytest.raises(ValidationError, match="no approved requirement"):
            w.define({**cap(1, draft), "requirement_refs": refs})
    with pytest.raises(ValidationError, match="DESCOPED"):
        w.define(cap(1, gone))
    w.define(cap(1, gone, status="DESCOPED"), cap(2, w.requirement()))
    old = w.requirement()
    _next(w, old)
    w.define(cap(1, old))                                                  # the register's own old ref may be sent again


def test_a_cycle_is_closed_on_what_holds_now():
    w = World()
    r = w.requirement(n_criteria=1)
    w.define(cap(1, r))
    w.pass_(r, 1)
    _now(w)
    assert w.cycle()["cycles"][-1]["verified_delta"] == 1
    _next(w, r)
    assert w.cycle()["cycles"][-1]["regressed_delta"] == 1


def test_the_register_is_derived_again_when_the_project_goes_back_to_requirements():
    told = []
    router = TriggerRouter(None, told.append)
    steps = iter([("requirement", "r", "Q04"), ("project", "p", "P06"), ("project", "p", "P02"), None])
    router._written_and_approved = lambda _p: None
    router._one = lambda *_a: next(steps)
    assert len(router.advance("p")) == 3 and told == ["p"]
