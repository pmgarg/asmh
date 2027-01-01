"""Phase 2: the design compiler gives every criterion a protected test of its own, and the controller refuses a test that
passes on an empty product. A criterion that states only a status an empty product answers is therefore found when it is
written and sent back to its author, instead of stopping the project at P07.

The check reads the criterion's own text, which its author controls: it can only refuse, it accepts nothing, and the
vacuity check of every test stays as it is."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, ValidationError, thaw
from asmh.req.api import check_set, review_rounds, status_only_problem
from asmh.verify.api import NULL_CANDIDATES
from tests.dev import test_integration_flow as IF


def c(then, given="the service is running", when="a client sends GET /health"):
    return {"given": given, "when": when, "then": then}


VACUOUS = [c("the response is HTTP 200"), c("HTTP 200"), c("the service returns status code 200 OK"),
           c("the response is HTTP 200", given="server.py is started"), c("the client receives a successful response"),
           c("the server responds with 404 Not Found"), c("a 2xx status is returned", given="the API is up"),
           # paid run 51946599942: "no persistence" as the author is told to write it; a product that does nothing writes no file
           c("the working directory contains 0 files", given="the service runs in an empty working directory",
             when="a client sends GET /add?a=6&b=7 and then GET /health"),
           c("both response statuses are 200 and the working directory contains 0 files"), c("its own directory is still empty")]
WELL_FORMED = [
    c('the response is HTTP 200 with JSON body {"status": "UP"}'), c("the response is HTTP 200 and the body is empty"),
    c("the response is HTTP 200 and lists the 2 expenses"), c("the response is HTTP 400", when="a client sends GET /add?a=x&b=1"),
    c("the response is HTTP 201"), c("the response is HTTP 401"), c("the response is HTTP 200 with a Location header"),
    c("the response is HTTP 200", given="server.py is started with $PORT set to 9090"),
    c("the response is HTTP 200", given="expense E-1 is approved"), c("the response is HTTP 404", given="expense E-9 was deleted"),
    c("the response is HTTP 200", when="a client sends POST /items and then GET /items/1"),
    c("the expense status is APPROVED"), c("the exit code is 0", given="a checkout", when="build.sh is run"),
    c('the JSON body is {"sum": 13} and the working directory contains 0 files', given="server.py runs in an empty working directory"),
    c("the working directory contains 1 file"), c("the working directory contains 0 files", given="the working directory holds a file app.log"),
    c("an error is returned"), c("dist/product.tar.gz is written")]


@pytest.mark.parametrize("crit", VACUOUS, ids=lambda x: x["then"][:40])
def test_a_status_an_empty_product_answers_is_refused_with_a_reason(crit):
    assert "a product that does nothing" in status_only_problem(crit)
    res = check_set([{"id": "R1", "title": "t", "statement": "s", "acceptance_criteria": [crit]}],
                    criterion_check=status_only_problem)
    assert res["testability"] == "FAIL" and any("AC1" in f for f in res["findings"])


@pytest.mark.parametrize("crit", WELL_FORMED, ids=lambda x: f"{x['given'][:20]}-{x['then'][:40]}")
def test_a_well_formed_criterion_is_accepted(crit):
    assert status_only_problem(crit) is None


def test_the_codes_are_the_ones_the_vacuity_check_answers():
    from asmh.req.linter import EMPTY_PRODUCT_CODES
    assert EMPTY_PRODUCT_CODES == {str(code) for code, _body in NULL_CANDIDATES.values()}


def draft_body(crit, title="Health"):
    return {"title": title, "statement": "The service answers a health request.", "kind": "FUNCTIONAL",
            "priority": "MANDATORY", "acceptance_criteria": [crit],
            "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}], "assumption_ids": []}


@pytest.mark.parametrize("phase", [1, 2])
def test_the_running_plane_sends_it_back_to_the_author(phase):
    p = IF.Platform(InMemoryStateStore(), deployed_phase=phase)
    elic = IF.to_requirements(p)
    task = {**thaw(elic.data), "id": elic.entity_id}
    if phase == 1:                                                        # phase 1 is unchanged
        rid = p.req.draft(task, draft_body(VACUOUS[0]), idempotency_key="d")
        assert not any("does nothing" in f for f in p.req.current_review(rid)["findings"])
        return
    with pytest.raises(ValidationError, match="AC1: the Then clause names only HTTP 200"):
        p.req.draft(task, draft_body(VACUOUS[0]), idempotency_key="d")
    rid = p.req.draft(task, draft_body(WELL_FORMED[0]), idempotency_key="d2")
    with pytest.raises(ValidationError, match="does nothing"):
        p.req.revise_draft(rid, task, draft_body(VACUOUS[0]))
    assert p.req.current_review(rid)["testability"] == "PASS"


def test_a_draft_written_before_the_check_goes_to_rework_not_to_the_owner(monkeypatch):
    """A DRAFT recorded while the check was not deployed: its automated review FAILS testability and the
    design stage controller opens the bounded elicitation rework that carries the finding."""
    p = IF.Platform(InMemoryStateStore(), deployed_phase=2)
    elic = IF.to_requirements(p)
    check, p.req.criterion_check = p.req.criterion_check, None
    rid = p.req.draft({**thaw(elic.data), "id": elic.entity_id}, draft_body(VACUOUS[0]), idempotency_key="d")
    p.req.criterion_check = check
    review = p.req.attach_review(p.prj)
    assert review["testability"] == "FAIL"
    assert "does nothing" in str(p.req.current_review(rid)["findings"])
    from asmh.sched.design_stage import DesignStageController
    monkeypatch.setattr(DesignStageController, "_live_task", staticmethod(lambda view, pid, kind: False))    # run over
    done = p.cp.design_stage.step(p.prj)
    assert any("rework ELICITATION" in x for x in done), done
    (t,) = [t for t in p.tasks("ELICITATION") if t.data.get("reason")]
    assert "does nothing" in str(thaw(t.data["reason"]))


def test_review_rounds_take_the_same_check():
    drafts = [dict(draft_body(VACUOUS[0]), id="R1")]
    assert review_rounds(drafts)[0]["testability"] == "PASS"
    assert review_rounds(drafts, criterion_check=status_only_problem)[0]["testability"] == "FAIL"
