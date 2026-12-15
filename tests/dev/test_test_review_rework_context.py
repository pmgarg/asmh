"""Composed (A): D's DENIED TEST_REVIEW rework job (ws-d-cp27) gets C's verified denial context item (ws-c-cp16g,
REWORK_RECORDS VERIFICATION_JOB/TEST_AUTHORING): the denial, obligation, requirement and findings, never the
protected test body (CR-0016 revision 2, point 5; protected material never reaches a builder)."""
from __future__ import annotations

import json

from asmh.adapters.api import proposal_kinds_for
from asmh.context.api import BundleStore, TaskContext, plane_protected_of
from asmh.core.api import thaw
from asmh.verify.jobs import CONTROLLER
from tests.dev.test_runflow import MODEL
from tests.dev.test_test_review_rework import World, _step
from tests.dev.test_verify_protected_store import BODY


def _context(w):
    return TaskContext(w.p.eng.store, bundles=BundleStore(),
                       model_of=lambda t: (MODEL, {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE"]}),
                       gateway_allows=lambda dc: True, proposal_kinds_of=proposal_kinds_for,
                       protected_of=plane_protected_of(w.p.eng.store, lambda pid: w.s, CONTROLLER,
                                                       qa_reference_of=lambda pid: [],
                                                       grader_material_of=lambda pid: []))


def test_a_denied_test_reviews_rework_job_gets_the_verified_denial_and_never_the_test_body():
    w = World()
    h = w.submit()
    rid = w.deny(h)
    _step(w)
    (t,) = w.rework_tasks()
    ctx = _context(w)
    c = json.loads(ctx.bundles.resolve(ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"},
                                           {**thaw(t.data), "id": t.entity_id})["ref"]))
    text = c["contents"][f"rework/{rid}"]
    assert "DENIED TEST_REVIEW" in text and h in text
    assert ctx.last_scan["inventory"]["protected_tests"]["count"] >= 1
    dump = json.dumps(c)
    assert all(line.strip() not in dump for line in BODY.decode().splitlines() if len(line.strip()) > 12)
