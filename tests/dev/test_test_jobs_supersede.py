"""Real-model run 11 (actions run 49481603027): a replaced design compilation split obligation TO-INSTALL into
TO-INSTALL-OK / TO-INSTALL-FAIL, but the authoring job ordered for TO-INSTALL stayed live and its submissions were
refused (SR-15: unknown obligation). ProtectedTestJobs.order_missing now ends every open authoring job whose order key is
not a key of the current design record (T18 without a lease, T20 with one) before it orders the current obligations.
Runs on A's composed Platform (tests/dev/test_verify_test_jobs.Plane)."""
from __future__ import annotations

from tests.dev.test_verify_protected_store import store as protected_store
from tests.dev.test_verify_test_jobs import Plane


def test_a_split_obligation_supersedes_the_old_job_and_orders_the_new_ones():
    pl = Plane()
    c = f"{pl.rid}.AC1"
    rid = pl.design([("TO-INSTALL", 2, [c])])
    pl.stores[pl.p.prj] = protected_store()
    (first,) = pl.jobs.order_missing(pl.p.prj)
    assert first["action"] == "ORDERED"
    pl.design([("TO-INSTALL-OK", 2, [c]), ("TO-INSTALL-FAIL", 2, [c])], rid=rid, version=1)   # design replaced
    acts = pl.jobs.order_missing(pl.p.prj)
    sup = [a for a in acts if a["action"] == "SUPERSEDED"]
    assert [(a["task"], a["obligation"], a["transition"]) for a in sup] == [(first["task"], "TO-INSTALL", "T18")]
    assert pl.p.state("task", first["task"]) == "CANCELLED"
    assert sorted(a["obligation"] for a in acts if a["action"] == "ORDERED") == ["TO-INSTALL-FAIL", "TO-INSTALL-OK"]
    again = pl.jobs.order_missing(pl.p.prj)                                   # idempotent: nothing more to end or order
    assert {a["action"] for a in again} == {"JOB_OPEN"} and len(pl.authoring_tasks()) == 3


def test_an_unchanged_design_keeps_its_open_job():
    pl = Plane()
    c = f"{pl.rid}.AC1"
    pl.design([("TO-INSTALL", 2, [c])])
    pl.stores[pl.p.prj] = protected_store()
    (first,) = pl.jobs.order_missing(pl.p.prj)
    for _ in range(2):
        assert [a["action"] for a in pl.jobs.order_missing(pl.p.prj)] == ["JOB_OPEN"]
    assert pl.p.state("task", first["task"]) not in ("CANCELLED", "INVALIDATED")


def test_a_leased_job_of_a_replaced_design_is_invalidated_by_t20():
    pl = Plane()
    c = f"{pl.rid}.AC1"
    rid = pl.design([("TO-INSTALL", 2, [c])])
    pl.stores[pl.p.prj] = protected_store()
    (first,) = pl.jobs.order_missing(pl.p.prj)
    for _ in range(3):
        pl.p.tick()
    state = pl.p.state("task", first["task"])
    pl.design([("TO-INSTALL-OK", 2, [c])], rid=rid, version=1)
    (sup,) = [a for a in pl.jobs.order_missing(pl.p.prj) if a["task"] == first["task"]]
    assert sup["action"] == "SUPERSEDED", sup
    expect = "T18" if state in ("PENDING", "BLOCKED", "READY") else "T20"
    assert sup["transition"] == expect and pl.p.state("task", first["task"]) in ("CANCELLED", "INVALIDATED")
