"""Checkpoint 27 cold review of the integration (diff 19f0ee5..cp27i): four defects, each corrected at its root.

1. (P1) record:run_admission_stop had no data class. On a data-protected plane (ControlPlane.compose_data_protection
   installs classify_write as the store's write classifier) the stop record written with the DENY that reaches a run's
   limit was refused, PolicyEngine._log rolled that DENY back, so the run never reached its limit and its later
   actions were ALLOWED (reviewer probe test_probe_unclassified_stop.py: "logged denials: 2 stop records: 0",
   "ALLOW-worthy call after 5 DENY-worthy calls: 200 ALLOW"). Now classified, and the limit-reaching path fails
   CLOSED when the stop record cannot be written: the DENY is logged without it and the count stops the run.
2. (P2) record:owner_decision_ack and record:usage_settlement had no data class (test_cp23_fix_data::test_fcold01_...
   failed at HEAD; its static scan did not see put_record_in or put_entity, so the stop record was missed too).
3. (NFR-PF-01) ReadView.record_provenance read a record's events with events.of_subject, a full scan of the event log
   (only a partial index on idempotency_key): a run decision's barrier cost grew with the WHOLE log (reviewer probe:
   5.8 ms -> 259 ms per decision at 300k events). The store now has events_subject(subject_type, subject_id, seq),
   created for new stores and, idempotently, for stores created before; first_lease and the regression history read
   the task's own events through it.
4. (CP26-05) A single-dependency build task whose start tree was not recorded at its lease (the lease step's port
   swallows a failure) or is not C02's record: a failure whose protected tests passed on the dependency's verified tree
   became an ordinary TEST_FAILED (LOCAL_DEFECT) and was repaired by T13 from possibly regressed work. Now held (T10,
   escalated, dependants blocked).
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from asmh.core.api import Conflict, EventDraft, SqliteStateStore, new_id
from asmh.security.data_protection import RECORD_CLASSES, classify_write
from tests.dev.test_cp23_fix_data import REPO, dp_plane, record_types_written  # noqa: F401 (fixture)
from tests.dev.test_cp27_owner_decision_single_delivery import plane  # noqa: F401 (the owner channel fixture)
from tests.dev.test_cp27_run_admission import DENIED, Run, ask, denials, suspensions
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401  (session fixture)
from tests.dev.test_verify_service import needs_grader


# ------------------------------------------------------------------------------------------ 1. the stop record (P1)
def _protected(w, refuse=()):
    """The plane's NFR-PR-01 write classifier, as ControlPlane.compose_data_protection installs it (no sensitive data
    in these tests); `refuse`: entity types whose write the store refuses (an unwritable record)."""
    def classifier(entity_type, data):
        if entity_type in refuse:
            raise OSError(f"simulated: the store refuses {entity_type}")
        return classify_write(entity_type, data)
    w.p.store.write_classifier = classifier


def _five_denials(w):
    out = []
    for i in range(5):
        r = ask(w.p, w.b2, w.run, w.bearer, (DENIED[0], {"path": f"src/app{i}.py"}))
        out.append((r.status, r.body.get("decision"), r.body.get("reasons")))
    return out


def test_the_stop_record_is_classified_and_the_run_stops_on_a_protected_plane(tmp_path, base_registry):
    """The reviewer's probe on the composed run endpoints. Before: 2 logged denials, no stop record, the third and later
    DENY-worthy calls answered PDP_ERROR:ValidationError (unlogged), and an ALLOW-worthy call afterwards was ALLOWED."""
    assert classify_write("record:run_admission_stop", {}) == "EVIDENCE_AUDIT"
    w = Run(tmp_path, base_registry)
    _protected(w)
    seen = _five_denials(w)
    # CR-0033 / CP27-03: every DENY the endpoints answer is logged once, also their own refusal of a run at its limit
    # before T07 commits (was: exactly 3 logged, the at-limit refusals answered with ids in no log)
    answered = [x for x in seen if x[0] == 200 and x[1] == "DENY"]
    assert len(w.stop_records()) == 1 and len(denials(w.p, w.run)) == len(answered) >= 3, seen
    a = w.allow(7)
    assert a.body.get("decision") != "ALLOW" and suspensions(w.p.store, w.impl)


def test_an_unwritable_stop_record_fails_closed(tmp_path, base_registry):
    """Fault injection at the store: the stop record can never be written. Before: the limit-reaching DENY was rolled
    back with it every time, so the run stayed below its limit and an ALLOW-worthy call was ALLOWED. Now the DENY is
    logged without the record, the count stops the run, and nothing further is admitted."""
    w = Run(tmp_path, base_registry)
    _protected(w, refuse={"record:run_admission_stop"})
    seen = _five_denials(w)
    assert len(denials(w.p, w.run)) >= 3 and w.stop_records() == [], seen
    assert w.p.cp.policy_engine.run_admission.refusal_now(w.run) is not None
    a = w.allow(7)
    assert a.body.get("decision") != "ALLOW", a.body                    # was: 200 ALLOW
    assert all(s[1] in ("DENY", None) for s in seen), seen


# ----------------------------------------------------------------------------- 2. the other unclassified records (P2)
def test_the_static_scan_sees_put_record_in_and_put_entity_records(tmp_path):
    """The strengthened Fcold-01 scan: a record type written only through put_record_in, or only as the record:<type>
    entity of put_entity, is found (the old scan saw put_record alone)."""
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "m.py").write_text(
        'STOP = "probe_stop"\nACK = "probe_ack"\n'
        "def a(engine, u, rid):\n    engine.put_record_in(u, STOP, rid, {}, project_id='p', actor={})\n"
        "def b(ctx, rid):\n    ctx.put_entity(f'record:{ACK}', rid, 'RECORDED', {}, 0)\n"
        "def c(ctx, rid):\n    ctx.put_entity('task', rid, 'PENDING', {}, 0)\n")
    machines = {}
    found, unresolved = record_types_written(pkg, machines)
    assert unresolved == [] and set(found) == {"probe_stop", "probe_ack"} and set(machines) == {"task"}
    found, unresolved = record_types_written(REPO / "asmh")
    # CR-0028: the interim's record:usage_settlement is no longer written (the K5 usage record carries the settlement);
    # the producer's usage gap is the record type it writes beside usage_record
    assert {"run_admission_stop", "owner_decision_ack", "usage_gap", "usage_record"} <= set(found) <= set(RECORD_CLASSES)


def test_usage_settlement_is_written_on_a_data_protected_plane(dp_plane):  # noqa: F811
    """End to end on a plane composed with data protection: B's RoutedGateway forwards two model calls of a running
    task, reserving and settling on A's ledger, and the usage producer persists each call's K5 usage record carrying
    its gateway settlement (CR-0028), and a usage gap for a call it cannot record. Before: 'unclassified write
    refused: record:usage_settlement'."""
    from asmh.api.api import reconcile_run
    from asmh.core.api import ReadView
    from asmh.api import usage as U
    from tests.dev.test_cp27_k5_settlement_reconciliation import BIG, PRJ, World, body, forward, plane_profiles, usage
    p = dp_plane
    w = World.__new__(World)
    w.store, w.eng = p.store, p.eng
    w.put("project", PRJ, "IMPLEMENTATION", {"budget": dict(BIG)})
    t = w.task("RUNNING", "RUNNING", lease_token=1, lease_id="x#1", lease_expires=2000.0, budget=dict(BIG),
               role="builder")
    run = w.get("task", t).data["current_run_id"]
    forward(w, p.cp.budget, run, [(body(), usage()), (body(ttl="5m"), usage(w5=100))])
    with p.store.read() as u:
        v = ReadView(u)
        sets = U.settlements_of(v, run)
        rc = reconcile_run(v, run, profiles=plane_profiles())
    assert len(sets) == 2 and rc.ok, rc.problems
    import dataclasses
    forward(w, p.cp.budget, run, [(body(), usage())],
            feed=lambda i, r: [dataclasses.replace(r[0], charged_usd=float("nan"))])
    with p.store.read() as u:
        gaps = [g for g in u.projections.list(f"record:{U.GAP_RECORD}") if g.data.get("run_id") == run]
    assert len(gaps) == 1 and "charged_usd" in gaps[0].data["reason"]


def test_owner_decision_ack_is_written_on_a_data_protected_plane(plane):  # noqa: F811
    """End to end: the owner's signed stakeholder map (synthetic test key of the existing channel fixture) is applied
    by the plane's consumer with its acknowledgement in the same transaction, on a store whose writes are classified;
    the same signed decision delivered again is a duplicate, never applied twice. Before: 'unclassified write refused:
    record:owner_decision_ack' rolled the application back (the map was never applied)."""
    from tests.dev import test_cp27_owner_decision_single_delivery as OD
    s = plane
    s.p.store.write_classifier = classify_write
    step = OD._map_step(s)
    out = Path(step["out"])
    req, env = OD._sign(s, step)
    OD._import(s, req, env, out)
    s.job()
    m = s.p.proj("record:stakeholder_map", s.p.prj)
    assert m is not None and m.data["use"] == "HUMAN"
    (ack,) = OD._acks_in_store(s.p)
    assert classify_write("record:owner_decision_ack", {}) == "EVIDENCE_AUDIT"
    out.write_text(json.dumps(env["decision"], indent=1, sort_keys=True) + "\n")      # the same decision again
    s.job()
    assert s.p.proj("record:stakeholder_map", s.p.prj).version == m.version and len(OD._acks_in_store(s.p)) == 1


# ------------------------------------------------------------------------------------- 3. per-decision cost (NFR-PF-01)
OTHER = "prj_01J00000000000000000000099"
PRJ3 = "prj_01J00000000000000000000003"
RUN3 = "run_01J00000000000000000000003"
TASK3 = "tsk_01J00000000000000000000003"


def _fill(store, n, prj=OTHER, batch=5000):
    for b in range(n // batch):
        with store.transaction() as u:
            for i in range(batch):
                k = b * batch + i
                u.events.append(EventDraft(project_id=prj, type="policy.decided", subject_type="policy_decision",
                                           subject_id=f"pol_{k:026d}", actor={"id": "t", "kind": "service"},
                                           payload={"n": k}))


class _Eng:
    def __init__(self, store):
        self.store = store


def _vm_steps(store, fn, every=100):
    """SQLite virtual-machine steps (in units of `every`) spent by `fn()` on the store's connection: deterministic,
    proportional to the rows a query visits (a full scan of the log visits every event)."""
    n = [0]

    def tick():
        n[0] += 1
        return 0
    store._conn.set_progress_handler(tick, every)
    try:
        fn()
    finally:
        store._conn.set_progress_handler(None, every)
    return n[0]


def _decision_reads(store):
    from asmh.core.checkpoints import first_lease
    from asmh.sched.run_admission import RunAdmission
    from asmh.verify.regression import _log
    adm = RunAdmission(_Eng(store), None, limit_of=lambda: 3)

    def fn():
        for _ in range(3):                                   # a PEP ALLOW: two barrier checks and one in the log write
            adm.refusal_now(RUN3, denials=0)
        first_lease(_Eng(store), PRJ3, TASK3)
        _log(_Eng(store), PRJ3, {("task", TASK3), ("record:start_tree", TASK3)})
    return fn


def test_the_subject_index_bounds_the_per_decision_cost_independently_of_the_log(tmp_path):
    """The run admission barrier (stop flag and limit binding provenance), first_lease and the regression history on an
    empty log and with 100,000 unrelated events: the SQLite work stays within a small factor (it was proportional to
    the whole log: a full scan per read). The plan of every subject read uses events_subject."""
    s = SqliteStateStore(tmp_path / "s.db")
    try:
        with s.transaction() as u:                           # the run's own (unrelated-project) records exist
            u.events.append(EventDraft(project_id=PRJ3, type="entity.versioned", subject_type="record:rejection_limit",
                                       subject_id=RUN3, actor={"id": "t", "kind": "service"}, payload={"n": 0}))
        fn = _decision_reads(s)
        small = _vm_steps(s, fn)
        _fill(s, 100_000)
        big = _vm_steps(s, fn)
        assert big <= 3 * small + 50, (small, big)
        sql = "EXPLAIN QUERY PLAN SELECT seq FROM events WHERE subject_id = ? AND subject_type = ? ORDER BY seq"
        plan = " ".join(str(r) for r in s._conn.execute(sql, (RUN3, "record:rejection_limit")).fetchall())
        assert "events_subject" in plan and "SCAN events" not in plan, plan
    finally:
        s.close()


def test_a_store_created_without_the_subject_index_gets_it_on_open_and_still_verifies(tmp_path):
    """A store created by an earlier version (no events_subject): the next writable open creates it idempotently; the
    hash chain and the append-only triggers are unchanged; opening again changes nothing."""
    path = tmp_path / "old.db"
    s = SqliteStateStore(path)
    _fill(s, 10, prj=PRJ3, batch=10)
    s.close()
    c = sqlite3.connect(path)
    c.execute("DROP INDEX events_subject")                   # the schema of a store created before checkpoint 27
    c.commit()
    assert not c.execute("SELECT 1 FROM sqlite_master WHERE name='events_subject'").fetchone()
    before = c.execute("SELECT seq, hash, prev_hash FROM events ORDER BY seq").fetchall()
    c.close()
    s = SqliteStateStore(path)                               # verify_on_open: the chain still verifies
    try:
        assert s.index_problem is None and not s.read_only
        assert s.verify_chain().ok
        idx = s._conn.execute("SELECT sql FROM sqlite_master WHERE name='events_subject'").fetchone()
        assert idx and "subject_type, subject_id, seq" in idx[0]
        assert s._conn.execute("SELECT seq, hash, prev_hash FROM events ORDER BY seq").fetchall() == before
        with pytest.raises(Exception):
            s._conn.execute("DELETE FROM events")                # still append-only
        with s.read() as u:
            assert len(u.events.of_subject("policy_decision", f"pol_{3:026d}")) == 1
    finally:
        s.close()
    SqliteStateStore(path).close()                           # idempotent


# ------------------------------------------------------------------------- 4. an unproven start tree holds (CP26-05)
@pytest.fixture
def start_plane(producer, verifier, tmp_path):  # noqa: F811
    from tests.dev.test_cp26_at_fr_vr_09_regression import Plane
    x = Plane(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@needs_grader
@pytest.mark.parametrize("failure", ["refusal", "crash"])
def test_a_lease_step_that_cannot_record_the_start_tree_holds_a_failing_task(start_plane, monkeypatch, failure):
    """The composed scheduler's lease step: C02 cannot record the start tree (a refusal, e.g. a missing Git object, or
    an OS failure); the scheduler logs it and the lease stands. The regressed candidate's protected test passed on the
    dependency's verified tree: before, an ordinary TEST_FAILED repaired by T13 from the regressed work; now held."""
    from tests.dev.test_cp27_fr_vr_09_restore_and_start_tree import (assert_start_unproven_held, regress_after,
                                                                     start_tree)
    pl = start_plane
    pl.verified(pl.a)
    err = Conflict("simulated: git object missing") if failure == "refusal" else OSError("simulated: disk error")

    def broken(task_id):
        raise err
    monkeypatch.setattr(pl.p.cp.checkpoints, "record_start_tree", broken)
    pl.lease(pl.b)
    assert start_tree(pl, pl.b) is None
    monkeypatch.undo()
    regress_after(pl, pl.b)
    d = assert_start_unproven_held(pl, pl.b, "UNBOUND START")
    assert pl.state(pl.c) == "BLOCKED" and not d.get("defect_reports", {}).get("reports")
