"""Checkpoint 22 owner decision on CR-DRAFT F-runtime-03 (2026-12-18, Option A): FR-RT-08 versus "a refused call shall
have no effect" (FR-SM-15, LLD C02.23, LLD C03.3), on the durable production engine (SqliteStateStore, the composed
plane's B2 endpoints: ControlPlane.run_endpoints with B's lease-bound run tokens).

* A malformed result from the CURRENTLY authorised run is rejected, logged and terminalised FAILED / OUTPUT_INVALID:
  R13, its coupled task transition, their outbox effects and one `request.rejected` record are the only effects.
  Nothing of the malformed output is committed (no result record, no artifact, commit or evidence).
* An invalid, expired, foreign or stale fencing token (or lease) changes no run and no task state, with a malformed or
  a valid body: at most the lease refusal is logged (LLD C03.3).
* Repeated malformed submissions do not repeat the transition or any other side effect.
* The structural suite counts every event again (no global ignore of `request.rejected`), and its narrow exception
  helpers flag any effect beyond the allowed one.
"""
from __future__ import annotations

import json
import threading

import pytest

from asmh.core.api import EventDraft, SqliteStateStore, new_id, thaw
from asmh.core.store import projection
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_integration_flow import RUN_KEYS, AllowAll, Platform, run_task, to_implementation
from tests.dev.test_structural_conformance import (EXAMPLES, Running, Snapshot, only_output_invalid,
                                                   refused_with_only_its_log, state_digest)

RESULT_EXAMPLE = json.loads((EXAMPLES / "runtime" / "run-result" / "valid-min.json").read_text())


class Plane:
    """One RUNNING build task on the composed plane over a durable SQLite store."""

    def __init__(self, path):
        self.path = path
        self.store = SqliteStateStore(path)
        self.p = Platform(self.store)
        _, self.task = to_implementation(self.p)
        self.p.tick()
        self.start()
        self.b2 = self.p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE,
                                          run_identity=self.ids)

    @property
    def ids(self):
        return self.p.cp.run_identity(RUN_KEYS, "k1")

    def start(self):
        self.token = run_task(self.p, self.task)
        self.run = self.p.proj("task", self.task).data["current_run_id"]
        self.bearer = self.ids.issue(run_id=self.run, task_id=self.task, project_id=self.p.prj,
                                     fencing_token=self.token, audience="control_plane_run_api").token

    def header(self):
        t = self.p.proj("task", self.task).data
        return {"run_id": self.run, "lease_id": t["lease_id"], "fencing_token": t["lease_token"],
                "idempotency_key": "k-" + new_id("evt")}

    def malformed(self, **over):
        """A result that claims success with a commit, artifacts and changed files, and fails runtime/run-result."""
        b = {**RESULT_EXAMPLE, **self.header(), "task_id": self.task, "status": "COMPLETED",
             "commit": "b" * 40, "changed_files": ["app.py"], "final_message": "done", "evidence": {"tests": "pass"}}
        b.update(over)
        return b

    def valid(self, **over):
        b = {**RESULT_EXAMPLE, **self.header(), "task_id": self.task, "status": "FAILED",
             "failure": {"class": "LOCAL_DEFECT", "detail": "x"}}
        b.pop("commit")
        b.update(over)
        return b

    def call(self, body, *, run=None, bearer=None):
        return self.b2.handle("result", run or self.run, token=self.bearer if bearer is None else bearer,
                              idempotency_key=body.get("idempotency_key"), body=body)

    def state(self):
        run, task = self.p.proj("execution_run", self.run), self.p.proj("task", self.task)
        return run.state, run.version, task.state, task.version

    def events(self, run_id=None, type_=None):
        return [e for e in self.store.iter_events() if (run_id is None or e.subject_id == run_id)
                and (type_ is None or e.type == type_)]


@pytest.fixture
def plane(tmp_path):
    pl = Plane(tmp_path / "plane.db")
    yield pl
    pl.b2.close()
    pl.store.close()


def _r13_output_invalid(pl, run_id):
    return [e for e in pl.events(run_id, "run.transitioned") if e.transition_id == "R13"
            and thaw(e.payload)["command"]["payload"].get("failure", {}).get("class") == "OUTPUT_INVALID"]


def _nothing_of_the_output_committed(pl, run_id):
    with pl.store.read() as u:
        run = u.projections.get("execution_run", run_id)
        assert u.projections.get("record:run_result", run_id) is None          # no result record (D's jobs read it)
        # owner decision 4: the run's start record (record:run_context, written when its start request was built,
        # before any result) names the run too; it holds only the start's facts and is never rewritten by a result
        start = u.projections.get("record:run_context", run_id)
        assert start is None or (start.version == 1 and set(thaw(start.data)) <= {
            "run_id", "task_id", "mode", "context_bundle", "model", "policy_bundle", "project_id"})
        assert not [p for p in u.projections.list() if run_id in json.dumps(thaw(p.data))
                    and (p.entity_type, p.entity_id) not in (("execution_run", run_id), ("task", pl.task),
                                                             ("record:run_context", run_id))]
    data = thaw(run.data)
    assert data.get("result_ref") is None and "b" * 40 not in json.dumps(data)   # no commit, artifact or evidence


# --------------------------------------------------------------------------------------- current run: FAILED once
def test_a_malformed_result_from_the_current_run_fails_it_once_output_invalid_and_commits_nothing(plane, tmp_path):
    pl = plane
    before = Snapshot(pl.store)
    resp = pl.call(pl.malformed(bogus=1))
    problem = only_output_invalid(before, pl.run, pl.task, resp)
    assert problem is None, problem
    assert len(_r13_output_invalid(pl, pl.run)) == 1
    assert pl.p.state("task", pl.task) in ("FAILED_RETRYABLE", "FAILED_TERMINAL")
    _nothing_of_the_output_committed(pl, pl.run)
    rej = pl.events(pl.run, "request.rejected")
    assert len(rej) == 1 and thaw(rej[0].payload)["issues"]                    # the schema error, recorded
    # durable: a fresh process on the same file sees the same, and the chain verifies
    pl.store.close()
    again = SqliteStateStore(pl.path)
    try:
        with again.read() as u:
            assert u.projections.get("execution_run", pl.run).state == "FAILED"
        assert again.verify_chain().ok
    finally:
        again.close()
    pl.store = SqliteStateStore(pl.path)


def test_a_result_with_an_invalid_status_from_the_current_run_fails_it_output_invalid(plane):
    before = Snapshot(plane.store)
    problem = only_output_invalid(before, plane.run, plane.task, plane.call(plane.malformed(status="DONE")))
    assert problem is None, problem
    _nothing_of_the_output_committed(plane, plane.run)


# --------------------------------------------------------------------------------- bad token / lease: no change
BAD = {"bool": lambda pl, b: b.update(fencing_token=True),
       "float": lambda pl, b: b.update(fencing_token=float(b["fencing_token"])),
       "string": lambda pl, b: b.update(fencing_token=str(b["fencing_token"])),
       "None": lambda pl, b: b.update(fencing_token=None),
       "negative": lambda pl, b: b.update(fencing_token=-1),
       "stale": lambda pl, b: b.update(fencing_token=b["fencing_token"] - 1),
       "future": lambda pl, b: b.update(fencing_token=b["fencing_token"] + 1),
       "foreign lease": lambda pl, b: b.update(lease_id="lse_" + "0" * 26),
       "expired": lambda pl, b: pl.p.clock.advance(seconds=pl.p.proj("task", pl.task).data["lease_expires"]
                                                   - pl.p.clock.ts())}


@pytest.mark.parametrize("kind", ["malformed", "valid"])
@pytest.mark.parametrize("label", list(BAD))
def test_a_bad_token_or_lease_changes_no_run_or_task_state(plane, label, kind):
    pl = plane
    b = pl.malformed(bogus=1) if kind == "malformed" else pl.valid()
    BAD[label](pl, b)
    state, before = pl.state(), Snapshot(pl.store)
    resp = pl.call(b)
    assert resp.status in (400, 409), resp.status
    problem = refused_with_only_its_log(before, pl.run, "result", resp)
    assert problem is None, problem
    assert pl.state() == state and state[0] == "RUNNING" and state[2] == "RUNNING"
    assert not _r13_output_invalid(pl, pl.run)
    _nothing_of_the_output_committed(pl, pl.run)


@pytest.mark.parametrize("kind", ["malformed", "valid"])
def test_a_foreign_run_token_changes_nothing(plane, kind):
    """A token not signed by the plane's run identity keys, and a genuine token of another (unknown) run."""
    pl = plane
    forged = pl.p.cp.run_identity({"k1": b"f" * 32}, "k1").issue(
        run_id=pl.run, task_id=pl.task, project_id=pl.p.prj, fencing_token=pl.token,
        audience="control_plane_run_api").token
    for bearer in (forged, "not-a-token", ""):
        b = pl.malformed(bogus=1) if kind == "malformed" else pl.valid()
        state, before = pl.state(), state_digest(pl.store)
        resp = pl.call(b, bearer=bearer)
        assert resp.status in (401, 403) and state_digest(pl.store) == before and pl.state() == state, resp


# --------------------------------------------------------------------------------------- repeats: no duplicates
def _repeat_has_no_effect_but_a_log(pl, before, resp):
    """A repeat changes no projection or outbox item, and adds at most one `request.rejected` record of this run."""
    proj, added, gone = before.changed()
    new = before.new_events()
    assert resp.status in (400, 409), resp
    assert not proj and not added and not gone, (proj, added, gone)
    assert len(new) <= 1 and all(e.type == "request.rejected" and e.subject_id == pl.run for e in new), new


def test_repeated_malformed_results_do_not_repeat_the_failure_or_any_side_effect(plane):
    pl = plane
    first = pl.malformed(bogus=1)
    assert only_output_invalid(Snapshot(pl.store), pl.run, pl.task, pl.call(first)) is None
    task_moves = len(pl.events(pl.task, "task.transitioned"))
    for again in (first, dict(first), pl.malformed(bogus=1), pl.malformed(status="DONE"), pl.valid()):
        if again is not first and again.get("idempotency_key") == first["idempotency_key"] and again != first:
            again["idempotency_key"] = "k-" + new_id("evt")
        before = Snapshot(pl.store)
        _repeat_has_no_effect_but_a_log(pl, before, pl.call(again))
    assert len(_r13_output_invalid(pl, pl.run)) == 1
    assert len(pl.events(pl.task, "task.transitioned")) == task_moves          # the coupled transition, once
    _nothing_of_the_output_committed(pl, pl.run)


def test_concurrent_malformed_results_fail_the_run_once(plane):
    pl = plane
    before = Snapshot(pl.store)
    bodies = [pl.malformed(bogus=i) for i in range(4)]
    replies, gate = [None] * len(bodies), threading.Barrier(len(bodies))

    def send(i):
        gate.wait()
        replies[i] = pl.call(bodies[i])
    threads = [threading.Thread(target=send, args=(i,)) for i in range(len(bodies))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert all(r is not None and r.status == 400 and r.body.get("failure_class") == "OUTPUT_INVALID"
               for r in replies), replies
    assert len(_r13_output_invalid(pl, pl.run)) == 1
    new = before.new_events()
    assert len([e for e in new if e.type == "task.transitioned"]) == 1
    assert all(e.subject_id in (pl.run, pl.task) for e in new)
    assert all(e.type in ("run.transitioned", "task.transitioned", "request.rejected") for e in new), new
    assert len([e for e in new if e.type == "run.transitioned"]) == 1
    proj, added, gone = before.changed()
    assert proj == sorted([("execution_run", pl.run), ("task", pl.task)]) and not gone
    _nothing_of_the_output_committed(pl, pl.run)


# --------------------------------------------------------------------------- the structural suite is not weakened
def test_the_structural_state_digest_counts_request_rejected_events(tmp_path):
    """Pre-change (checkpoint 22 candidate) state_digest left every `request.rejected` event out globally."""
    s = SqliteStateStore(tmp_path / "s.db")
    try:
        r = Running(s)
        before = state_digest(s)
        with s.transaction() as u:
            u.events.append(EventDraft(r.p.prj, "request.rejected", "execution_run", r.run,
                                       {"id": "probe", "kind": "service"}, {"endpoint": "result", "status": 409}))
        assert state_digest(s) != before
    finally:
        s.close()


def test_the_narrow_exceptions_flag_any_effect_beyond_the_allowed_one(tmp_path):
    """Mutations of the production sink that the global ignore let through: a lease refusal logged twice, logged
    against another subject, or with a projection change; a malformed result whose output is also recorded."""
    s = SqliteStateStore(tmp_path / "s.db")
    try:
        r = Running(s)
        sink = r.b2._sink
        real_stale = sink.stale_request

        def twice(uow, run, endpoint, presented, reason):
            real_stale(uow, run, endpoint, presented, reason)
            real_stale(uow, run, endpoint, presented, reason)

        def other_subject(uow, run, endpoint, presented, reason):
            uow.events.append(EventDraft(run.project_id, "request.rejected", "task", run.task_id,
                                         {"id": "probe", "kind": "service"},
                                         {"endpoint": endpoint, "status": 409, "reason": reason}))
        for mutant in (twice, other_subject):
            sink.stale_request = mutant
            before = Snapshot(s)
            resp = r.call("heartbeat", r.body("heartbeat", fencing_token=r.token + 1))
            assert resp.status == 409 and refused_with_only_its_log(before, r.run, "heartbeat", resp) is not None
        sink.stale_request = real_stale
        before = Snapshot(s)
        resp = r.call("heartbeat", r.body("heartbeat", fencing_token=r.token + 1))
        assert refused_with_only_its_log(before, r.run, "heartbeat", resp) is None      # the unmutated sink passes

        real_invalid = sink.output_invalid

        def records_the_output(uow, run, endpoint, issues):
            real_invalid(uow, run, endpoint, issues)
            uow.projections.put(projection("record:run_result", run.run_id, "RECORDED", 1,
                                           {"run_id": run.run_id, "outcome": "RECEIVED"}))
        sink.output_invalid = records_the_output
        before = Snapshot(s)
        resp = r.call("result", r.body("result", status="BOGUS"))
        assert only_output_invalid(before, r.run, r.task, resp) is not None
    finally:
        s.close()
