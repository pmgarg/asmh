"""Checkpoint 30 (E02/E04, the T19 provenance finding's equivalent defect; checkpoint 29 re-review section 6): K2 T12
(VERIFYING -> SUCCEEDED) trusted the task projection's ``obligation_set.by`` field ALONE. Its four obligation guards
(obligations_complete and mandatory_obligations_pass: ControlPlane._verification_guards; evidence_current_signed:
asmh.thread.guards.evidence_guards; no_unresolved_gap: asmh.verify.flow.task_verification_guards) accepted any
obligation set whose ``by`` named the verification controller, whoever wrote it: a set inserted by the control plane,
the runtime stand-in, the owner or an impostor (the controller's id under another principal kind), or restored by such
a writer, passed T12 as long as the evidence it cited was signed and current.

Required behaviour (as T19's verification stop): the obligation set must be the verification controller's OWN record:
the committed event that last CHANGED ``task.data.obligation_set`` is the verification controller's service identity,
the event matches its own hash, payload digest and the next event's link, and the projection holds exactly what that
event recorded. Read through the guard's view (ReadView.field_writer). A value only carried forward by an unrelated
controller write does not take the foreign writer's set over; a projection-only value or a rewritten event is refused;
a view that cannot show provenance refuses (fail closed).

TRUST ANCHOR of the new check: the task's committed events in the state store (hash-chained event log written by the
engine) and among them the event that last changed ``obligation_set``, whose actor must be
{id asmh-verification-controller, kind service}. Who writes it legitimately: only that identity (asmh.verify.flow
verify_task / settle_empty / the reverify and failure routes, asmh.verify.product_loop._observe, asmh.verify.env_currency;
the T20 invalidation effect asmh.thread.invalidation.mark_stale also changes it, under the T20 caller's identity, but
only on a task leaving for INVALIDATED, from which T12 is not enabled, and it only marks observations not current).
Residual (named, E02 trusted-writer class): any in-process holder of the engine can name the controller identity; a
store-level writer that rewrites the LAST event of the project chain together with its hash is the signed log anchor's
to detect (CP22-03).
Probes: ABSENT (no set), EMPTY ({}), OLDER COPY (the controller's set removed then restored byte for byte by another
writer), ALTERED TOGETHER WITH ITS OWN METADATA (another writer's event rewritten to name the controller, payload digest
and event hash recomputed), ALTERNATE PATH / ROOT (a projection-only value written around the engine; the controller's
genuine set of ANOTHER task copied onto this one), plus a foreign set carried forward by an unrelated controller write.
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from asmh.core.api import Command, PreconditionFailed, SqliteStateStore, new_id, record_digest, thaw
from asmh.core.eventlog import event_hash
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import (C1, OWNER, RUNTIME, SVC, VERIFIER, Evidence, Platform, failed_guards,
                                             run_task, to_implementation, verify)

IMPOSTOR = {"id": VERIFIER["id"], "kind": "human"}      # the controller's id under another principal kind
T12_OBLIGATION_GUARDS = {"obligations_complete", "mandatory_obligations_pass", "evidence_current_signed",
                         "no_unresolved_gap"}


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    (tmp_path / "ev").mkdir()
    e = Evidence(producer, verifier, tmp_path / "ev")
    yield e
    e.close()


@pytest.fixture
def p(tmp_path, evidence):
    s = SqliteStateStore(tmp_path / "s.db")
    yield Platform(s, evidence=evidence)
    s.close()


def _verifying(p):
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    assert p.state("task", impl) == "VERIFYING"
    return impl, p.proj("task", impl).data["current_run_id"]


def _write(p, impl, actor, **data):
    t = p.proj("task", impl)
    p.eng.record_data("task", impl, data, expected_version=t.version, project_id=p.prj, actor=actor, note="probe")


def _passing_set(p, impl):
    """The controller's genuine PASS obligation set (signed CURRENT evidence), then removed: (the set, its value)."""
    verify(p, impl, "PASS")
    return thaw(p.proj("task", impl).data["obligation_set"])


def _t12(p, impl):
    t = p.proj("task", impl)
    return p.eng.transition(Command("task", impl, "T12", t.version, VERIFIER, new_id("evt"), p.prj))


def _refused(p, impl):
    with pytest.raises(PreconditionFailed) as exc:
        _t12(p, impl)
    assert p.state("task", impl) == "VERIFYING"
    return set(failed_guards(exc)), str(exc.value.extensions["failed"])


def _tamper(path, *sql):
    con = sqlite3.connect(path)
    with con:
        for q, args in sql:
            con.execute(q, args)
    con.close()


# ------------------------------------------------------------------ the controller's own set passes (positive)
def test_the_controllers_own_obligation_set_passes_t12(p):
    impl, _ = _verifying(p)
    verify(p, impl, "PASS")
    p.controller_record(impl, probe_marker="a later controller write carries the set forward unchanged")
    _t12(p, impl)
    assert p.state("task", impl) == "SUCCEEDED"


# ------------------------------------------------------------------ another writer's set never passes T12
@pytest.mark.parametrize("writer", ["control-plane", "runtime", "owner", "impostor"])
def test_an_obligation_set_written_by_another_writer_never_passes_t12(p, writer):
    """The exact set the controller writes (signed CURRENT PASS evidence), written by another identity. Pre-fix:
    T12 passed (SUCCEEDED): every guard read only ``by``."""
    actor = {"control-plane": SVC, "runtime": RUNTIME, "owner": OWNER, "impostor": IMPOSTOR}[writer]
    impl, _ = _verifying(p)
    good = _passing_set(p, impl)
    _write(p, impl, SVC, obligation_set=None)
    _write(p, impl, actor, obligation_set=good)
    failed, why = _refused(p, impl)
    assert failed == T12_OBLIGATION_GUARDS, failed
    assert "not by the verification controller" in why, why


# ------------------------------------------------------------------ trust anchor probes
def _probe_absent(p, impl, tmp_path):
    return "no obligation set"


def _probe_empty(p, impl, tmp_path):
    p.controller_record(impl, obligation_set={})
    return "no obligation set recorded by the verification controller"


def _probe_older_copy(p, impl, tmp_path):
    good = _passing_set(p, impl)                        # the controller's own set, removed and restored by another
    _write(p, impl, SVC, obligation_set=None)
    _write(p, impl, SVC, obligation_set=good)
    return "not by the verification controller"


def _probe_carried_forward(p, impl, tmp_path):
    good = _passing_set(p, impl)
    _write(p, impl, SVC, obligation_set=None)
    _write(p, impl, SVC, obligation_set=good)
    p.controller_record(impl, verification_errors={"x": 1})      # an unrelated controller write carries it forward
    return "not by the verification controller"


def _probe_altered_with_metadata(p, impl, tmp_path):
    good = _passing_set(p, impl)
    _write(p, impl, SVC, obligation_set=None)
    _write(p, impl, SVC, obligation_set=good)
    p.eng.put_record("probe_marker", new_id("art"), {"note": "a later event of the project"}, project_id=p.prj,
                     actor=SVC, idempotency_key="probe-later")
    with p.store.read() as u:
        ev = list(u.events.of_subject("task", impl))[-1]
    env = thaw(ev.envelope)
    assert env["actor"] == SVC
    env["actor"] = dict(VERIFIER)
    env["payload_digest"] = record_digest(env["payload"])
    env["hash"] = event_hash(env)
    _tamper(tmp_path / "s.db", ("DROP TRIGGER IF EXISTS events_no_update", ()),
            ("UPDATE events SET actor=?, payload_digest=?, hash=? WHERE id=?",
             (json.dumps(env["actor"]), env["payload_digest"], env["hash"], env["id"])))
    return "not trusted"


def _probe_projection_only(p, impl, tmp_path):
    good = _passing_set(p, impl)
    _write(p, impl, VERIFIER, obligation_set=None)
    with p.store.read() as u:
        d = thaw(u.projections.get("task", impl).data)
    d["obligation_set"] = good
    _tamper(tmp_path / "s.db", ("UPDATE projections SET data=? WHERE entity_type=? AND entity_id=?",
                                (json.dumps(d), "task", impl)))
    return "not trusted"


def _probe_alternate_root(p, impl, tmp_path):
    good = _passing_set(p, impl)
    (planner,) = [t for t in p.tasks("PLANNING")]
    p.controller_record(planner.entity_id, obligation_set=good)       # the controller's set of ANOTHER task
    _write(p, impl, SVC, obligation_set=None)
    _write(p, impl, SVC, obligation_set=thaw(p.proj("task", planner.entity_id).data["obligation_set"]))
    return "not by the verification controller"


PROBES = {"absent": _probe_absent, "empty": _probe_empty, "older_copy": _probe_older_copy,
          "carried_forward": _probe_carried_forward, "altered_with_metadata": _probe_altered_with_metadata,
          "projection_only": _probe_projection_only, "alternate_root": _probe_alternate_root}


@pytest.mark.parametrize("probe", sorted(PROBES))
def test_trust_anchor_probes_of_the_obligation_set_never_satisfy_t12(p, tmp_path, probe):
    impl, _ = _verifying(p)
    expect = PROBES[probe](p, impl, tmp_path)
    failed, why = _refused(p, impl)
    assert failed & T12_OBLIGATION_GUARDS, failed
    assert expect in why, why


# ------------------------------------------------------------------ each guard checks the provenance itself
def test_each_t12_obligation_guard_refuses_a_foreign_set_on_its_own(p):
    """Defence in depth: every guard that trusts the obligation set asks its provenance (not only the first one the
    engine evaluates); a guard view without provenance refuses (fail closed)."""
    from types import SimpleNamespace
    from asmh.core.api import ReadView
    impl, _ = _verifying(p)
    good = _passing_set(p, impl)
    _write(p, impl, SVC, obligation_set=None)
    _write(p, impl, SVC, obligation_set=good)
    guards = p.eng.guards
    with p.store.read() as u:
        task = u.projections.get("task", impl)
        cmd = Command("task", impl, "T12", task.version, VERIFIER, new_id("evt"), p.prj)
        t12 = p.eng.k2.transition("T12")
        ctx = SimpleNamespace(view=ReadView(u), command=cmd, machine="task", entity=task, transition=t12, arg=None)
        blind = SimpleNamespace(view=SimpleNamespace(projection=ReadView(u).projection,
                                                     projections=ReadView(u).projections),
                                command=cmd, machine="task", entity=task, transition=t12, arg=None)
        for name in sorted(T12_OBLIGATION_GUARDS):
            ok, why = guards[name](ctx)
            assert ok is False and "not by the verification controller" in why, (name, why)
            ok, why = guards[name](blind)
            assert ok is False and "provenance" in why, (name, why)
