"""Persisted current diagnosis (workstream A checkpoint finding): T14 still finds the diagnosis after a control-plane
restart, and a second consecutive UNKNOWN still escalates."""
from __future__ import annotations

import pytest

from asmh.core.api import ValidationError
from asmh.verify.recovery import CONTROLLER, RECOVERY_GUARDS, DiagnosisBook, FailureFacts
from tests.dev.test_verify_recovery import PROJECT, TASK, facts
from tests.dev.k5_fixtures import k5_task


# ------------------------------------------------------------------ persisted current diagnosis (restart)
def test_current_diagnosis_survives_a_control_plane_restart(tmp_path):
    from asmh.core.statemachines import k2
    from asmh.core.store import SqliteStateStore
    from asmh.core.transitions import TransitionEngine
    preds = {p.split("(")[0].strip() for t in k2().transitions.values() for p in t.pre}
    g = {p: (lambda ctx: True) for p in preds}
    s = SqliteStateStore(tmp_path / "state.db")
    eng = TransitionEngine(s, guards=g, effects={})
    eng.create("task", TASK, project_id=PROJECT, actor=CONTROLLER, idempotency_key="c", data=k5_task(**{"kind": "IMPLEMENTATION"}))
    b = DiagnosisBook(PROJECT, lambda: "2026-12-12T11:00:00Z", engine=eng)
    f = facts(failures=())
    b.record(f)                                   # UNKNOWN -> DIAGNOSE
    s.close()
    s2 = SqliteStateStore(tmp_path / "state.db")  # restart: new store, engine and book
    eng2 = TransitionEngine(s2, guards=g, effects={})
    b2 = DiagnosisBook(PROJECT, lambda: "2026-12-12T11:00:00Z", engine=eng2)
    d = b2.current_for(f)
    assert d is not None and d.action == "DIAGNOSE" and RECOVERY_GUARDS["recovery_allows_retry"](d)[0]
    assert b2.record(facts(failures=(), attempt=2)).action == "ESCALATE"      # consecutive UNKNOWN across restart
    with pytest.raises(ValidationError):
        b2.record(FailureFacts("tsk_01J00000000000000000000777", 1, None, ()))
    s2.close()


def test_unknown_budget_survives_a_restart(tmp_path):
    from asmh.core.statemachines import k2
    from asmh.core.store import SqliteStateStore
    from asmh.core.transitions import TransitionEngine
    preds = {p.split("(")[0].strip() for t in k2().transitions.values() for p in t.pre}
    g = {p: (lambda ctx: True) for p in preds}
    s = SqliteStateStore(tmp_path / "state.db")
    eng = TransitionEngine(s, guards=g, effects={})
    eng.create("task", TASK, project_id=PROJECT, actor=CONTROLLER, idempotency_key="c", data=k5_task(**{"kind": "IMPLEMENTATION"}))
    b = DiagnosisBook(PROJECT, lambda: "2026-12-12T11:00:00Z", engine=eng)
    b.record(facts(failures=()))                  # UNKNOWN 1
    b.record(facts(attempt=2))                    # REPAIR
    s.close()
    s2 = SqliteStateStore(tmp_path / "state.db")
    b2 = DiagnosisBook(PROJECT, lambda: "2026-12-12T11:00:00Z", engine=TransitionEngine(s2, guards=g, effects={}))
    assert b2.unknown_count(TASK) == 1
    assert b2.record(facts(failures=(), attempt=3)).action == "ESCALATE"     # bound kept across the restart
    s2.close()
