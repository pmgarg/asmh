"""CR-0122 with NFR-PR-02: what the project's memory says ends with the retention period of the memory, on the protected plane with the real
deletion job (asmh.sched.content_expiry). Synthetic keys and content only."""
from __future__ import annotations

from types import SimpleNamespace

from asmh.core.api import new_id, thaw
from asmh.knowledge import api as K
from asmh.sched.late_phases import LatePhases
from tests.dev.test_at_production_root import lifecycle_signer, lived_in  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import SVC
from tests.dev.test_sec01_content_expiry import w  # noqa: F401


def test_a_note_is_gone_with_its_retention_period_although_it_was_verified_later(w, monkeypatch):  # noqa: F811
    """NFR-PR-02 before the 180 days: 30 days of memory for this project. The promotion ten days later keeps the text not one day longer."""
    text = "SYNTHETIC-LESSON the build needs node 22"
    w.dp.store.retention[(w.trial, "PROJECT_MEMORY")] = 30
    run, eid = new_id("run"), new_id("art")
    w.cp.engine.put_record("memory_entry", eid, {
        "entry_id": eid, "entry_kind": "LESSON", "data_class": "PROJECT_MEMORY", "content_class": "SPEC", "origin_run": run, "proposed_by": run,
        "at": w.cp.clock.iso(), "status": "ACCEPTED", "text": text, "project_id": w.trial}, project_id=w.trial, actor=SVC, idempotency_key=eid)
    k = K.KnowledgeService(w.cp.engine, clock=w.cp.clock.iso, evidence_of=lambda t: [], revoked=lambda pid: [],
                           keep_days=lambda pid: w.dp.store._days(pid, "PROJECT_MEMORY"))
    assert k.round(w.trial) == [{"entry": eid, "action": "ADOPTED"}]
    w.cp.clock.advance(days=10)
    k.decide(w.trial, "promote", {"entry": eid, "digest": K.entry_digest(k.entries.get(eid)), "reason": "true"},
             {"decided_by": "olivia", "authorization": "sha256:" + "a" * 64})
    assert k.entries.get(eid).text == text
    plane = SimpleNamespace(cp=w.cp)
    plane._keep_days = lambda pid: LatePhases._keep_days(plane, pid)
    asked = []
    monkeypatch.setattr("asmh.sched.late_phases.context_entries", lambda *a, keep_days, **kw: asked.append(keep_days) or ([], []))
    LatePhases.memory_entries(plane, None, w.trial, query="", max_chars=1)
    assert asked == [30]                                                       # what the plane hands to the context builder's read
    w.cp.clock.advance(days=22)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN"
    with w.cp.store.read() as u:
        assert [p for p in u.projections.list("record:memory_entry") if p.data["project_id"] == w.trial] == []
        (left,) = [p for p in u.projections.list("record:knowledge_entry") if p.data["project_id"] == w.trial]
    e = k.entries.get(eid)
    assert e.status is K.EntryStatus.VERIFIED and e.text is None and text not in str(thaw(left.data))
    assert K.servable([e], now=w.cp.clock.iso()) == [] and k.open_items(w.trial)["entries"] == [] and k.round(w.trial) == []
