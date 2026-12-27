"""S1.2.10 / AT-FR-TG-08 (FR-TG-08, SR-17; LLD C03.6): register entries change only on evidence events (T12's
capability_register.update in the same transaction, or an evidence event), statuses are derived from CURRENT signed
evidence per criterion, and a seeded non-converging project is put on hold with an escalation after k=3 cycles."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from asmh.core.api import (Conflict, InMemoryStateStore, PolicyDenied, TransitionEngine, Unavailable,
                           ValidationError, new_id, thaw)
from asmh.core.statemachines import k2
from asmh.core.transitions import Command, rebuild
from asmh.sched.convergence import HOLD_REASON, ProjectCapabilities, convergence, derive_status
from tests.dev.k5_fixtures import k5_entity, k5_project, k5_requirement, k5_task

K2 = k2()
SVC = {"id": "planner-admission", "kind": "service"}
VC = {"id": "asmh-verification-controller", "kind": "service"}
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]


class World:
    def __init__(self, wired=True, stall_path=True, budget=None):
        self.store = InMemoryStateStore()
        self.evidence: dict[str, tuple[str | None, list[str]]] = {}
        self.holds, self.escalations = [], []
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        self.eng = TransitionEngine(self.store, guards={p: (lambda ctx: True) for p in PREDICATES}, effects=effects)
        self.caps = ProjectCapabilities(
            self.eng, criterion_results=(lambda view, pid, crit: {c: self.evidence[c] for c in crit
                                                                  if c in self.evidence}) if wired else None,
            hold=(lambda pid, reason: self.holds.append((pid, reason))) if stall_path else None,
            escalate=(lambda pid, payload: self.escalations.append((pid, payload))) if stall_path else None,
            clock=lambda: datetime(2026, 12, 12, tzinfo=timezone.utc))
        self.eng.effects.update(self.caps.effects())
        self.prj = new_id("prj")
        self.eng.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_project(**{"request_accepted": True, "on_hold": False,
                              **({"budget": {"cost_usd": budget}} if budget else {})}))
        self.n = 0

    def key(self):
        self.n += 1
        return f"k{self.n}"

    def requirement(self, n_criteria=2, version=1, state="APPROVED"):
        r = new_id("req")
        self.eng.create("requirement", r, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_requirement(**{"version": version, "criteria": [f"{r}.AC{i + 1}" for i in range(n_criteria)]}))
        self.set("requirement", r, state)
        return r

    def set(self, machine, eid, state=None, **data):
        with self.store.read() as u:
            p = u.projections.get(machine, eid)
        with self.store.transaction() as u:
            self.eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", self.prj), machine, eid,
                                   state or p.state, k5_entity(machine, {**thaw(p.data), **data}, state or p.state), p.version, causation_id=None,
                                   note="fixture")

    def define(self, *caps):
        return self.caps.define(self.prj, list(caps), actor=SVC, idempotency_key=self.key())

    def status(self, cap_id):
        return next(c for c in self.caps.register(self.prj)["capabilities"] if c["id"] == cap_id)

    def verify_task(self, req):
        """T12 on a VERIFYING task whose evidence the controller just committed."""
        t = new_id("tsk")
        self.eng.create("task", t, project_id=self.prj, actor=SVC, idempotency_key="c",
                        data=k5_task(**{"requirement_refs": [{"id": req, "version": 1}]}))
        self.set("task", t, "VERIFYING")
        with self.store.read() as u:
            v = u.projections.get("task", t).version
        self.eng.transition(Command("task", t, "T12", v, VC, f"T12:{t}", self.prj))
        return t

    def pass_(self, req, *ns, outcome="PASS"):
        for n in ns:
            self.evidence[f"{req}.AC{n}"] = (outcome, [new_id("evd")])

    def cycle(self, defects=0, spend=1.0, objectives=("CAP-1",)):
        return self.caps.close_cycle(self.prj, objectives=list(objectives), open_defects=defects, spend_usd=spend,
                                     idempotency_key=self.key())


def cap(i, req, **kw):
    return {"id": f"CAP-{i}", "name": f"capability {i}", "requirement_refs": [{"id": req, "version": 1}], **kw}


def test_define_never_sets_a_status_and_t12_derives_it_from_current_evidence_in_the_same_transaction():
    w = World()
    r = w.requirement()
    with pytest.raises(PolicyDenied):
        w.define(cap(1, r, status="VERIFIED"))                     # only evidence verifies
    w.define(cap(1, r))
    assert w.status("CAP-1")["status"] == "NOT_STARTED"
    w.pass_(r, 1)
    t = w.verify_task(r)
    assert w.status("CAP-1")["status"] == "IN_PROGRESS"
    w.pass_(r, 2)
    w.verify_task(r)
    c = w.status("CAP-1")
    assert c["status"] == "VERIFIED" and len(c["evidence_ids"]) == 2
    w.define(cap(1, r, importance=5))                               # redefining keeps the derived status
    assert w.status("CAP-1")["status"] == "VERIFIED" and w.status("CAP-1")["importance"] == 5
    with w.store.read() as u:
        evs = [e for e in u.events.since(0) if e.envelope["subject"]["id"] == w.prj
               and e.envelope["payload"].get("note") == "effect capability_register.update"]
        task_events = [e.id for e in u.events.since(0) if e.envelope["subject"]["id"] == t]
    assert evs and all(e.envelope["causation_id"] in task_events for e in evs[:1])


def test_without_an_evidence_source_t12_refuses_to_commit():
    w = World(wired=False)
    r = w.requirement()
    w.define(cap(1, r))
    with pytest.raises(Unavailable):
        w.verify_task(r)


def test_regression_reopens_and_counts_and_recovery_reverifies():
    w = World()
    r = w.requirement(n_criteria=1)
    w.define(cap(1, r))
    w.pass_(r, 1)
    w.verify_task(r)
    assert w.status("CAP-1")["status"] == "VERIFIED"
    del w.evidence[f"{r}.AC1"]                                      # evidence turned STALE (no longer CURRENT)
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    assert (w.status("CAP-1")["status"], w.status("CAP-1")["reopened_count"]) == ("REGRESSED", 1)
    w.pass_(r, 1, outcome="FAIL")
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    assert (w.status("CAP-1")["status"], w.status("CAP-1")["reopened_count"]) == ("REGRESSED", 1)
    w.pass_(r, 1)
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    assert w.status("CAP-1")["status"] == "VERIFIED"
    w.pass_(r, 1, outcome="FAIL")
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    assert w.status("CAP-1")["reopened_count"] == 2


def test_no_change_no_event_and_superseded_versions_do_not_verify():
    w = World()
    r = w.requirement(n_criteria=1)
    w.define(cap(1, r))
    w.set("requirement", r, version=2)                              # the capability names version 1
    w.pass_(r, 1)
    with w.store.read() as u:
        before = u.events.last_seq()
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    with w.store.read() as u:
        assert u.events.last_seq() == before                        # derived the same: nothing recorded
    assert w.status("CAP-1")["status"] == "NOT_STARTED"


def test_seeded_non_converging_project_is_held_with_an_escalation_after_three_cycles():
    w = World()
    r, r2 = w.requirement(n_criteria=1), w.requirement(n_criteria=1)
    w.define(cap(1, r), cap(2, r2))
    w.pass_(r, 1)
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    assert w.cycle()["convergence"]["state"] == "PROGRESSING"       # cycle 1 gained CAP-1
    for i in range(2):
        assert w.cycle(defects=4)["convergence"]["state"] == "PROGRESSING"
        assert w.holds == []
    reg = w.cycle(defects=4)                                        # third cycle in a row without net gain
    assert reg["convergence"] == {"state": "STALLED", "stalled_cycles": 3, "rule": reg["convergence"]["rule"]}
    assert w.holds == [(w.prj, HOLD_REASON)]
    pid, payload = w.escalations[0]
    assert pid == w.prj and [c["cycle"] for c in payload["cycles"]] == [2, 3, 4]
    assert {c["id"]: c["status"] for c in payload["capabilities"]} == {"CAP-1": "VERIFIED", "CAP-2": "NOT_STARTED"}


def test_deltas_are_computed_not_supplied_and_regressions_cancel_gains():
    w = World()
    r, r2 = w.requirement(n_criteria=1), w.requirement(n_criteria=1)
    w.define(cap(1, r), cap(2, r2))
    w.pass_(r, 1)
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    c1 = w.cycle()["cycles"][-1]
    assert (c1["verified_delta"], c1["regressed_delta"]) == (1, 0)
    w.pass_(r2, 1)
    w.pass_(r, 1, outcome="FAIL")
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    c2 = w.cycle()["cycles"][-1]
    assert (c2["verified_delta"], c2["regressed_delta"]) == (1, 1)  # net zero: no progress
    with pytest.raises(ValidationError):
        w.cycle(objectives=("a", "b", "c", "d"))                     # at most three priorities


def test_spend_without_gain_stalls_before_k_cycles():
    w = World(budget=100.0)
    r, r2 = w.requirement(n_criteria=1), w.requirement(n_criteria=1)
    w.define(cap(1, r), cap(2, r2))
    w.pass_(r, 1)
    w.caps.on_evidence(w.prj, idempotency_key=w.key())
    w.cycle(spend=5)
    assert w.cycle(spend=20)["convergence"]["state"] == "PROGRESSING"
    assert w.cycle(spend=6)["convergence"]["state"] == "STALLED"     # 26 > 0.25 * 100 since the last gain
    assert w.holds and w.escalations


def test_converged_and_stabilising_and_stall_path_fails_closed_when_unwired():
    caps = [{"id": "CAP-1", "status": "VERIFIED"}, {"id": "CAP-2", "status": "DESCOPED"}]
    cyc = lambda v, rg, d: {"verified_delta": v, "regressed_delta": rg, "open_defects": d, "spend_usd": 1.0}
    assert convergence(caps, [cyc(1, 0, 2)], None)["state"] == "CONVERGED"
    caps[0]["status"] = "IN_PROGRESS"
    assert convergence(caps, [cyc(0, 0, 5), cyc(1, 0, 3)], None)["state"] == "STABILISING"
    assert convergence(caps, [cyc(0, 0, 5), cyc(1, 0, 6)], None)["state"] == "PROGRESSING"
    assert derive_status("DESCOPED", {"a": ("PASS", [])}, False) == "DESCOPED"
    w = World(stall_path=False)
    r = w.requirement(n_criteria=1)
    w.define(cap(1, r))
    w.cycle(), w.cycle()
    with pytest.raises(Unavailable):
        w.cycle()


def test_register_is_k5_valid_versioned_and_rebuilt_from_events():
    w = World()
    r = w.requirement()
    with pytest.raises(ValidationError):
        w.define({"id": "X-1", "name": "bad id", "requirement_refs": [{"id": r, "version": 1}]})
    w.define(cap(1, r))
    w.pass_(r, 1, 2)
    w.verify_task(r)
    reg = w.caps.register(w.prj)
    assert reg["artifact_type"] == "CapabilityRegister" and reg["version"] >= 2
    with w.store.read() as u:
        live = u.projections.digest()
    assert rebuild(w.store) == live
    with pytest.raises(Conflict):
        w.caps.close_cycle(new_id("prj"), objectives=[], open_defects=0, spend_usd=0, idempotency_key="x")
