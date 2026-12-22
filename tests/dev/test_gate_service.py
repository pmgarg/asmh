"""Gate service wiring (S1.11.2/S1.11.3 with workstreams A and B): gates evaluated from B's signed evidence store and
the engine's waiver projections, every state change recorded as a hash-chained record with its K2 gate transitions,
the K2 `gate.evaluate` outbox effect owned by C14.evaluator, and the waiver expiry job in A's MaintenanceJobs.

Real components throughout: A's TransitionEngine, OutboxDispatcher and MaintenanceJobs; B's ApprovalService and
approval guards (waivers enabled here only as a contract test: phase 1 keeps W01 off), SigningService,
EvidenceProducer, EvidenceVerifier and EvidenceStore (synthetic keys)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, OutboxDispatcher, ValidationError, new_id, thaw
from asmh.gates.api import ApplicabilityContext, GateInputs, GateService, StoreEvidence, core_catalogue
from asmh.gates.service import CLOCK, EVALUATOR, RECORD
from asmh.sched.api import MaintenanceJobs
from asmh.security.api import SignerKeyRegister, SigningService
from asmh.thread.api import CurrentVersions, EvidenceProducer, EvidenceStore, EvidenceVerifier, evidence_status
from tests.dev.test_approvals import PRJ, SVC, H, World
from tests.dev.test_evidence import APPROVER, ART, COMMIT, ENV, POL, SUITE, TRUST
from tests.dev.k5_fixtures import k5_requirement

CAT = core_catalogue()
CTX = ApplicabilityContext("MEDIUM", {"CODE"})
REL = new_id("rel")
WAIVER = {"gate": "ARCHITECTURE", "items": ["ARC-3"], "authority": "waiver_authority",
          "reason": "fitness target re-baselined", "risk_accepted": "slower p95 for one release",
          "compensating_controls": ["daily perf alert"]}


def evidence(item, outcome="PASS", *, commit=COMMIT, suite=SUITE, gate="ARCHITECTURE"):
    return {"id": new_id("evd"), "version": 1, "project_id": PRJ, "data_class": "EVIDENCE_AUDIT",
            "created_at": "2026-12-12T09:00:00.000Z",
            "created_by": {"id": "asmh-verification-controller", "kind": "service"}, "scope": "GATE_ITEM",
            "subject": {"gate_item": {"gate": gate, "item": item}, "source_commit": commit,
                        "artifact_digests": list(ART)},
            "test_suite": {"tier": 2, "suite_id": "arch-checks", "digest": suite}, "environment_digest": ENV,
            "policy_bundle": {"version": "1.0.0-phase1.1", "digest": POL},
            "verifier": {"kind": "service", "identity": "asmh-verification-controller", "version": "0.1.0"},
            "execution_profile": "candidate_blackbox", "level": 3,
            "result": {"outcome": outcome, "details": "x", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
            "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}


CURRENT = CurrentVersions(source_commit=COMMIT, artifact_digests=frozenset(ART), suites={"arch-checks": SUITE},
                          environment_digest=ENV, policy_bundle_digest=POL)


@pytest.fixture(scope="module")
def signing(identity_keys):
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    return EvidenceProducer(signer), EvidenceVerifier(TRUST, SignerKeyRegister.from_records(signer.public_keys()),
                                                      security_approvers=[APPROVER])


@pytest.fixture
def g(signing, tmp_path):
    producer, verifier = signing
    w = World(InMemoryStateStore(), waivers_enabled=True)
    w.binds["release"][REL] = {"evidence_ids": [new_id("evd")]}
    ev_store = EvidenceStore(tmp_path / "evidence.db", verifier, project_id=PRJ)
    inputs = {"state": GateInputs("PRE_STAGING_CHECKS", CTX, CURRENT, required_artifacts=tuple(ART))}
    svc = GateService(w.engine, CAT, PRJ, inputs=lambda sid: inputs["state"],
                      evidence=StoreEvidence(ev_store, evidence_status), current_binds=w.g.current_digest,
                      clock=w.clock)
    d = OutboxDispatcher(w.store, clock=lambda: 1e12)
    svc.register(d)

    def add(*a, **kw):
        rec = evidence(*a, **kw)
        ev_store.append_evidence(producer.produce(rec))
        return rec["id"]

    yield SimpleNamespace(w=w, svc=svc, d=d, add=add, store=ev_store, producer=producer, inputs=inputs)
    ev_store.close()


def waive(g, items=("ARC-3",), expires_in_s=3600):
    rid = g.w.svc.request(project_id=PRJ, kind="WAIVER", scope={"action": "waive", "target": f"release/{REL}"},
                          binds=g.w.binds["release"][REL], subject=("release", REL), requested_by=SVC,
                          waiver={**WAIVER, "items": list(items)}, expires_in_s=expires_in_s)
    g.w.svc.grant(rid, H("wally"), g.w.svc.record(rid, "waiver")["binds_digest"], machine="waiver")
    return rid


def events_of(g, subject_id):
    with g.w.store.read() as u:
        return [e for e in u.events.since(0) if e.subject_id == subject_id
                and e.envelope["subject"]["type"] == f"record:{RECORD}"]


def test_signed_current_evidence_passes_and_the_change_is_recorded_with_its_k2_transition(g):
    ids = [g.add("ARC-1"), g.add("ARC-2"), g.add("ARC-3")]
    ev, moves = g.svc.record(REL, "ARCHITECTURE")
    assert ev.state == "PASS" and moves == ("G04",) and sorted(ev.evidence_ids) == sorted(ids)
    st = g.svc.status(REL)["gates"]["ARCHITECTURE"]
    assert st["state"] == "PASS" and st["transitions"] == ["G04"] and st["evidence_ids"] == sorted(ids)
    evs = events_of(g, REL)
    assert len(evs) == 1 and dict(evs[0].envelope["actor"]) == EVALUATOR
    # at-least-once delivery: evaluating again with nothing changed writes nothing
    assert g.svc.record(REL, "ARCHITECTURE")[1] == () and len(events_of(g, REL)) == 1


def test_missing_mandatory_evidence_is_pending_and_never_pass(g):
    g.add("ARC-1")
    ev, moves = g.svc.record(REL, "ARCHITECTURE")
    assert ev.state == "PENDING" and moves == ("G03",)


def test_revoked_evidence_counts_unverifiable_and_fails_the_gate(g):
    g.add("ARC-1")
    bad = g.add("ARC-2")
    g.add("ARC-3")
    g.store.append_revocation(g.producer.revoke(bad, "VERIFIER_DEFECT", {"id": "asmh-verification-controller",
                                                                         "kind": "service"}))
    ev, _ = g.svc.record(REL, "ARCHITECTURE")
    assert ev.state == "FAIL" and "ARC-2" in ev.failing_items


def test_stale_evidence_makes_the_gate_stale_and_other_candidates_evidence_is_ignored(g):
    g.add("ARC-1")
    g.add("ARC-2")
    g.add("ARC-3", "FAIL", commit="b" * 40)            # an earlier candidate's FAIL does not count for this one
    g.add("ARC-3")
    assert g.svc.record(REL, "ARCHITECTURE")[0].state == "PASS"
    g.add("ARC-1", suite="sha256:" + "9" * 64)          # evidence against a superseded suite digest
    ev, moves = g.svc.record(REL, "ARCHITECTURE")
    assert ev.state == "STALE" and moves == ("G07",)


def test_waiver_lifecycle_through_the_outbox_effect_and_the_expiry_job(g):
    g.add("ARC-1")
    g.add("ARC-2")
    g.add("ARC-3", "FAIL")
    assert g.svc.record(REL, "ARCHITECTURE")[1] == ("G05",)
    rid = waive(g)                                       # W01 -> outbox gate.evaluate (C14.evaluator)
    assert g.d.drain() == 1
    st = g.svc.status(REL)["gates"]["ARCHITECTURE"]
    assert st["state"] == "WAIVED" and st["transitions"] == ["G06"] and st["waiver_ids"] == [rid]  # AT-FR-GT-04: POSITIVE active-waiver-gate-waived
    assert st["trigger"] == "waiver.activated"
    jobs = MaintenanceJobs(g.w.engine, PRJ, clock=lambda: g.w.clock().timestamp())
    g.svc.register_jobs(jobs, every_s=60)
    assert jobs.run_due() == {"waiver_expiry": "RAN"} and g.w.svc.record(rid, "waiver")["state"] == "ACTIVE"
    g.w.clock.advance(hours=2)
    assert jobs.run_due() == {"waiver_expiry": "RAN"}
    assert g.w.svc.record(rid, "waiver")["state"] == "EXPIRED"
    assert g.d.drain() == 1
    st = g.svc.status(REL)["gates"]["ARCHITECTURE"]
    assert st["state"] == "FAIL" and st["transitions"] == ["G08"] and st["trigger"] == "waiver.expired"  # AT-FR-GT-04: NEGATIVE clock-advance-turns-waived-gate-fail
    # idempotent: nothing left for either expiry path; a redelivered effect changes nothing
    assert g.svc.expire_waivers() == [] and g.w.svc.expire_due() == []
    n = len(events_of(g, REL))
    g.svc.handle(SimpleNamespace(args={"machine": "waiver", "entity_id": rid, "transition_id": "W03"}))
    assert len(events_of(g, REL)) == n


def test_b_expiry_first_then_d_expiry_replays_nothing(g):
    g.add("ARC-1")
    g.add("ARC-2")
    g.add("ARC-3", "FAIL")
    rid = waive(g)
    g.w.clock.advance(hours=2)
    assert g.w.svc.expire_due() == [rid]
    assert g.svc.expire_waivers() == []
    with g.w.store.read() as u:
        w3 = [e for e in u.events.since(0) if e.subject_id == rid and e.envelope.get("transition_id") == "W03"]
    assert len(w3) == 1 and dict(w3[0].envelope["actor"]) == CLOCK


def test_revoked_waiver_returns_the_gate_to_fail(g):
    g.add("ARC-1")
    g.add("ARC-2")
    g.add("ARC-3", "FAIL")
    g.svc.record(REL, "ARCHITECTURE")
    rid = waive(g)
    g.d.drain()
    g.w.svc.revoke(rid, H("wally"), machine="waiver")
    g.d.drain()
    st = g.svc.status(REL)["gates"]["ARCHITECTURE"]
    assert st["state"] == "FAIL" and st["transitions"] == ["G08"] and st["trigger"] == "waiver.revoked"


def test_a_waiver_whose_binds_changed_does_not_cover_the_failure(g):
    g.add("ARC-1")
    g.add("ARC-2")
    g.add("ARC-3", "FAIL")
    g.svc.record(REL, "ARCHITECTURE")
    waive(g)
    g.w.binds["release"][REL] = {"evidence_ids": [new_id("evd")]}     # what was waived changed
    g.d.drain()
    ev = g.svc.evaluate(REL, "ARCHITECTURE")
    assert ev.state == "FAIL" and g.svc.status(REL)["gates"]["ARCHITECTURE"]["state"] == "FAIL"


def test_a_non_waivable_failure_is_never_waived(g):
    g.add("ARC-1")
    g.add("ARC-2", "FAIL")
    g.add("ARC-3")
    g.svc.record(REL, "ARCHITECTURE")
    rid = g.w.svc.request(project_id=PRJ, kind="WAIVER", scope={"action": "waive", "target": f"release/{REL}"},
                          binds=g.w.binds["release"][REL], subject=("release", REL), requested_by=SVC,
                          waiver={**WAIVER, "items": ["ARC-2"]}, expires_in_s=3600)
    assert g.w.svc.record(rid, "waiver")["state"] == "DENIED"
    assert g.d.drain() == 0 and g.svc.evaluate(REL, "ARCHITECTURE").state == "FAIL"


def test_fail_closed_inputs(g):
    with pytest.raises(ValidationError):
        g.svc.handle(SimpleNamespace(args={"machine": "task", "entity_id": new_id("tsk"), "transition_id": "T01"}))
    with pytest.raises(ValidationError):
        g.svc.evaluate(REL, "NO_SUCH_GATE")
    g.inputs["state"] = {"release_state": "PRE_STAGING_CHECKS"}       # not GateInputs
    with pytest.raises(ValidationError):
        g.svc.evaluate(REL, "ARCHITECTURE")


def test_blocked_input_then_stale_binding_keeps_the_k2_edge_rules(g):
    g.inputs["state"] = GateInputs("PRE_STAGING_CHECKS", CTX, CURRENT, required_artifacts=tuple(ART), blocked_inputs=("REQUIREMENTS gate FAIL",))
    assert g.svc.record(REL, "ARCHITECTURE")[1] == ("G02",)
    g.inputs["state"] = GateInputs("PRE_STAGING_CHECKS", CTX, CURRENT, required_artifacts=tuple(ART), stale_bindings=("requirement version",))
    ev, moves = g.svc.record(REL, "ARCHITECTURE")
    st = g.svc.status(REL)["gates"]["ARCHITECTURE"]
    assert ev.state == "STALE" and moves == () and st["state"] == "BLOCKED" and st["evaluated_state"] == "STALE"


# ------------------------------------------------------------------ FR-GT-05: STALE in the version-change transaction
def test_gate_status_records_what_it_binds(g):
    g.add("ARC-1")
    g.add("ARC-2")
    g.add("ARC-3")
    g.svc.record(REL, "ARCHITECTURE")
    binds = {(b["type"], b["id"]) for b in g.svc.status(REL)["gates"]["ARCHITECTURE"]["binds"]}
    assert {("COMMIT", COMMIT), ("TEST", "arch-checks"), ("POLICY", POL)} <= binds


def test_stale_mark_runs_in_the_same_transaction_as_the_version_change(signing, tmp_path):
    """The replanner's mark, on a real in-transaction effect (K2 Q05 -> invalidation.fan_out): a gate bound to the
    withdrawn requirement is STALE (G07) in the transaction that withdrew it; a gate bound to something else stays."""
    from asmh.core.api import TransitionEngine, Command, k2
    from asmh.gates.api import stale_mark
    producer, verifier = signing
    store = InMemoryStateStore()
    marked = []
    effects = {e: (lambda ctx: None) for e, v in k2().effect_registry.items() if v.get("timing") == "in_txn"}
    effects["invalidation.fan_out"] = lambda ctx: marked.extend(stale_mark(ctx, [
        {"type": "REQUIREMENT", "id": ctx.entity_id, "version": "1"}]))
    preds = {p.split("(")[0].strip() for t in k2().transitions.values() for p in t.pre}
    eng = TransitionEngine(store, guards={p: (lambda ctx: True) for p in preds}, effects=effects)
    req, other = new_id("req"), new_id("req")
    for r in (req, other):
        eng.create("requirement", r, project_id=PRJ, actor=SVC, idempotency_key="c", data=k5_requirement())
    ev_store = EvidenceStore(tmp_path / "e2.db", verifier, project_id=PRJ)
    inputs = {}
    svc = GateService(eng, CAT, PRJ, inputs=lambda sid: inputs[sid], evidence=StoreEvidence(ev_store, evidence_status),
                      current_binds=lambda view, subj: None, clock=lambda: World(InMemoryStateStore()).clock())
    s1, s2 = new_id("art"), new_id("art")
    inputs[s1] = GateInputs("PRE_STAGING_CHECKS", CTX, CURRENT, required_artifacts=tuple(ART), binds=({"type": "REQUIREMENT", "id": req},))
    inputs[s2] = GateInputs("PRE_STAGING_CHECKS", CTX, CURRENT, required_artifacts=tuple(ART), binds=({"type": "REQUIREMENT", "id": other},))
    for item in ("ARC-1", "ARC-2", "ARC-3"):
        ev_store.append_evidence(producer.produce(evidence(item)))
    assert svc.record(s1, "ARCHITECTURE")[0].state == "PASS" and svc.record(s2, "ARCHITECTURE")[0].state == "PASS"
    with store.read() as u:
        v = u.projections.get("requirement", req).version
    res = eng.transition(Command("requirement", req, "Q05", v, H("olivia"), "withdraw", PRJ))
    assert marked == [(s1, "ARCHITECTURE")]
    st1, st2 = svc.status(s1)["gates"]["ARCHITECTURE"], svc.status(s2)["gates"]["ARCHITECTURE"]
    assert st1["state"] == "STALE" and st1["transitions"] == ["G07"] and st2["state"] == "PASS"
    with store.read() as u:          # the mark's event is caused by the withdrawal event (same transaction)
        evs = [e for e in u.events.since(0) if e.subject_id == s1]
        assert evs[-1].envelope.get("causation_id") in res.response["events"]
    # checkpoint 24 (AT-FR-SM-12, RX3-09): the evidence the gate rested on is spent; re-evaluating on it is no PASS
    ev, moves = svc.record(s1, "ARCHITECTURE")
    assert ev.state != "PASS" and svc.status(s1)["gates"]["ARCHITECTURE"]["state"] != "PASS"
    # re-evaluation after new evidence: -> PASS by G04
    for item in ("ARC-1", "ARC-2", "ARC-3"):
        ev_store.append_evidence(producer.produce(evidence(item)))
    ev, moves = svc.record(s1, "ARCHITECTURE")
    assert moves == ("G04",) and svc.status(s1)["gates"]["ARCHITECTURE"]["state"] == "PASS"
    ev_store.close()


# ------------------------------------------------------------------ review A04 / A11
CTRL = {"id": "asmh-verification-controller", "kind": "service"}


def test_each_gate_state_change_is_logged_with_gate_state_changed_semantics(g):
    for i in ("ARC-1", "ARC-2", "ARC-3"):
        g.add(i)
    g.svc.record(REL, "ARCHITECTURE")
    evs = events_of(g, REL)
    payload = thaw(evs[-1].envelope["payload"]["projection"]["data"]["state_changes"])
    assert payload == [{"type": "gate.state_changed", "subject": REL, "gate": "ARCHITECTURE", "from": None, "to": "PASS",
                        "transitions": ["G04"], "trigger": "gate.evaluate"}]
    g.add("ARC-1", suite="sha256:" + "9" * 64)
    g.svc.record(REL, "ARCHITECTURE")
    last = events_of(g, REL)[-1].envelope["payload"]["projection"]["data"]["state_changes"]
    assert [(c["from"], c["to"], list(c["transitions"])) for c in last] == [("PASS", "STALE", ["G07"])]


def test_one_evaluation_reads_inputs_and_evidence_once(g):
    for i in ("ARC-1", "ARC-2", "ARC-3"):
        g.add(i)
    calls = {"inputs": 0, "store": 0}
    base_inputs, base_snapshot = g.svc.inputs, g.svc.evidence.snapshot

    def inputs(sid):
        calls["inputs"] += 1
        return base_inputs(sid)

    def snapshot(*a, **kw):
        calls["store"] += 1
        return base_snapshot(*a, **kw)
    g.svc.inputs, g.svc.evidence.snapshot = inputs, snapshot
    ev, _ = g.svc.record(REL, "ARCHITECTURE")
    assert ev.state == "PASS" and calls == {"inputs": 1, "store": 1}
    st = g.svc.status(REL)["gates"]["ARCHITECTURE"]
    assert {"type": "TEST", "id": "arch-checks"} in st["binds"]        # binds come from the same records


def test_a_signed_evidence_revocation_turns_the_gate_stale_and_is_logged(g):
    g.svc.connect_revocations(g.store)
    g.add("ARC-1")
    bad = g.add("ARC-2")
    g.add("ARC-3")
    assert g.svc.record(REL, "ARCHITECTURE")[0].state == "PASS"
    g.store.append_revocation(g.producer.revoke(bad, "VERIFIER_DEFECT", CTRL))      # B's listener fires
    st = g.svc.status(REL)["gates"]["ARCHITECTURE"]
    assert st["state"] == "STALE" and st["transitions"] == ["G07"] and st["trigger"] == "evidence.revoked"
    last = events_of(g, REL)[-1].envelope["payload"]["projection"]["data"]["state_changes"]
    assert [(c["from"], c["to"], c["trigger"]) for c in last] == [("PASS", "STALE", "evidence.revoked")]
    # the persisted STALE is not the authority either: the current state is recomputed (a revoked record fails it)
    assert g.svc.current(REL, "ARCHITECTURE").state == "FAIL"
    with pytest.raises(ValidationError):
        g.svc.connect_revocations(object())                                     # no listener: fail closed


def test_the_persisted_state_is_never_taken_on_trust(g):
    for i in ("ARC-1", "ARC-2", "ARC-3"):
        g.add(i)
    assert g.svc.record(REL, "ARCHITECTURE")[0].state == "PASS"
    g.add("ARC-2", "FAIL")                                     # newer evidence, no event reached the gate service
    assert g.svc.status(REL)["gates"]["ARCHITECTURE"]["state"] == "PASS"     # history says PASS ...
    assert g.svc.current(REL, "ARCHITECTURE").state == "FAIL"                # ... the use recomputes
    assert g.svc.status(REL)["gates"]["ARCHITECTURE"]["state"] == "FAIL"     # and the change is recorded


def test_gate_use_needs_the_required_artifacts(g):
    for i in ("ARC-1", "ARC-2", "ARC-3"):
        g.add(i)
    g.inputs["state"] = GateInputs("PRE_STAGING_CHECKS", CTX, CURRENT)                       # none named: fail closed
    assert g.svc.evaluate(REL, "ARCHITECTURE").state == "PENDING"
    g.inputs["state"] = GateInputs("PRE_STAGING_CHECKS", CTX, CURRENT,
                                   required_artifacts=(*ART, "sha256:" + "7" * 64))           # not covered
    assert g.svc.evaluate(REL, "ARCHITECTURE").state == "PENDING"
    g.inputs["state"] = GateInputs("PRE_STAGING_CHECKS", CTX, CURRENT, required_artifacts=(ART[0],))
    assert g.svc.evaluate(REL, "ARCHITECTURE").state == "PASS"
