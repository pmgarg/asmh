"""Checkpoint 30 evidence lane L3a (review E06): AT-FR-SM-10 fault injection on the COMPOSED control plane.

AT-FR-SM-10: "CI model-checks the combined task and run machines (validate_contracts CHK-02) with zero invariant
violations; fault-injection tests for cancellation during an external operation, invalidation of an active task,
verification suspension and no compliant runtime pass."

The model check is the frozen validator's product graph (tests/dev/test_combined_machines.py, component: a check of
the contract). The four faults and the one-transaction rule are driven here through the production ControlPlane's
own engine (the integration Platform of tests/dev/test_integration_flow.py), with its real guard owners and real
in-transaction effects, on a real project taken to IMPLEMENTATION; each test asserts the cross-machine invariants of
the committed state (INV-01..06 pair consistency of the task and its current run, INV-11 for a live intent) and that
the coupled pair commits in one transaction or not at all."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

from asmh.core.api import thaw
from asmh.core.interfaces import Conflict, PreconditionFailed, new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import Command, pair_consistent
from tests.dev.k5_fixtures import k5_entity
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import (C1, OWNER, RUNTIME, SVC, VERIFIER, Platform, approved_new_version,  # noqa: F401
                                             evidence, run_task, to_implementation)

ADAPTER = {"id": "asmh-adapter-manager", "kind": "service"}
ROOT = Path(__file__).resolve().parents[2]


def _validator():
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    try:
        import validate_contracts as V          # the frozen baseline validator (read-only use), CHK-02's own code
    finally:
        sys.path.pop(0)
    return V


def _validator_model(k2):
    """The validator's input built from a loaded K2 model (the machines the composed engine actually runs)."""
    def machine(m):
        rows = []
        for t in m.transitions.values():
            r = {"id": t.id, "from": sorted(t.from_states), "to": t.to, "guard": t.guard, "effects": list(t.effects),
                 "couples": list(t.couples)}
            if t.alone is not None:
                r["alone"] = t.alone
            if t.alone_partners:
                r["alone_partners"] = list(t.alone_partners)
            rows.append(r)
        return {"initial": m.initial, "terminal": sorted(m.terminal), "transitions": rows}
    return {"sm": {"task": machine(k2.machines["task"]), "execution_run": machine(k2.machines["execution_run"])}}


def _plane(evidence):
    p = Platform(InMemoryStateStore(), evidence=evidence)
    _, impl = to_implementation(p)
    return p, impl


def _seed(p, machine, state, data=None, eid=None):
    """Fixture write: the entity in `state` (creation and version events only, never a transition)."""
    eng = p.cp.engine
    eid = eid or new_id({"task": "tsk", "execution_run": "run", "side_effect_intent": "int"}[machine])
    eng.create(machine, eid, project_id=p.prj, actor=SVC, idempotency_key="seed",
               data=k5_entity(machine, {"project_id": p.prj, **dict(data or {})}))
    cur = p.proj(machine, eid)
    with p.store.transaction() as u:
        eng._write_entity(u, Command(machine, eid, "", 0, SVC, "", p.prj), machine, eid, state,
                          k5_entity(machine, {**dict(cur.data), **dict(data or {})}, state), cur.version,
                          causation_id=None, note="fixture")
    return eid


def _consistent(p, task_id):
    t = p.proj("task", task_id)
    rid = t.data.get("current_run_id")
    return pair_consistent("task", t, "execution_run", p.proj("execution_run", rid) if rid else None)


def _failed(exc):
    return sorted({f.split(":")[0].split("(")[0].strip() for f in exc.value.extensions["failed"]})


def _running(p, impl):
    p.tick()
    tok = run_task(p, impl)
    return tok, p.proj("task", impl).data["current_run_id"]


def test_at_fr_sm_10_cancel_during_an_external_operation_on_the_composed_plane(evidence):
    """Fault 1: the task is cancelled (T18) while its side-effect intent is EXECUTING. The cancel commits, the intent
    is not touched (an external operation is never abandoned by a cancel), and a dependant stays BLOCKED with T01
    refused by the live intent (INV-11, no_unreconciled_dependent_intent) until the intent ends."""
    p, _ = _plane(evidence)
    t = _seed(p, "task", "READY")
    dep = _seed(p, "task", "PENDING", {"depends_on": [t]})
    intent = _seed(p, "side_effect_intent", "EXECUTING", {"task_id": t})
    p.fire("task", t, "T18")
    assert (p.state("task", t), p.state("side_effect_intent", intent)) == ("CANCELLED", "EXECUTING")  # AT-FR-SM-10: POSITIVE cancel-during-external-operation-leaves-the-intent-running
    assert p.state("task", dep) == "BLOCKED" and _consistent(p, t)
    with pytest.raises(PreconditionFailed) as exc:  # AT-FR-SM-10: NEGATIVE dependant-of-a-live-intent-never-ready
        p.fire("task", dep, "T01")
    assert "no_unreconciled_dependent_intent" in _failed(exc) and p.state("task", dep) == "BLOCKED"


def test_at_fr_sm_10_invalidating_an_active_task_couples_the_run_and_refuses_the_late_result(evidence):
    """Fault 2: a RUNNING build task is invalidated on the composed plane: its requirement takes an APPROVED new
    version and the old one is superseded (Q04), whose replanner fires T20 with its coupled R09 in the SAME
    transaction (requirement SUPERSEDED, task INVALIDATED, run CANCELLING, all events of the one command); the run's late result (R12 with the old fencing token) is refused and changes neither machine."""
    p = Platform(InMemoryStateStore(), evidence=evidence)
    rid, impl = to_implementation(p)
    tok, run = _running(p, impl)
    approved_new_version(p, rid)                          # the fault: the build's requirement takes a new version
    res = p.fire("requirement", rid, "Q04", OWNER)        # A's replanner fans out T20 in the same transaction
    assert (p.state("task", impl), p.state("execution_run", run)) == ("INVALIDATED", "CANCELLING")  # AT-FR-SM-10: POSITIVE invalidation-couples-the-run-in-one-transaction
    caused = {(e.envelope["subject"]["id"], e.envelope.get("transition_id")) for e in p.store.iter_events()
              if e.envelope.get("causation_id") in set(res.event_ids)}
    assert {(impl, "T20"), (run, "R09")} <= caused and _consistent(p, impl)    # one command, one transaction
    before = (p.proj("task", impl), p.proj("execution_run", run))
    with pytest.raises((Conflict, PreconditionFailed)):  # AT-FR-SM-10: NEGATIVE late-result-of-an-invalidated-task-refused
        p.cp.engine.transition(Command("execution_run", run, "R12", p.proj("execution_run", run).version, ADAPTER,
                                       new_id("evt"), p.prj, fencing_token=tok))
    assert (p.proj("task", impl), p.proj("execution_run", run)) == before


def test_at_fr_sm_10_verification_suspension_keeps_the_completed_run_and_resumes_to_verifying(evidence):
    """Fault 3: a VERIFYING task (its run COMPLETED) is suspended (T07) on the composed plane, on the real
    checkpoint guard (a current VERIFICATION checkpoint). The run takes no transition (INV-04 second form), the task
    records suspended_from VERIFYING; T11 (resume as running) is refused; the owner's human resume with the frozen
    candidate still current takes T22 back to VERIFYING, the run still COMPLETED."""
    p, impl = _plane(evidence)
    tok, run = _running(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    assert p.state("execution_run", run) == "COMPLETED"
    rid = thaw(p.proj("task", impl).data["requirement_refs"])[0]["id"]
    p.evidence.current[p.prj] = {"requirements": {rid: 1}, "commit": C1}
    p.controller_record(impl, verification_job={"by": VERIFIER["id"], "run_id": run, "candidate": C1})
    p.cp.checkpoints.write(task_id=impl, context_bundle_digest="sha256:" + "a" * 64,
                           verification={"completed_levels": ["UNIT"], "evidence_ids": []})
    p.fire("task", impl, "T07", VERIFIER, payload={"reason": "OPERATOR_PAUSE"})
    t = p.proj("task", impl)
    assert (t.state, t.data["suspended_from"], p.state("execution_run", run)) == ("SUSPENDED", "VERIFYING", "COMPLETED")  # AT-FR-SM-10: POSITIVE verification-suspension-keeps-the-completed-run
    assert _consistent(p, impl)
    with pytest.raises(PreconditionFailed) as exc:  # AT-FR-SM-10: NEGATIVE suspended-verification-never-resumes-as-running
        p.fire("task", impl, "T11", OWNER, guard_inputs={"session": "s-1"})
    assert "suspended_from" in _failed(exc) and p.state("task", impl) == "SUSPENDED"
    p.fire("task", impl, "T22", OWNER, guard_inputs={"session": "s-1"})
    assert (p.state("task", impl), p.state("execution_run", run)) == ("VERIFYING", "COMPLETED")  # AT-FR-SM-10: POSITIVE verification-suspension-resumes-to-verifying
    assert _consistent(p, impl)


def test_at_fr_sm_10_no_compliant_runtime_fails_terminal_escalates_and_blocks_dependants(evidence):
    """Fault 4: no registered runtime can enforce the task's required policies. T21 on the composed plane commits
    FAILED_TERMINAL with its real effects: an ESCALATION approval for the owner and the dependant BLOCKED."""
    p, _ = _plane(evidence)
    t = _seed(p, "task", "READY")
    dep = _seed(p, "task", "PENDING", {"depends_on": [t]})
    p.fire("task", t, "T21")
    esc = [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"
           and thaw(a.data.get("subject") or {}).get("id") == t]
    assert p.state("task", t) == "FAILED_TERMINAL" and len(esc) == 1 and p.state("task", dep) == "BLOCKED"  # AT-FR-SM-10: POSITIVE no-compliant-runtime-fails-terminal-with-escalation
    assert _consistent(p, t)
    with pytest.raises(PreconditionFailed):  # AT-FR-SM-10: NEGATIVE dependant-of-a-terminal-task-never-ready
        p.fire("task", dep, "T01")


def test_at_fr_sm_10_a_fault_inside_the_coupled_transaction_applies_neither_machine(evidence):
    """One transaction: the run's cancellation is confirmed (R11, coupling T19 on the task) while an in-transaction
    effect of the coupled partner fails (injected). Neither the run nor the task moves, and the only new event is the
    logged rejection; with the effect restored the same request commits both."""
    p, impl = _plane(evidence)
    tok, run = _running(p, impl)
    p.fire("execution_run", run, "R09", RUNTIME)
    assert p.state("execution_run", run) == "CANCELLING"
    eff = p.cp.engine.effects
    real = eff["dependants.block"]

    def boom(ctx):
        raise PreconditionFailed("injected effect failure")
    eff["dependants.block"] = boom
    n = len(list(p.store.iter_events()))
    try:
        with pytest.raises(PreconditionFailed, match="injected"):  # AT-FR-SM-10: NEGATIVE coupled-transaction-fault-refused
            p.fire("execution_run", run, "R11", ADAPTER)
    finally:
        eff["dependants.block"] = real
    assert (p.state("execution_run", run), p.state("task", impl)) == ("CANCELLING", "RUNNING")  # AT-FR-SM-10: NEGATIVE coupled-transaction-fault-applies-neither-machine
    assert [e.type for e in list(p.store.iter_events())[n:]] == ["request.rejected"]
    p.fire("execution_run", run, "R11", ADAPTER)
    assert (p.state("execution_run", run), p.state("task", impl)) == ("CANCELLED", "CANCELLED")  # AT-FR-SM-10: POSITIVE coupled-pair-commits-together
    assert _consistent(p, impl)


def test_at_fr_sm_10_chk02_model_check_of_the_composed_engines_combined_machines(evidence):
    """CHK-02 over the machines the composed engine runs: the frozen validator's product of the task and run machines
    (task x run x suspended_from), built from the composed engine's loaded K2 model (with its approved overlays), is
    the product of the frozen contract, and no reachable combined state violates INV-01..06; a planted coupling
    defect (R09, the run side of a cancel or invalidation, leaving the run RUNNING) in that model is caught as an invariant violation."""
    V = _validator()
    p, _ = _plane(evidence)
    contract = {"sm": yaml.safe_load((ROOT / "design/baseline/05-contracts/state-machines.yaml").read_text())}
    g, _seen = V.product(_validator_model(p.cp.engine.k2))
    assert len(g) >= 20 and [v for st in g for v in V.inv_violations(st)] == []  # AT-FR-SM-10: POSITIVE chk02-composed-model-has-zero-invariant-violations
    assert g == V.product(contract)[0]                # the same reachable graph, edge for edge
    broken = _validator_model(p.cp.engine.k2)
    for r in broken["sm"]["execution_run"]["transitions"]:
        if r["id"] == "R09":                   # the coupled run cancel leaves the run RUNNING
            r["to"] = "RUNNING"
    bad, _ = V.product(broken)
    assert [v for st in bad for v in V.inv_violations(st)]  # AT-FR-SM-10: NEGATIVE chk02-planted-coupling-defect-detected
