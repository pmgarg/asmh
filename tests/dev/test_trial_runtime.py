"""S1.15.1 (EXIT) with CR-0012 (amendments 1-3) and CR-0014: the phase 1 trial on C's REAL runtime.

The same conductor-driven loop as tests/dev/test_integration_flow.py::test_trial_conductor_runs_the_whole_loop_*, but
every agent task (discovery, elicitation, research, design, planning, the test author's verification job, the build)
runs in a real Pi container through PiTrial: C's local negotiation and its three run guards, B's sandbox manager
(CR-0014 workspace and host-path checks, D's mount-plan check for the test author), B's K6 decision for every tool
call on the signed base bundle, the budgeted model gateway and the run endpoints into the proposal pipeline. The model
behind the gateway is C's ScriptedAgent: it is the only double. Nothing is stood in and nothing is fired by hand."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, thaw
from tests.dev import test_integration_flow as F
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence  # noqa: F401 (fixture)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader


def _runs(p):
    with p.store.read() as u:
        runs = {r.entity_id: r for r in u.projections.list("execution_run")}
        boxes = {b.entity_id: thaw(b.data) for b in u.projections.list("record:sandbox")}
    return runs, boxes


@needs_grader
def test_trial_on_the_real_runtime_reaches_a_verified_increment_with_no_stand_ins(evidence, base_registry,  # noqa: F811
                                                                                   tmp_path, pi_image):  # noqa: F811
    earlier = set(F.USED_STANDINS)
    F.USED_STANDINS.clear()
    try:
        p, rec, op, rt = F.trial(InMemoryStateStore(), evidence=evidence, rounds=400, work=tmp_path / "w",
                                 merges=True, policy_registry=base_registry, pi=True,
                                 plane_kw={"deployed_phase": 1})
        used = set(F.USED_STANDINS)
    finally:
        F.USED_STANDINS.update(earlier)
    assert not rec.errors, rec.errors
    assert rec.outcome == "DONE" and rec.final_state == "VERIFICATION", (rec.outcome, rec.final_state, rec.blockers)
    assert used == set(), f"the loop ran on stand-ins: {sorted(used)}"
    kinds = {t.data.get("kind"): t.state for t in p.tasks()}
    assert kinds == dict.fromkeys(("DISCOVERY", "ELICITATION", "RESEARCH", "DESIGN", "VERIFICATION_JOB", "PLANNING",
                                   "IMPLEMENTATION"), "SUCCEEDED"), kinds
    assert rt.acks and all(st == "ACCEPTED" for _, _, st, _ in rt.acks), rt.acks
    # the operator decided every human step it may decide, in stage order, and denied nothing. Since CR-0021 the
    # greenfield spec has several drafts (one SPEC_SUBMIT and one SPEC per draft; a draft whose review is not yet
    # attached may be LEFT_OPEN once and decided later), and one TEST_REVIEW per tier-2 obligation
    log = [(d.kind, d.outcome) for d in op.log]
    assert log[0] == ("DISCOVERY", "GRANT") and not [x for x in log if x[1] == "DENY"], log
    assert {o for k, o in log if k == "SPEC_SUBMIT"} <= {"SUBMIT", "LEFT_OPEN"} and ("SPEC_SUBMIT", "SUBMIT") in log
    assert {o for k, o in log if k in ("SPEC", "REVIEW", "TEST_REVIEW")} == {"GRANT"}, log
    assert [k for k, _ in log if k == "REVIEW"] == ["REVIEW", "REVIEW"] and ("TEST_REVIEW", "GRANT") in log
    assert {o for k, o in log if k == "REGISTER_MANIFEST"} <= {"REGISTER"}
    order = [k for k, _ in log]
    assert max(i for i, k in enumerate(order) if k == "SPEC") < order.index("REVIEW") < order.index("TEST_REVIEW")
    # every task ran in a real container, each under its own Z4 profile; CR-0014: research and the test author got
    # only their own input store as the working directory, never the workspace
    runs, boxes = _runs(p)
    by_kind = {t.data["kind"]: t.data["current_run_id"] for t in p.tasks()}
    assert all(runs[r].state == "COMPLETED" and runs[r].data.get("runtime", {}).get("name") == "pi"
               for r in by_kind.values()), {k: runs[r].state for k, r in by_kind.items()}
    prof = {k: (boxes[r]["profile"], set(boxes[r]["stores"])) for k, r in by_kind.items()}
    assert prof["RESEARCH"] == ("research", {"context_bundle"}), prof
    assert prof["VERIFICATION_JOB"] == ("test_author", {"assurance_inputs"}), prof
    assert prof["IMPLEMENTATION"][0] == "builder", prof
    # CP19-07 S1.6.5: the trial path runs on C's routing table: every run started on a recorded route decision, and
    # the project's runs started on one recorded table
    routes = {r.entity_id: r.data for r in p.listing("record:run_route")}
    assert set(by_kind.values()) <= set(routes), (sorted(by_kind.values()), sorted(routes))
    pinned = {r: routes[r]["table_digest"] for r in by_kind.values()}
    assert len(set(pinned.values())) == 1 and all(routes[r]["model"] and routes[r]["model_profile"]["digest"]
                                                  for r in by_kind.values()), routes
    assert [x.entity_id for x in p.listing("record:model_routing")] == [p.prj]
    # B's policy engine decided every tool call on the signed base bundle, with the confinement roots from the
    # runtime (never from params): the test author's run output write was ALLOWED under its outputs root
    tool_calls = [e.payload for e in p.store.iter_events()
                  if e.type == "policy.decided" and e.payload.get("action_type") == "tool.call"]
    author = by_kind["VERIFICATION_JOB"]
    writes = [d for d in tool_calls if d.get("run_id") == author
              and d["input_redacted"]["action"]["target"] == "write_file"]
    assert writes and all(d["decision"] == "ALLOW" and d.get("confinement") for d in writes), writes
    assert not [d for d in tool_calls if d["decision"] != "ALLOW"], [d["reasons"] for d in tool_calls]
    # D verified the builder's commit and the controller merged exactly that commit
    (mr,) = p.listing("record:merge_request")
    assert mr.data["status"] == "MERGED"
    (bl,) = [b for b in p.listing("record:verified_baseline") if b.data.get("sequence", 1) > 0]
    assert bl.data["verified_commit"] == mr.data["requested_commit"]
    # re-review N03/N04: the resolver's cross-check reads this project's committed state. Every completion fact holds;
    # every run's recorded model provenance is the scripted double (so an execution record claiming PROVIDER would be
    # refused); the verification ran under CONTAINER_NOT_MICROVM and the agent runs in containers (so MICROVM is never claimed); the model
    # spend is the budget ledger's figure.
    from asmh.evals.api import trial_state
    st = trial_state(p.cp, p.prj)
    assert st["facts"] and not any(st["facts"].values()), st["facts"]
    assert st["evaluation"]["arm"] == "F" and st["evaluation"]["trial_id"]
    assert set(st["model_provenance"]) == {r for r in runs if runs[r].data.get("project_id") == p.prj}
    assert set(st["model_provenance"].values()) == {"TEST_DOUBLE"}, st["model_provenance"]
    # CP15-01: every agent run and every verification job is resolved on its own; none is MICROVM here (container
    # runtime and container verification), so a MICROVM execution record would be refused
    det = st["isolation_detail"]
    assert {k for k in det if k.startswith("run:")} == {f"run:{r}" for r in runs if runs[r].data.get("project_id") == p.prj}
    assert {v for k, v in det.items() if k.startswith("verification:")} == {"CONTAINER_NOT_MICROVM"}, det
    # CP16-01: every executed verification attempt of the project is in the history, each resolved on its own
    assert {v for k, v in det.items() if k.startswith("attempt:")} == {"CONTAINER_NOT_MICROVM"}, det
    assert st["verification_history"]["digest"] and st["verification_history"]["attempts"]
    # KVM eval trial 51974119650: no record is left unclaimed, and phase 2's signed gate and trace judgements bind the registered environment
    # of the verification (so in a microVM trial they are MICROVM and the trial's isolation check accepts it)
    assert not [k for k in det if k.startswith("evidence")], det
    judged = {v for k, v in det.items() if k.startswith("judgement:")}
    assert judged == ({"CONTAINER_NOT_MICROVM"} if p.cp.phase2 is not None else set()), det
    assert {v for k, v in det.items() if k.startswith("run:")} <= {"CONTAINER_NOT_MICROVM",
                                                                  "UNAUTHENTICATED:no isolation record"}, det
    assert "MICROVM" not in st["isolation"], st["isolation"]
    assert isinstance(st["model_usd"], float) and st["model_usd"] >= 0
    # checkpoint 16 section 7 sweep: the run's model provenance is only the runtime adapter's ONE record of it, and the
    # trial limits only the trial runner's own record; another writer (or a second version) is never read as authority
    from asmh.adapters.api import MODEL_RECORD
    from asmh.evals import results
    run0 = sorted(st["model_provenance"])[0]
    with p.store.read() as u:
        mrp = u.projections.get(f"record:{MODEL_RECORD}", run0)
        lp = u.projections.get("record:trial_limits", p.prj)
    mr = thaw(mrp.data)
    p.eng.put_record(MODEL_RECORD, run0, {**mr, "provenance": {**mr["provenance"], "model_source": "PROVIDER"}},
                     project_id=p.prj, actor={"id": "asmh-builder", "kind": "agent_role"}, idempotency_key="forged-model",
                     expected_version=mrp.version)
    p.eng.put_record("trial_limits", p.prj, {"outcome": "DONE", "rounds": 0}, project_id=p.prj,
                     actor={"id": "asmh-builder", "kind": "agent_role"}, idempotency_key="forged-limits",
                     expected_version=lp.version if lp is not None else 0)
    forged = results.trial_state(p.cp, p.prj)
    assert forged["model_provenance"][run0] == "UNAUTHENTICATED" and forged["limits"] is None, forged["limits"]
    from asmh.adapters import runflow
    assert results.RUNTIME_ADAPTER == runflow.ADAPTER_ACTOR
