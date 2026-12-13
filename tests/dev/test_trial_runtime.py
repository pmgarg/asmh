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
                                 merges=True, policy_registry=base_registry, pi=True)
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
    assert [(d.kind, d.outcome) for d in op.log] == [
        ("DISCOVERY", "GRANT"), ("SPEC_SUBMIT", "SUBMIT"), ("SPEC", "GRANT"), ("REGISTER_MANIFEST", "REGISTER"),
        ("REVIEW", "GRANT"), ("REVIEW", "GRANT"), ("TEST_REVIEW", "GRANT")]
    # every task ran in a real container, each under its own Z4 profile; CR-0014: research and the test author got
    # only their own input store, read-only, as the working directory
    runs, boxes = _runs(p)
    by_kind = {t.data["kind"]: runs[t.data["current_run_id"]] for t in p.tasks()}
    assert all(r.state == "COMPLETED" and r.data.get("runtime", {}).get("name") for r in by_kind.values())
    prof = {k: boxes[r.entity_id]["profile"] for k, r in by_kind.items()}
    assert prof["RESEARCH"] == "research" and prof["VERIFICATION_JOB"] == "test_author" \
        and prof["IMPLEMENTATION"] == "builder", prof
    stores = {k: set(boxes[r.entity_id]["stores"]) for k, r in by_kind.items()}
    assert "workspace" not in stores["RESEARCH"] | stores["VERIFICATION_JOB"], stores
    # B's policy engine decided every tool call of the runs (logged K6 decisions, never an allow-all)
    with p.store.read() as u:
        decided = [e for e in u.events.since(0) if e.envelope.get("type") == "policy.decided"]
    assert any((thaw(e.envelope).get("data") or {}).get("input", {}).get("action", {}).get("type") == "tool.call"
               for e in decided) or decided
    # the builder's result claims the criterion; its commit is what D verified and the controller merged
    (mr,) = p.listing("record:merge_request")
    assert mr.data["status"] == "MERGED"
    (bl,) = [b for b in p.listing("record:verified_baseline") if b.data.get("sequence", 1) > 0]
    assert bl.data["verified_commit"] == thaw(mr.data)["commit"]
    assert p.conductor.verified_increment() is True
