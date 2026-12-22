"""S1.16.4 expected obligation sets (FR-VR-23, SR-10, LLD C13.15/C13.16) and S1.16.3 verification jobs with the
TEST_AUTHORING isolation profile (FR-VR-22, LLD C13.14, ISO-5). Differential against the reference kernel
(design/baseline/tools/asmh_ref/semantic.derive_obligations, read-only executable specification)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from asmh.core.api import PolicyDenied, ValidationError
from asmh.verify.api import (ASSURANCE, Mount, allowed_proposals, assurance_inputs_bundle, build_obligation_set,
                             check_mount_plan, check_obligation_set, derive_obligations, expected_obligations,
                             order_verification_job, refuse_job_proposal, verification_outcome)
from asmh.verify.jobs import trust_zones

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "design" / "baseline" / "tools"))
from asmh_ref import semantic as REF  # noqa: E402

COMMIT = "a" * 40
CAND = {"source_commit": COMMIT, "artifact_digests": ["sha256:" + "1" * 64]}
COMP = {"test_obligations": [
    {"id": "TO-ADD", "level": "INTEGRATION", "interfaces": ["IF-ADD"], "criteria": ["REQ-1.AC1"], "tier": 2},
    {"id": "TO-ADD-NEG", "level": "INTEGRATION", "interfaces": ["IF-ADD"], "criteria": ["REQ-1.AC2"], "tier": 2},
    {"id": "TO-UNIT", "level": "UNIT", "interfaces": ["IF-ADD"], "criteria": ["REQ-1.AC1"], "tier": 1},
    {"id": "TO-SETTLE", "level": "INTEGRATION", "interfaces": ["IF-SETTLE"], "criteria": ["REQ-2.AC1"], "tier": 2}]}
CRIT = ["REQ-1.AC1", "REQ-1.AC2"]


def obs(oid, outcome="PASS", channel="CONTROLLER_OBSERVED", current=True, n=0, commit=None):
    o = {"obligation_id": oid, "evidence_id": f"evd_01J0000000000000000000{n:04d}", "outcome": outcome,
         "current": current, "channel": channel}
    if commit:
        o["candidate"] = commit
    return o


# ------------------------------------------------------------------------------------------------ S1.16.4
def test_expected_set_is_every_compiled_obligation_covering_a_task_criterion():
    exp = expected_obligations(COMP, CRIT)
    assert [e["id"] for e in exp] == ["TO-ADD", "TO-ADD-NEG", "TO-UNIT"]
    assert {e["id"]: e["requires_controller_observation"] for e in exp} == {"TO-ADD": True, "TO-ADD-NEG": True,
                                                                         "TO-UNIT": False}
    assert all(e["mandatory"] for e in exp)


def test_frozen_obligations_are_never_dropped_or_weakened():
    frozen = [{"id": "TO-OLD", "kind": "CRITERION", "ref": "REQ-1.AC1", "mandatory": True,
               "requires_controller_observation": True},
              {"id": "TO-UNIT", "kind": "CRITERION", "ref": "REQ-1.AC1", "mandatory": True,
               "requires_controller_observation": True}]
    exp = {e["id"]: e for e in expected_obligations(COMP, CRIT, frozen)}
    assert "TO-OLD" in exp and exp["TO-UNIT"]["requires_controller_observation"] is True


def test_missing_evidence_variant_fails_verification():
    """negatives.missing_evidence on the real code: TO-ADD-NEG has no evidence -> FAIL with the T12 guard false.
    Proves AT-FR-VR-23: the missing_evidence variant fails verification (component; composed: test_at_gates_api.py)."""
    exp = expected_obligations(COMP, CRIT)
    r = verification_outcome(exp, [obs("TO-ADD", n=1), obs("TO-UNIT", n=2)], "IMPLEMENTATION")
    assert r.outcome == "FAIL" and r.guards["obligations_complete"] is False and "TO-ADD-NEG" in r.reasons[0]  # AT-FR-VR-23: NEGATIVE missing-evidence-fails-component
    full = verification_outcome(exp, [obs("TO-ADD", n=1), obs("TO-UNIT", n=2), obs("TO-ADD-NEG", n=3)],
                                "IMPLEMENTATION")
    assert full.outcome == "PASS" and all(full.guards.values())


def test_candidate_reported_results_never_satisfy_tier2_obligations():
    exp = expected_obligations(COMP, CRIT)
    r = verification_outcome(exp, [obs(o["id"], channel="CANDIDATE_REPORTED", n=i) for i, o in enumerate(exp)],
                             "IMPLEMENTATION")
    assert r.outcome == "FAIL" and set(derive_obligations(exp, []).missing) >= {"TO-ADD", "TO-ADD-NEG"}


def test_empty_expected_set_fails_for_build_tasks():
    r = verification_outcome(expected_obligations(COMP, ["REQ-9.AC1"]), [], "IMPLEMENTATION")
    assert r.outcome == "FAIL" and "INV-14" in r.reasons[0]


def test_stale_or_other_candidate_evidence_does_not_count():
    exp = expected_obligations(COMP, ["REQ-2.AC1"])
    assert verification_outcome(exp, [obs("TO-SETTLE", current=False)], "IMPLEMENTATION").outcome == "FAIL"
    assert verification_outcome(exp, [obs("TO-SETTLE", commit="b" * 40)], "IMPLEMENTATION",
                                current_candidate=CAND).outcome == "FAIL"
    assert verification_outcome(exp, [obs("TO-SETTLE", commit=COMMIT)], "IMPLEMENTATION",
                                current_candidate=CAND).outcome == "PASS"


def test_a_fail_beside_a_pass_fails_the_mandatory_obligation():
    exp = expected_obligations(COMP, ["REQ-2.AC1"])
    assert verification_outcome(exp, [obs("TO-SETTLE", n=1), obs("TO-SETTLE", "FAIL", n=2)],
                                "IMPLEMENTATION").outcome == "FAIL"


def test_obligation_set_record_is_controller_derived_and_checked():
    exp = expected_obligations(COMP, CRIT)
    rec = build_obligation_set(project_id="prj_01J00000000000000000000001", version=1,
                               created_at="2026-12-12T10:00:00Z", task_id="tsk_01J00000000000000000000001",
                               candidate=CAND, expected=exp, observed=[obs("TO-ADD")])
    assert rec["complete"] is False and rec["missing"] == ["TO-ADD-NEG", "TO-UNIT"]
    assert check_obligation_set(rec, "IMPLEMENTATION") == []
    forged = {**rec, "complete": True, "mandatory_pass": True, "missing": []}
    assert len(check_obligation_set(forged, "IMPLEMENTATION")) == 3
    agent = {**rec, "produced_by": {"principal": {"id": "builder", "kind": "agent_role"}}}
    assert any("only by the verification controller" in e for e in check_obligation_set(agent))


_exp = st.lists(st.tuples(st.sampled_from(["A", "B", "C", "D"]), st.booleans(), st.booleans()), max_size=4,
                unique_by=lambda t: t[0])
_obs = st.lists(st.tuples(st.sampled_from(["A", "B", "C", "D", "E"]), st.sampled_from(["PASS", "FAIL", "ERROR",
                                                                                         "UNVERIFIABLE"]),
                          st.booleans(), st.sampled_from(["CONTROLLER_OBSERVED", "CANDIDATE_REPORTED"])), max_size=8)


@settings(max_examples=1500, deadline=None, derandomize=True)
@given(_exp, _obs)
def test_obligations_property_matches_reference_kernel(e, o):
    """Proves AT-FR-VR-23: the obligations property test holds for random obligation sets (1500 examples, reference kernel as oracle)."""
    expected = [{"id": i, "kind": "CRITERION", "ref": i, "mandatory": m, "requires_controller_observation": c}
                for i, m, c in e]
    observed = [{"obligation_id": i, "evidence_id": f"evd_{k:026d}", "outcome": out, "current": cur, "channel": ch}
                for k, (i, out, cur, ch) in enumerate(o)]
    mine = derive_obligations(expected, observed)
    ref = REF.derive_obligations({"expected": expected, "observed": observed})
    assert (list(mine.missing), mine.complete, mine.mandatory_pass) == (ref["missing"], ref["complete"],  # AT-FR-VR-23: POSITIVE obligations-property-matches-reference
                                                                         ref["mandatory_pass"])


# ------------------------------------------------------------------------------------------------ S1.16.3
JOB = dict(task_id="tsk_01J00000000000000000000002", project_id="prj_01J00000000000000000000001",
           subject_ref={"artifact_id": "tsk_01J00000000000000000000001", "digest": "sha256:" + "2" * 64},
           request_ref={"artifact_id": "art_01J00000000000000000000001", "digest": "sha256:" + "3" * 64},
           objective="author protected tests for REQ-1", completion_check="protected_test.submit accepted",
           requirement_refs=[{"id": "req_01J00000000000000000000001", "version": 2}], risk_class="HIGH",
           budget={"cost_usd": 1, "tokens": 100000, "wall_seconds": 900}, created_at="2026-12-12T10:00:00Z")
CTRL = {"id": "asmh-verification-controller", "kind": "service"}


@pytest.mark.parametrize("atype", sorted(ASSURANCE))
def test_controller_orders_each_assurance_type(atype):
    t = order_verification_job(ordered_by=CTRL, assurance_type=atype, **JOB)
    assert t["kind"] == "VERIFICATION_JOB" and t["role"] == "verifier"
    assert t["authorization_basis"]["kind"] == "ASSURANCE_ORDER" and t["created_by"] == CTRL
    assert allowed_proposals(atype)


@pytest.mark.parametrize("who", [{"id": "planner", "kind": "agent_role"}, {"id": "u-owner", "kind": "human"},
                                 {"id": "asmh-control-plane", "kind": "service"},
                                 {"id": "asmh-verification-controller", "kind": "agent_role"}])
def test_job_ordered_by_anyone_else_is_refused(who):
    with pytest.raises(PolicyDenied):
        order_verification_job(ordered_by=who, assurance_type="TEST_AUTHORING", **JOB)


def test_planner_task_graph_update_adding_a_job_is_rejected():
    """Proves AT-FR-VR-22: a job proposal from a planner (task-graph update) is rejected."""
    planner = {"id": "tsk_01J00000000000000000000009", "kind": "agent_role"}
    adds = [{"id": "x1", "kind": "VERIFICATION_JOB"}, {"id": "x2", "kind": "IMPLEMENTATION",
                                                       "authorization_basis": {"kind": "ASSURANCE_ORDER"}},
            {"id": "x3", "kind": "IMPLEMENTATION", "authorization_basis": {"kind": "APPROVED_REQUIREMENTS"}}]
    p = refuse_job_proposal(planner, adds)
    assert len(p) == 2 and "x1" in p[0] and "x2" in p[1]  # AT-FR-VR-22: NEGATIVE planner-task-graph-job-proposal-refused
    assert refuse_job_proposal(CTRL, adds[:1]) == []


def test_test_author_profile_matches_trust_zones():
    assert check_mount_plan("TEST_AUTHORING", [Mount("assurance_inputs", "ro")], "none_external", "run-workload") == []


@pytest.mark.parametrize("store", ["workspace", "scratch_workspace", "product_snapshot", "frozen_candidate",
                                   "protected_test_store", "expected_answers", "evidence_store", "context_bundle"])
def test_test_author_cannot_mount_workspace_scratch_snapshot_or_more(store):
    """Proves AT-FR-VR-22: ISO-5 on the code (the test author mounts no workspace, scratch workspace or product snapshot)."""
    p = check_mount_plan("TEST_AUTHORING", [Mount("assurance_inputs", "ro"), Mount(store, "ro")], "none_external",
                         "run-workload")
    assert p and store in p[0]  # AT-FR-VR-22: NEGATIVE test-author-mount-refused


@pytest.mark.parametrize("bad", [dict(mounts=[Mount("assurance_inputs", "rw")]),
                                 dict(network="proxy_only"), dict(identity="asmh-verification-controller")])
def test_test_author_mode_network_and_identity_are_exact(bad):
    kw = dict(mounts=[Mount("assurance_inputs", "ro")], network="none_external", identity="run-workload")
    kw.update(bad)
    assert check_mount_plan("TEST_AUTHORING", kw["mounts"], kw["network"], kw["identity"])


def test_every_job_profile_is_an_untrusted_profile_without_protected_mounts():
    zones = trust_zones()
    for atype, (pid, _) in ASSURANCE.items():
        prof = next(p for p in zones["profiles"] if p["id"] == pid)
        assert prof["zone"] == "Z4" and prof["executes_untrusted_code"]
        assert check_mount_plan(atype, [Mount(m["store"], m["mode"]) for m in prof["mounts"]], prof["network"],
                                prof.get("identity")) == []


def test_assurance_inputs_allow_list():
    ok = [{"kind": "REQUIREMENT_VERSION", "ref": "REQ-1@2", "state": "APPROVED", "digest": "sha256:" + "4" * 64},
          {"kind": "TEST_OBLIGATION", "ref": "TO-ADD", "digest": "sha256:" + "5" * 64}]
    assert len(assurance_inputs_bundle("TEST_AUTHORING", ok)) == 2
    for bad in ({"kind": "CANDIDATE_CODE", "ref": "src/x.py", "digest": "sha256:" + "6" * 64},
                {"kind": "BUILDER_OUTPUT", "ref": "run-log", "digest": "sha256:" + "6" * 64},
                {"kind": "PROTECTED_TEST", "ref": "t.py", "digest": "sha256:" + "6" * 64},
                {"kind": "REQUIREMENT_VERSION", "ref": "REQ-1@3", "state": "DRAFT", "digest": "sha256:" + "6" * 64}):
        with pytest.raises(PolicyDenied):
            assurance_inputs_bundle("TEST_AUTHORING", ok + [bad])
    with pytest.raises(ValidationError):
        assurance_inputs_bundle("TEST_AUTHORING", [{"kind": "TEST_OBLIGATION", "ref": "TO-X"}])
