"""Gates on A's composed control plane (S1.11.2 / S1.11.3): ControlPlane.gates()/maintenance() over B's
project-scoped signed evidence store, with the checkpoint Platform of tests/dev/test_integration_flow.py."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, SqliteStateStore, ValidationError, new_id
from asmh.gates.api import ApplicabilityContext, GateInputs
from asmh.thread.api import CurrentVersions
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

GART = ("sha256:" + "a" * 64,)
GCOMMIT, GSUITE = "c" * 40, "sha256:" + "b" * 64


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    e = IF.Evidence(producer, verifier, tmp_path)
    yield e
    e.close()


def gate_evidence(pid, item, outcome="PASS"):
    return {"id": new_id("evd"), "version": 1, "project_id": pid, "data_class": "EVIDENCE_AUDIT",
            "created_at": "2026-12-12T09:00:00.000Z", "created_by": dict(IF.VERIFIER), "scope": "GATE_ITEM",
            "subject": {"gate_item": {"gate": "ARCHITECTURE", "item": item}, "source_commit": GCOMMIT,
                        "artifact_digests": list(GART)},
            "test_suite": {"tier": 2, "suite_id": "arch-checks", "digest": GSUITE}, "environment_digest": IF.ENV,
            "policy_bundle": {"version": "1.0.0-phase1.1", "digest": IF.POL},
            "verifier": {"kind": "service", "identity": IF.VERIFIER["id"], "version": "0.1.0"},
            "execution_profile": "candidate_blackbox", "level": 3,
            "result": {"outcome": outcome, "details": "x", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
            "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_s1_11_gates_on_the_composed_control_plane_revocation_stale_and_expiry_job(kind, evidence, tmp_path):
    """S1.11.2/S1.11.3 through A's ControlPlane.gates()/maintenance() over B's project-scoped signed evidence store:
    signed current evidence passes the gate (recorded by C14.evaluator with its K2 transition); the gate needs the
    subject's artifacts (none named = PENDING); a revocation in B's store reaches the gate through the composed
    on_revocation hook (STALE, G07, logged) and the next use recomputes FAIL; the waiver-expiry job is registered in
    the project's maintenance jobs and is idempotent (waivers stay off in phase 1)."""
    st = InMemoryStateStore() if kind == "memory" else SqliteStateStore(tmp_path / "s.db")
    p = IF.Platform(st, evidence=evidence)
    IF.to_requirements(p)
    rel = new_id("rel")
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    inputs = {"x": GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current)}
    svc = p.cp.gates(p.prj, inputs=lambda sid: inputs["x"], evidence_store=evidence.store(p.prj))
    ids = {}
    for item in ("ARC-1", "ARC-2", "ARC-3"):
        rec = gate_evidence(p.prj, item)
        evidence.store(p.prj).append_evidence(evidence.producer.produce(rec))
        ids[item] = rec["id"]
    assert svc.evaluate(rel, "ARCHITECTURE").state == "PENDING"                 # no required artifacts: fail closed
    inputs["x"] = GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                             required_artifacts=GART)
    ev, moves = svc.record(rel, "ARCHITECTURE")
    assert ev.state == "PASS" and "G04" in moves
    with pytest.raises(ValidationError, match="already has"):
        p.cp.gates(p.prj, inputs=lambda sid: inputs["x"], evidence_store=evidence.store(p.prj))  # one per project
    evidence.store(p.prj).append_revocation(evidence.producer.revoke(ids["ARC-2"], "VERIFIER_DEFECT", dict(IF.VERIFIER)))
    s = svc.status(rel)["gates"]["ARCHITECTURE"]
    assert s["state"] == "STALE" and s["transitions"] == ["G07"] and s["trigger"] == "evidence.revoked"
    assert svc.current(rel, "ARCHITECTURE").state == "FAIL"
    with p.store.read() as u:
        gate_evs = [e for e in u.events.since(0) if e.subject_id == rel]
    assert gate_evs and all(dict(e.envelope["actor"])["id"] != IF.SVC["id"] for e in gate_evs)
    jobs = p.cp.maintenance(p.prj)
    first = jobs.run_due()
    assert first.get("waiver_expiry") == "RAN" and first.get("approval_expiry") == "RAN"
    assert svc.expire_waivers() == []
    st.close()
