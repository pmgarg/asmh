"""S1.11.3 (FR-GT-05) on A's composed control plane: the replanner composed in ControlPlane carries D's stale_mark, so a
gate whose binding names a requirement goes STALE (G07) in the SAME transaction that supersedes that requirement, and a
gate bound to another subject stays as it was. Checkpoint Platform of tests/dev/test_integration_flow.py, B's signed
evidence store."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, new_id
from asmh.gates.api import ApplicabilityContext, GateInputs
from asmh.thread.api import CurrentVersions
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_gates_composed import GART, GCOMMIT, GSUITE, gate_evidence


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    e = IF.Evidence(producer, verifier, tmp_path)
    yield e
    e.close()


def _architecture_transitions(event):
    gates = (((event.envelope.get("payload") or {}).get("projection") or {}).get("data") or {}).get("gates") or {}
    return tuple((gates.get("ARCHITECTURE") or {}).get("transitions") or ())


def test_a_superseded_requirement_turns_its_gates_stale_in_the_same_transaction(evidence):
    st = InMemoryStateStore()
    p = IF.Platform(st, evidence=evidence)
    rid, _impl = IF.to_implementation(p)
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    bound, other = new_id("rel"), new_id("rel")
    inputs = {bound: GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                                required_artifacts=GART, binds=({"type": "REQUIREMENT", "id": rid},)),
              other: GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                                required_artifacts=GART, binds=({"type": "REQUIREMENT", "id": new_id("req")},))}
    svc = p.cp.gates(p.prj, inputs=lambda sid: inputs[sid], evidence_store=evidence.store(p.prj))
    for item in ("ARC-1", "ARC-2", "ARC-3"):
        evidence.store(p.prj).append_evidence(evidence.producer.produce(gate_evidence(p.prj, item)))
    for s in (bound, other):
        assert svc.record(s, "ARCHITECTURE")[0].state == "PASS"
    IF.approved_new_version(p, rid)
    res = p.fire("requirement", rid, "Q04", IF.OWNER)                    # A's composed replanner owns the fan-out
    assert p.state("requirement", rid) == "SUPERSEDED"
    g = svc.status(bound)["gates"]["ARCHITECTURE"]
    assert g["state"] == "STALE" and g["transitions"] == ["G07"]
    assert svc.status(other)["gates"]["ARCHITECTURE"]["state"] == "PASS"
    with st.read() as u:
        # the gate record's own ARCHITECTURE transitions, not a substring of the whole envelope: random ULIDs in the
        # envelope (Crockford base32) contain "G07" about once in a few hundred runs (CI 50863203413 shard 3 matched
        # the version-1 PASS record, causation None)
        caused = {e.envelope.get("causation_id") for e in u.events.since(0) if e.subject_id == bound
                  and "G07" in _architecture_transitions(e)}
    assert caused and caused <= set(res.event_ids)                     # the mark is part of the supersession txn
