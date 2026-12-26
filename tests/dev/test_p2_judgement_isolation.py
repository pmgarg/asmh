"""A trial's isolation and the signed judgements of phase 2's gates (KVM eval trial 51974119650, Dec 26 2026).

The architecture and quality gates and the trace validation sign what the controller itself found on a tree. No verification attempt
claims such a record, and the trial's isolation check named each of them "of no recorded attempt": a finished phase 2 trial whose every
execution ran in a microVM was refused. A judgement now counts with the isolation of the environment it binds; everything else that no
attempt claims is refused as before. Real engine, signer, evidence store and Docker executor (tests/dev/test_verify_flow.Flow)."""
from __future__ import annotations

import pytest

from asmh.core.api import bytes_digest, new_id
from asmh.evals.api import isolation_problems
from tests.dev.test_verification_history import history, job
from tests.dev.test_verify_flow import Flow, signing  # noqa: F401,F811
from tests.dev.test_verify_service import needs_grader

WHO = "asmh-verification-controller"


def judgement(f, env: str, **change) -> str:
    """A gate item signed as asmh/sched/phase2_gates.GateControl.publish signs it."""
    pub = f.vc.publisher
    rec = {"id": new_id("evd"), "version": 1, "project_id": f.prj, "data_class": "EVIDENCE_AUDIT", "created_at": pub.clock(),
           "created_by": {"id": WHO, "kind": "service"}, "scope": "GATE_ITEM",
           "subject": {"source_commit": "a" * 40, "artifact_digests": [bytes_digest(b"tree")],
                       "gate_item": {"gate": "ARCHITECTURE", "item": "ARC-1"}},
           "test_suite": {"tier": 2, "suite_id": "asmh-architecture-rules", "digest": bytes_digest(b"rules")},
           "environment_digest": env, "policy_bundle": pub.bundle_in_force(),
           "verifier": {"kind": "service", "identity": WHO, "version": pub.verifier_version},
           "execution_profile": "static", "level": 1,
           "result": {"outcome": "PASS", "details": "no rule", "logs_digest": bytes_digest(b"no rule"), "gaps": []},
           "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}, **change}
    return pub.store.append_evidence(pub.producer.produce(rec))


@pytest.fixture
def f(tmp_path, signing):  # noqa: F811
    x = Flow(tmp_path, signing)
    x.verify(tmp_path)
    return x


@needs_grader
def test_a_judgement_has_the_isolation_of_the_environment_it_binds_and_anything_else_unclaimed_is_refused(f):
    env = job(f)["environment_digest"]
    good = judgement(f, env)
    unknown = judgement(f, "sha256:" + "7" * 64)
    criterion = {"id": "req_01JF0000000000000000000000", "version": 1, "criterion_id": "req_01JF0000000000000000000000.AC1"}
    forged = [
        judgement(f, env, scope="CRITERION", subject={"source_commit": "a" * 40, "artifact_digests": [bytes_digest(b"tree")],
                                                      "requirement": criterion}),
        judgement(f, env, execution_profile="candidate_blackbox"),
        judgement(f, env, obligation_id="TO-1"),
        judgement(f, env, created_by={"id": "somebody-else", "kind": "service"}),
    ]
    det = history(f)["detail"]
    # this machine's executor is a container, and a judgement made there says so: it is no way round the check
    assert det[f"judgement:{good}"] == "CONTAINER_NOT_MICROVM" and f"evidence:{good}" not in det
    assert f"judgement:{good}: CONTAINER_NOT_MICROVM" in isolation_problems(det)
    assert det[f"judgement:{unknown}"] == "UNDECLARED" and f"judgement:{unknown}: UNDECLARED" in isolation_problems(det)
    for e in forged:
        assert "no recorded attempt" in det[f"evidence:{e}"] and f"judgement:{e}" not in det, e


def test_a_finished_trial_with_gate_records_made_in_a_microvm_passes():
    det = {"run:r": "MICROVM", "attempt:a": "MICROVM", "verification:t": "MICROVM", "product-session:s": "MICROVM",
           "judgement:e": "MICROVM"}
    needs = ("run", "attempt", "verification", "product-session")
    assert isolation_problems(det, needs=needs) == []
    # a judgement never stands in for an execution that is missing
    del det["attempt:a"]
    assert isolation_problems(det, needs=needs) == ["no attempt execution is recorded"]
