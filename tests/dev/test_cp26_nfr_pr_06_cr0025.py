"""Checkpoint 26, CR-0025 (owner decision 2026-12-20 on cp25-CR-DRAFT-NFR-PR-06-content-classification.md: "Option A
approved. Track Option B for Phase 2 and evaluate Option C for production-grade data provenance. Maintain the
synthetic/public-data-only restriction throughout Phase 1. Do not claim protection against arbitrary unclassified
production data.").

AT-NFR-PR-06 is read as classification-based (the composed evidence is tests/dev/test_cp25_at_nfr_pr_06.py). This file
checks that the phase 1 restriction is ENFORCED where the plane can see it, not only written down: on a plane whose
data protection is composed (ControlPlane.compose_data_protection) the stores already refuse a CUSTOMER_DATA record
while protection is not proved (Fpolicy-08), but a run whose prompts are classified CUSTOMER_DATA still got a model
gateway and its prompt reached a route that names the class. Now the plane's model gateway is refused for such a run
(ControlPlane._sensitive_prompt_gate in _run_model_terms) with zero upstream bytes, under the same condition and the
same trusted input as the store gate (the plane's own composed data-protection check, never a caller's stand-in).

Trust anchor: the run's classes (committed task record + composer's requirements_of, as in test_cp25_at_nfr_pr_06) and
the plane's `_dp_problems`, written only by data_protection_problems() with the COMPOSED encryption check. Probes:
ABSENT (never checked: refused), ALTERED (a per-call stand-in status that says "encrypted" does not open the gate),
ALTERNATE PATH (the class reaching the run through the composer only, not the task record: refused the same way).
Not claimed (CR-0025): content detection of unclassified production data (Option B tracked for phase 2, Option C to
be evaluated).

Checkpoint 27 CP26-02: the restriction no longer depends on encryption readiness. Phase 1 refuses CUSTOMER_DATA on
every route of every plane (development or qualified; protection absent, unproved or PROVED), the engine refuses to
record the class on a task, and every run needs its project's owner-attested synthetic/public data admission
(asmh.core.data_admission, ControlPlane.data_admission; tests/dev/test_cp27_phase1_data_admission.py). The tests below
keep their checkpoint 26 scenarios with the required phase 1 outcome: the class is recorded in the store directly
(the engine refuses it), and the proved plane refuses it too (checkpoint 26 forwarded it to the private route).
"""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, new_id, thaw
from asmh.core.store import projection
from asmh.security.api import RunRequirements, SigningService
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp25_at_nfr_pr_06 import (MARKER, PRIVATE, PUBLIC, Offline, _body, _gateway_for,
                                              _no_upstream_bytes)
from tests.dev.test_evidence import TRUST

OK_ENC = lambda path, **kw: {"encrypted": True}          # noqa: E731 - the composed check port, once proved


def _protect(p, tmp_path, identity_keys):
    sgn = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    return p.cp.compose_data_protection(data_root=tmp_path / "data", signer=sgn, operations_project=new_id("prj"),
                                        backups_root=tmp_path / "b", drills_root=tmp_path / "d",
                                        kms_custody_root=tmp_path / "c" / "kms", kms_custodian_key=bytes(range(32)),
                                        evidence_root=tmp_path / "e", artifacts_root=tmp_path / "a",
                                        temp_dir=tmp_path / "t", logs_dir=tmp_path / "l")


@pytest.fixture
def world(tmp_path, identity_keys):
    """test_cp25_at_nfr_pr_06's committed build run, on a plane whose data protection is composed before the project
    exists (every write classified and sealed per project); `classify(classes)` commits the task's data classes
    through the engine (the control plane's service actor)."""
    ws = IF._workspace(tmp_path)
    p = IF.Platform(SqliteStateStore(tmp_path / "state.db"), workspace_of=lambda run: ws)
    dp = _protect(p, tmp_path, identity_keys)
    _, task = IF.to_implementation(p, budget={"tokens": 60000, "cost_usd": 1.0, "wall_seconds": 86400})
    p.tick()
    IF.run_task(p, task)
    run = p.proj("task", task).data["current_run_id"]

    def classify(classes):
        """The engine records the task's data classes; a class phase 1 refuses (CUSTOMER_DATA) is refused at the
        write (checkpoint 27), so it is then placed in the store directly, as an altered or legacy record would be."""
        t = p.proj("task", task)
        if "CUSTOMER_DATA" in classes:
            with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):
                p.eng.record_data("task", task, {"data_classes": classes}, expected_version=t.version,
                                  project_id=p.prj, actor=IF.SVC, note="run data classes")
            with p.store.transaction() as u:
                u.projections.put(projection("task", task, t.state, t.version,
                                             {**thaw(t.data), "data_classes": classes}, t.last_seq))
            return
        p.eng.record_data("task", task, {"data_classes": classes}, expected_version=t.version, project_id=p.prj,
                          actor=IF.SVC, note="run data classes")
    return p, task, run, dp, classify


def test_customer_data_run_gets_no_model_gateway_while_phase1_data_protection_is_unproved(world):
    """AT-NFR-PR-06 (CR-0025). The run's task is classified CUSTOMER_DATA and the private route names the class (the policy exception), but
    the plane's data protection is not proved (this volume is not dm-crypt): refused, zero upstream requests. Pre-fix
    the private route received the seeded production record although the same plane refused to store it."""
    p, task, run, dp, classify = world
    classify(["CUSTOMER_DATA"])
    assert p.cp.data_protection_problems()                         # the composed check: not proved here
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE sensitive-class-refused-while-phase1-data-protection-unproved
        gw = _gateway_for(p, (PUBLIC, PRIVATE), ups, RunRequirements(frozenset({"SOURCE_CODE"})))({"run_id": run})
        gw.handle("/v1/messages", {}, _body("local-coder-1"))
    assert _no_upstream_bytes(ups)


def test_never_checked_and_a_per_call_stand_in_do_not_open_the_gate(world):
    """AT-NFR-PR-06 (CR-0025). ABSENT: data protection composed, never checked: refused. ALTERED: a caller's per-call encryption stand-in
    that reports every path encrypted (data_protection_problems(encryption_status=...) == []) does not open it. ALTERNATE
    PATH: the class declared by the composer only (task record unclassified) is refused the same way."""
    p, task, run, dp, classify = world
    ups = {"public": Offline(), "private": Offline()}
    customer = RunRequirements(frozenset({"CUSTOMER_DATA"}))
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):
        _gateway_for(p, (PUBLIC, PRIVATE), ups, customer)({"run_id": run})
    assert p.cp.data_protection_problems(encryption_status=OK_ENC) == []
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE per-call-stand-in-does-not-open-the-sensitive-gate
        _gateway_for(p, (PUBLIC, PRIVATE), ups, customer)({"run_id": run}).handle(
            "/v1/messages", {}, _body("local-coder-1"))
    assert _no_upstream_bytes(ups)


def test_synthetic_or_public_classes_still_run_on_the_unproved_plane(world):
    """AT-NFR-PR-06 (CR-0025). Positive control: a SOURCE_CODE run (synthetic or public data) on the same unproved plane gets its gateway and
    its call reaches the public route."""
    p, task, run, dp, classify = world
    classify(["SOURCE_CODE"])
    assert p.cp.data_protection_problems()
    ups = {"public": Offline()}
    gw = _gateway_for(p, (PUBLIC,), ups, RunRequirements(frozenset({"SOURCE_CODE"})))({"run_id": run})
    st, _c, _o = gw.handle("/v1/messages", {}, _body("claude-haiku-5-5", user="refactor the parser"))
    assert st == 200 and len(ups["public"].requests) == 1  # AT-NFR-PR-06: POSITIVE non-sensitive-run-proceeds-on-unproved-plane


def test_once_the_composed_check_proves_protection_customer_data_is_still_refused_in_phase1(world):
    """AT-NFR-PR-06 (CR-0025), checkpoint 27 CP26-02. The plane's COMPOSED encryption check proves the boundary
    (data_protection_problems() == []); the run's task carries CUSTOMER_DATA and the private route names the class.
    Phase 1 runs on synthetic or public data only, whatever the protection status: refused, zero upstream requests,
    the seeded record in no request. Checkpoint 26 asserted the opposite here (the seeded prompt reached the private
    route once protection was proved)."""
    p, task, run, dp, classify = world
    classify(["CUSTOMER_DATA"])
    dp.encryption_status = OK_ENC
    assert p.cp.data_protection_problems() == []
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE sensitive-class-refused-in-phase1-even-once-protection-proved
        _gateway_for(p, (PUBLIC, PRIVATE), ups, RunRequirements(frozenset({"SOURCE_CODE"})))({"run_id": run}).handle(
            "/v1/messages", {}, _body("local-coder-1"))
    assert _no_upstream_bytes(ups)
    assert not any(MARKER.encode() in r[2] for u in ups.values() for r in u.requests)
