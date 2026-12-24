"""Checkpoint 30 cold review, worker C1: two equivalent-defect findings.

Finding 1 (P1, CR-0025 / CR-0029 class, arm-session equivalent of K2's run data admission): an arm session's tool
calls were decided and answered with only the governance phase profile and the session's classes checked
(`arm_session_permissions.admission_of`), never the project's OWNER-SIGNED data admission, which every K2 run's
decision checks (ControlPlane.run_data_admission -> data_admission). The arm runner checks that admission when a trial
starts and before every model call, but the tool-call path did not: an admission revoked or altered while the session
was OPEN still had its next tool call answered ALLOW. Required: the session's decision (RunPermissionDecider.decide)
and its final answer check (ArmSessionPolicy._answer_refusal -> current_refusal) both re-verify the project's data
admission now, through the plane's own `data_admission` (composed by ArmSessionIdentity.from_plane); a port that is not
composed or that fails refuses (fail closed).

TRUST ANCHOR (finding 1): ControlPlane.data_admission(project_id): the write-once record:data_admission of the project,
checked against its committed event, the owner-signed statement re-verified against the plane's reviewer register (the
owner's key), the project's request/repository binding, the governance phase profile at its pinned digest and the
binding digest. Written only by the statement's signer (the owner) through the plane. Probes: ABSENT (record removed),
ALTERED TOGETHER WITH ITS OWN METADATA (dataset rewritten with a recomputed binding digest), OLDER COPY (the project
changed since the admission was signed), ALTERNATE ROOT (the owner's key revoked in the plane's register), and a port
that is not composed (EMPTY: a plane without `data_admission`).

Finding 5 (P2, the T12 provenance finding's equivalent on the failure route): `route_failed_verification` (K2 T13 /
T10) and `VerificationController.settled_unfinished` trusted the projection's `obligation_set.by` field alone, while the
T12 guard requires `obligation_set_problem` (ReadView.field_writer: the event that last changed the field must be the
verification controller's). A failing set written by another writer (control plane, runtime stand-in, owner, an
impostor under the controller's id) routed the task to repair (T13) or FAILED_TERMINAL (T10). Equivalent site:
`ProductValidation._observe` appended observations to such a set under the controller's identity, which made the
foreign set the controller's (laundering).

TRUST ANCHOR (finding 5): the task's committed events read through ReadView.field_writer (the same anchor as
test_cp30_t12_provenance, whose probes cover the anchor itself); here: a set written by each foreign writer, a set
restored by another writer (OLDER COPY), and the controller's own set (positive).
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, SqliteStateStore, record_digest, thaw
from asmh.evals.arm_runner import ArmSessionIdentity
from tests.dev.test_cp29_reply_cache_admission import _invalidate
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import (OWNER, RUN_KEYS, RUNTIME, SVC, VERIFIER, Clock, Evidence, Platform,
                                             _policy_engine, run_task, to_implementation, verify)

REQUEST_REFUSED = "REQUEST_REFUSED"
WORK = "/work/repo"
ROOTS = {"workspace_root": WORK, "outputs_root": WORK + "/outputs"}
MECH_A = "sha256:" + "a" * 64
READ = ("read_file", {"path": "src/app.py"})


# ====================================================================================== finding 1: arm sessions
@pytest.fixture
def arms(base_registry):
    """The composed plane (K2 run admitted, so its project has the owner-signed data admission) and B's arm-session
    identity composed on it by the production entry point (ArmSessionIdentity.from_plane)."""
    store = InMemoryStateStore()
    p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store))
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    assert p.cp.data_admission_problems(p.prj) == []
    ident = ArmSessionIdentity.from_plane(p.cp, run_keys=RUN_KEYS, run_kid="k1")
    run = ident.open(project_id=p.prj, trial_id="trial-1", arm="A", mechanism_digest=MECH_A, role="developer",
                     data_classes=["SOURCE_CODE"], confinement=ROOTS)
    return p, ident, run


def _req(run, call=READ):
    tool, params = call
    return {"run_id": run.run_id, "lease_id": run.lease_id, "fencing_token": run.fencing_token,
            "idempotency_key": "k", "tool": tool, "params": params, "params_digest": record_digest(params)}


def _delete_admission(p):
    """ABSENT: the admission record removed at store level (the in-memory test store's own projection map)."""
    with p.store.transaction() as u:
        u._w().projections.pop(("record:data_admission", p.prj))


ADMISSION_REVOCATIONS = ["admission-absent", "admission-record-altered", "project-repository-changed",
                         "owner-key-revoked"]


def _revoke_admission(p, case, tmp_path, monkeypatch):
    if case == "admission-absent":
        _delete_admission(p)
    else:
        _invalidate(SimpleNamespace(p=p), case, tmp_path, monkeypatch)
    assert p.cp.data_admission_problems(p.prj), case             # the revocation is real on the plane's own check


def _decisions(p, run_id):
    return [e.payload for e in p.store.iter_events() if e.type == "policy.decided" and e.payload.get("run_id") == run_id]


def test_arm_session_tool_call_allowed_under_the_projects_current_admission(arms):
    p, ident, run = arms
    d = ident.permission(run, _req(run))
    assert d["decision"] == "ALLOW", d


@pytest.mark.parametrize("case", ADMISSION_REVOCATIONS)
def test_arm_session_tool_call_after_admission_revoked_is_denied(arms, tmp_path, monkeypatch, case):
    """The owner's data admission is revoked/altered while the session is OPEN: the next tool call is one logged DENY
    data_admission_refused (as a K2 run's). Pre-fix: ALLOW (only the phase profile and classes were checked)."""
    p, ident, run = arms
    _revoke_admission(p, case, tmp_path, monkeypatch)
    d = ident.permission(run, _req(run))
    assert d["decision"] == "DENY" and "data_admission_refused" in d["reasons"], d
    assert _decisions(p, run.run_id)[-1]["decision"] == "DENY"


@pytest.mark.parametrize("case", ADMISSION_REVOCATIONS)
def test_arm_session_allow_is_not_answered_when_admission_revoked_after_the_decision(arms, tmp_path, monkeypatch,
                                                                                     case):
    """Revoked after the decision was logged and before the answer (ArmSessionPolicy._answer_refusal): no decision is
    answered (PolicyDenied REQUEST_REFUSED); the logged ALLOW stays. Pre-fix: the ALLOW was answered."""
    p, ident, run = arms
    decider = ident.policy.decider
    real = decider.decide

    def decided_then_revoked(r, request, **kw):
        d = real(r, request, **kw)
        _revoke_admission(p, case, tmp_path, monkeypatch)
        return d
    monkeypatch.setattr(decider, "decide", decided_then_revoked)
    with pytest.raises(PolicyDenied) as ei:
        ident.permission(run, _req(run))
    assert ei.value.extensions.get("reason") == REQUEST_REFUSED, ei.value
    assert "data admission" in str(ei.value)
    assert _decisions(p, run.run_id)[-1]["decision"] == "ALLOW"


def test_arm_session_on_a_plane_without_a_data_admission_port_is_refused(arms, monkeypatch):
    """EMPTY: an arm-session identity composed on a plane that offers no `data_admission` refuses every tool call."""
    p, _ident, _run = arms
    plane = SimpleNamespace(engine=p.cp.engine, policy_engine=p.cp.policy_engine, clock=p.cp.clock, store=p.cp.store,
                            _project_decision_part=p.cp._project_decision_part)
    ident = ArmSessionIdentity.from_plane(plane, run_keys=RUN_KEYS, run_kid="k1")
    run = ident.open(project_id=p.prj, trial_id="trial-2", arm="A", mechanism_digest=MECH_A, role="developer",
                     data_classes=["SOURCE_CODE"], confinement=ROOTS)
    d = ident.permission(run, _req(run))
    assert d["decision"] == "DENY" and "data_admission_refused" in d["reasons"], d


# ================================================================== finding 5: obligation set on the failure route
IMPOSTOR = {"id": VERIFIER["id"], "kind": "human"}
FOREIGN = {"control-plane": SVC, "runtime": RUNTIME, "owner": OWNER, "impostor": IMPOSTOR}


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    (tmp_path / "ev").mkdir()
    e = Evidence(producer, verifier, tmp_path / "ev")
    yield e
    e.close()


@pytest.fixture
def fp(tmp_path, evidence):
    s = SqliteStateStore(tmp_path / "s.db")
    yield Platform(s, evidence=evidence)
    s.close()


def _verifying(p):
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    assert p.state("task", impl) == "VERIFYING"
    return impl, p.proj("task", impl).data["current_run_id"]


def _write(p, impl, actor, **data):
    t = p.proj("task", impl)
    p.eng.record_data("task", impl, data, expected_version=t.version, project_id=p.prj, actor=actor, note="probe")


def _candidate(p, impl):
    return thaw(p.proj("task", impl).data["obligation_set"])["candidate"]


def _failing_set(p, impl, run):
    """The controller's genuine FAILING obligation set of the current run (signed evidence)."""
    verify(p, impl, "FAIL")
    return {**thaw(p.proj("task", impl).data["obligation_set"]), "run_id": run}


def test_the_controllers_own_failing_set_is_routed_to_repair(fp):
    impl, run = _verifying(fp)
    fp.controller_record(impl, obligation_set=_failing_set(fp, impl, run))
    vc = fp.cp.verification(None, None)
    assert vc.settled_unfinished(fp.prj) == [impl]
    res = vc.route_failure(impl, "T12 refused")
    assert res["action"] == "T13", res
    assert fp.state("task", impl) == "FAILED_RETRYABLE"


@pytest.mark.parametrize("writer", sorted(FOREIGN))
def test_a_failing_set_written_by_another_writer_is_never_routed(fp, writer):
    """Pre-fix: route_failure answered T13 (repair) for a set whose `by` named the controller, whoever wrote it, and
    settled_unfinished listed the task."""
    impl, run = _verifying(fp)
    bad = _failing_set(fp, impl, run)
    _write(fp, impl, {"id": "asmh-other", "kind": "service"}, obligation_set=None)   # the controller's set removed
    _write(fp, impl, FOREIGN[writer], obligation_set=bad)                            # restored by a foreign writer
    vc = fp.cp.verification(None, None)
    assert impl not in vc.settled_unfinished(fp.prj)
    res = vc.route_failure(impl, "T12 refused")
    assert res["action"] == "NONE", res
    t = fp.proj("task", impl)
    assert t.state == "VERIFYING" and t.data.get("last_failure") is None


def test_a_foreign_set_is_not_laundered_by_the_product_validation_observation(fp):
    """ProductValidation._observe appends CLI-only observations to the task's set under the controller's identity;
    on a foreign set it must refuse, otherwise the controller's write takes the foreign set over (field_writer then
    names the controller). Pre-fix: the foreign set was rewritten by the controller and then routed (T13)."""
    from asmh.verify.product_loop import ProductValidation
    impl, run = _verifying(fp)
    bad = _failing_set(fp, impl, run)
    _write(fp, impl, {"id": "asmh-other", "kind": "service"}, obligation_set=None)
    _write(fp, impl, OWNER, obligation_set=bad)
    pv = ProductValidation(fp.eng, lambda: "2026-12-24T00:00:00.000Z", services_of=lambda _pid: {})
    why = pv._observe(impl, [("OB-CLI", "evd_" + "0" * 26)], bad["candidate"])
    assert why and "verification controller" in why[0], why
    assert thaw(fp.proj("task", impl).data["obligation_set"]) == bad              # nothing written
    assert fp.cp.verification(None, None).route_failure(impl, "T12 refused")["action"] == "NONE"


def test_the_controllers_own_set_is_observed_by_product_validation(fp):
    from asmh.verify.product_loop import ProductValidation
    impl, run = _verifying(fp)
    fp.controller_record(impl, obligation_set=_failing_set(fp, impl, run))
    pv = ProductValidation(fp.eng, lambda: "2026-12-24T00:00:00.000Z", services_of=lambda _pid: {})
    eid = "evd_" + "0" * 26
    assert pv._observe(impl, [("OB-CLI", eid)], _candidate(fp, impl)) == []
    obs = thaw(fp.proj("task", impl).data["obligation_set"])["observed"]
    assert any(o.get("evidence_id") == eid and o.get("obligation_id") == "OB-CLI" for o in obs)
