"""Phase 1 independent preflight review of 5438de11, P1 "Current paid dispatch must enforce protective controls before
spending": a paid generation (tests/dev/kvm_real_model_trial.drive_trial with a provider route) composes data
protection on its new plane and REFUSES (PolicyDenied) when it is not composed or does not hold, before any provider
call; the generation's one tiny first call (protocol_probe, itself a paid request) comes only after that check passed.
Independent review CP33-IR02: that first call also comes only after the plane's durable recovery against its signed anchor, the
policy activation and the reservation check, on a first generation and on a resume; each of them refuses with zero calls.
A driver's USD 0 pre-check (require_protected_runner) refuses before the trial opens, so it uses no reservation.

USD 0: no provider, no key and no gateway. The probe is replaced by a recorder and fails on purpose once reached, so a
generation never gets further than the first call in these tests."""
from __future__ import annotations

import json
import os
import sqlite3
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, new_id, thaw
from asmh.evals import deployment as D
from asmh.evals import trial_resume as TR
from asmh.evals.api import RequirementReviewChannel, load_protocol
from asmh.evals.protocol import verify_protocol_review
from asmh.policy.api import PolicyBundleRegistry
from asmh.sched.composition import ControlPlane
from tests.dev import kvm_real_model_trial as K
from tests.dev.test_cp20_trial_identity import RES, env, runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.k5_fixtures import typed_phrase
from tests.dev.owner_protocol import OwnerProtocol
from tests.dev.owner_signing import owner_key, owner_register
from tests.dev.test_owner_protocol import candidate, paid, protocol_record, scope_of  # noqa: F401 (candidate: autouse)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

FAKE_ROUTE = {"route": "no provider: never called", "ledger_run": RES}
HOLDS = (True, [])


def _route(tmp_path, n=0, *, usd=5.0, closed=False):
    """A real-model composition on generation n's reservation, in a ledger the pre-call checks read; its route is never called."""
    from asmh.security.api import RESERVATION_TRIAL
    from tests.dev.test_cp21_cold_review_2_trial import TRIAL_P

    def entry(run, reserved, spent):
        return {"run": run, "purpose": TRIAL_P, "workstream": "A", "reserved_usd": reserved, "usd": spent}
    entries = [entry(RES, 5.0 if n else usd, 0.0 if n or closed else None)]
    if n:
        entries.append(entry(f"{RES}-resume-1", usd, 0.0 if closed else None))
    path = tmp_path / f"ledger-{n}.json"
    path.write_text(json.dumps({"cap_usd": 100.0, "cap_decision": "test", "entries": entries}))
    return {**FAKE_ROUTE, "ledger_run": entries[-1]["run"], "ledger_path": path, "reservation_purpose": RESERVATION_TRIAL}


class ProbeReached(Exception):
    pass


def _owner_present(m, sign=None):
    """The project's owner signs the data admission while the generation waits for it; `sign` None: with their registered key."""
    from asmh.core.api import sign_data_statement
    from asmh.evals.api import DataAdmissionChannel
    real, waited = DataAdmissionChannel.__init__, [0.0]

    def init(self, directory, **kw):
        def sleep(s):
            waited[0] += s
            for packet in directory.glob("prj_*/packet.json"):
                out = packet.with_name("admission.json")
                out.write_text(json.dumps((sign or (lambda d: sign_data_statement(d, owner_key()[1], typed_phrase)))(json.loads(packet.read_text()))))
                os.utime(out, (1, 1))
        real(self, directory, **{**kw, "clock": lambda: waited[0], "sleep": sleep})
    m.setattr(DataAdmissionChannel, "__init__", init)


def _protocol(scope=(RES,), policy=None, usd=5.0, **over):
    """The packaged evaluation protocol with the owner's signed review of it for this test's reservation and `policy` (trust, bundle)."""
    if policy is not None:
        from asmh.policy.api import bundle_digest, read_bundle_files
        scope = [scope_of(paid(r, usd), policy_digest=bundle_digest(read_bundle_files(policy[1]))) for r in scope]
    return OwnerProtocol(**{"protocol": thaw(load_protocol()), "source": "test", "run": paid(RES),
                            "review": verify_protocol_review(protocol_record(scope=scope), owner_register()), **over})


def _drive(tmp_path, producer, verifier, monkeypatch, *, real_model, status=None, required=False, policy=None,  # noqa: F811
           activation=None, run=RES, at_probe=None, acceptance=None, protocol="signed", sign=None):
    """One generation; returns (what happened in order, the report, the trial record)."""
    seen: list = []
    gateways_seen: list = []
    planes: list = []
    moved: list = []

    def probe(rm, calls, **kw):
        seen.append(("probe", rm is real_model, len(calls)))
        if at_probe is not None:
            at_probe(planes[-1])
        raise ProbeReached("the first provider call would be made here")

    real_compose = D.compose_data_protection

    def compose(cp, config_path, **kw):
        seen.append(("data_protection", config_path))
        if status is None:
            return real_compose(cp, config_path, **kw)
        return D.DataProtectionStatus(qualified=False, composed=status[0], problems=list(status[1]), config="dp.json")

    real_start = ControlPlane.start

    def start(cp, **kw):
        first = cp._started is None
        out = real_start(cp, **kw)                    # raises when the store or its anchor is refused
        if first:
            seen.append(("recovered", kw.get("relaunch") is None))
        return out

    real_load = PolicyBundleRegistry.load

    def load(reg, path):
        out = real_load(reg, path)
        seen.append(("policy", out.digest))
        return out

    real_checks = K.pre_call_checks

    def checks(p, *a, **kw):
        planes.append(p)
        out = real_checks(p, *a, **kw)                # raises when one of them refuses
        seen.append(("checks", out))
        return out

    def launch(agents, pid):
        seen.append(("launch", pid))
        return []

    def plane(allowance, trial_budget, gateways):
        gateways_seen.append(gateways)
        return {} if real_model is None else {"real_model": real_model}
    d = tmp_path / "s"
    with monkeypatch.context() as m, pytest.raises(BaseException) as got:
        m.setattr(K, "protocol_probe", probe)
        m.setattr(K, "pre_call_checks", checks)
        m.setattr(D, "compose_data_protection", compose)
        m.setattr(K, "protected_evidence", lambda ev, dp: moved.append(dp))      # the stand-in composes no stores
        m.setattr(ControlPlane, "start", start)
        m.setattr(PolicyBundleRegistry, "load", load)
        m.setattr(K.F.ScriptedAgents, "launch_all", launch)
        m.delenv(D.DATA_PROTECTION_ENV, raising=False)
        _owner_present(m, sign)
        K.drive_trial(ledger_run=run, budget=2.0, state=d, report_path=tmp_path / "r.json", producer=producer,
                      verifier=verifier, policy_bundle=policy, monkeypatch=m, environment=lambda v: env(), plane=plane,
                      carry_of=lambda p, a: _carry(p), source_review=lambda report: None,
                      requirement_review=lambda report, state: RequirementReviewChannel(state / "requirement-review", owner_register()),
                      data_protection_required=required, protocol=_protocol(policy=policy) if protocol == "signed" else protocol,
                      policy_activation=activation, acceptance=acceptance)
    assert (tmp_path / "r.json").is_file(), f"no generation was opened: {got.value!r}"
    report = json.loads((tmp_path / "r.json").read_text())
    assert len(moved) == bool((report.get("data_protection") or {}).get("holds"))   # SEC-02: it holds, so the evidence goes to its stores
    assert all(g == [] for g in gateways_seen), "no gateway was made: no provider call"
    return got.value, seen, report, TR.read_record(d)


def _carry(p):
    """What the next process carries of a generation that stopped at its first call (the scripted double did nothing yet)."""
    return {"project": p.prj, "clock": p.clock, "agents": {"repos": {}, "done": set(), "outputs": {}, "results": {}},
            "protected": {}}


@pytest.fixture
def policy(policy_trust, signed_base):
    return policy_trust, signed_base


def _refused_with_no_spend(exc, seen, report, rec):
    assert isinstance(exc, PolicyDenied) and "no provider call was made" in str(exc), exc
    assert not [s for s in seen if s[0] == "probe"], seen
    assert report["model_calls"] == 0 and report["charged_usd"] == 0 and report["charged_upper_usd"] == 0, report
    assert report["outcome"] == "CRASHED" and report["data_protection"]["holds"] is False
    assert rec["status"] == TR.STOPPED and rec["charged_usd"] == 0.0     # an orderly stop: never an abrupt loss


def test_a_paid_generation_without_the_data_protection_file_is_refused_before_any_call(tmp_path, producer,  # noqa: F811
                                                                                         verifier, monkeypatch):  # noqa: F811
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path))
    _refused_with_no_spend(exc, seen, report, rec)
    assert seen == [("data_protection", None)]
    assert any("OWNER" in p for p in report["data_protection"]["problems"]), report["data_protection"]


def test_the_trial_composes_the_owners_channel_and_states_the_verifiers_qualification(tmp_path, producer, verifier,  # noqa: F811
                                                                                     monkeypatch, policy):  # noqa: F811
    """V-IB-03: the wiring itself: without either line in the driver the parts still pass their own tests."""
    from asmh.sched.api import OwnerOperations
    from tests.dev import acceptance_run as AR
    from tests.dev.test_cp33_independent_qa import write_zip
    from asmh.evals.qa_review import load_suite
    path = tmp_path / "suite.zip"
    write_zip(path)
    import hashlib
    loaded = load_suite(path, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    asked, planes = [], []
    monkeypatch.setattr(AR, "verifier_qualification", lambda executor: asked.append(executor) or {"in_force": True, "problems": []})
    from tests.dev import protected_composition as PC       # the deployed signer has its own tests (test_ir_protected_composition)
    monkeypatch.setattr(PC, "operations_project", lambda: "ops")
    executor = SimpleNamespace(identity=dict)
    monkeypatch.setattr(PC, "SignerZone", lambda **kw: SimpleNamespace(verifier=verifier, keys=None, close=lambda: None))
    monkeypatch.setattr(PC, "ControllerZone", lambda **kw: SimpleNamespace(
        producer=producer, service=SimpleNamespace(project=kw["project"], executor=executor, store=lambda **kw: SimpleNamespace(
            suite_digest=lambda: "sha256:" + "0" * 64)), report=dict, close=lambda: None))
    exc, seen, report, _rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS,
                                     policy=policy, at_probe=planes.append,
                                     acceptance={"name": "E07", "loaded": loaded, "signers": lambda: None, "require_use": "DEVELOPMENT"})
    assert isinstance(exc, ProbeReached), exc
    assert report["verifier_qualification"] == {"in_force": True, "problems": []}          # stated before the first call
    assert asked == [executor]
    (plane,) = planes
    ops = plane.cp.owner_operations
    assert isinstance(ops, OwnerOperations) and ops.trust_of is K.owner_trust and ops.dir == tmp_path / "s" / "owner-operations"
    assert "owner_operations" in plane.cp.maintenance(plane.prj).jobs


def test_a_paid_generation_whose_protection_check_fails_is_refused_before_any_call(tmp_path, producer,  # noqa: F811
                                                                                     verifier, monkeypatch):  # noqa: F811
    problem = "temporary root (/srv/asmh/data/tmp): storage encryption not verified: not a dm-crypt mount"
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path),
                                    status=(True, [problem]))
    _refused_with_no_spend(exc, seen, report, rec)
    assert problem in str(exc) and report["data_protection"]["composed"] is True


def _order(seen):
    return [s[0] for s in seen]


def test_the_probe_is_the_first_call_and_comes_after_every_check(tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    rm = _route(tmp_path)
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=rm, status=HOLDS, policy=policy)
    assert isinstance(exc, ProbeReached), exc
    assert _order(seen) == ["data_protection", "recovered", "policy", "checks", "probe"] and seen[-1][1] is True, seen
    assert report["data_protection"]["holds"] is True and report["model_calls"] == 0
    assert report["pre_call_checks"] == {"recovery": "RECOVERED", "policy": seen[2][1], "problems": [],
                                         "reservation": {"run": RES, "usd": 2.0, "admitted": True}}
    # EV2-05: the trial composes no model inventory gate, and its report says so instead of staying silent
    assert report["model_inventory"]["in_force"] is False and "S1.17.3" in report["model_inventory"]["problems"][0]


def _refused_before_the_probe(got, why):
    exc, seen, report, rec = got
    assert why in str(exc), exc
    assert not {"probe", "launch"} & set(_order(seen)), seen
    assert report["model_calls"] == 0 and report["charged_usd"] == 0 and report["charged_upper_usd"] == 0, report
    assert rec["charged_usd"] == 0.0


@pytest.mark.parametrize("over,why", [
    ({"policy": None}, "no signed policy bundle is active"),
    ({"activation": {"digest": "sha256:" + "0" * 64}}, "is not the owner-signed one"),
    ({"real_model": {"usd": 1.0}}, "the reservation does not admit this generation"),
    ({"real_model": {"closed": True}}, "the reservation does not admit this generation")])
def test_a_refused_policy_or_reservation_makes_no_call(over, why, tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    kw = {"policy": policy, "status": HOLDS, **over, "real_model": _route(tmp_path, **over.get("real_model", {}))}
    got = _drive(tmp_path, producer, verifier, monkeypatch, **kw)
    _refused_before_the_probe(got, why)
    assert isinstance(got[0], PolicyDenied) and "no provider call was made" in str(got[0])


@pytest.mark.parametrize("protocol,why", [
    (lambda: None, "no evaluation protocol signed by the owner"),
    (lambda: _protocol(scope=()), "is not for " + RES),
    (lambda: _protocol(scope=("reservation:another-run",)), "is not for " + RES),
    (lambda: _protocol(protocol={**thaw(load_protocol()), "version": 99}), "another version"),
    (lambda: _protocol(), "another policy bundle"),
    ("small", "at most USD 1.99, not for USD 2.0")])
def test_a_protocol_the_owner_did_not_sign_for_this_run_makes_no_call(protocol, why, tmp_path, producer, verifier,  # noqa: F811
                                                                      monkeypatch, policy):  # noqa: F811
    """Owner decision EV2-09: the owner's own signature, bound to the exact version and to the run's reservation."""
    got = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy,
                 protocol=_protocol(policy=policy, usd=1.99) if protocol == "small" else protocol())
    _refused_before_the_probe(got, why)


def test_only_the_owners_own_data_admission_lets_a_paid_run_start(tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    """Owner decision 21: a statement of a key that is not in the governance register admits nothing, and the synthetic one is refused."""
    from asmh.core.api import sign_data_statement
    stranger = owner_key("someone-else")[1]
    got = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy,
                 sign=lambda packet: sign_data_statement(packet, stranger, typed_phrase))
    _refused_before_the_probe(got, "no valid signed data admission")
    monkeypatch.setenv("ASMH_DATA_ADMISSION", "synthetic")
    second = tmp_path / "second"
    second.mkdir()
    got = _drive_unopened(second, producer, verifier, monkeypatch, policy)
    assert "not a synthetic one" in str(got[0]) and got[1] == [], got[:2]


def _drive_unopened(tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    """As _drive, for a generation refused before its plane exists (no data protection in its report)."""
    with monkeypatch.context() as m, pytest.raises(RuntimeError) as got:
        seen: list = []
        m.setattr(K, "protocol_probe", lambda *a, **kw: seen.append("probe"))
        K.drive_trial(ledger_run=RES, budget=2.0, state=tmp_path / "s", report_path=tmp_path / "r.json", producer=producer, verifier=verifier,
                      policy_bundle=policy, monkeypatch=m, environment=lambda v: env(),
                      plane=lambda *a: {"real_model": _route(tmp_path)}, carry_of=lambda p, a: _carry(p),
                      source_review=lambda report: None, protocol=_protocol(policy=policy),
                      requirement_review=lambda report, state: RequirementReviewChannel(state / "requirement-review", owner_register()))
    return got.value, seen


def test_an_unsigned_policy_bundle_makes_no_call(tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    import shutil
    bare = tmp_path / "bare"
    shutil.copytree(policy[1], bare)
    shutil.rmtree(bare / "signatures")
    got = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=(policy[0], bare))
    _refused_before_the_probe(got, "sign")
    assert "policy" not in _order(got[1])


# ---------------------------------------------------------------------------------------------- a resumed paid generation
def _first(tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    """Generation 0, stopped at its first call; a copy of its store is kept, then the store and its anchor move on."""
    old = tmp_path / "old.db"

    def moves_on(p):
        with sqlite3.connect(p.store.path) as src, sqlite3.connect(old) as dst:
            src.backup(dst)
        p.eng.put_record("elicitation_report", new_id("art"), {"project_id": p.prj, "report": {}}, project_id=p.prj,
                         actor=K.F.SVC, idempotency_key="later")
        assert p.cp.anchor_due(force=True) > 0
    exc, *_rest, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy,
                              at_probe=moves_on)
    assert isinstance(exc, ProbeReached) and rec["status"] == TR.STOPPED, (exc, rec)
    return old


def _resume(tmp_path, producer, verifier, monkeypatch, policy, **kw):  # noqa: F811
    return _drive(tmp_path, producer, verifier, monkeypatch, status=HOLDS, policy=policy, run=f"{RES}-resume-1",
                  **{"real_model": _route(tmp_path, 1), **kw})


def test_a_resume_recovers_completely_before_its_first_call_and_relaunches_nothing_before(tmp_path, producer,  # noqa: F811
                                                                                          verifier, monkeypatch, policy):  # noqa: F811
    _first(tmp_path, producer, verifier, monkeypatch, policy)
    exc, seen, report, rec = _resume(tmp_path, producer, verifier, monkeypatch, policy)
    assert isinstance(exc, ProbeReached), exc
    assert _order(seen) == ["data_protection", "policy", "recovered", "checks", "probe"], seen
    assert ("recovered", True) in seen                      # the recovery itself was given nothing to launch
    assert report["pre_call_checks"]["recovery"] == "RECOVERED" and report["model_calls"] == 0


def test_a_resume_on_a_locally_consistent_older_store_makes_no_call(tmp_path, producer, verifier, monkeypatch,  # noqa: F811
                                                                    policy):  # noqa: F811
    """The reviewer's case: the outdated store passes every check of its own and fails only against its signed anchor."""
    old = _first(tmp_path, producer, verifier, monkeypatch, policy)
    db = tmp_path / "s" / "trial.db"
    for side in ("-wal", "-shm"):
        (db.parent / (db.name + side)).unlink(missing_ok=True)
    old.replace(db)                                          # the older store file put in place of the current one
    got = _resume(tmp_path, producer, verifier, monkeypatch, policy)
    _refused_before_the_probe(got, "read-only")
    assert "recovered" not in _order(got[1]) and "data_protection" in _order(got[1])


def test_a_resume_without_its_anchors_witness_makes_no_call(tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    _first(tmp_path, producer, verifier, monkeypatch, policy)
    (TR.key_file().parent / TR.LOG_WITNESS_DIR / f"{RES}.json").unlink()
    got = _resume(tmp_path, producer, verifier, monkeypatch, policy)
    _refused_before_the_probe(got, "read-only")


def test_a_resume_whose_policy_is_refused_makes_no_call(tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    _first(tmp_path, producer, verifier, monkeypatch, policy)
    got = _resume(tmp_path, producer, verifier, monkeypatch, policy, activation={"digest": "sha256:" + "0" * 64})
    _refused_before_the_probe(got, "is not the owner-signed one")


def test_the_protected_free_run_asks_for_the_same_refusal(tmp_path, producer, verifier, monkeypatch):  # noqa: F811
    """No provider route (the scripted double), but the driver requires protection (kvm_real_protected_e05)."""
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=None,
                                    status=(False, ["OWNER: data protection file"]), required=True)
    _refused_with_no_spend(exc, seen, report, rec)


def test_paid_means_a_provider_route():
    assert K.paid({"real_model": dict(FAKE_ROUTE)}) and not K.paid({}) and not K.paid({"real_model": None})


def test_the_drivers_pre_check_refuses_before_the_trial_opens(tmp_path, monkeypatch):
    """USD 0 and before TR.begin: a refusal uses no reservation (the trial state stays untouched)."""
    monkeypatch.delenv(D.DATA_PROTECTION_ENV, raising=False)
    with pytest.raises(PolicyDenied, match="nothing was opened or spent"):
        K.require_protected_runner()
    bad = tmp_path / "dp.json"
    bad.write_text(json.dumps({"data_root": "relative/path"}))
    monkeypatch.setenv(D.DATA_PROTECTION_ENV, str(bad))
    with pytest.raises(PolicyDenied, match="nothing was opened or spent") as got:
        K.require_protected_runner()
    assert got.value.extensions["issues"], got.value


def test_no_driver_probes_before_protection():
    """The probe is made by drive_trial only (after the check): no driver composes a probed route itself."""
    import inspect
    from tests.dev import kvm_real_protected_e05 as E
    assert not hasattr(K, "probed_real_model")
    src = inspect.getsource(K._drive) + inspect.getsource(E)
    assert "protocol_probe(" not in src and "PC.with_deployed_keys(require_protected_runner)" in inspect.getsource(K._drive)
    for of in (K._drive, E):                     # the finished product's microVM is tried before the trial opens
        text = inspect.getsource(of)
        assert text.index("with_deployed_keys(") < text.index("require_product_vm(") < text.index("drive_trial(ledger_run"), of
    assert "with_deployed_keys(K.require_protected_runner)" in inspect.getsource(E) and "data_protection_required=True" in inspect.getsource(E)


def test_a_product_that_would_not_run_in_a_microvm_stops_the_trial_before_it_opens(monkeypatch, tmp_path):
    """No root file system of the product VM, or an engine whose session did not run in a microVM: refused, never a container."""
    from asmh.verify import api as V
    from asmh.verify.product_vm import HostEngine
    from asmh.verify.service import ExecutorUnavailable
    microvm = type("E", (), {"identity": lambda self: {"isolation": "MICROVM"}, "artefacts": tmp_path})()
    monkeypatch.setattr(V, "verification_executor", lambda **kw: microvm)
    monkeypatch.delenv("ASMH_PRODUCT_VM_ROOTFS", raising=False)
    with pytest.raises(ExecutorUnavailable, match="product sessions must too"):
        K.require_product_vm(tmp_path, tmp_path / "rootfs.ext4")
    monkeypatch.setattr(V, "engine_for", lambda executor, images: HostEngine())
    with pytest.raises(AssertionError, match="CONTAINER_NOT_MICROVM"):
        K.require_product_vm(tmp_path, tmp_path / "rootfs.ext4")


def test_a_protected_trial_keeps_its_evidence_in_the_planes_own_stores(tmp_path, producer, verifier):  # noqa: F811
    """SEC-02: before, the trial's evidence lay in clear beside its state, where no backup looked."""
    from tests.dev.test_integration_flow import Evidence
    opened = []
    dp = SimpleNamespace(evidence_store=lambda pid, v: opened.append((pid, v)) or "the plane's")
    ev = Evidence(producer, verifier, tmp_path)
    K.protected_evidence(ev, dp)
    pid = new_id("prj")
    assert ev.store(pid) == "the plane's" and opened == [(pid, verifier)] and not list(tmp_path.iterdir())
    old = Evidence(producer, verifier, tmp_path)
    old.store(pid)                                                                  # a trial begun the earlier way
    with pytest.raises(PolicyDenied, match="unencrypted evidence"):
        K.protected_evidence(Evidence(producer, verifier, tmp_path), dp)
