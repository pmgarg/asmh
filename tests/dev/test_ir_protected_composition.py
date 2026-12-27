"""Owner decisions 5 and 12 of 2026-12-27 (EV2-08, SEC-12): a protected trial's evidence is signed by the deployed signer zone, E07
starts only with a qualified verifier, and signer, broker and proxy are shown to hold on the host first.

Trusts: the services' own state (tests/dev/test_zones.py), the approved trust policy, GitHub's record of the sandbox workflow, the
governance ref's answer on the qualification. Probes: ABSENT services, another identity or project, a second program beside the trial or
between two generations, a skipped or failing demonstration, a sandbox run of another commit, test keys in the packet."""
from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, new_id
from asmh.security import zones
from asmh.security.toolchain import cache_dir
from asmh.thread.api import EvidenceRejected
from asmh.security.api import Price
from tests.dev import kvm_real_model_trial as K
from tests.dev import protected_composition as PC
from tests.dev import zone_services as Z
from tests.dev.policy_fixtures import ensure_tools
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_cp33_paid_preflight import HOLDS, ProbeReached, _drive, _route, candidate, policy  # noqa: F401 (fixtures)
from tests.dev.test_evidence import producer, record, signer, verifier  # noqa: F401 (fixtures)

PRJ, OPS = new_id("prj"), new_id("prj")


@pytest.fixture
def services(monkeypatch):
    """Signer and broker services of this test's own user (tests/dev/zone_services.py), found where a deployment's are."""
    ensure_tools()
    d = Path(tempfile.mkdtemp(prefix="pc-"))                 # short: the services' socket paths
    path = Z.deployment(d)
    signer = Z.start_signer(path)
    monkeypatch.setattr(zones, "DEPLOYMENT", path)
    monkeypatch.setattr(PC, "operations_project", lambda: OPS)
    yield SimpleNamespace(path=path, signer=signer, log=d / "s" / "signature-log.jsonl")
    signer.close()
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def qualified(monkeypatch):
    from tests.dev import acceptance_run as AR
    answer = {"in_force": True, "problems": []}
    monkeypatch.setattr(AR, "verifier_qualification", lambda executor: dict(answer))
    return answer


def acceptance(tmp_path):
    from asmh.evals.qa_review import load_suite
    from tests.dev.test_cp33_independent_qa import write_zip
    path = tmp_path / "suite.zip"
    write_zip(path)
    return {"name": "E07", "loaded": load_suite(path, sha256=hashlib.sha256(path.read_bytes()).hexdigest()),
            "signers": lambda: None, "require_use": "DEVELOPMENT"}


def _signed(rep: dict) -> tuple:
    return tuple(rep["signatures"][k] for k in ("made", "in_own_sessions", "not_by_this_trial"))


def test_the_zone_signs_for_its_project_only_and_counts(services, producer, tmp_path):  # noqa: F811
    mine_only = {"sessions": tmp_path / "state" / PC.SESSIONS}
    zone = PC.SignerZone(project=PRJ, operations=OPS, **mine_only)
    mine = record(project_id=PRJ)
    env = zone.producer.produce(mine)
    assert zone.verifier.verify_evidence(env).record == mine
    assert zone.report()["mode"] == PC.DEPLOYED and _signed(zone.report()) == (1, 1, 0)
    assert {(k["identity"], k["project_id"]) for k in zone.report()["keys"]} == {(PC.CONTROLLER, PRJ), (PC.LIFECYCLE, OPS), (PC.LIFECYCLE, PRJ)}
    assert zone.producer.signer.clients[PC.LIFECYCLE].project_id is None      # a proof of deletion is signed for the project it names
    with pytest.raises(PolicyDenied):                                     # a record of another project
        zone.producer.produce(record(project_id=OPS))
    with pytest.raises(PolicyDenied, match="holds no signer client"):
        zone.producer.signer.sign("asmh-build-service", b"{}", "application/vnd.in-toto+json")
    with pytest.raises(EvidenceRejected):                                 # a fixture key's evidence of the same project
        zone.verifier.verify_evidence(producer.produce(mine))
    with pytest.raises(PolicyDenied, match="another session"):            # a second program beside the trial
        PC.SignerZone(project=PRJ, operations=OPS)
    zone.close()
    with pytest.raises(AsmhError):
        zone.producer.produce(mine)
    again = _again(**mine_only)                                           # the next generation
    assert _signed(again.report()) == (0, 1, 0) and again.verifier.verify_evidence(env).record == mine
    again.close()
    other = _again()                                                      # another program, between two generations
    other.producer.produce(record(project_id=PRJ))
    other.close()
    for _ in range(2):                                                    # V-XA-03: it never goes away again
        later = _again(**mine_only)
        assert _signed(later.report()) == (0, 1, 1)
        later.close()


def test_a_signer_that_starts_again_and_a_lost_answer_change_nothing(services, tmp_path, monkeypatch):
    """V-XA-02: both made a correct trial's count differ, so its evidence was refused."""
    from asmh.security import signer_server
    mine_only = {"sessions": tmp_path / PC.SESSIONS}
    zone = PC.SignerZone(project=PRJ, operations=OPS, **mine_only)
    zone.producer.produce(record(project_id=PRJ))
    real, lost = signer_server.sign_via_mtls, []

    def loses(*a, **kw):
        got = real(*a, **kw)
        if not lost:
            lost.append(got)
            raise TimeoutError("the answer did not arrive")
        return got
    monkeypatch.setattr(signer_server, "sign_via_mtls", loses)
    env = zone.producer.produce(record(project_id=PRJ))                   # signed twice, received once
    assert lost and zone.verifier.verify_evidence(env) and _signed(zone.report()) == (2, 3, 0)
    services.signer.close()
    started = threading.Timer(1.0, lambda: setattr(services, "signer", Z.start_signer(services.path)))
    started.start()
    env = zone.producer.produce(record(project_id=PRJ))                   # waits for the service and opens a session of its own again
    assert zone.verifier.verify_evidence(env) and _signed(zone.report()) == (3, 4, 0) and len(zone.mine.ids) == 2
    zone.close()
    later = _again(**mine_only)
    assert _signed(later.report()) == (0, 4, 0)
    later.close()


def test_a_broker_that_starts_again_and_a_late_answer_leave_the_books_agreeing(services, tmp_path):
    """V-XA-02, 07: over all generations; and what another program spent on the reservation never goes away."""
    from asmh.security import gateway as G
    from tests.dev.test_zones import Account, Provider, _answer, _body
    provider, prices = Provider(), {Z.MODEL: Price(**Z.PRICE)}
    ask = dict(reservation="reservation:x", budget_usd=2.0, prices=prices, protocol_review=Z.signed_for("reservation:x"))
    service = Z.start_broker(services.path, provider)
    b, booked = PC.Broker(**ask, sessions=tmp_path / PC.SESSIONS), {"calls": 0, "upper_usd": 0.0, "uncertain_usd": 0.0}

    def call(timeout=None):
        if timeout:
            b.transport.timeout = timeout
        g, a = G.ModelGateway(G.GatewayConfig("api.anthropic.com", prices, 2.0, lambda: ""), transport=b.transport), Account()
        status = g.handle("/v1/messages", {}, _body(), authority=a)[0]
        rec, = g.records
        booked["calls"] += 1
        booked["upper_usd"] += rec.charged_usd
        booked["uncertain_usd"] += rec.charged_usd if rec.usage_status == G.TRANSPORT_ERROR else 0.0
        return status
    try:
        assert call() == 200 and b.report(booked)["agrees"]
        provider.fn = lambda *a: (time.sleep(1.5), _answer(*a))[1]
        assert call(timeout=0.5) == 502                                   # the trial books the highest price, the broker what it cost
        time.sleep(1.5)
        got = b.report(booked)
        assert got["agrees"] and got["booked_usd"] > got["spent_usd"] == pytest.approx(0.006), got
        assert not b.report({**booked, "uncertain_usd": 0.0})["agrees"]
        provider.fn = _answer
        service.close()
        service = Z.start_broker(services.path, provider)
        assert call(timeout=60) == 200 and len(b.mine.ids) == 2
        got = b.report(booked)
        assert got["agrees"] and got["spent_usd"] == pytest.approx(0.009) and got["not_by_this_trial_usd"] == 0, got
        b.close()
        mine, before, b = b, dict(booked), PC.Broker(**ask)               # another program, whose sessions the trial does not know
        assert call() == 200
        b.close()
        booked = before
        b = PC.Broker(**ask, sessions=tmp_path / PC.SESSIONS)
        got = b.report(booked)
        assert not got["agrees"] and got["not_by_this_trial_usd"] == pytest.approx(0.003) and got["spent_usd"] == pytest.approx(0.009), got
        assert b.mine.ids[:2] == mine.mine.ids
    finally:
        b.close()
        service.close()


def _again(project=PRJ, **kw):
    until = time.monotonic() + 10                                         # the service sees the end of a session a moment later
    while True:
        try:
            return PC.SignerZone(project=project, operations=OPS, **kw)
        except PolicyDenied:
            if time.monotonic() > until:
                raise
            time.sleep(0.05)


@pytest.mark.parametrize("in_force", [True, False])
def test_a_protected_trial_signs_with_the_zone_and_a_paid_one_needs_the_qualification(tmp_path, services, producer, verifier,  # noqa: F811
                                                                                      monkeypatch, policy, qualified, in_force):  # noqa: F811
    qualified.update(in_force=in_force, problems=[] if in_force else ["no signed qualification result"])
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy,
                                    acceptance=acceptance(tmp_path))
    signing = report["evidence_signing"]
    assert signing["mode"] == PC.DEPLOYED and signing["project_id"] == rec["project_id"]          # the zone's key is the trial's
    assert _signed(signing)[2] == 0 and json.loads((tmp_path / "s" / PC.SESSIONS).read_text())["signer"] == signing["signatures"]["own_sessions"]
    _again(project=rec["project_id"]).close()                                                     # the trial's session ended with it
    if in_force:
        assert isinstance(exc, ProbeReached), exc
        return
    assert isinstance(exc, PolicyDenied) and "no signed qualification result" in str(exc), exc
    assert not [s for s in seen if s[0] == "probe"] and report["model_calls"] == 0 and rec["charged_usd"] == 0.0


def test_without_the_services_a_protected_trial_is_refused(tmp_path, producer, verifier, monkeypatch, policy,  # noqa: F811
                                                                         qualified):
    monkeypatch.setattr(zones, "DEPLOYMENT", tmp_path / "none.json")
    monkeypatch.setattr(PC, "operations_project", lambda: OPS)
    exc, seen, report, _ = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy,
                                  acceptance=acceptance(tmp_path))
    assert isinstance(exc, Unavailable) and "OWNER: no deployment of the signer" in str(exc) and not [s for s in seen if s[0] == "probe"]


def test_a_development_run_says_that_test_keys_signed(tmp_path, producer, verifier, monkeypatch, policy):  # noqa: F811
    _, _, report, _ = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy)
    assert report["evidence_signing"]["mode"] == PC.TEST_KEYS and report["evidence_signing"]["keys"]


@pytest.mark.parametrize("body, holds", [("def test_a(): pass", True), ("def test_a(): assert 0", False),
                                         ("import pytest\ndef test_a(): pytest.skip('no openssl')", False), ("x = 1", False)])
def test_only_passing_demonstrations_count(tmp_path, monkeypatch, body, holds):
    a, b = tmp_path / "test_one.py", tmp_path / "test_two.py"
    a.write_text("def test_ok(): pass")
    b.write_text(body)
    monkeypatch.setattr(PC, "BOUNDARY_TESTS", (str(a), str(b)))
    if holds:
        assert PC.demonstrate_boundaries()["verdict"] == "PASS"
    else:
        with pytest.raises(PolicyDenied, match="nothing was opened or spent"):
            PC.demonstrate_boundaries()


def test_the_paid_driver_asks_before_the_trial_opens(tmp_path, monkeypatch, qualified):
    """The driver itself: unqualified, or limits that do not hold: refused before drive_trial, for the acceptance trial only."""
    from asmh.evals import replay_gate as RG
    from asmh.verify import api as V
    from tests.dev import owner_policy, owner_protocol
    key = tmp_path / "key"
    key.write_text("none")
    for k, v in {"ASMH_MODEL_BUDGET_USD": "1", "ASMH_LEDGER_RUN": "reservation:x", "ASMH_MODEL_KEY_FILE": str(key),
                 "ASMH_BENCH_ARTEFACTS": str(tmp_path), "ASMH_TRIAL_ROOTFS": str(tmp_path / "r")}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(RG, "require_gate_pass", lambda **kw: None)
    monkeypatch.setattr(owner_policy, "owner_signed_policy", lambda: (None, None, {}))
    monkeypatch.setattr(owner_protocol, "owner_signed_protocol", lambda run: None)      # tests/dev/test_owner_protocol.py
    monkeypatch.setattr(V, "verification_executor", lambda **kw: object())
    for name in ("_governance_register", "require_protected_runner", "require_product_vm"):
        monkeypatch.setattr(K, name, lambda *a: None)

    class Opened(Exception):
        pass

    def opened(**kw):
        raise Opened(json.dumps(kw["prechecks"]))
    monkeypatch.setattr(K, "drive_trial", opened)
    shown = []
    monkeypatch.setattr(PC, "protected_prechecks", lambda **kw: shown.append(kw["reservation"]) or {"separation": {"problems": []}})
    monkeypatch.setattr(PC, "zones_deployed", lambda: False)

    def drive(acc):
        K._drive(None, None, None, None, tmp_path, monkeypatch, "pi", acceptance=acc)
    with pytest.raises(Opened, match="separation"):
        drive({"name": "E07"})
    qualified.update(in_force=False, problems=["the approval has expired"])
    with pytest.raises(PolicyDenied, match="the approval has expired"):
        drive({"name": "E07"})
    assert shown == ["reservation:x"]
    with pytest.raises(Opened, match="null"):                    # an ordinary development run asks for neither
        drive(None)


def test_evidence_of_a_protected_run_is_accepted_only_with_all_of_it():
    good = {"evidence_signing": {"mode": PC.DEPLOYED, "project_id": PRJ,
                                 "keys": [{"identity": PC.CONTROLLER, "project_id": PRJ, "keyid": "k", "status": "ACTIVE"}],
                                 "signatures": {"made": 3, "in_own_sessions": 3, "not_by_this_trial": 0}},
            "commit": "c1", "separation": {"problems": []}, "sandbox_proof": {"commit": "c1", "conclusion": "success"},
            "broker": {"agrees": True, "calls": 3},
            "security_boundaries": {"verdict": "PASS"}, "verifier_qualification": {"in_force": True}, "model_calls": 3,
            "data_admission": {"key": "GOVERNANCE", "problems": []}, "protocol_review": {"key": "GOVERNANCE"}}
    assert PC.evidence_problems(good) == []
    free = {**good, "model_calls": 0, "broker": None, "verifier_qualification": {"in_force": False}}
    assert PC.evidence_problems(free) == []
    other = json.loads(json.dumps(good))
    other["evidence_signing"]["project_id"] = OPS
    foreign = json.loads(json.dumps(good))
    foreign["evidence_signing"]["signatures"].update(not_by_this_trial=1)
    unlogged = json.loads(json.dumps(good))
    unlogged["evidence_signing"]["signatures"].update(made=4)
    uncounted = json.loads(json.dumps(good))
    del uncounted["evidence_signing"]["signatures"]
    for bad in (foreign, unlogged, uncounted, {**good, "separation": {"problems": ["sudo"]}}, {**good, "separation": None}, {**good, "sandbox_proof": {}},
                {**good, "sandbox_proof": {"commit": "c2", "conclusion": "success"}}, {**good, "broker": {"agrees": False}},
                {k: v for k, v in good.items() if k != "broker"},
                {**good, "evidence_signing": {**good["evidence_signing"], "mode": PC.TEST_KEYS}}, other, {**good, "security_boundaries": {}},
                {k: v for k, v in good.items() if k != "evidence_signing"}, {**good, "verifier_qualification": {"in_force": False}},
                {**good, "verifier_qualification": {}}, {**good, "protocol_review": {"key": "SYNTHETIC"}},
                {**good, "data_admission": {"key": "SYNTHETIC (made by the driver)", "problems": []}},
                {**good, "data_admission": {"key": "GOVERNANCE", "problems": ["expired"]}}, {**free, "data_admission": {}},
                {**free, "protocol_review": {"key": "SYNTHETIC (labelled free development run)"}}):
        assert len(PC.evidence_problems(bad)) == 1, bad


def test_a_whole_trial_is_signed_by_the_zone(tmp_path, services, base_registry):
    """Every signature of a finished trial (verification, whole product, integration) comes from the zone, with the key of its project."""
    from asmh.core.api import InMemoryStateStore
    from tests.dev import test_integration_flow as F
    zone = PC.SignerZone(project=PRJ, operations=OPS)
    evidence = F.Evidence(zone.producer, zone.verifier, tmp_path)
    try:
        p, rec, _op, _ = F.trial(InMemoryStateStore(), evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                                 policy_registry=base_registry, project_id=PRJ)
        assert p.prj == PRJ and rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.errors)
        log = [json.loads(line) for line in services.log.read_text().splitlines()]
        assert len(log) > 3 and {(e["result"], e["requester"], e["project_id"]) for e in log} == {("SIGNED", PC.CONTROLLER, PRJ)}
        assert _signed(zone.report()) == (len(log), len(log), 0)
    finally:
        evidence.close()
        zone.close()


def test_the_protected_free_run_takes_the_owners_protocol_and_admission_too():
    """Owner decisions 4 and 21: both before its trial opens or its data are used, as in a paid run (kvm_real_protected_e05.py, KVM only)."""
    import inspect

    from tests.dev import kvm_real_protected_e05 as E
    text = inspect.getsource(E.test_one_protected_free_trial_in_microvms)
    assert text.index("owner_signed_protocol(PaidRun(K.base_reservation(ledger_run), budget,") < text.index("K.drive_trial(")
    assert "protocol=protocol" in text and "data_protection_required=True" in text          # the second: owner_only admission


def _run(**kw):
    return {"id": 1, "head_sha": "c1", "path": PC.SANDBOX_WORKFLOW, "head_repository": {"full_name": PC.REPOSITORY}, "status": "completed",
            "conclusion": "success", "run_number": 1, "run_attempt": 1, **kw}


@pytest.mark.parametrize("runs, holds", [
    ([_run()], True), ([], False), ([_run(head_sha="c2")], False), ([_run(path=".github/workflows/ci.yml")], False),
    ([_run(head_repository={"full_name": "somebody/asmh"})], False), ([_run(status="in_progress", conclusion=None)], False),
    ([_run(), _run(run_number=2, conclusion="failure")], False), ([_run(conclusion="failure"), _run(run_attempt=2)], True)])
def test_the_sandbox_proof_is_for_exactly_this_commit(runs, holds):
    if holds:
        assert PC.require_sandbox_proof("c1", ask=lambda url: {"workflow_runs": runs})["conclusion"] == "success"
    else:
        with pytest.raises(PolicyDenied, match="run the workflow kvm-role-sandbox"):
            PC.require_sandbox_proof("c1", ask=lambda url: {"workflow_runs": runs})


def test_no_answer_from_github_is_no_sandbox_proof():
    def down(url):
        raise OSError("no route")
    for ask in (down, lambda url: {"message": "rate limit"}):
        with pytest.raises(Unavailable, match="try again"):
            PC.require_sandbox_proof("c1", ask=ask)


def test_the_separation_is_asked_with_the_services_and_the_accounts_own_keys(services, tmp_path, monkeypatch):
    ask = dict(reservation="reservation:x", budget_usd=1.0, prices={Z.MODEL: Price(**Z.PRICE)}, protocol_review=Z.signed_for("reservation:x"))
    monkeypatch.setenv("ASMH_TOOL_CACHE", str(cache_dir()))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    for name in ("ASMH_MODEL_KEY_FILE", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(PolicyDenied, match="not separated from this account"):               # signer and broker are this very user
        PC.require_zones(**ask)
    monkeypatch.setattr(zones, "separation_problems", lambda *a, **kw: [])
    with pytest.raises(PolicyDenied, match="broker service does not run"):
        PC.require_zones(**ask)
    broker = Z.start_broker(services.path, lambda *a: None)
    try:
        with pytest.raises(PolicyDenied, match="a stand-in answers"):
            PC.require_zones(**ask)
        broker.upstream = "api.anthropic.com:443"
        assert PC.require_zones(**ask)["problems"] == []
        with pytest.raises(PolicyDenied, match="above the owner's limit"):
            PC.require_zones(**{**ask, "budget_usd": 6.0})
        with pytest.raises(PolicyDenied, match="without the owner's signed review"):
            PC.require_zones(**{**ask, "protocol_review": None})
        book, broker.book.total = broker.book.total, 0.5
        with pytest.raises(PolicyDenied, match="has USD 0.5000 left"):                       # V-XA-06
            PC.require_zones(**ask)
        broker.book.total = book
        with monkeypatch.context() as m:                                                     # V-XA-01: sessions open, the service itself is gone
            m.setattr(broker, "_where", lambda real=broker._where: {**real(), "address": ["127.0.0.1", 9]})
            m.setattr(services.signer.tls, "address", ("127.0.0.1", 9))
            with pytest.raises(PolicyDenied, match="the signer service opens a session but does not serve it.*the broker service opens"):
                PC.require_zones(**ask)
        (tmp_path / ".config/asmh").mkdir(parents=True)
        (tmp_path / ".config/asmh/anthropic-api-key").touch()
        with pytest.raises(PolicyDenied, match="still holds a provider key"):
            PC.require_zones(**ask)
    finally:
        broker.close()


def test_a_real_model_route_has_the_brokers_connection_and_no_key(services, tmp_path, monkeypatch):
    ledger = tmp_path / "ledger.json"
    ledger.write_text("{}")
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(ledger))
    monkeypatch.setattr(K, "model_prices", lambda: {Z.MODEL: Price(**Z.PRICE)})
    monkeypatch.setattr(K, "MODEL_ID", Z.MODEL)
    monkeypatch.setattr(K, "documented_profile", lambda *a: {})
    monkeypatch.setattr(K, "run_state", lambda run: tmp_path / "state")
    signed = SimpleNamespace(record=Z.signed_for("reservation:x"))
    broker = Z.start_broker(services.path, lambda *a: None)
    try:
        with pytest.raises(PolicyDenied, match="without the owner's signed review"):
            K._real_model(1.0, "reservation:x-resume-1", None, [], limits_budget=2.0)
        rm = K._real_model(1.0, "reservation:x-resume-1", None, [], limits_budget=2.0, protocol=signed)
        assert rm["transports"] == {"anthropic": rm["broker"].transport} and rm["route"].gateway.secret() == ""
        assert rm["broker"].session.answer["limit_usd"] == 2.0                               # the whole trial's budget, not this generation's
        nothing = {"calls": 0, "upper_usd": 0.0, "uncertain_usd": 0.0}
        assert rm["broker"].report(nothing)["agrees"] and not rm["broker"].report({**nothing, "upper_usd": 0.01})["agrees"]
        assert json.loads((tmp_path / "state" / PC.SESSIONS).read_text()) == {"broker": [rm["broker"].session.answer["session"]]}
        rm["broker"].close()
        assert K._real_model(1.0, "reservation:x", tmp_path / "key", [])["transports"] == {}
    finally:
        broker.close()
