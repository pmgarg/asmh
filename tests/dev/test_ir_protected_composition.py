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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, new_id
from asmh.evals.protocol import project_of
from asmh.security import zones
from asmh.security.toolchain import cache_dir
from asmh.thread.api import EvidenceRejected
from asmh.security.api import Price
from asmh.verify.api import CONTROLLER
from tests.dev import kvm_real_model_trial as K
from tests.dev import protected_composition as PC
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.policy_fixtures import ensure_tools
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_cp33_paid_preflight import HOLDS, ProbeReached, _drive, _route, candidate, policy  # noqa: F401 (fixtures)
from tests.dev.test_evidence import producer, record, signer, verifier  # noqa: F401 (fixtures)

PRJ, OPS = project_of(Z.RESERVATION), new_id("prj")


@pytest.fixture
def services(monkeypatch):
    """Signer and verification controller services of this test's own user (tests/dev/zone_services.py), found where a deployment's are."""
    ensure_tools()
    d = Path(tempfile.mkdtemp(prefix="pc-"))                 # short: the services' socket paths
    path = Z.deployment(d)
    signer, controller = Z.start_signer(path), Z.start_controller(path)
    monkeypatch.setattr(zones, "DEPLOYMENT", path)
    monkeypatch.setattr(PC, "operations_project", lambda: OPS)
    running = SimpleNamespace(path=path, signer=signer, controller=controller, log=d / "s" / "signature-log.jsonl")
    yield running
    running.controller.close()
    running.signer.close()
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
    return tuple(rep["signatures"][k] for k in ("by_signer", "in_own_sessions", "not_by_this_trial", "not_by_this_service"))


def _both(reservation=Z.RESERVATION, policy=Z.BUNDLE["digest"], **kw):
    project = project_of(reservation)
    zone = PC.SignerZone(project=project, operations=OPS, **kw)
    try:
        return zone, PC.ControllerZone(project=project, signer=zone, **Z.under_protocol(reservation, policy=policy), **kw)
    except BaseException:
        zone.close()
        raise


def _again(**kw):
    """A next session; the service notices the end of the last one a moment later."""
    for _ in range(100):
        try:
            return _both(**kw)
        except PolicyDenied:
            time.sleep(0.05)
    return _both(**kw)


def _close(*zoned):
    for z in reversed(zoned):
        z.close()


def _the_daily_job_signs_a_deletion_proof():
    """As tools/data_protection_job.py asks for it, for the project of a trial that waits (owner choice G)."""
    from asmh.security import zones
    from asmh.security.privacy import DELETION_PREDICATE, STATEMENT_TYPE
    from tools import data_protection_job as J
    session = zones.ServiceSession("signer", {"project": None, "lifecycle": sorted({OPS, PRJ})}, doc=zones.deployment(zones.DEPLOYMENT))
    try:
        statement = {"_type": STATEMENT_TYPE, "predicateType": DELETION_PREDICATE,
                     "predicate": {"proof_id": "evd_1", "project_id": PRJ, "reason": "RETENTION", "at": "2026-12-27T00:00:00Z", "records": []},
                     "subject": [{"name": "evd_1", "digest": {"sha256": "0" * 64}}]}
        assert J._session_client(zones, session).sign(PC.LIFECYCLE, json.dumps(statement).encode(), "application/vnd.in-toto+json")["signatures"]
    finally:
        session.close()


@pytest.fixture
def made(services, monkeypatch):
    """One record signed for a run that the service holds as its own; the run itself is tests/dev/test_controller_service.py's."""
    from asmh.verify import controller_service as CS
    signs = {}
    monkeypatch.setattr(CS.EvidencePublisher, "signed", lambda self, run, **kw: [("TO-1", self.producer.produce(signs["record"]))])

    def make(controller, rec=None):
        signs["record"] = rec or record(project_id=PRJ)
        store = controller.service.store()
        SA.show(controller.service, SA.requirement(TVS.REQ, (1,)), obligations={"TO-ADD": [TVS.C1]})
        if not store.inventory(CONTROLLER, purpose="test"):
            store.admit(CONTROLLER, {**TVS.ptest(TVS.C1, TVS.PROT1, "TO-ADD"), "project_id": PRJ}, TVS.PROT1)
        (session,) = [s for s in services.controller._live.values() if getattr(s, "project", None) == PRJ]
        number = new_id("art")
        session._runs[number] = {"run": SimpleNamespace(candidate=SimpleNamespace(commit="c" * 40), results=()), "suite": session.store.suite_digest(),
                                 "published": False, "executed": {}, "omitted": [], "versions": {},
                                 "plan": TVS.plan(task_kind="SYSTEM"), "tasks": None, "candidate_run": None, "usable": set()}
        ((_, envelope),) = controller.service.ask("publish", number=number, requirement_versions={}, attempt_id=new_id("art"),
                                                  suite={"suite_id": "asmh-protected", "digest": session.store.suite_digest()},
                                                  policy_bundle=Z.BUNDLE, created_at="2026-12-27T00:00:00.000Z")
        return envelope
    return make


def test_the_controller_signs_for_its_project_only_and_counts(services, made, producer, tmp_path):  # noqa: F811
    mine_only = {"sessions": tmp_path / "state" / PC.SESSIONS}
    zone, controller = _both(**mine_only)
    mine = record(project_id=PRJ)
    env = made(controller, mine)
    assert zone.verifier.verify_evidence(env).record == mine
    assert controller.report()["mode"] == PC.DEPLOYED and _signed(controller.report()) == (1, 1, 0, 0)
    assert {(k["identity"], k["project_id"]) for k in controller.report()["keys"]} == {(PC.CONTROLLER, PRJ), (PC.LIFECYCLE, OPS), (PC.LIFECYCLE, PRJ)}
    assert set(zone.signer.clients) == {PC.LIFECYCLE} and zone.signer.clients[PC.LIFECYCLE].project_id is None    # for the project a proof names
    with pytest.raises(PolicyDenied):                                     # a record of another project
        made(controller, record(project_id=OPS))
    for who in ("asmh-build-service", PC.CONTROLLER):
        with pytest.raises(PolicyDenied, match="holds no signer client"):
            zone.signer.sign(who, b"{}", "application/vnd.in-toto+json")
    with pytest.raises(EvidenceRejected):                                 # a fixture key's evidence of the same project
        zone.verifier.verify_evidence(producer.produce(mine))
    with pytest.raises(PolicyDenied, match="another session"):            # a second program beside the trial
        PC.SignerZone(project=PRJ, operations=OPS)
    with pytest.raises(PolicyDenied, match="another session"):
        PC.ControllerZone(project=PRJ, signer=zone)
    _close(zone, controller)
    with pytest.raises(AsmhError):
        controller.service.store().suite_digest()
    zone, controller = _again(**mine_only)                                # the next generation
    assert _signed(controller.report()) == (1, 1, 0, 0) and zone.verifier.verify_evidence(env).record == mine
    _close(zone, controller)
    _the_daily_job_signs_a_deletion_proof()                               # V-ZC-03: no evidence, so the waiting trial stays acceptable
    zone, controller = _again(**mine_only)
    assert _signed(controller.report()) == (1, 1, 0, 0)
    assert sum(n for by in controller.report()["signed"].values() for who, n in by.items() if who.startswith(PC.LIFECYCLE)) == 1
    _close(zone, controller)
    other = _again()                                                      # another program, between two generations
    made(other[1])
    _close(*other)
    for _ in range(2):                                                    # V-XA-03: it never goes away again; V-TBB-04: so the trial does not go on
        with pytest.raises(PolicyDenied, match="nothing was spent: this project has evidence that the trial did not ask for.*'by_signer': 2, 'in_own_sessions': 1"):
            _again(**mine_only)


def test_a_trial_does_not_go_on_with_a_signer_older_than_its_evidence(services, made, tmp_path):
    """V-TBB-04: it went on to DONE, and only then its evidence was refused."""
    mine_only, log = {"sessions": tmp_path / PC.SESSIONS}, services.log
    first = _again(**mine_only)                                           # a new trial: nothing is signed yet
    made(first[1])
    _close(*first)
    kept = {p: p.read_bytes() for p in (log, log.with_name(f"{log.name}.count"))}
    second = _again(**mine_only)
    made(second[1])
    _close(*second)

    def signer_with(files):
        services.signer.close()
        for p, raw in files.items():
            p.write_bytes(raw)
        services.signer = Z.start_signer(services.path)
    newest = {p: p.read_bytes() for p in kept}
    signer_with(kept)                                                     # its records are put back from an older backup
    for _ in range(2):
        with pytest.raises(PolicyDenied, match="nothing was spent: the signer's log has fewer signatures.*older copy.*new reservation"):
            _again(**mine_only)
    other = _again(reservation="reservation:another", sessions=tmp_path / "another.json")                    # another project's trial goes on
    _close(*other)
    signer_with(newest)
    _close(*_again(**mine_only))


def test_a_trial_does_not_go_on_when_both_services_forgot_the_same(services, made, tmp_path):
    """V-RAA-01: put back from one backup they agree with each other; the trial went on without an end."""
    mine_only, state = {"sessions": tmp_path / PC.SESSIONS}, services.path.parent

    def put(old, new):
        services.controller.close()
        services.signer.close()
        for name in ("s", "c"):
            shutil.rmtree(new / name, ignore_errors=True)
            shutil.copytree(old / name, new / name, symlinks=True)
        services.signer, services.controller = Z.start_signer(services.path), Z.start_controller(services.path)
    first = _again(**mine_only)
    made(first[1])
    _close(*first)
    put(state, tmp_path / "older")
    _close(*_again(**mine_only))                                          # a generation that only waited
    put(tmp_path / "older", state)
    _close(*_again(**mine_only))                                          # goes on: nothing was lost
    third = _again(**mine_only)
    made(third[1])                                                        # and ends without a word: its process was killed
    _close(*third)
    put(tmp_path / "older", state)
    for _ in range(2):
        with pytest.raises(PolicyDenied, match="nothing was spent: the verification controller has 2 of the 3 tests, results and signatures.*new reservation"):
            _again(**mine_only)
    _close(*_again(reservation="reservation:another", sessions=tmp_path / "another.json"))


@pytest.mark.parametrize("spent, booked, why", [
    ({"own": 0.5}, {"usd": 0.5, "probe_usd": 0.0, "calls": 9, "upper_usd": 0.5}, None),
    ({"own": 0.1}, {"usd": 0.5, "probe_usd": 0.0, "calls": 9, "upper_usd": 0.5}, "name USD 0.1 for its sessions, the trial at least USD 0.5"),
    ({}, {"usd": 0.5, "probe_usd": 0.0, "calls": 9}, "at least USD 0.5"),
    ({"own": 0.1}, {"usd": 0.5, "probe_usd": 0.0, "calls": 9, "upper_usd": 0.5, "uncertain_usd": 0.4}, None),       # one call whose end the trial does not know
    ({"own": 0.9}, {"usd": 0.5, "probe_usd": 0.0, "calls": 9, "upper_usd": 0.5, "problems": ["generation 1 was lost"]}, None),
    ({"by hand": 0.5}, {"usd": 0.5, "probe_usd": 0.0, "calls": 9, "upper_usd": 0.5}, r"\['by hand'\]"),
    ({}, None, None), ({"another": 0.0}, None, r"\['another'\]")])
def test_a_paid_trial_does_not_go_on_with_a_brokers_older_books(spent, booked, why):
    """V-TBB-04, the broker's own: books from a backup name less than the trial has spent, which refused its evidence only at the end."""
    from types import SimpleNamespace

    from tests.dev.trial_accounting import earlier_figures
    b = PC.Broker.__new__(PC.Broker)
    b.session, b.mine = SimpleNamespace(uid=1), SimpleNamespace(ids=["own"])
    b.status = lambda: {"calls": 1, "spent_by_session": spent, "sessions": ["own"]}
    if why is None:
        return PC.require_whole_books(b, earlier_figures(booked))
    with pytest.raises(PolicyDenied, match=f"nothing was spent: .*{why}.*new reservation"):
        PC.require_whole_books(b, earlier_figures(booked))


def test_a_lost_generation_whose_session_the_books_do_not_know_stops_a_paid_trial(services, tmp_path):
    """V-RAA-01: a lost generation keeps no figure of its own, so with books from before it nobody knew what it had spent."""
    from tests.dev.test_zones import Provider
    ask = dict(reservation="reservation:x", project=project_of("reservation:x"), budget_usd=2.0, prices={Z.MODEL: Price(**Z.PRICE)}, protocol_review=Z.signed_for("reservation:x"),
               sessions=tmp_path / PC.SESSIONS)
    books = services.path.parent / "b/spend.json"

    def generation(old=None, **kw):
        if old is not None:
            books.write_bytes(old)
        service = Z.start_broker(services.path, Provider())
        b = PC.Broker(**ask)
        try:
            PC.require_whole_books(b, None, **kw)
        finally:
            b.close()
            service.close()
        return books.read_bytes()
    first = generation()
    generation()                                                          # lost, whatever it spent
    generation(lost=True)                                                 # the books know its session
    generation(first)                                                     # none was lost: what it spent is known from the trial
    with pytest.raises(PolicyDenied, match="a generation of it was lost, and the broker's books do not know the sessions"):
        generation(first, lost=True)


def test_a_killed_trial_does_not_get_back_what_it_spent_after_the_backup(services, tmp_path):
    """V-OAA-01: the backup was made while the trial's paid session was open, so the books that come back know the session but not what it spent then."""
    from asmh.security.broker_zone import spent_by_hand
    from tests.dev.test_zones import Provider
    ask = dict(reservation="reservation:x", project=project_of("reservation:x"), budget_usd=2.0, prices={Z.MODEL: Price(**Z.PRICE)}, protocol_review=Z.signed_for("reservation:x"),
               sessions=tmp_path / PC.SESSIONS)
    state = services.path.parent / "b"
    service = Z.start_broker(services.path, Provider())
    b = PC.Broker(**ask)
    old = {n: (state / n).read_bytes() for n in ("spend.json", "calls.jsonl")}
    service.book.settle("reservation:x", service.book.reserve("reservation:x", 1.5, b.session.answer["session"]), 1.5)
    b.close()                                                             # killed: the trial has no figure
    service.close()
    for n, raw in old.items():
        (state / n).write_bytes(raw)
    spent_by_hand(state, "since-the-backup", 1.5)                         # as restore-services does with --spent-since
    service = Z.start_broker(services.path, Provider())
    try:
        b = PC.Broker(**ask)
        PC.require_whole_books(b, None, lost=True)                        # it goes on, with what is really left
        assert b.session.answer["spent_usd"] == 1.5
        with pytest.raises(PolicyDenied, match="leaves no room"):
            service.book.reserve("reservation:x", 0.6, "s")
        b.close()
    finally:
        service.close()


def test_a_signer_or_controller_that_starts_again_and_a_lost_answer_change_nothing(services, made, tmp_path, monkeypatch):
    """V-XA-02: both made a correct trial's count differ, so its evidence was refused."""
    from asmh.security import signer_server
    mine_only = {"sessions": tmp_path / PC.SESSIONS}
    zone, controller = _both(**mine_only)
    made(controller)
    real, lost = signer_server.sign_via_mtls, []

    def loses(*a, **kw):
        got = real(*a, **kw)
        if not lost:
            lost.append(got)
            raise TimeoutError("the answer did not arrive")
        return got
    monkeypatch.setattr(signer_server, "sign_via_mtls", loses)
    env = made(controller)                                                # signed twice, received once
    assert lost and zone.verifier.verify_evidence(env) and _signed(controller.report()) == (3, 2, 0, 0)

    def start_again(name, start):
        getattr(services, name).close()
        threading.Timer(1.0, lambda: setattr(services, name, start(services.path))).start()
    start_again("signer", Z.start_signer)
    env = made(controller)                                                # the service waits for the signer and opens a session of its own again
    assert zone.renewed(zone.session) and zone.verifier.verify_evidence(env) and _signed(controller.report()) == (4, 3, 0, 0)
    start_again("controller", Z.start_controller)
    assert controller.service.store().suite_digest() and len(controller.mine.ids) == 2      # the trial waits for the controller
    made(controller)
    got = controller.report()
    assert _signed(got) == (5, 4, 0, 0) and got["signatures"]["not_by_this_service"] == 0
    _close(zone, controller)
    later = _again(**mine_only)
    assert _signed(later[1].report()) == (5, 4, 0, 0)
    _close(*later)


def test_a_broker_that_starts_again_and_a_late_answer_leave_the_books_agreeing(services, tmp_path, monkeypatch):
    """V-XA-02, 07: over all generations; and what another program spent on the reservation never goes away."""
    from asmh.security import gateway as G
    from tests.dev.test_zones import Account, Provider, _answer, _body
    provider, prices = Provider(), {Z.MODEL: Price(**Z.PRICE)}
    ask = dict(reservation="reservation:x", project=project_of("reservation:x"), budget_usd=2.0, prices=prices, protocol_review=Z.signed_for("reservation:x"))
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
        for tiny in (2.8e-05, 0.0):                                       # V-ZC-04: no rounding hides a foreign call, whatever it cost
            spent = {"calls": 0, "spent_by_session": {**dict.fromkeys(b.mine.ids, 0.0), b.mine.ids[0]: 0.009, "another": tiny}}
            monkeypatch.setattr(b, "status", lambda spent=spent: spent)
            got = b.report({**booked, "calls": 1000})
            assert not got["agrees"] and got["foreign_sessions"] == ["another"], got
            del spent["spent_by_session"]["another"]
            assert b.report({**booked, "calls": 1000})["agrees"]
    finally:
        b.close()
        service.close()


@pytest.mark.parametrize("in_force", [True, False])
def test_a_protected_trial_signs_with_the_zone_and_a_paid_one_needs_the_qualification(tmp_path, services, producer, verifier,  # noqa: F811
                                                                                      monkeypatch, policy, qualified, in_force):  # noqa: F811
    qualified.update(in_force=in_force, problems=[] if in_force else ["no signed qualification result"])
    exc, seen, report, rec = _drive(tmp_path, producer, verifier, monkeypatch, real_model=_route(tmp_path), status=HOLDS, policy=policy,
                                    acceptance=acceptance(tmp_path))
    signing = report["evidence_signing"]
    assert signing["mode"] == PC.DEPLOYED and signing["project_id"] == rec["project_id"]          # the zone's key is the trial's
    assert _signed(signing)[2] == 0
    kept = json.loads((tmp_path / "s" / PC.SESSIONS).read_text())
    assert kept["controller"] == signing["signatures"]["own_sessions"] and kept["signer"]
    _close(*_again(reservation=rec["reservation"]))                                                    # the trial's session ended with it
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
    from tests.dev import owner_policy, owner_protocol
    key = tmp_path / "key"
    key.write_text("none")
    for k, v in {"ASMH_MODEL_BUDGET_USD": "1", "ASMH_LEDGER_RUN": "reservation:x", "ASMH_MODEL_KEY_FILE": str(key),
                 "ASMH_BENCH_ARTEFACTS": str(tmp_path), "ASMH_TRIAL_ROOTFS": str(tmp_path / "r")}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(RG, "require_gate_pass", lambda **kw: None)
    monkeypatch.setattr(owner_policy, "owner_signed_policy", lambda: (None, None, {}))
    monkeypatch.setattr(owner_protocol, "owner_signed_protocol", lambda run: None)      # tests/dev/test_owner_protocol.py
    monkeypatch.setattr(PC, "ServiceExecutor", lambda: object())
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


@pytest.mark.parametrize("driver", ["paid", "free"])
def test_a_trial_that_has_spent_most_of_its_budget_is_resumed(services, tmp_path, monkeypatch, qualified, driver, runner_key_file):  # noqa: F811
    """V-P1B-01: both drivers as the workflow starts a resume (ASMH_MODEL_BUDGET_USD is what the trial has left), with the real services."""
    from asmh.evals import replay_gate as RG
    from tests.dev import kvm_real_protected_e05 as E, owner_policy, owner_protocol
    from tests.dev.test_cp20_trial_identity import suspended
    monkeypatch.setenv("ASMH_TOOL_CACHE", str(cache_dir()))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    for name in ("ASMH_MODEL_KEY_FILE", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    for k, v in {"ASMH_BENCH_ARTEFACTS": str(tmp_path), "ASMH_TRIAL_ROOTFS": str(tmp_path / "r"), "ASMH_RUN_STATE_ROOT": str(tmp_path / "rs")}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(RG, "require_gate_pass", lambda **kw: None)
    monkeypatch.setattr(owner_policy, "owner_signed_policy", lambda: (None, None, {}))
    signed_for = []
    monkeypatch.setattr(owner_protocol, "owner_signed_protocol", lambda run: signed_for.append(run.budget_usd) or SimpleNamespace(
        record=Z.signed_for(run.reservation)))
    for name in ("_governance_register", "require_protected_runner", "require_product_vm"):
        monkeypatch.setattr(K, name, lambda *a, **kw: None)
    monkeypatch.setattr(K, "model_prices", lambda: {Z.MODEL: Price(**Z.PRICE)})
    for where in (PC, E):
        monkeypatch.setattr(where, "with_deployed_keys", lambda use: None)
    monkeypatch.setattr(E, "acceptance_for", lambda reservation: {"name": "E05"})
    monkeypatch.setattr(PC, "require_sandbox_proof", lambda c: {})
    monkeypatch.setattr(PC, "demonstrate_boundaries", lambda: {})
    monkeypatch.setattr(zones, "separation_problems", lambda *a, **kw: [])
    monkeypatch.setattr(services.controller.executor, "identity", lambda: {"isolation": "MICROVM"}, raising=False)
    services.controller.qa_signers = tmp_path / "qa.json"

    class Opened(Exception):
        pass

    def opened(**kw):
        raise Opened(kw["budget"])
    monkeypatch.setattr(K, "drive_trial", opened)
    broker = Z.start_broker(services.path, lambda *a: None)
    broker.upstream = "api.anthropic.com:443"

    def start(name, allowance):
        monkeypatch.setenv("ASMH_LEDGER_RUN", f"{name}-resume-1")
        monkeypatch.setenv("ASMH_MODEL_BUDGET_USD", repr(allowance))
        if driver == "paid":
            K._drive(None, None, None, None, tmp_path, monkeypatch, "pi", acceptance={"name": "E07"})
        else:
            E.test_one_protected_free_trial_in_microvms(None, None, None, None, tmp_path, "pi", monkeypatch)
    try:
        broker.book.total = 100.0
        for n, spent in enumerate((0.0, 1.5, 2.5, 4.0, 4.9)):
            name = f"reservation:t{n}"
            suspended(K.run_state(name), budget=5.0, charged=spent, reservation=name)
            broker.book.open(name, 5.0, scope={"project": project_of(name), "execution": Z.signed_for(name)["body"]["scope"][0]["execution"]})
            broker.book.settle(name, broker.book.reserve(name, spent, "s1"), spent)
            with pytest.raises(Opened, match=str(round(5.0 - spent, 6))):
                start(name, round(5.0 - spent, 6))
            assert broker.book._rows[name]["limit"] == 5.0
        assert signed_for == [5.0] * 5
        with pytest.raises(PolicyDenied, match="leave USD 0.1000 .* wants USD 0.5: start it again with a budget of at most USD 0.10"):
            start("reservation:t4", 0.5)                                   # the broker knows of more than the trial does
        with pytest.raises(Opened):                                        # and the way on that the refusal names
            start("reservation:t4", 0.09)
    finally:
        broker.close()


def test_evidence_of_a_protected_run_is_accepted_only_with_all_of_it():
    good = {"evidence_signing": {"mode": PC.DEPLOYED, "project_id": PRJ,
                                 "keys": [{"identity": PC.CONTROLLER, "project_id": PRJ, "keyid": "k", "status": "ACTIVE"}],
                                 "signatures": {"by_signer": 3, "in_own_sessions": 3, "not_by_this_service": 0, "not_by_this_trial": 0}},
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
    unlogged = json.loads(json.dumps(good))                          # evidence that the signer did not sign
    unlogged["evidence_signing"]["signatures"].update(by_signer=2)
    elsewhere = json.loads(json.dumps(good))
    elsewhere["evidence_signing"]["signatures"].update(not_by_this_service=1)
    uncounted = json.loads(json.dumps(good))
    del uncounted["evidence_signing"]["signatures"]
    for bad in (foreign, unlogged, elsewhere, uncounted, {**good, "separation": {"problems": ["sudo"]}}, {**good, "separation": None}, {**good, "sandbox_proof": {}},
                {**good, "sandbox_proof": {"commit": "c2", "conclusion": "success"}}, {**good, "broker": {"agrees": False}},
                {k: v for k, v in good.items() if k != "broker"},
                {**good, "evidence_signing": {**good["evidence_signing"], "mode": PC.TEST_KEYS}}, other, {**good, "security_boundaries": {}},
                {k: v for k, v in good.items() if k != "evidence_signing"}, {**good, "verifier_qualification": {"in_force": False}},
                {**good, "verifier_qualification": {}}, {**good, "protocol_review": {"key": "SYNTHETIC"}},
                {**good, "data_admission": {"key": "SYNTHETIC (made by the driver)", "problems": []}},
                {**good, "data_admission": {"key": "GOVERNANCE", "problems": ["expired"]}}, {**free, "data_admission": {}},
                {**free, "protocol_review": {"key": "SYNTHETIC (labelled free development run)"}}):
        assert len(PC.evidence_problems(bad)) == 1, bad


def _owner_signs_tier_1(monkeypatch, F, folder):
    """The tests of the design compiler's tier 1 obligations are a person's to decide under the packaged protocol. The scripted reviewer's unsigned yes
    counts for nothing with the service (DEC28-01), so the owner signs for each, with the command that questions.json shows. -> what was signed"""
    from asmh.sched.owner_operations import OwnerOperations
    from tests.dev.owner_signing import owner_register
    plain, signed = F._Phase2Reviewer.decide, []

    def decide(self, a):
        subject, cp, project = a.get("subject") or {}, self.p.cp, a["project_id"]
        if a.get("kind") != "TEST_REVIEW" or not cp.protected_store_of(project).review_facts(
                CONTROLLER, subject["id"], purpose="scripted trial test review")["obligation_id"].startswith("TO-U-"):
            return plain(self, a)
        assert self.op.decide(a) is None                                  # the operator's rule leaves it to a person
        row = next((t for t in cp.test_reviews.needs(project) if t["test"] == subject["id"]), None)
        assert row is not None, "the owner is not asked to sign a test that only a person may accept"
        if cp.owner_operations is None:
            cp.owner_operations = OwnerOperations(cp, folder, trust_of=owner_register, clock=lambda: datetime.now(timezone.utc))
            cp.directory.principals[SA.owner_key()[1].identity] = {"kind": "human", "roles": ["owner", "reviewer"]}    # as ApprovalReviewPort does
        inbox, now = cp.owner_operations.dir / project, datetime.now(timezone.utc)
        inbox.mkdir(parents=True, exist_ok=True)
        (inbox / f"{row['test']}.json").write_text(json.dumps(SA.signed_operation({
            "capability": "PROTECTED_TEST", "operation": "accept", "projects": [project], "decision_ref": "CR-0093", "nonce": new_id("evt"),
            "target": {"test": row["test"], "digest": row["digest"], "reason": "I read it"}, "granted_at": now.isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat()})))
        (line,) = cp.owner_operations.step(project)
        assert "applied" in line, line
        signed.append(row["test"])
        return None                                                  # the owner's signature granted it, not the conductor
    monkeypatch.setattr(F._Phase2Reviewer, "decide", decide)
    return signed


def _a_person_signs(monkeypatch, F, folder, answered):  # noqa: N803
    """The scripted reviewer hands what the service must see signed to the runner's own channel, where the owner answers with their key."""
    from asmh.evals import approval_review as AR
    from tests.dev.owner_signing import owner_register
    plain, ports = F._Phase2Reviewer.decide, {}

    def decide(self, a):
        if (a.get("subject") or {}).get("type") not in ("constraint", "constraint_check", "design_mapping"):
            return plain(self, a)
        port = ports.setdefault("it", AR.RunnerApprovalReviewer(self.p, SimpleNamespace(decide=lambda _a: None), folder, owner_register(), log=lambda _line: None))
        assert port.decide(a) is None
        packet, (entry, cred, _path) = json.loads((folder / a["id"] / AR.PACKET_FILE).read_text()), SA.owner_key()
        self.p.cp.directory.principals[cred.identity] = {"kind": "human", "roles": ["owner", "reviewer"]}      # as ApprovalReviewPort does, whichever question comes first
        body = AR.decision_body(packet, "APPROVE", identity=cred.identity, role=entry["role"], key_id=cred.key_id)
        (folder / a["id"] / AR.DECISION_FILE).write_text(json.dumps(AR.sign_decision(body, cred, lambda _shown: AR.confirmation_phrase(body))))
        answered.append(a["subject"]["type"])
        port.decide(a)
        assert not port.refused, port.refused
    monkeypatch.setattr(F._Phase2Reviewer, "decide", decide)


def _whole_trial(tmp_path, services, base_registry, monkeypatch, *, done=True, rounds=120):  # noqa: F811
    """A scripted trial with both services -> its platform, its record, the evidence and what a person signed beside tests and requirements; every
    signature of it is one of the verification controller's service."""
    from asmh.core.api import InMemoryStateStore
    from tests.dev import test_integration_flow as F
    signed, answered = _owner_signs_tier_1(monkeypatch, F, tmp_path / "owner"), []
    _a_person_signs(monkeypatch, F, tmp_path / "approvals", answered)
    from tests.dev.methods_signed import OwnerSignsMethods
    zone, controller = _both(policy=base_registry.active()[0].ref()["digest"])
    evidence = F.Evidence(controller.producer, zone.verifier, tmp_path)
    review = SA.owner_signs(monkeypatch, tmp_path / "requirement-review")
    for who in review.principals.values():                             # as the attended port names them (ApprovalReviewPort.principals)
        who["roles"] = sorted({*who["roles"], "reviewer"})
    try:
        p, rec, op, _ = F.trial(InMemoryStateStore(), evidence=evidence, rounds=rounds, work=tmp_path / "w", merges=True,
                                 clock=F.Clock(datetime.now(timezone.utc)),     # the service asks its own clock whether an approval has run out
                                 policy_registry=base_registry, project_id=PRJ, verification_service=controller.service,
                                 human=lambda op: OwnerSignsMethods(op, tmp_path / "methods"), requirement_review=review)
        assert p.prj == PRJ and (rec.outcome == "DONE") is done, (rec.outcome, rec.blockers, rec.errors, sorted({str(a["action"])[:300] for a in rec.actions[-60:]}),
                                                                 [d.reason for d in op.log if d.decision == "DENY"][-3:])
        assert signed and not [e for e in rec.errors if e.get("unexpected")], rec.errors
        log = [json.loads(line) for line in services.log.read_text().splitlines()]
        assert len(log) > 3 and {(e["result"], e["requester"], e["project_id"]) for e in log} == {("SIGNED", PC.CONTROLLER, PRJ)}
        assert _signed(controller.report()) == (len(log), len(log), 0, 0)
        return SimpleNamespace(p=p, rec=rec, evidence=evidence.store(PRJ).all_evidence(), answered=answered)
    finally:
        evidence.close()
        _close(zone, controller)


def _of_gates(w):
    """{gate item, or scope: outcomes} of the signed evidence of merge trees."""
    out: dict = {}
    for r in w.evidence:
        if r["test_suite"]["suite_id"] in ("asmh-constraints", "asmh-architecture-checks", "asmh-quality-targets", "asmh-trace-validation"):
            out.setdefault((r["subject"].get("gate_item") or {"item": r["scope"]})["item"], []).append(r["result"]["outcome"])
    return out


def test_a_whole_trial_is_verified_and_signed_by_the_service(tmp_path, services, base_registry, monkeypatch):
    """Every signature of a finished trial (verification, gates, whole product, integration) is one of the verification controller's service."""
    w = _whole_trial(tmp_path, services, base_registry, monkeypatch)
    got = _of_gates(w)
    assert "design_mapping" in w.answered and {"ARC-1", "ARC-3", "QLT-1", "TRACE_VALIDATION", "REQ-2", "ARC-2"} <= set(got)
    assert got["TRACE_VALIDATION"][-1] == got["REQ-2"][-1] == "PASS"


def _with(monkeypatch, *constraints, target=None):
    """The scripted elicitation proposes ``constraints`` too, and one non-functional requirement with ``target``."""
    from tests.dev import test_integration_flow as F
    elicit = F.TRIAL_SCRIPT["ELICITATION"]

    def more(p, t):
        nfr = target and [("requirement.draft", "artifact", {
            "title": "Quality", "statement": "The service meets its quality target.", "kind": "NON_FUNCTIONAL", "priority": "MANDATORY",
            "quality_characteristic": target[0], "target": target[1], "source_refs": F._cite(p, "S4"), "assumption_ids": [], "acceptance_criteria": [
                {"given": "the service is ready", "when": "a client sends GET /health", "then": 'the response is HTTP 200 with JSON body {"status": "UP"}'}]})]
        return [*[("constraint.add", "artifact", dict(c)) for c in constraints], *(nfr or []), *elicit(p, t)]
    monkeypatch.setitem(F.TRIAL_SCRIPT, "ELICITATION", more)


def _decides_on_layers(monkeypatch, checks):
    """An architecture decision with ``checks`` is accepted while the trial is at its design."""
    from tests.dev import test_integration_flow as F
    from tests.dev.test_p2_lane_b_composed import Flow
    plain, made = F.trial, []

    def owner(p):
        def step(pid):
            if made or p.state("project", pid) != "DESIGN":
                return []
            made.append(Flow.adr(SimpleNamespace(p=p), checks))
            return ["architecture decision accepted"]
        return {"architect": step}
    monkeypatch.setattr(F, "trial", lambda *a, **kw: plain(*a, extra_workers=owner, **kw))
    return made


def test_a_whole_trial_with_rules_targets_and_constraints_ends_done(tmp_path, services, base_registry, monkeypatch):
    """Before, the plane had nobody to sign the evaluation of a constraint, and no task of such a project merged. The owner accepts a rule and a
    check that a person makes, and makes that check, with their key; an architecture decision names its layers and a requirement its target. The
    service evaluates all of them itself and signs PASS for each before the merge."""
    from tests.dev.test_p2_lane_b_composed import LAYERS, MANUAL, NO_PICKLE
    _with(monkeypatch, NO_PICKLE, MANUAL, target=("performance efficiency", "p95 health latency <= 5000 ms"))
    made = _decides_on_layers(monkeypatch, [{"kind": "LAYERING", "ref": LAYERS}])
    w = _whole_trial(tmp_path, services, base_registry, monkeypatch)
    assert made and w.answered.count("constraint") == 2 and "constraint_check" in w.answered
    said = [r["result"] for r in w.evidence if r["scope"] == "CONSTRAINTS"]
    # undecided until the person made their check, and signed as that; then a PASS
    assert said[-1]["outcome"] == "PASS" and {r["outcome"] for r in said} == {"UNVERIFIABLE", "PASS"} and all(r["details"].startswith("2 accepted constraints on the merge into ") for r in said)
    got = _of_gates(w)
    assert {got[i][-1] for i in ("ARC-1", "QLT-1", "TRACE_VALIDATION", "REQ-2")} == {"PASS"}, got


@pytest.mark.parametrize("what, item", [("constraint", "CONSTRAINTS"), ("target", "QLT-1"), ("rule", "ARC-1")])
def test_a_whole_trial_whose_product_fails_a_signed_evaluation_never_merges(tmp_path, services, base_registry, monkeypatch, what, item):
    """The product passes every protected test. What it breaks is an accepted constraint (it imports json), a target no version of it can meet, or
    an accepted architecture rule (CR-0078): the service signs FAIL, and nothing of it is merged."""
    from tests.dev.test_p2_lane_b_composed import NO_PICKLE
    if what == "rule":                                               # server imports calc
        _decides_on_layers(monkeypatch, [{"kind": "LAYERING", "ref": "json:" + json.dumps({"layers": [
            {"name": "core", "modules": ["calc"]}, {"name": "service", "modules": ["server"]}]})}])
    elif what == "constraint":
        _with(monkeypatch, {**NO_PICKLE, "statement": "Product code never imports json.", "checker": {"name": "import_check", "params": {"module": "json"}}})
    else:
        _with(monkeypatch, target=("maintainability", "source size <= 0.000001 MB"))
    w = _whole_trial(tmp_path, services, base_registry, monkeypatch, done=False, rounds=60)
    got = _of_gates(w)
    assert got.get(item) and set(got[item]) == {"FAIL"}, (got, w.rec.outcome, w.rec.blockers)
    assert not [r for r in w.evidence if r["scope"] == "INTEGRATION" and r["result"]["outcome"] == "PASS"]
    merges = w.p.listing("record:merge_request")
    assert not [m for m in merges if (m.data.get("reconciliation") or {}).get("merge_commit") or m.data.get("status") == "MERGED"], [dict(m.data) for m in merges]


def test_the_protected_free_run_takes_the_owners_protocol_and_admission_too():
    """Owner decisions 4 and 21: both before its trial opens or its data are used, as in a paid run (kvm_real_protected_e05.py, KVM only)."""
    import inspect

    from tests.dev import kvm_real_protected_e05 as E
    text = inspect.getsource(E.test_one_protected_free_trial_in_microvms)
    assert text.index("owner_signed_protocol(PaidRun(K.base_reservation(ledger_run), whole,") < text.index("K.drive_trial(")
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
        with pytest.raises(PolicyDenied, match="the controller service opens .*(register of QA signers|runs candidates as)"):
            PC.require_zones(**ask)
        monkeypatch.setattr(services.controller.executor, "identity", lambda: {"isolation": "MICROVM"}, raising=False)
        with pytest.raises(PolicyDenied, match="knows no register of QA signers"):
            PC.require_zones(**ask)
        services.controller.qa_signers = tmp_path / "qa-signers.json"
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
            m.setattr(services.controller.calls, "where", lambda real=services.controller.calls.where: {**real(), "address": ["127.0.0.1", 9]})
            with pytest.raises(PolicyDenied, match="the signer service opens a session but does not serve it.*the controller service opens.*the "
                                                   "broker service opens"):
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
