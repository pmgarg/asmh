"""NFR-PR-02, NFR-PR-03 (LLD C19.4) for what the verification controller's service keeps (owner decision I): the protected tests, what they
printed, the QA manifests. The daily job of the control plane asks, the service decides by its own clock and period, and gives a receipt.

Trusts: the service's own ledger, clock and key file; the plane's word that no legal hold is on a scope. Probes: too early, a shorter
period, a clock nobody vouches for, another project, work in progress, a crash in between, a repeated call, a service that does not answer,
keys that come back, a key file that is absent, short, open to others or a link."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, new_id
from asmh.evals import standing_maintenance as SM
from asmh.verify import controller_orders as orders
from asmh.verify import controller_retention as R
from asmh.verify.protected_persist import store_path
from asmh.verify.api import CONTROLLER, VerificationService
from asmh.verify.controller_service import _Look
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev.test_retention_of_waiting_trials import _events, _waiting, inventory, opened  # noqa: F401
from tests.dev.test_vub_data_protection import _box, _hold_file

DAY = 86400.0


class Session:
    """What a session of the service is to these calls, without its transport and its signer."""

    def __init__(self, service, project):
        from asmh.verify.controller_service import ControllerSession
        self.real = ControllerSession.__new__(ControllerSession)
        import threading
        self.real.service, self.real.project, self.real._operator = service, project, threading.local()
        self.real._slots = threading.BoundedSemaphore(4)
        self.status = orders.prepare(service, project)
        R.prepare(service, project)
        self.real.reload()

    @property
    def store(self):
        return self.real.store


@pytest.fixture
def svc():
    d = Path(tempfile.mkdtemp(prefix="vr-"))
    path = Z.deployment(d)
    s = SimpleNamespace(root=d, key=d / "seal.key", path=path, days=0.0, why=None, now=None)

    def start():
        s.now = Z.start_controller(path, executor=SimpleNamespace(identity=dict))
        s.now.clock, s.now.clock_check = lambda: time.time() + s.days * DAY, lambda: s.why
        return s.now
    s.start = start
    s.look = lambda project: VerificationService(lambda name, body: _Look(s.now).call(name, body), project)
    s.restart = lambda: (s.now.close(), s.start())
    start()
    yield s
    s.now.close()
    shutil.rmtree(d, ignore_errors=True)


def _fill(service, project):
    s = Session(service, project)
    handles = [s.store.admit(CONTROLLER, {**TVS.ptest(c, b, o), "project_id": project}, b, critical=False, approved_criteria=[TVS.C1, TVS.C2],
                             obligation={"id": o, "criteria": [c], "contract": {"polarity": "POSITIVE"}})
               for c, b, o in ((TVS.C1, TVS.PROT1, "TO-ADD"), (TVS.C2, TVS.PROT2, "TO-MUL"))]
    service.details.append(project, {"run": "vrun_1", "candidate": "c", "results": [{"detail": "assert 41 == 42"}]})
    service.qa.append(project, {"manifest": {"checks": ["secret check"]}})
    return s, handles


def _scope(client, cls="TEST_DATA"):
    return next(s for s in client.holdings()["keys"] if s.startswith(cls))


def test_the_plane_sees_what_is_kept_and_nothing_of_its_content(svc):
    prj, other = new_id("prj"), new_id("prj")
    _fill(svc.now, prj)
    _fill(svc.now, other)
    got = svc.look(prj).holdings()
    assert {(store, cls) for store, cls, *_ in got["items"]} == {("verification controller: protected tests", "TEST_DATA"),
                                                                  ("verification controller: logs", "EVIDENCE_AUDIT")}
    assert len(got["items"]) == 4 and other not in json.dumps(got) and "secret" not in json.dumps(got) and len(got["keys"]) == 2
    assert svc.look(new_id("prj")).holdings() == {"items": [], "keys": [], "undated": {}, "periods": {}, "status": None}
    s = Session(svc.now, prj).real
    with pytest.raises(PolicyDenied, match="own project"):
        R.holdings(s, project=other)
    with pytest.raises(PolicyDenied, match="own project"):
        R.end_scope(s, project=other, scope="TEST_DATA/d2020-01-01", days=365)


def test_a_scope_ends_when_its_period_is_over_by_the_services_clock(svc):
    prj = new_id("prj")
    _fill(svc.now, prj)
    c = svc.look(prj)
    tests, scope = _scope(c), None
    for svc.days in (0, 300):
        with pytest.raises(PolicyDenied, match="not over by the clock"):
            c.end_scope(tests, 365)
    svc.days = 366
    with pytest.raises(PolicyDenied, match="OWNER: TEST_DATA is kept for 365 days here, not 30"):
        c.end_scope(tests, 30)
    with pytest.raises(PolicyDenied, match="not over"):
        c.end_scope(tests, 400)                                                     # a longer period of the project counts
    svc.why = "the clock is not synchronised"
    with pytest.raises(Unavailable, match="not synchronised"):
        c.end_scope(tests, 365)
    svc.why = None
    assert len(c.holdings()["items"]) == 4 and _scope(c) == tests                   # nothing was touched so far (to open a test is to use it)
    svc.days = 366 + 1
    receipt = c.end_scope(tests, 365)
    assert receipt["records"] == {"verification controller: protected tests": 2}
    assert receipt["destroyed"]["data_keys_destroyed"] == 1 and receipt["emptied"] is True
    assert c.end_scope(tests, 365) == receipt and tests not in c.holdings()["keys"]                              # repeated: the same receipt
    assert [k.split("/")[0] for k in c.holdings()["keys"]] == ["EVIDENCE_AUDIT"]
    for scope in ("SPEC/state-1", "TEST_DATA", "NOTHING/d2020-01-01", "TEST_DATA/../x", 3):
        with pytest.raises(ValidationError):
            c.end_scope(scope, 3650)


@pytest.mark.parametrize("off", [-400, 500])
def test_what_the_service_wrote_with_a_wrong_clock_counts_from_when_it_is_right(svc, off):
    """V-ZB-03: behind, the first job after the correction would have ended it at once; ahead, it stayed longer by as much."""
    prj = new_id("prj")
    svc.days, svc.why = off, "the clock is not synchronised"
    _fill(svc.now, prj)
    c = svc.look(prj)
    tests = _scope(c)
    assert c.holdings()["undated"][tests] is None
    svc.days, svc.why = 0, None
    assert abs(c.holdings()["undated"][tests] - time.time()) < 60
    svc.restart()
    svc.days = 363
    with pytest.raises(PolicyDenied, match="not over by the clock"):
        c.end_scope(tests, 365)
    svc.days = 365
    assert c.end_scope(tests, 365)["records"] == {"verification controller: protected tests": 2}


def test_nothing_of_an_ended_scope_opens_again_after_a_restart_and_the_project_goes_on(svc):
    prj = new_id("prj")
    _fill(svc.now, prj)
    c, copy = svc.look(prj), svc.root / "copy"
    shutil.copytree(svc.root / "c/kms", copy)
    svc.days = 2556
    for scope in list(c.holdings()["keys"]):
        c.end_scope(scope, {"TEST_DATA": 365, "EVIDENCE_AUDIT": 2555}[scope.split("/")[0]])
    assert c.holdings()["keys"] == []
    svc.restart()
    s = Session(svc.now, prj)
    assert s.store.inventory(CONTROLLER, purpose="t") == [] and list(svc.now.details.read(prj)) == [] and list(svc.now.qa.read(prj)) == []
    assert [e["kind"] for e in svc.now.entries(prj)] == ["BEGUN"] + ["RETENTION_INTENT", "RETENTION"] * 2
    svc.now.close()                                                                 # OLDER COPY: the key file from before
    shutil.rmtree(svc.root / "c/kms")
    shutil.copytree(copy, svc.root / "c/kms")
    svc.start()
    assert len(svc.look(prj).holdings()["keys"]) == 2 and list(svc.now.details.read(prj)) != []                 # nobody has asked for the project yet
    Session(svc.now, prj)
    assert list(svc.now.details.read(prj)) == []                                    # withheld on the ledger's word
    for scope in svc.look(prj).holdings()["keys"]:
        svc.look(prj).end_scope(scope, 2555)
    assert svc.look(prj).holdings()["keys"] == []
    svc.days = 0
    _fill(svc.now, new_id("prj"))


@pytest.mark.parametrize("at", ["destroy_scope", "retire_store"])
def test_a_deletion_that_was_cut_off_is_finished_by_the_next_session(svc, monkeypatch, at):
    prj = new_id("prj")
    _fill(svc.now, prj)
    scope = _scope(svc.look(prj))
    svc.days = 400

    class Killed(BaseException):
        pass

    def killed(*_a, **_k):
        raise Killed()
    with monkeypatch.context() as m:
        m.setattr(*((svc.now.kms, at) if at == "destroy_scope" else (R, at)), killed)
        with pytest.raises(Killed):
            svc.look(prj).end_scope(scope, 365)
    svc.restart()
    assert Session(svc.now, prj).store.inventory(CONTROLLER, purpose="t") == []
    assert [e["kind"] for e in svc.now.entries(prj)] == ["BEGUN"] + ["RETENTION_INTENT", "RETENTION"] and scope not in svc.look(prj).holdings()["keys"]


def test_nothing_ends_under_work_that_runs(svc):
    prj = new_id("prj")
    s, _ = _fill(svc.now, prj)
    scope = _scope(svc.look(prj))
    svc.days = 400
    with svc.now.holding(prj, "a session"), pytest.raises(PolicyDenied, match="another session"):
        svc.look(prj).end_scope(scope, 365)
    s.real._slots.acquire()
    with pytest.raises(Unavailable, match="runs"):
        R.end_scope(s.real, project=prj, scope=scope, days=365)
    s.real._slots.release()
    assert R.end_scope(s.real, project=prj, scope=scope, days=365)["emptied"] is True
    assert s.store.inventory(CONTROLLER, purpose="t") == []                         # the open session has none of it in memory
    with svc.now.holding(prj, "x"):                                                 # and what it took is free again
        assert s.real._slots.acquire(blocking=False)


@pytest.mark.parametrize("days, ok", [({}, True), ({"TEST_DATA": 90}, True), ({"TEST_DATA": 0}, False), ({"TEST_DATA": True}, False),
                                      ({"X": 5}, False), ([], False)])
def test_the_owners_file_may_name_a_shorter_period(svc, days, ok):
    doc = json.loads(svc.path.read_text())
    doc["controller"]["retention_days"] = days
    svc.path.write_text(json.dumps(doc))
    if not ok:
        with pytest.raises(ValidationError, match="retention_days"):
            Z.start_controller(svc.path, executor=SimpleNamespace(identity=dict))
        return
    svc.restart()
    prj = new_id("prj")
    _fill(svc.now, prj)
    svc.days = 95
    if days:
        assert svc.look(prj).end_scope(_scope(svc.look(prj)), 90)["days"] == 90
    else:
        with pytest.raises(PolicyDenied, match="OWNER"):
            svc.look(prj).end_scope(_scope(svc.look(prj)), 90)


def test_the_longer_of_the_deployments_period_and_the_projects_counts(svc):
    """V-YBB-02: the refusal of 365 days told the owner to write what was already in the file, and nothing ever ended."""
    svc.now.retention_days = {"TEST_DATA": 730}
    prj = new_id("prj")
    _fill(svc.now, prj)
    c = svc.look(prj)
    scope = _scope(c)
    assert c.holdings()["periods"] == {scope: 730}
    for svc.days in (366, 728):
        with pytest.raises(PolicyDenied, match="not over by the clock.*730 days"):
            c.end_scope(scope, 365)
    svc.days = 731
    with pytest.raises(PolicyDenied, match="not over by the clock.*800 days"):
        c.end_scope(scope, 800)
    shutil.copytree(svc.root / "c/kms", svc.root / "copy")
    receipt = c.end_scope(scope, 365)
    assert receipt["days"] == 730 and scope not in c.holdings()["keys"] and c.holdings()["periods"] == {}
    svc.now.retention_days = {"TEST_DATA": 3000}                                    # what has ended stays ended: the same receipt
    assert c.end_scope(scope, 365) == receipt
    shutil.copyfile(svc.root / "copy/kms.sqlite", svc.root / "c/kms/kms.sqlite")      # OLDER COPY of the keys: ended again, by the period of then
    assert scope in c.holdings()["keys"] and c.end_scope(scope, 800)["days"] == 730 and scope not in c.holdings()["keys"]


# ------------------------------------------------------------------------------------------------ the key on the custody volume
def test_a_copy_of_the_data_volume_opens_nothing_without_the_key_file(svc, tmp_path):
    from asmh.security.api import Kms, KeyUnavailable
    prj = new_id("prj")
    _fill(svc.now, prj)
    svc.now.close()
    assert not (svc.root / "c/seal.key").exists()
    with pytest.raises(KeyUnavailable, match="master key"):
        Kms(svc.root / "c/kms/kms.sqlite")
    svc.key.write_bytes(os.urandom(32))
    with pytest.raises(KeyUnavailable, match="another master key"):
        svc.start()


@pytest.mark.parametrize("how, why", [("absent", "cannot be read"), ("short", "32 bytes"), ("long", "32 bytes"), ("empty", "32 bytes"),
                                      ("readable by others", "alone"), ("a link", "cannot be read"), ("a folder", "cannot be read")])
def test_a_key_file_that_is_not_the_services_own_is_refused(svc, tmp_path, how, why):
    k = svc.key
    if how == "readable by others":
        k.chmod(0o640)
    elif how in ("absent", "a link", "a folder"):
        k.unlink()
        k.symlink_to("/dev/zero") if how == "a link" else k.mkdir(mode=0o700) if how == "a folder" else None
    else:
        k.write_bytes(b"x" * {"short": 31, "long": 33, "empty": 0}[how])
    with pytest.raises((Unavailable, PolicyDenied), match=why):
        R.master_key({"seal_key_file": str(k)})


# ------------------------------------------------------------------------------------------------ the daily job
@pytest.fixture
def trial(tmp_path, lifecycle_signer, inventory, svc):  # noqa: F811
    """A waiting trial whose protected tests the service keeps; `day(n)`: the daily job n days later, by both clocks."""
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    s = svc.now
    s.clock = lambda: t.at.timestamp() + svc.days * DAY
    for cipher in (s.cipher, s.details.cipher, s.qa.cipher):
        cipher.today = s.clock
    _, t.handles = _fill(s, t.trial)

    def day(n, controller=svc.look):
        svc.days = n
        return t.day(n, controller=controller)
    t.on, t.there = day, lambda: {k.split("/")[0] for k in svc.look(t.trial).holdings()["keys"]}
    return t


def test_the_daily_job_ends_it_there_too_and_keeps_the_receipt(trial, svc, opened):  # noqa: F811
    t, day, before = trial, trial.on, _events(trial)
    assert "data_lifecycle" not in day(28) and _events(t) == before
    day(100)
    assert t.there() == {"TEST_DATA", "EVIDENCE_AUDIT"}                            # the traces of the plane went, the tests are kept a year

    def silent(project):
        def call(_name, _body):
            raise Unavailable("no connection to the controller service")
        return VerificationService(call, project)
    said = day(365, silent)                                                         # it does not answer: said, and nothing is taken as gone
    assert said["data_lifecycle"].startswith("FAILED") and "no connection to the controller service" in said["data_lifecycle"] and "backup" in said, said
    assert t.there() == {"TEST_DATA", "EVIDENCE_AUDIT"}
    assert "does not say what it keeps" in said["data_protection"]
    svc.why = "the clock is not synchronised"
    said = day(365)
    assert "not synchronised" in said["data_lifecycle"] and SM.problems({"t": said}) and t.there() == {"TEST_DATA", "EVIDENCE_AUDIT"}
    svc.why = None
    said = day(366)
    assert said["data_lifecycle"].startswith("RAN") and SM.problems({"t": said}) == [], said
    assert t.there() == {"EVIDENCE_AUDIT"}
    records = opened(t).data_protection.expiry.records()
    (receipt,) = [r["verification_controller"] for r in records.values() if "verification_controller" in r]
    assert receipt["emptied"] is True and receipt["project"] == t.trial and receipt["records"] == {"verification controller: protected tests": 2}
    after = _events(t)
    assert "data_lifecycle" not in day(367) and _events(t) == after
    assert t.on(3700)["data_lifecycle"].startswith("RAN") and t.there() == set()


def test_what_cannot_lie_there_ends_while_the_service_is_silent(trial, svc, opened):  # noqa: F811
    """V-YBB-06: prompt traces due on day 90 were still there on day 121. What the service may keep a part of waits, and is said."""
    t = trial

    def silent(project):
        return VerificationService(lambda *_: (_ for _ in ()).throw(Unavailable("no connection to the controller service")), project)

    def ended():
        return {s.split("/d")[0] for (p, s), r in opened(t).data_protection.expiry.records().items() if r["status"] == "DONE" and p == t.trial}
    said = t.on(121, silent)
    assert said["data_lifecycle"].startswith("FAILED") and "no connection" in said["data_lifecycle"] and "PROMPT_TRACE" not in said["data_lifecycle"], said
    assert ended() == {"PROMPT_TRACE"} and SM.problems({"t": said})
    n = _events(t)
    assert t.on(122, silent)["data_lifecycle"].startswith("FAILED") and _events(t) == n                       # nothing due: said, not written
    said = t.on(3700, silent)                                                       # every period is over; the state's too, but when was it last used?
    assert said["data_lifecycle"].startswith("FAILED") and ended() == {"PROMPT_TRACE", "SPEC"}, ended()
    assert t.there() == {"TEST_DATA", "EVIDENCE_AUDIT"}
    n = _events(t)
    said = t.on(3701, silent)                                                       # only what waits is left: no write
    assert said["data_lifecycle"].startswith("FAILED: nobody can say what else") and _events(t) == n, said
    said = t.on(3701)
    assert said["data_lifecycle"].startswith("RAN") and SM.problems({"t": said}) == [] and t.there() == set(), said
    assert ended() >= {"PROMPT_TRACE", "SPEC", "SPEC/state-1", "TEST_DATA"}, ended()


def test_the_daily_job_waits_for_the_longer_period_of_the_owners_file(trial, svc, opened):  # noqa: F811
    """V-YBB-02: it was red from day 365, and the tests were never deleted."""
    t = trial
    svc.now.retention_days = {"TEST_DATA": 730}
    t.on(100)
    before = _events(t)
    for n in (366, 700):
        said = t.on(n)
        assert "data_lifecycle" not in said and SM.problems({"t": said}) == [] and t.there() == {"TEST_DATA", "EVIDENCE_AUDIT"}, said
        cp = opened(t)
        cp.data_protection.expiry.service, cp.data_protection.cipher.today = svc.look(t.trial), svc.now.clock
        assert cp.overdue_records() == [] and _events(t) == before
    said = t.on(731)
    assert said["data_lifecycle"].startswith("RAN") and SM.problems({"t": said}) == [] and t.there() == {"EVIDENCE_AUDIT"}, said
    (r,) = [r["verification_controller"] for r in opened(t).data_protection.expiry.records().values() if "verification_controller" in r]
    assert r["days"] == 730


def test_a_shorter_period_of_the_project_that_nobody_decided_there_is_said(trial, svc, opened):  # noqa: F811
    """The other direction: without a period in the owner's file the job fails and names what the owner writes; with it, it ends."""
    t = trial
    svc.days = 95
    e = opened(t).data_protection.expiry
    e.dp.store.retention[(t.trial, "TEST_DATA")] = 90
    e.service, e.dp.cipher.today = svc.look(t.trial), svc.now.clock
    with pytest.raises(Exception, match="OWNER: TEST_DATA is kept for 365 days here, not 90"):
        e.run()
    svc.now.retention_days = {"TEST_DATA": 90}
    e.run()
    assert t.there() == {"EVIDENCE_AUDIT"}


def test_a_legal_hold_on_a_protected_test_keeps_it_there(trial):
    t = trial
    signed = (t.at.timestamp() - time.time()) / 3600 + 372 * 24                     # hours from now, the test's days begin at t.at
    hold = _hold_file(SimpleNamespace(data_protection=SimpleNamespace(project=t.dep.ops)), t.trial, hours=(signed - 1, signed + 1), scope=t.handles[0])
    f = _box(t, t.trial, hold)
    said = t.on(372)
    assert said["data_lifecycle"].startswith("RAN") and not f.exists() and t.there() == {"TEST_DATA", "EVIDENCE_AUDIT"}, said


def test_a_key_that_is_there_again_is_told_and_ended_again(trial, svc):
    t, copy = trial, svc.root / "copy"
    shutil.copytree(svc.root / "c/kms", copy)
    t.on(366)
    assert t.there() == {"EVIDENCE_AUDIT"}
    shutil.copyfile(copy / "kms.sqlite", svc.root / "c/kms/kms.sqlite")               # OLDER COPY under the running service
    assert t.there() == {"TEST_DATA", "EVIDENCE_AUDIT"}
    said = t.on(367)
    assert said["data_lifecycle"].startswith("RAN") and SM.problems({"t": said}) == [] and t.there() == {"EVIDENCE_AUDIT"}, said


def test_what_is_kept_in_use_is_said_also_while_the_service_does_not_answer(tmp_path, svc):
    from asmh.sched.content_expiry import ContentExpiry
    e = ContentExpiry.__new__(ContentExpiry)
    e.service = VerificationService(lambda *_: (_ for _ in ()).throw(Unavailable("no connection")), new_id("prj"))
    asked = []
    e.items = lambda *, there=True: asked.append(there) or []
    e.last = lambda found=None: {}
    from asmh.sched.composition import ControlPlane
    dp = SimpleNamespace(expiry=e, store=SimpleNamespace(_days=lambda *_: 1), cipher=SimpleNamespace(today=time.time, expired=lambda *_: False))
    assert ControlPlane.kept_in_use(SimpleNamespace(_require_dp=lambda: dp)) == [] and asked == [False]


def test_the_daily_job_finds_the_deployed_service(svc, monkeypatch):
    from asmh.security import zones
    from tools import data_protection_job as job
    here, prj = SimpleNamespace(signer=None, signer_zone=None), new_id("prj")
    _fill(svc.now, prj)
    monkeypatch.setattr(zones, "DEPLOYMENT", svc.path)
    with job._controller(here) as service:
        assert len(service(prj).holdings()["items"]) == 4 and svc.now._live
    assert not svc.now._live                                                        # its session ended with the job
    with job._controller(SimpleNamespace(signer=None, signer_zone="/x")) as service:
        assert service is None                                                      # a computer without the services' setup
    svc.now.close()
    with job._controller(here) as service, pytest.raises(Unavailable, match="verification controller's service"):
        service(prj).holdings()
    monkeypatch.setattr(zones, "DEPLOYMENT", svc.root / "none")
    with job._controller(here) as service:
        assert service is None
    svc.start()


@pytest.mark.parametrize("content", ["stores", "log", "qa", "ledger"])
@pytest.mark.parametrize("key", ["seal.key", "kms/kms.sqlite"])
@pytest.mark.parametrize("how", ["gone", "empty"])
def test_a_lost_key_is_never_made_anew_beside_what_it_sealed(tmp_path, key, content, how):
    """V-ZF-01: a development service without a key file of its own on the custody volume makes seal.key itself, at its first start only."""
    from asmh.verify.controller_service import ControllerService
    doc = json.loads(Z.deployment(tmp_path).read_text())["controller"]
    doc.pop("seal_key_file", None)
    doc["socket"] = str(tmp_path / "c.sock")

    def start():
        return ControllerService(doc, uid=os.geteuid(), executor=SimpleNamespace(identity=dict), open_signer=lambda p: None)
    first = start()
    was, lost = first.seal_key, first.state / key
    first.close()
    second = start()                                                      # nothing was sealed yet; the key stays the same all the same
    assert second.seal_key == was
    second.close()
    kept = lost.read_bytes()
    (first.state / content / "prj_x.something").write_bytes(b"x")
    lost.unlink()
    if how == "empty":
        lost.touch(mode=0o600)
    with pytest.raises(Unavailable, match=f"{lost} are gone or empty.*{content}.*backup"):
        start()
    assert lost.exists() == (how == "empty") and not (how == "empty" and lost.stat().st_size)      # and nothing was made
    lost.write_bytes(kept)
    lost.chmod(0o600)
    last = start()
    assert last.seal_key == was
    last.close()


@pytest.mark.parametrize("what, said", [("stores", "protected tests"), ("log", "log of its runs"), ("qa", "QA manifests"), ("ledger", "ledger")])
def test_a_projects_file_that_is_gone_is_not_its_beginning(svc, what, said):
    """Same class as V-ZF-01: an empty store, log or ledger in its place would forget outcomes, orders and ended periods."""
    prj, other = new_id("prj"), new_id("prj")
    for p in (prj, other):
        _fill(svc.now, p)
        for kind in ("STORE", "RUN", "QA"):                               # as the calls write them, each after its file
            svc.now.ledger(p, {"kind": kind})
    scope = _scope(svc.look(prj))
    kept = [(f, f.read_bytes()) for f in (svc.now.state / what).glob(f"{prj}*")]
    assert kept
    for f, _ in kept:
        f.unlink()
    for again in (False, True):
        if again:
            svc.restart()
        with pytest.raises(Unavailable, match=f"the {said} of {prj} .* are gone.*backup"):
            Session(svc.now, prj)
        for asked in (lambda: svc.look(prj).end_scope(scope, 365), lambda: svc.look(prj).holdings()):
            with pytest.raises(Unavailable, match="are gone"):
                asked()
        assert not list((svc.now.state / what).glob(f"{prj}*"))           # nothing was made in its place
        assert Session(svc.now, other).store.inventory(CONTROLLER, purpose="test")
    for f, raw in kept:
        f.write_bytes(raw)
        f.chmod(0o600)
    if what != "stores":                                                  # V-YCC-05: and so is a shorter one
        f, raw = next((f, raw) for f, raw in kept if not f.name.endswith(".count"))
        for less in (b"", b"".join(raw.splitlines(keepends=True)[:-1])):
            f.write_bytes(less)
            with pytest.raises(Unavailable, match="fewer lines|not whole.*lines, but"):
                Session(svc.now, prj)
        f.write_bytes(raw)
    assert len(Session(svc.now, prj).store.inventory(CONTROLLER, purpose="test")) == 2


def _ledgered(service, project):
    """As the control plane has a test admitted: through the call, which writes the ledger's line."""
    s, body = Session(service, project).real, TVS.PROT1
    s.id = "s1"
    s._store(method="admit", args=[CONTROLLER, {**TVS.ptest(TVS.C1, body, "TO-ADD"), "project_id": project}, body],
             kwargs={"critical": False, "approved_criteria": [TVS.C1], "obligation": {"id": "TO-ADD", "criteria": [TVS.C1], "contract": {"polarity": "POSITIVE"}}})
    assert len(s.store.inventory(CONTROLLER, purpose="test")) == 1


@pytest.mark.parametrize("how, said", [("empty", "are not whole: 0 of the 1 uses"), ("no table", "are not whole: 0 of the 1 uses"),
                                       ("cut off", "truncated|are not whole"), ("older", "are not whole: 2 of the 5 uses")])
def test_a_projects_store_with_fewer_uses_than_the_ledger_names_is_a_loss(svc, how, said):
    """V-XBB-02: an empty file in the place of the protected tests opened as a new store, and the session began with 0 of 2 tests."""
    prj, other = new_id("prj"), new_id("prj")
    for p in (prj, other):
        _ledgered(svc.now, p)
    file = store_path(svc.now.state / "stores", prj)
    svc.restart()
    good = file.read_bytes()
    if how == "older":
        s = Session(svc.now, prj).real
        s.id = "s2"
        s._store(method="dispute", args=[CONTROLLER, s.store.inventory(CONTROLLER, purpose="test")[0]["handle"]], kwargs={"reason": "test"})
        svc.restart()
        newest = file.read_bytes()
    file.write_bytes({"empty": b"", "no table": b"", "cut off": good[:len(good) // 2], "older": good}[how])
    if how == "no table":
        sqlite3.connect(file).executescript("CREATE TABLE other (x)")
    with pytest.raises(Unavailable, match=f"OWNER: the protected tests of {prj} .*({said}).*backup"):
        Session(svc.now, prj)
    assert len(Session(svc.now, other).store.inventory(CONTROLLER, purpose="test")) == 1
    file.write_bytes(newest if how == "older" else good)
    assert Session(svc.now, prj).store.inventory(CONTROLLER, purpose="test")


def test_a_store_whose_period_ended_is_no_loss(svc):
    """The other direction: its access log goes on in the file kept for the audit, and the project begins a new store."""
    prj = new_id("prj")
    _ledgered(svc.now, prj)
    svc.restart()
    svc.days = 400
    svc.look(prj).end_scope(_scope(svc.look(prj)), 365)
    svc.restart()
    assert Session(svc.now, prj).store.inventory(CONTROLLER, purpose="test") == []
    _ledgered(svc.now, prj)
    svc.restart()
    assert Session(svc.now, prj).store.inventory(CONTROLLER, purpose="test")


def test_a_store_whose_process_was_killed_in_a_write_is_read_again(svc):
    """V-TBB-03: with the journal of an unfinished write beside it, a read-only connection cannot open the file, and every later session of the
    project was refused with "attempt to write a readonly database"."""
    from asmh.verify.protected_persist import access_entries, stored_content
    prj = new_id("prj")
    _ledgered(svc.now, prj)
    svc.restart()
    stores = svc.now.state / "stores"
    file = store_path(stores, prj)
    before, uses = stored_content(file), access_entries(stores, prj)
    kill = ("import os, signal, sqlite3, sys; c = sqlite3.connect(sys.argv[1], isolation_level=None); c.execute('PRAGMA journal_mode=DELETE'); "
            "c.execute('PRAGMA cache_size=1'); c.execute('BEGIN IMMEDIATE'); c.execute('CREATE TABLE big (x)'); "
            "[c.execute('INSERT INTO big VALUES (randomblob(4000))') for _ in range(200)]; os.kill(os.getpid(), signal.SIGKILL)")

    def killed():
        assert subprocess.run([sys.executable, "-c", kill, str(file)]).returncode == -9 and file.with_name(f"{file.name}-journal").stat().st_size
    killed()
    assert stored_content(file) == before
    killed()
    assert access_entries(stores, prj) == uses
    killed()
    assert svc.look(prj).holdings()["items"]
    killed()
    assert len(Session(svc.now, prj).store.inventory(CONTROLLER, purpose="test")) == 1


@pytest.mark.parametrize("which", ["kms/kms.sqlite", "the key"])
def test_a_cut_off_key_file_is_named_with_the_way_on(svc, which):
    """V-XBB-05: the service ended with a raw DatabaseError that named no file."""
    _ledgered(svc.now, new_id("prj"))
    file = Path(json.loads(svc.path.read_text())["controller"]["seal_key_file"]) if which == "the key" else svc.now.state / which
    svc.now.close()
    good = file.read_bytes()
    for less in (good[:len(good) // 2], b"x" * len(good) if which != "the key" else good[:1]):
        file.write_bytes(less)
        with pytest.raises(Unavailable, match=f"OWNER: .*{file}.*(backup|your copy)"):
            svc.start()
    file.write_bytes(good)
    svc.start()


# ---------------------------------------------------------------------------------------------- V-P1A-01: the packet of the test review

def _packet(svc, session, handles):
    from asmh.verify import controller_bodies as B
    st = session.real.store
    rows = {r["handle"]: r for r in st.inventory(CONTROLLER, purpose=B.REVIEW)}
    tests = [B.packet_test(rows[h], st.review_facts(CONTROLLER, h, purpose=B.REVIEW), {"id": rows[h]["criterion"]}, []) for h in handles]
    return json.loads(json.dumps({"project_id": session.real.project, "suite_digest": st.suite_digest(), "tests": tests}, default=list))


def _in_plain_text(svc):
    return [p for p in (svc.root / "c").rglob("*") if p.is_file() and b"def test" in p.read_bytes()]


@pytest.mark.parametrize("ends", ["shred", "revoke", "period", "answered"])
def test_the_packet_with_the_tests_in_plain_text_goes_with_them(svc, ends):
    from asmh.verify import controller_bodies as B
    from tests.dev.test_controller_orders import _ask, _order
    prj, other = new_id("prj"), new_id("prj")
    s, handles = _fill(svc.now, prj)
    o, theirs = _fill(svc.now, other)
    s.real.id = o.real.id = "vs_1"
    for x, hs in ((s, handles), (o, theirs)):
        B.review_packet(x.real, packet=_packet(svc, x, hs))
    c = svc.look(prj)
    listed = [x for x in c.holdings()["items"] if x[0].endswith("packet of the test review")]
    assert len(_in_plain_text(svc)) == 2 and [x[1:3] for x in listed] == [["TEST_DATA", _scope(c)]]
    (B.packet_dir(svc.now, prj) / ".half.tmp").write_text("def test_cut_off(): pass")
    if ends == "answered":
        B.review_packet(s.real, packet=None)
    elif ends == "period":
        svc.days = 366
        c.end_scope(_scope(c), 365)
    else:
        _ask(c, prj, ends, _order(ends, prj))
    assert [p.parent.name for p in _in_plain_text(svc)] == [other]                       # the other project's stays
    svc.restart()
    assert not [x for x in svc.look(prj).holdings()["items"] if "packet" in x[0]] and not B.packet_dir(svc.now, prj).exists()


def test_each_of_the_three_kinds_of_files_for_a_person_goes_by_its_own_rule(svc):
    """The join of V-TCA-02: the owner's question about a test and the test of an approval's review lie in one folder and both end in .txt."""
    from asmh.verify import controller_bodies as B
    prj = new_id("prj")
    s, (h, *_) = _fill(svc.now, prj)
    s.real.id = "vs_1"
    question = Path(B.owner_questions(s.real, asked={h: "May this test stand?"}, keep=[])[h])
    body = Path(B.review_bodies(s.real, handles=[h])[h])
    packet = Path(B.review_packet(s.real, packet=_packet(svc, s, [h])))
    assert len({question, body, packet}) == 3
    B.review_packet(s.real, packet=None)
    assert question.is_file() and body.is_file() and not packet.exists()
    B.review_bodies(s.real, handles=[])
    assert question.is_file() and not body.exists()
    body = Path(B.review_bodies(s.real, handles=[h])[h])
    B.owner_questions(s.real, asked={}, keep=[])
    assert body.is_file() and not question.exists()
    B.review_bodies(s.real, handles=[])
    assert not question.parent.exists()


@pytest.mark.parametrize("ends", ["shred", "revoke", "period", "answered", "other answered"])
def test_the_body_a_person_reads_goes_with_its_question_and_no_sooner(svc, ends):
    """The two kinds of review share a folder: the answer to the packet of all tests took the body of a test another approval still asked about."""
    from asmh.verify import controller_bodies as B
    from tests.dev.test_controller_orders import _ask, _order
    prj = new_id("prj")
    s, handles = _fill(svc.now, prj)
    s.real.id = "vs_1"
    packet = Path(B.review_packet(s.real, packet=_packet(svc, s, handles)))
    at = B.review_bodies(s.real, handles=handles)
    first = [Path(p).stat().st_ino for p in at.values()], len(svc.now.entries(prj))
    assert B.review_bodies(s.real, handles=handles) == at and ([Path(p).stat().st_ino for p in at.values()], len(svc.now.entries(prj))) == first
    (packet.parent / f".{handles[0]}.txt.cut.tmp").write_text("def test_cut_off(): pass")
    c = svc.look(prj)
    if ends == "answered":
        assert B.review_bodies(s.real, handles=[]) == {}
    elif ends == "other answered":
        B.review_packet(s.real, packet=None)
        assert not packet.exists() and all(Path(p).is_file() for p in at.values())
        B.review_bodies(s.real, handles=[])
        assert not packet.parent.exists()
    elif ends == "period":
        svc.days = 366
        c.end_scope(_scope(c), 365)
    else:
        _ask(c, prj, ends, _order(ends, prj))
    assert _in_plain_text(svc) == ([packet] if ends == "answered" else [])
    if ends == "revoke":
        with pytest.raises(PolicyDenied):
            B.review_bodies(s.real, handles=handles)
        assert not _in_plain_text(svc)


def test_the_packet_is_written_again_only_where_it_is_gone_or_not_whole(svc):
    from asmh.verify import controller_bodies as B
    prj = new_id("prj")
    s, handles = _fill(svc.now, prj)
    s.real.id = "vs_1"
    packet = _packet(svc, s, handles)
    path = Path(B.review_packet(s.real, packet=packet))
    first = path.stat().st_ino, len(svc.now.entries(prj))
    assert Path(B.review_packet(s.real, packet=packet)) == path and (path.stat().st_ino, len(svc.now.entries(prj))) == first
    whole = path.read_bytes()
    for harm in (lambda: path.unlink(), lambda: path.write_bytes(whole[:-9]), lambda: path.write_bytes(whole.replace(b"assert", b"print", 1))):
        harm()
        B.review_packet(s.real, packet=packet)
        assert path.read_bytes() == whole
    svc.now.withheld[prj] = "REVOKED"                                                    # the order came while the packet was written
    path.unlink()
    with pytest.raises(PolicyDenied, match="revoked"):
        B.review_packet(s.real, packet=packet)
    assert not _in_plain_text(svc)
