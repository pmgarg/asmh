"""NFR-PR-02, NFR-PR-04 (LLD C19.4) and FR-VR-11 for what the verification controller's service keeps and signs (owner decision I): a project's
keys there are revoked, reinstated and shredded, and evidence is revoked, only for the owner's signed operation, which the service verifies.

Trusts: the owners' keys in the deployment file (root's), the service's ledger and clock; the plane's word on the legal holds and on when it
verified an order. Probes: no owner named, another key, another project, operation, target or plane, an order that is over, dated ahead or too
long, used before, older than the last one, altered; a running job, an older KMS file, a crash in between, a service that does not answer."""
from __future__ import annotations

import json
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import AsmhError, Command, Conflict, PolicyDenied, Unavailable, ValidationError, new_id, thaw
from asmh.policy.api import ORGANISATION_CHANGE, ORGANISATION_TRANSFER, Directory, change_binds, transfer_binds
from asmh.sched.api import OwnerOperations
from asmh.security.api import KeyUnavailable
from asmh.verify import controller_orders as O
from asmh.verify.api import CONTROLLER, VerificationService
from asmh.verify.controller_service import _Look
from tests.dev import zone_services as Z
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.k5_fixtures import k5_project
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_controller_retention import Session, _fill, svc  # noqa: F401
from tests.dev.test_controller_service import PRJ, zone  # noqa: F401
from tests.dev.test_cp23_project_encryption import world  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

PLANE, PRIOR = new_id("prj"), new_id("art")


def _order(operation, project, *, at=0.0, until=None, key=None, altered=None, now=None, **kw):
    """The owner's signed order; `at`, `until`: hours from now."""
    now = now or datetime.now(timezone.utc)
    env = signed_operation({"capability": "PROJECT_KEY_CONTROL", "operation": operation, "projects": [project], "decision_ref": "d",
                            "nonce": new_id("evt"), "granted_at": (now + timedelta(hours=at - 3)).isoformat(),
                            "expires_at": (now + timedelta(hours=at + 3 if until is None else until)).isoformat(), "plane": PLANE, "prior": PRIOR,
                            **kw}, key=key)
    return {**env, "body": {**env["body"], **altered}} if altered else env


def _ask(client, project, operation, env, *, plane=PLANE, prior=PRIOR, **kw):
    return client.project_key(operation, env, project=project, plane=plane, prior=prior, reason="the owner's reason", **kw)



# ------------------------------------------------------------------------------------------------ the project's keys
def test_a_revoked_project_is_closed_until_the_owner_reinstates_it(svc):  # noqa: F811
    prj, other = new_id("prj"), new_id("prj")
    _fill(svc.now, prj)
    _fill(svc.now, other)
    c, env = svc.look(prj), _order("revoke", prj)
    got = _ask(c, prj, "revoke", env)
    assert got["status"] == "REVOKED" and got["by"] == "olivia-owner"
    svc.restart()
    s = Session(svc.now, prj)                                                                                 # a session opens, and has no store
    assert s.status == "REVOKED" and s.store is None and _ask(svc.look(prj), prj, "revoke", env) == got           # the same answer again
    with pytest.raises(AsmhError, match="revoked"):
        list(svc.now.details.read(prj))
    with pytest.raises(AsmhError, match="revoked"):
        svc.now.qa.append(prj, {"manifest": {}})
    assert len(svc.look(prj).holdings()["items"]) == 4 and len(Session(svc.now, other).store.inventory(CONTROLLER, purpose="t")) == 2
    with pytest.raises(PolicyDenied, match="while the owner's order is in force"):
        _ask(svc.look(prj), prj, "reinstate", _order("reinstate", prj, at=1), verified_at=time.time())
    assert _ask(svc.look(prj), prj, "reinstate", _order("reinstate", prj, at=1))["status"] == "ACTIVE"
    assert O.prepare(svc.now, prj) is None and len(Session(svc.now, prj).store.inventory(CONTROLLER, purpose="t")) == 2
    assert [e["detail"] for r in svc.now.details.read(prj) for e in r["results"]] == ["assert 41 == 42"]


def test_a_shred_leaves_no_key_and_no_content(svc):  # noqa: F811
    prj, other = new_id("prj"), new_id("prj")
    _fill(svc.now, prj)
    _fill(svc.now, other)
    (svc.now.acceptance / f"answer-{prj}.json").write_text('{"manifest": "secret"}')
    copy, env = svc.root / "copy", _order("shred", prj)
    shutil.copytree(svc.root / "c/kms", copy)
    got = _ask(svc.look(prj), prj, "shred", env)
    assert got["status"] == "SHREDDED" and got["data_keys_destroyed"] == 2 and got["files_deleted"] >= 4
    assert svc.look(prj).holdings() == {"items": [], "keys": [], "undated": {}, "periods": {}, "status": "SHREDDED"} and svc.now.kms.project_status(prj) == "SHREDDED"
    left = [p for p in (svc.root / "c").rglob(f"*{prj}*")]
    assert sorted(left) == [svc.root / f"c/ledger/{prj}.jsonl", svc.root / f"c/ledger/{prj}.jsonl.count"]
    assert not any(b"secret" in p.read_bytes() for p in left)
    assert len(Session(svc.now, other).store.inventory(CONTROLLER, purpose="t")) == 2                         # nobody else's
    assert _ask(svc.look(prj), prj, "shred", env) == got
    svc.now.close()
    shutil.copyfile(copy / "kms.sqlite", svc.root / "c/kms/kms.sqlite")                                       # OLDER COPY of the keys
    svc.start()
    assert svc.now.kms.project_status(prj) == "ACTIVE" and O.prepare(svc.now, prj) == "SHREDDED"
    assert svc.now.kms.project_status(prj) == "SHREDDED" and svc.look(prj).holdings()["keys"] == []
    for operation in ("reinstate", "revoke"):
        with pytest.raises(PolicyDenied, match="crypto-shredded"):
            _ask(svc.look(prj), prj, operation, _order(operation, prj, at=1))


def test_only_the_owners_order_for_exactly_this_counts(svc):  # noqa: F811
    prj, other = new_id("prj"), new_id("prj")
    _fill(svc.now, prj)
    c = svc.look(prj)
    stranger = owner_key("mallory")
    good = _order("shred", prj)
    for env, kw in ((_order("shred", prj, key=stranger), {}), (_order("shred", prj, altered={"projects": [prj, other]}), {}),
                    (_order("shred", other), {}), (_order("revoke", prj), {}), (_order("shred", prj, at=-10), {}), (_order("shred", prj, at=10), {}),
                    (_order("shred", prj, until=30), {}), (good, {"plane": other}), (good, {"prior": None}), (good, {"verified_at": time.time() + 60}),
                    (_order("shred", prj, at=-10), {"verified_at": time.time() - 20 * 3600}), (_order("shred", prj, nonce=""), {}),
                    (_order("shred", prj, capability="LEGAL_HOLD"), {}), ({}, {}), ({"body": good["body"], "signature": "x"}, {})):
        with pytest.raises((PolicyDenied, ValidationError)):
            _ask(c, prj, "shred", env, **kw)
    for bad in ({"operation": "destroy"}, {"project": "../x"}, {"reason": " "}, {"envelope": "x"}):
        with pytest.raises(ValidationError):
            c.ask("project_key", **{"project": prj, "operation": "shred", "envelope": good, "plane": PLANE, "prior": PRIOR, "reason": "r", **bad})
    svc.why = "the clock is not synchronised"
    with pytest.raises(Unavailable, match="not synchronised"):
        _ask(c, prj, "shred", good)
    svc.why, owners = None, svc.now.owners
    Z.installed(svc.path, owners=[])
    with pytest.raises(PolicyDenied, match="OWNER: the deployment names no controller.owners"):
        _ask(c, prj, "shred", good)
    Z.installed(svc.path, owners=owners, revocations={"keys": {e["key_id"]: {"reason": "lost"} for e in owners}})
    with pytest.raises(PolicyDenied):
        _ask(c, prj, "shred", good)
    Z.installed(svc.path, revocations={})
    assert len(Session(svc.now, prj).store.inventory(CONTROLLER, purpose="t")) == 2
    # ordered while the service did not run: the plane says when it verified the order, within the time that the owner signed for
    assert _ask(c, prj, "shred", _order("shred", prj, at=-10), verified_at=time.time() - 10 * 3600)["status"] == "SHREDDED"


def test_an_order_to_shred_that_nobody_carried_out_ends(svc):  # noqa: F811
    """V-YBB-03: whoever named a time within its 24 hours could use it for ever. The days count by the service's own clock."""
    prj, now = new_id("prj"), time.time()
    _fill(svc.now, prj)
    c, unused, revoke = svc.look(prj), _order("shred", prj), _order("revoke", prj, at=1)
    for svc.days in (31, 200):
        with pytest.raises(PolicyDenied, match="not in force"):
            _ask(c, prj, "shred", unused)
        with pytest.raises(PolicyDenied, match="OWNER.*more than 30 days ago.*sign a new one"):
            _ask(c, prj, "shred", unused, verified_at=now)
    assert len(c.holdings()["items"]) == 4 and svc.now.entries(prj)[-1]["kind"] == "BEGUN"
    assert _ask(c, prj, "revoke", revoke, verified_at=now + 3600)["status"] == "REVOKED"          # takes nothing away, and is not bound to the days
    svc.days = 29
    late = _order("shred", prj, at=2)                                              # a service that was away for weeks still follows it
    assert _ask(c, prj, "shred", late, verified_at=now + 7200)["status"] == "SHREDDED"
    svc.days = 90
    assert _ask(c, prj, "shred", late, verified_at=now + 7200)["status"] == "SHREDDED"            # carried out: the same answer, not a new order


def test_an_old_order_changes_nothing_again(svc):  # noqa: F811
    prj = new_id("prj")
    _fill(svc.now, prj)
    c = svc.look(prj)
    unused, revoke, reinstate, again = _order("reinstate", prj, at=-2.5), _order("revoke", prj, at=-2), _order("reinstate", prj, at=-1), _order("revoke", prj)
    _ask(c, prj, "revoke", revoke)
    with pytest.raises(PolicyDenied, match="signed this order before"):
        _ask(c, prj, "reinstate", unused)
    _ask(c, prj, "reinstate", reinstate)
    with pytest.raises(PolicyDenied, match="already used"):
        _ask(c, prj, "revoke", revoke, verified_at=time.time())
    _ask(c, prj, "revoke", again)
    with pytest.raises(PolicyDenied, match="already used"):
        _ask(c, prj, "reinstate", reinstate)
    assert O.prepare(svc.now, prj) == "REVOKED"


def test_a_shred_that_a_crash_cut_off_ends_at_the_next_question_or_session(svc, monkeypatch):  # noqa: F811
    for how in ("question", "session"):
        prj = new_id("prj")
        _fill(svc.now, prj)
        env, real = _order("shred", prj), svc.now.kms.shred_project
        monkeypatch.setattr(svc.now.kms, "shred_project", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
        with pytest.raises(KeyboardInterrupt):
            _ask(svc.look(prj), prj, "shred", env)
        monkeypatch.setattr(svc.now.kms, "shred_project", real)
        svc.restart()
        assert len(svc.look(prj).holdings()["items"]) == 4
        svc.days = 2                                                         # the order is over by now, and it was followed in time
        assert _ask(svc.look(prj), prj, "shred", env)["status"] == "SHREDDED" if how == "question" else O.prepare(svc.now, prj) == "SHREDDED"
        assert svc.look(prj).holdings() == {"items": [], "keys": [], "undated": {}, "periods": {}, "status": "SHREDDED"}
        svc.days = 0


# ------------------------------------------------------------------------------------------------ an open session
def test_an_open_session_stops_at_once_and_goes_on_after_the_reinstatement(zone):  # noqa: F811
    service, store = zone.service, zone.service.store()
    assert store.inventory(CONTROLLER, purpose="t") == []
    (live,) = zone.controller.sessions(PRJ)
    zone.controller.clock_check = lambda: None                                 # this machine's clock may have no time server
    ended = threading.Event()

    class Job:
        stop = threading.Event()

        def run(self):
            self.stop.wait(20)
            ended.set()
    job = Job()
    live._jobs["job_x"] = job
    live._slots.acquire()
    threading.Thread(target=lambda: (job.run(), live._slots.release()), daemon=True).start()
    _ask(service, PRJ, "revoke", _order("revoke", PRJ, at=-1))
    assert ended.wait(5)
    for ask in (lambda: store.inventory(CONTROLLER, purpose="t"), lambda: service.ask("start", kind="verify", args={}), lambda: service.candidate(b"x"),
                lambda: service.revoke_evidence(_revocation("evd_1"), {"evidence_id": "evd_1", "reason": "TAMPERING"})):
        with pytest.raises(PolicyDenied, match="revoked"):
            ask()
    _ask(service, PRJ, "reinstate", _order("reinstate", PRJ))
    assert store.inventory(CONTROLLER, purpose="t") == []
    live._jobs.pop("job_x")
    work = live.dir
    assert work.is_dir() and _ask(service, PRJ, "shred", _order("shred", PRJ, at=1))["status"] == "SHREDDED" and not work.exists()
    with pytest.raises(PolicyDenied, match="crypto-shredded"):
        store.inventory(CONTROLLER, purpose="t")


def test_a_shred_waits_for_work_that_does_not_stop(zone, monkeypatch):  # noqa: F811
    monkeypatch.setattr(O, "STOP_S", 0.2)
    (live,) = zone.controller.sessions(PRJ)
    zone.controller.clock_check = lambda: None                                 # this machine's clock may have no time server
    live._slots.acquire()
    env = _order("shred", PRJ)
    with pytest.raises(Unavailable, match="ask again"):
        _ask(zone.service, PRJ, "shred", env)
    with pytest.raises(PolicyDenied, match="crypto-shredded"):                 # nothing new begins meanwhile
        zone.service.store().inventory(CONTROLLER, purpose="t")
    live._slots.release()
    assert _ask(zone.service, PRJ, "shred", env)["status"] == "SHREDDED"


# ------------------------------------------------------------------------------------------------ evidence
def _revocation(eid, *, project=PRJ, reason="TAMPERING", hours=(-1, 1), **kw):
    now = datetime.now(timezone.utc)
    return signed_operation({"capability": "EVIDENCE_REVOCATION", "operation": "revoke", "projects": [project], "decision_ref": "d", "nonce": new_id("evt"),
                             "target": {"evidence_id": eid, "reason": reason}, "granted_at": (now + timedelta(hours=hours[0])).isoformat(),
                             "expires_at": (now + timedelta(hours=hours[1])).isoformat()}, key=kw.pop("key", None), **kw)


def _predicate(envelope):
    import base64
    return json.loads(base64.b64decode(envelope["payload"]))["predicate"]


def test_the_service_signs_a_revocation_for_the_owners_order_only(zone):  # noqa: F811
    s, eid = zone.service, new_id("evd")
    target = {"evidence_id": eid, "reason": "TAMPERING"}
    for env, t in ((_revocation(eid, key=owner_key("mallory")), target), (_revocation(new_id("evd")), target), (_revocation(eid, project=new_id("prj")), target),
                   (_revocation(eid), {**target, "reason": "OTHER"}), (_revocation(eid, hours=(-3, -1)), target), (_revocation(eid, hours=(-1, 40)), target),
                   ({}, target), (_order("revoke", PRJ), target)):
        with pytest.raises((PolicyDenied, ValidationError)):
            s.revoke_evidence(env, t)
    assert zone.cz.report()["signatures"]["by_signer"] == 0
    env = _revocation(eid)
    got = _predicate(s.revoke_evidence(env, target))
    assert (got["evidence_id"], got["reason"], got["revoked_by"]) == (eid, "TAMPERING", {"id": "olivia-owner", "kind": "human"})
    assert _predicate(s.revoke_evidence(env, target))["evidence_id"] == eid               # its first answer was lost
    said = zone.cz.report()["signatures"]
    assert (said["not_by_this_service"], said["not_by_this_trial"]) == (0, 0) and said["in_own_sessions"] <= said["by_signer"]
    with pytest.raises(PolicyDenied, match="already used"):                              # its nonce in another order
        s.revoke_evidence(_revocation(eid2 := new_id("evd"), nonce=env["body"]["nonce"]), {"evidence_id": eid2, "reason": "TAMPERING"})
    with pytest.raises(PolicyDenied, match="session without a project"):
        VerificationService(lambda name, body: _Look(zone.controller).call(name, body), PRJ).revoke_evidence(env, target)


def test_the_plane_passes_the_owners_file_on(tmp_path, producer, verifier, zone):  # noqa: F811
    """The operation as the owner's channel applies it: the service gets the file itself, and no producer of the plane signs."""
    from tests.dev import test_owner_operations as TOO
    ops = TOO.Ops(TOO.IF.Evidence(producer, verifier, tmp_path / "ev"), tmp_path) if (tmp_path / "ev").mkdir() is None else None
    seen = []

    class Service:
        project = ops.prj

        def revoke_evidence(self, envelope, target):
            seen.append((dict(envelope), dict(target)))
            return ops.ev.producer.revoke(target["evidence_id"], target["reason"], {"id": "olivia-owner", "kind": "human"})
    eid = ops.evidence()
    ops.cp.verification_service = Service()
    ops.cp.evidence_producers.clear()
    env = ops.sign(eid)
    ops.step()
    assert ops.revoked() == {eid} and seen == [(env, {"evidence_id": eid, "reason": "VERIFIER_DEFECT"})]
    ops.ev.close()


# ------------------------------------------------------------------------------------------------ the plane's own orders
@pytest.fixture
def plane(world, svc):  # noqa: F811
    from asmh.policy.api import data_protection_authorizer
    w = world
    w.trust = owner_register()
    w.dp.owner_authorizer = data_protection_authorizer(lambda: w.trust)
    _fill(svc.now, w.a)
    w.dp.expiry.service = svc.look(w.a)
    w.cp, w.silent = w.p.cp, VerificationService(lambda *_: (_ for _ in ()).throw(Unavailable("no connection to the controller service")), w.a)
    w.sign = lambda operation, at=0.0: _order(operation, w.a, at=at, **w.cp.project_key_binding(w.a))
    w.owners = w.cp._recorded_owners
    w.cp._recorded_owners = lambda project: ["olivia-owner"]
    return w


def test_a_shred_on_the_plane_ends_with_the_services_receipt_in_the_proof(plane, svc):  # noqa: F811
    w = plane
    out = w.cp.shred_project(w.a, reason="erasure", authorization=w.sign("shred"))
    assert out["status"] == "SHREDDED" and out["verification_controller"]["data_keys_destroyed"] == 2 and svc.look(w.a).holdings()["keys"] == []
    proof = json.loads(w.dp.store._c.execute("SELECT body FROM proof_body WHERE id=?", (out["proof_id"],)).fetchone()[0])
    assert proof["records"][0]["verification_controller"]["digest"] == out["verification_controller"]["digest"]


def test_a_shred_is_not_done_while_the_service_does_not_answer(plane, svc):  # noqa: F811
    w, there = plane, plane.dp.expiry.service
    w.dp.expiry.service = w.silent
    with pytest.raises(Unavailable, match="no connection"):
        w.cp.shred_project(w.a, reason="erasure", authorization=w.sign("shred"))
    assert w.cp._recorded_shred_status(w.a) == "SHRED_PENDING" and svc.look(w.a).holdings()["keys"]
    with pytest.raises(Unavailable):
        w.cp.run_data_lifecycle()
    w.dp.expiry.service, svc.days = there, 5                                        # days later: the order was verified in time
    assert [x["status"] for x in w.cp.run_data_lifecycle()["shreds"]] == ["SHREDDED"]
    assert svc.look(w.a).holdings()["keys"] == [] and w.cp._recorded_shred_status(w.a) == "SHREDDED"


def test_a_shred_that_the_service_missed_for_too_long_ends_with_a_new_order(plane, svc):  # noqa: F811
    """V-YBB-03: every refusal has a way on. The plane's own keys are destroyed by then, which refused the new order as well."""
    w, there = plane, plane.dp.expiry.service
    w.dp.expiry.service = w.silent
    with pytest.raises(Unavailable, match="no connection"):
        w.cp.shred_project(w.a, reason="erasure", authorization=w.sign("shred"))
    w.dp.expiry.service, svc.days = there, 40
    (said,) = w.cp.run_data_lifecycle()["shreds"]
    assert said["status"] == "SHRED_PENDING" and "sign a new one" in said["refused"] and said["wait"] and svc.look(w.a).holdings()["keys"]
    svc.days = 0
    out = w.cp.shred_project(w.a, reason="erasure", authorization=w.sign("shred"))
    assert out["status"] == "SHREDDED" and out["verification_controller"]["data_keys_destroyed"] == 2 and svc.look(w.a).holdings()["keys"] == []
    assert w.cp._recorded_shred_status(w.a) == "SHREDDED" and w.cp.run_data_lifecycle()["shreds"] == []
    with pytest.raises(PolicyDenied, match="already shredded"):
        w.cp.shred_project(w.a, reason="erasure", authorization=w.sign("shred"))


def test_a_revocation_counts_here_at_once_and_there_as_soon_as_the_service_answers(plane, svc, tmp_path):  # noqa: F811
    w, there = plane, plane.dp.expiry.service
    w.dp.expiry.service = w.silent
    ops = OwnerOperations(w.cp, tmp_path / "ops", trust_of=lambda: w.trust)
    (tmp_path / "ops" / w.ops).mkdir(parents=True)
    f = tmp_path / "ops" / w.ops / "op.json"
    f.write_text(json.dumps(_order("revoke", w.a, at=-1, **w.cp.project_key_binding(w.a), target={"reason": "incident"})))
    for _ in range(2):
        ops.step(w.ops)
        assert w.dp.kms.project_status(w.a) == "REVOKED" and f.exists()                 # recorded once, and still owed
    w.dp.expiry.service = there
    assert O.prepare(svc.now, w.a) is None
    ops.step(w.ops)
    assert not f.exists() and O.prepare(svc.now, w.a) == "REVOKED"
    assert len([r for r in w.cp._key_status_rows() if r["subject_project"] == w.a]) == 1
    w.cp.run_data_lifecycle()                                                           # the daily job asks again: the same answer
    # nothing is reinstated here while the service cannot do it there
    w.dp.expiry.service, env = w.silent, w.sign("reinstate")
    with pytest.raises(Unavailable, match="no connection"):
        w.cp.reinstate_project_key(w.a, reason="over", authorization=env)
    assert w.dp.kms.project_status(w.a) == "REVOKED"
    w.dp.expiry.service = there
    w.cp.reinstate_project_key(w.a, reason="over", authorization=env)
    assert w.dp.kms.project_status(w.a) == "ACTIVE" and O.prepare(svc.now, w.a) is None and svc.now.kms.project_status(w.a) == "ACTIVE"


def test_the_daily_job_does_a_revocation_that_the_service_still_lacks(plane, svc):  # noqa: F811
    w, there = plane, plane.dp.expiry.service
    w.dp.expiry.service = w.silent
    with pytest.raises(Unavailable):
        w.cp.revoke_project_key(w.a, reason="incident", authorization=w.sign("revoke"))
    w.dp.expiry.service, svc.days = there, 3
    assert w.cp.run_data_lifecycle()["revoked"] == [f"{w.a}: REVOKED there"] and O.prepare(svc.now, w.a) == "REVOKED"


# ------------------------------------------------------------------------ a project that changes hands while an order is on its way (phase 7, P7-IR07)
ORDERS = ("revoke", "reinstate", "shred", "place", "release")


@pytest.fixture
def handed(plane, phase7_data):
    """The plane at phase 7 with its project in an organisation and the real change of the owner (`hand`), into another organisation with `to`."""
    from tests.dev.test_p7_organisation import ADA, GIL, POLICY, SAM, TIA
    w = plane
    cp, w.cp._recorded_owners = w.cp, w.owners
    cp.clock.at = datetime.now(timezone.utc)                                               # the service's own clock is the real one
    for holder in (cp, cp.organisations, cp.approval_guards):
        holder.directory = Directory({"olivia-owner": {"kind": "human", "roles": ["owner"]}, "next-owner": {"kind": "human", "roles": ["owner"]},
                                      ADA["id"]: {"kind": "human", "roles": ["org_admin", "platform_admin"]}, **{x["id"]: {"kind": "human", "roles": ["security_approver", *["platform_admin"] * (x is SAM)]} for x in (GIL, SAM, TIA)}})
    cp.engine.platform_person, cp.engine.enabled_phase = cp.directory.is_platform_person, 7
    for about, binds in ((ORGANISATION_CHANGE, change_binds), (ORGANISATION_TRANSFER, transfer_binds)):           # as a plane composes them from phase 7
        cp.subject_binds[about] = cp.approval_guards.subject_binds[about] = binds
    cp.approval_guards.enabled_phase = 7
    w.org, w.other = new_id("prj"), new_id("prj")

    def yes(rid, who):
        with cp.store.read() as u:
            binds = u.projections.get("approval", rid).data["binds_digest"]
        cp.approvals.grant(rid, who, binds)

    def change(org, what, body, by=SAM):
        c = cp.organisations.propose(org, what, body, by=ADA, reason="decided")
        yes(c["approval"], by)
        if "acceptance" in c:
            yes(c["acceptance"], TIA)
        return lambda: cp.organisations.apply(c["change"])
    for org, people in ((w.org, ("olivia-owner", "next-owner", GIL["id"])), (w.other, ("next-owner", TIA["id"]))):
        cp.engine.create("project", org, project_id=org, actor={"id": "asmh-control-plane", "kind": "service"}, idempotency_key="c", data=k5_project(
            project_id=org, request_accepted=True, owner="o", risk_class="LOW", budget={"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}))
        change(org, "POLICY", POLICY)()
        for who in people:
            change(org, "PERSON", {"person": who, "member": True})()
    change(w.org, "MEMBER", {"project": w.a, "owner": "olivia-owner"})()
    w.hand = lambda to=None: change(w.org, "MEMBER", {"project": w.a, "owner": "next-owner", **({"to": w.other} if to else {})}, by=GIL)
    w.open = lambda: [o for r in cp._security_rows("pending_orders", "t") for o in r["open"]]
    w.owner = lambda: sorted(cp._recorded_owners(w.a))

    def act(operation):
        """The state the operation needs, and the operation as a call with one signed file."""
        if operation == "reinstate":
            cp.revoke_project_key(w.a, reason="r", authorization=w.sign("revoke"))
        if operation in ("place", "release"):
            hold = lambda op, at: signed_operation({"capability": "LEGAL_HOLD", "operation": op, "projects": [w.a], "decision_ref": "d", "nonce": new_id("evt"),  # noqa: E731
                                                    "granted_at": (datetime.now(timezone.utc) + timedelta(minutes=at)).isoformat(), "expires_at": (datetime.now(timezone.utc) + timedelta(hours=3)).isoformat(),
                                                    "target": {"plane": w.ops, "scope": "project", "reason": "r"}})
            if operation == "release":
                cp.place_legal_hold(w.a, "project", reason="r", authorization=hold("place", -60))
            method, env = (cp.place_legal_hold if operation == "place" else cp.release_legal_hold), hold(operation, -30)
            return lambda: method(w.a, "project", reason="r", authorization=env)
        method, env = {"revoke": cp.revoke_project_key, "reinstate": cp.reinstate_project_key, "shred": cp.shred_project}[operation], w.sign(operation, 1 if operation == "reinstate" else 0)
        return lambda: method(w.a, reason="r", authorization=env)
    w.act = act
    return w


def _there(w, svc):
    """What the service holds: whether the key is withheld or gone, and the holds."""
    return svc.look(w.a).holdings()["status"], [h[1] for h in svc.look(w.a).deletion_records()["holds"] if h[2]]


class Way:
    """The way to the service. `before`, `after`: what happens when an order arrives, and when it was followed."""

    def __init__(self, real, before=lambda: None, after=lambda: None):
        self.real, self.before, self.after, self.orders = real, before, after, 0

    def __getattr__(self, name):
        return getattr(self.real, name)

    def _order(self, name, a, k):
        self.orders += 1
        self.before()
        out = getattr(self.real, name)(*a, **k)
        self.after()
        return out

    def project_key(self, *a, **k):
        return self._order("project_key", a, k)

    def legal_hold(self, *a, **k):
        return self._order("legal_hold", a, k)


def _lost():
    raise Unavailable("the connection ended before the answer")


@pytest.mark.parametrize("to", [None, "another organisation"])
@pytest.mark.parametrize("operation", ORDERS)
def test_no_project_changes_hands_while_an_order_is_with_the_service(handed, svc, operation, to):  # noqa: F811
    """Fifth review: the owner's order and a change of the owner, one after the other whoever comes first. Here the order is on its way."""
    w = handed
    hand, act, said = w.hand(to), w.act(operation), []

    def try_it():
        assert [o["kind"] for o in w.open()]
        with pytest.raises(Conflict, match="is being carried out by another service") as e:
            hand()
        said.append(e)
    w.dp.expiry.service = way = Way(w.dp.expiry.service, before=try_it, after=try_it)
    act()
    assert way.orders == 1 and len(said) == 2 and w.open() == []                             # done there and here: nothing is open
    if operation in ("revoke", "shred"):                                                      # and a project that nobody can read goes to nobody
        with pytest.raises((KeyUnavailable, ValidationError)):
            hand()
    else:
        hand()
        assert w.owner() == ["next-owner"]


@pytest.mark.parametrize("operation", [o for o in ORDERS if o != "reinstate"])              # a project whose key is revoked changes no hands at all
def test_an_order_whose_signer_lost_the_project_is_never_sent(handed, svc, monkeypatch, operation):  # noqa: F811
    """The reviewer's case: the owner was asked, the project went to somebody else, and only then the order would have been sent."""
    from concurrent.futures import ThreadPoolExecutor
    w = handed
    hand, act = w.hand(), w.act(operation)
    before, kms = _there(w, svc), w.dp.kms.project_status(w.a)
    w.dp.expiry.service, real = Way(w.dp.expiry.service), w.cp._write_orders

    def first(*a):
        monkeypatch.setattr(w.cp, "_write_orders", real)
        with ThreadPoolExecutor(1) as other:
            other.submit(hand).result(60)
        return real(*a)
    monkeypatch.setattr(w.cp, "_write_orders", first)
    with pytest.raises(PolicyDenied, match="lost a right"):
        act()
    assert w.dp.expiry.service.orders == 0 and _there(w, svc) == before and w.dp.kms.project_status(w.a) == kms and w.open() == []
    if operation == "shred":                                                                  # and nobody carries it out later
        assert w.cp.run_data_lifecycle()["shreds"] == []
        assert w.dp.expiry.service.orders == 0 and svc.look(w.a).holdings()["keys"] and w.dp.kms.project_status(w.a) == kms


@pytest.mark.parametrize("arrived", [True, False])
@pytest.mark.parametrize("operation", ORDERS)
def test_an_order_without_an_answer_keeps_the_owner_until_the_daily_job_ended_it(handed, svc, operation, arrived):  # noqa: F811
    """Nobody knows whether the service followed. It did or it did not: afterwards both databases say the same, and the project can go."""
    w = handed
    hand, act, real = w.hand(), w.act(operation), w.dp.expiry.service
    w.dp.expiry.service = Way(real, **{"after" if arrived else "before": _lost})
    with pytest.raises(Unavailable, match="before the answer"):
        act()
    with pytest.raises(Conflict, match="data_lifecycle job"):
        hand()
    w.cp.directory = Directory({k: v for k, v in w.cp.directory.principals.items() if k != "olivia-owner"})       # the signer has left the company
    w.dp.expiry.service = real
    w.cp.run_data_lifecycle()
    status, holds = _there(w, svc)
    assert w.open() == [] and status == {"revoke": "REVOKED", "shred": "SHREDDED"}.get(operation) and holds == (["project"] if operation == "place" else [])
    assert w.dp.kms.project_status(w.a) == (status or "ACTIVE") and [h["scope"] for h in w.dp.store.holds(w.a)] == holds
    if status is None:
        hand()


def test_an_order_that_never_arrived_and_is_over_ends(handed, svc):  # noqa: F811
    """A reinstatement counts for a day. The service takes it no more, so nothing changed there and nothing can."""
    w = handed
    act, real = w.act("reinstate"), w.dp.expiry.service
    w.dp.expiry.service = Way(real, before=_lost)
    with pytest.raises(Unavailable):
        act()
    w.dp.expiry.service, svc.days = real, 2
    assert "refused by the service" in w.cp.finish_orders()[0]
    assert w.open() == [] and _there(w, svc)[0] == w.dp.kms.project_status(w.a) == "REVOKED"


@pytest.mark.parametrize("operation", ["reinstate", "release"])
@pytest.mark.parametrize("arrived", [True, False])
def test_an_order_whose_signature_counts_no_more_ends_only_when_both_say_the_same(handed, svc, arrived, operation):  # noqa: F811
    """The signer's key was taken out of the register meanwhile, so nothing is carried out again. Where the service followed, a new order of the owner ends it."""
    w = handed
    act, real, trust = w.act(operation), w.dp.expiry.service, w.trust
    w.dp.expiry.service = Way(real, **{"after" if arrived else "before": _lost})
    with pytest.raises(Unavailable):
        act()
    w.dp.expiry.service, w.trust = real, owner_register(owner_key("somebody-else")[0])
    with pytest.raises(PolicyDenied):                                                         # it may still arrive
        w.cp.finish_orders()
    assert len(w.open()) == 1
    w.cp.clock.advance(days=2)
    if not arrived:
        assert "ended" in w.cp.finish_orders()[0] and w.open() == []
        return
    with pytest.raises(PolicyDenied):
        w.cp.finish_orders()
    assert len(w.open()) == 1
    w.trust = trust
    w.cp.finish_orders()                                                                      # the register is right again: the same order ends
    assert w.open() == [] and _there(w, svc) == (None, []) and w.dp.kms.project_status(w.a) == "ACTIVE" and not w.dp.store.holds(w.a)


def test_an_order_that_is_sent_while_the_change_is_applied_stops_the_change(handed, monkeypatch):
    """The other way round: the change was allowed when it was looked at, and the order is first. The transaction that writes the change looks again."""
    w = handed
    hand, real, now = w.hand(), w.cp.engine.put_record, w.cp.clock.ts()

    def first(kind, *a, **k):
        if kind == "organisation_change":
            monkeypatch.setattr(w.cp.engine, "put_record", real)
            with pytest.raises(Unavailable), w.cp.sent(w.a, "legal hold", {"authorization": "sha256:1", "envelope": {}, "at": now}):
                raise Unavailable("no answer")
        return real(kind, *a, **k)
    monkeypatch.setattr(w.cp.engine, "put_record", first)
    with pytest.raises(Conflict, match="legal hold of"):
        hand()
    assert w.owner() == ["olivia-owner"] and len(w.open()) == 1


def test_an_order_that_the_service_refuses_is_not_open(handed, svc):  # noqa: F811
    w = handed
    hand, act = w.hand(), w.act("release")

    def no():
        raise PolicyDenied("the owner signed this before the last one")
    w.dp.expiry.service = Way(w.dp.expiry.service, before=no)
    with pytest.raises(PolicyDenied, match="before the last one"):
        act()
    assert w.open() == [] and w.dp.store.holds(w.a)
    hand()
    assert w.owner() == ["next-owner"]


def test_an_order_that_changes_nothing_later_is_over_by_itself(handed, monkeypatch):
    """The revocation of evidence and a decision on a replay: the service takes the signer's file for a day, and what it signed stands."""
    w = handed
    hand, now = w.hand(), w.cp.clock.ts()
    with pytest.raises(Unavailable), w.cp.sent(w.a, "revocation of evidence", {"authorization": "sha256:1", "envelope": {}, "at": now}, until=now + w.cp.ORDER_OVER_S):
        raise Unavailable("no answer")
    with pytest.raises(Conflict, match="revocation of evidence"):
        hand()
    real = w.cp.clock.ts
    monkeypatch.setattr(w.cp.clock, "ts", lambda: real() + w.cp.ORDER_OVER_S + 1)
    assert w.cp.finish_orders() == [f"{w.a}: revocation of evidence ended"] and w.open() == []
    hand()


def test_a_project_that_its_owner_ends_goes_to_no_other_organisation(handed):
    w = handed
    across, inside = w.hand("other"), w.hand()
    with w.cp.store.transaction() as u:
        p = u.projections.get("project", w.a)
        w.cp.engine._write_entity(u, Command("project", w.a, "", 0, {"id": "asmh-control-plane", "kind": "service"}, "", w.a), "project", w.a, "RETIRING", thaw(p.data), p.version, causation_id=None, note="fixture")
    with pytest.raises(Conflict, match="is RETIRING"):
        across()
    inside()                                                                                  # somebody of the organisation answers for the rest of its end
    assert w.owner() == ["next-owner"]
