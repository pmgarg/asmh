"""DEC28-05 as the reviewer left it open on 28 December 2026 (NFR-PR-02, NFR-PR-03; CR-0086 clauses 7, 10, 13): "The existence of a backup identifier does
not establish that the deletion records are current. An older, internally consistent record may omit subsequent deletions or revocations." What says so
now: the records of the verification controller's service, whose head lies on the other volume, or the owner's signed reconciliation.

Trusts: the service's user and its key file, the owners in the deployment file. Probes: ABSENT (no service, no head, no statement), EMPTY (records that begin
anew), OLDER COPY (a whole and true one that names the backup: of the service's records, of the runner's key records), ALTERED (a head, a signature, another
backup), ALTERNATE PATH (the plane's word on the service's own keys). Synthetic keys and content only."""
from __future__ import annotations

import json
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, new_id, record_digest
from asmh.evals import current_deletions as CD
from asmh.evals import key_recovery as KR
from asmh.evals import service_backup as SB
from asmh.security import api as S
from asmh.verify import controller_records as R
from asmh.verify.api import VerificationService
from tests.dev.key_recovery_fixture import SAID, nothing_since, reconciliation
from tests.dev.owner_signing import owner_key, signed_operation
from tests.dev.test_at_production_root import _project, lifecycle_signer, lived_in  # noqa: F401
from tests.dev.test_controller_orders import PLANE, _ask, _order
from tests.dev.test_controller_retention import _fill, svc  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401
from tests.dev.test_cp23_fix_data import key_authorization
from tests.dev.test_dec28_retention import _back, _in_copies, _keys, d  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_sec01_content_expiry import TRACE, _states, hold, w  # noqa: F401
from tests.dev.test_sec09_key_recovery import PASS

OPS, NOW = new_id("prj"), datetime(2026, 12, 28, 9, tzinfo=timezone.utc).timestamp()
NAME = "asmh-away-test.bin"


# ------------------------------------------------------------------------------------------------ the service's records
@pytest.fixture
def two(tmp_path):
    """The two volumes, and the records that lie on them."""
    data, custody = tmp_path / "data", tmp_path / "custody"
    data.mkdir(), custody.mkdir()
    at = {"now": NOW, "why": None}

    def open_():
        return R.DeletionRecords(data, custody / R.HEAD, b"k" * 32, clock=lambda: at["now"], clock_check=lambda: at["why"])
    r = open_()
    r.begin()
    return type("Two", (), {"data": data, "head": custody / R.HEAD, "at": at, "open": staticmethod(open_)})


def _files(two):
    return {p: p.read_bytes() for p in two.data.iterdir()}


def test_an_older_whole_copy_that_names_the_backup_is_not_current(two):
    """The reviewer's example."""
    two.at["now"] += 60
    R.note_backup_away(two.open(), NAME, two.at["now"])
    of = CD.Of("sha256:x", two.at["now"], NAME)
    older = _files(two)
    assert CD.not_covered(two.open().said(), of) == ""
    two.at["now"] += 60
    two.open().add({"kind": R.ORDER, "project": OPS, "status": "SHREDDED"})
    assert CD.not_covered(two.open().said(), of) == "" and two.open().said()["orders"] == {OPS: "SHREDDED"}
    for p, raw in older.items():
        p.write_bytes(raw)
    said = two.open().said()
    assert NAME in said["away"] and said["orders"] == {}                                             # it agrees with itself, and omits the deletion
    assert "another copy than the last one: 2 lines, and 3 were written" in CD.not_covered(said, of)
    two.at["now"] += 60
    two.open().begin()                                                                               # the service goes on with it: from now on, not from then
    said = two.open().said()
    assert said["current"] == "" and "begin after this backup was made" in CD.not_covered(said, of)
    assert "do not name" in CD.not_covered(said, CD.Of("sha256:x", two.at["now"] + 1, "asmh-away-other.bin"))
    R.note_backup_away(two.open(), "asmh-away-next.bin", two.at["now"] + 5)
    assert CD.not_covered(two.open().said(), CD.Of("sha256:y", two.at["now"] + 5, "asmh-away-next.bin")) == ""


@pytest.mark.parametrize("how", ["log gone", "head gone", "head altered", "head of another key", "both gone"])
def test_records_that_are_not_the_last_ones_begin_anew(two, how):
    of = CD.Of("sha256:x", NOW + 1)
    two.open().add({"kind": R.ENDED, "record": "r", "by": R.PLANE})
    assert CD.not_covered(two.open().said(), of) == ""
    two.at["now"] += 60
    if how in ("log gone", "both gone"):
        for p in list(two.data.iterdir()):
            p.unlink()
    if how in ("head gone", "both gone"):
        two.head.unlink()
    if how == "head altered":
        two.head.write_text(json.dumps({**json.loads(two.head.read_text()), "lines": 1}))
    if how == "head of another key":
        R.DeletionRecords(two.data, two.head, b"x" * 32, clock=time.time, clock_check=lambda: None)._say(two.open()._lines())
    assert CD.not_covered(two.open().said(), of) != ""
    two.open().begin()
    assert "begin after" in CD.not_covered(two.open().said(), of) and two.open().said()["since"] == NOW + 60


def test_a_crash_between_the_line_and_its_head_loses_nothing(two, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(R.DeletionRecords, "_say", lambda *_a: (_ for _ in ()).throw(OSError("cut off")))
        with pytest.raises(OSError):
            two.open().add({"kind": R.ORDER, "project": OPS, "status": "REVOKED"})
    said = two.open().said()
    assert said["orders"] == {OPS: "REVOKED"} and said["current"] == "" and said["since"] == NOW
    two.open().add({"kind": R.ORDER, "project": OPS, "status": "ACTIVE"})
    assert two.open().said()["since"] == NOW and two.open().said()["current"] == ""


def test_an_altered_line_is_refused_by_name_and_a_wrong_clock_covers_nothing(two):
    two.at["why"] = "the clock is not synchronised"
    for p in [*two.data.iterdir(), two.head]:
        p.unlink()
    two.open().begin()
    assert two.open().said()["since"] is None and "begin after" in CD.not_covered(two.open().said(), CD.Of("x", NOW + 10**6))
    two.at.update(why=None, now=NOW + 5)
    two.open().begin()
    assert two.open().said()["since"] == NOW + 5
    log = two.data / R.FILE
    log.write_bytes(log.read_bytes().replace(b"START", b"ORDER"))
    with pytest.raises(Unavailable, match="records of what was deleted are not whole"):
        two.open().said()


# ------------------------------------------------------------------------------------------------ what gets into them
def _hold(operation, project, scope="project", *, at=0.0, **kw):
    now = datetime.now(timezone.utc)
    return signed_operation({"capability": "LEGAL_HOLD", "operation": operation, "projects": [project], "decision_ref": "d", "nonce": new_id("evt"),
                             "granted_at": (now + timedelta(hours=at - 3)).isoformat(), "expires_at": (now + timedelta(hours=at + 3)).isoformat(),
                             "target": {"plane": PLANE, "scope": scope, "reason": "incident"}, **kw})


def _held(c, operation, project, env, scope="project", **kw):
    return c.legal_hold(operation, env, project=project, scope=scope, reason="incident", plane=PLANE, **kw)


def test_the_owners_orders_and_holds_are_there_only_with_their_signature(svc):  # noqa: F811
    prj, other = new_id("prj"), new_id("prj")
    _fill(svc.now, prj), _fill(svc.now, other)
    c = svc.look(prj)
    place = _hold("place", prj, at=-1)
    for bad, on in ((_hold("release", prj), prj), (place, other), (_hold("place", prj, decided_by="somebody"), prj), ({**place, "signature": "x"}, prj)):
        with pytest.raises((PolicyDenied, ValidationError)):
            _held(c, "place", on, bad)
    assert c.deletion_records()["holds"] == []
    _held(c, "place", prj, place), _held(c, "place", prj, place)                                      # the same one again is one hold
    assert [h[:3] for h in c.deletion_records()["holds"]] == [[prj, "project", True]]
    with pytest.raises(PolicyDenied, match="under a legal hold of the owner"):                        # whatever the plane says of holds
        _ask(c, prj, "shred", _order("shred", prj))
    _held(c, "release", prj, _hold("release", prj, at=0))
    with pytest.raises(PolicyDenied, match="before the last one"):                                    # an old file brings no state back
        _held(c, "place", prj, _hold("place", prj, at=-2))
    assert [h[:3] for h in c.deletion_records()["holds"]] == [[prj, "project", False]]
    _ask(svc.look(other), other, "revoke", _order("revoke", other))
    _ask(c, prj, "shred", _order("shred", prj))
    svc.restart()
    assert svc.look(prj).deletion_records()["orders"] == {prj: "SHREDDED", other: "REVOKED"}


def test_what_the_plane_says_never_ends_the_services_own_keys(svc):  # noqa: F811
    prj = new_id("prj")
    _fill(svc.now, prj)
    scope = next(s for s in svc.look(prj).holdings()["keys"] if s.startswith("TEST_DATA"))
    svc.look(prj).record_end(f"scope:{prj}:{scope}")
    assert svc.look(prj).deletion_records()["ended"] == {f"scope:{prj}:{scope}": "plane"}
    there = {**svc.now.records.said(), "current": ""}
    assert CD._from(there).ended_there == frozenset() and CD._from(there).destroyed == {f"scope:{prj}:{scope}"}
    svc.now.kms.destroy_scope(prj, scope)
    assert svc.look(prj).deletion_records()["ended"] == {f"scope:{prj}:{scope}": "service"}


def test_the_services_own_key_stays_while_its_record_cannot_be_written(svc, monkeypatch):  # noqa: F811
    prj = new_id("prj")
    _fill(svc.now, prj)
    keys = svc.now.kms.scopes(prj)
    monkeypatch.setattr(R.DeletionRecords, "_say", lambda *_a: (_ for _ in ()).throw(OSError("no space left")))
    with pytest.raises(OSError):
        svc.now.kms.destroy_scope(prj, sorted(keys)[0])
    assert svc.now.kms.scopes(prj) == keys


# ------------------------------------------------------------------------------------------------ the plane beside the service
@pytest.fixture
def both(d, svc, monkeypatch):  # noqa: F811
    """The plane of `d` with the service, both by the plane's time. The plane's owner signs with another kind of key than the deployment file of these
    tests names, so what the service verifies is verified against the plane's register here."""
    from tests.dev.test_approvals import owner_trust
    from asmh.policy.api import data_protection_authorizer
    from asmh.verify import controller_orders
    monkeypatch.setattr(controller_orders, "owners_trust", lambda _s: owner_trust())
    svc.now.clock = d.cp.clock.ts
    d.dp.owner_authorizer = data_protection_authorizer(owner_trust, clock=d.cp.clock.dt)          # one time for both: what the plane verified is never ahead
    svc.now.records.path.unlink(), svc.now.records.log.count.unlink(), svc.now.records.head.unlink()
    svc.now.records.begin()
    d.dp.expiry.service = svc.look(d.trial)
    d.svc, d.fold = svc, lambda: svc.now.records.said()
    d.off = VerificationService(lambda *_a: (_ for _ in ()).throw(Unavailable("no connection to the controller service")), d.trial)
    return d


def _away(d):  # noqa: F811
    d.cp.clock.advance(seconds=60)
    at = d.cp.clock.dt()
    R.note_backup_away(d.svc.now.records, KR.away_backup.name_of(at.timestamp()), at.timestamp())               # what `services_part` does as root
    made = Path(KR.make_away_backup(d.dep.config, d.drive, now=lambda: at, **d.kw)["written"])
    d.cp.clock.advance(seconds=60)
    return made


def _forget(d, state):  # noqa: F811
    """The runner's key records are an older copy, whole and true, that names the backup."""
    for f in d.dp.custody.root.glob("*.bin"):
        f.unlink()
    d.dp.kms._c.close()
    live = Path(d.dep.doc["data_root"]) / "kms.sqlite"
    live.unlink()
    S.Kms(live, master=_keys(d)[1]).import_state(state)


def _unpack(d, away, **kw):  # noqa: F811
    to = d.dep.enc / f"back-{new_id('art')[-6:]}"
    return KR.unpack_away(d.dep.config, d.copy, PASS, away, to, **kw, **d.kw), to


def test_older_key_records_that_name_the_backup_bring_nothing_deleted_back(both):
    d = both  # noqa: F811
    gone, asleep = new_id("prj"), new_id("prj")
    for p in (gone, asleep):
        _project(d.cp, p)
    away = _away(d)
    older = d.dp.kms.export_state()
    assert [r[0] for r in older["away_copy"]] == [away.name]
    d.cp.shred_project(gone, reason="erasure", authorization=key_authorization(d, "shred", gone))
    d.cp.revoke_project_key(asleep, reason="incident", authorization=key_authorization(d, "revoke", asleep))
    d.cp.clock.advance(days=100)
    d.jobs.run_due()
    assert _states(d)[(d.trial, TRACE)] == "KEY_DESTROYED_HERE"
    _forget(d, older)
    assert CD.known(d.dep.doc, _keys(d)).shredded == frozenset()                                        # the older copy knows nothing of it
    with pytest.raises(PolicyDenied, match="nothing was restored"):
        _unpack(d, away)
    out, to = _unpack(d, away, there=d.fold())
    records, projects = _in_copies(d, to)
    assert out["deleted_since_by"] == CD.CHECKPOINT and gone not in projects and f"scope:{d.trial}:{TRACE}" not in records
    demo = KR.demonstrate(d.dep.config, d.copy, PASS, _away_again(d), now=d.cp.clock.dt, there=d.fold(), **d.kw)
    assert demo["deletions_applied"]["established_by"] == CD.CHECKPOINT and demo["deletions_applied"]["projects_shredded"] == 1
    assert demo["deletions_applied"]["projects_revoked"] == 1


def _away_again(d):  # noqa: F811
    d.dp.kms = KR._kms(d.dep.doc, d.cp.clock.ts(), _keys(d))
    return _away(d)


def test_nothing_is_destroyed_before_the_service_has_it(both):
    d = both  # noqa: F811
    gone = new_id("prj")
    _project(d.cp, gone)
    here, d.dp.expiry.service = d.dp.expiry.service, d.off
    with pytest.raises(Unavailable):
        d.cp.shred_project(gone, reason="erasure", authorization=key_authorization(d, "shred", gone))
    with pytest.raises(Unavailable):
        hold(d, "place", d.trial, "project", reason="incident 7")
    assert d.dp.kms.project_status(gone) == "ACTIVE" and d.dp.store.holds(d.trial) == [] and d.fold()["orders"] == {} and d.fold()["holds"] == []
    d.dp.expiry.service = here
    d.cp.clock.advance(days=1)
    assert d.jobs.run_due()["data_lifecycle"] == "RAN" and d.dp.kms.project_status(gone) == "SHREDDED" and d.fold()["orders"] == {gone: "SHREDDED"}
    d.dp.expiry.service = d.off
    d.cp.clock.advance(days=100)
    assert d.jobs.run_due()["data_lifecycle"].startswith("FAILED") and d.dp.kms.scope_copies(d.trial, TRACE) != [] and d.fold()["ended"] == {}
    d.dp.expiry.service = here
    d.cp.clock.advance(days=1)
    assert d.jobs.run_due()["data_lifecycle"] == "RAN" and d.dp.kms.scope_copies(d.trial, TRACE) == []
    assert d.fold()["ended"][f"scope:{d.trial}:{TRACE}"] == "plane"


def test_a_hold_that_the_service_lacks_is_sent_again_and_keeps_what_an_older_backup_brings(both):
    d = both  # noqa: F811
    away = _away(d)
    d.dp.expiry.service = None
    hold(d, "place", d.trial, "project", reason="incident 7")                                           # from before there was a service
    d.dp.expiry.service = d.svc.look(d.trial)
    assert d.cp.run_data_lifecycle()["holds"] == [f"place project of {d.trial}"] and d.cp.finish_holds() == []       # the daily job
    for operation, held, signed in (("place", True, -1), ("release", False, -0.5)):                      # hours ago: the release after the hold
        hold(d, operation, d.trial, "class:SPEC", reason="incident 8", hours=(signed, 1))
        assert [d.trial, "class:SPEC", held] in [h[:3] for h in d.fold()["holds"]]
    d.cp.clock.advance(days=100)
    here = CD.established(d.dep.doc, CD.Records(source=""), CD.Of("sha256:x", d.cp.clock.ts() - 100 * 86400 + 1, away.name), there=d.fold())
    assert here.held == {f"{d.trial} project"}
    _out, got, _kms, _to = _back(d, away, held=d.trial)
    assert f"{TRACE} of {d.trial}" in got["kept_by_a_legal_hold"]


def test_a_released_hold_of_the_restored_log_keeps_nothing(both, tmp_path):
    from asmh.evals import standing_maintenance as SM
    d = both  # noqa: F811
    hold(d, "place", d.trial, "project", reason="incident 7")
    d.b.backup()
    away = _away(d)
    d.cp.clock.advance(days=100)
    for released, kept in ((frozenset(), True), (frozenset({f"{d.trial} project"}), False)):
        _out, to = _unpack(d, away, **nothing_since(d.dep.config, away, d.cp.clock.dt()))
        there = {**d.dep.doc, "backups_root": str(to / "backups"), "kms_custody_root": str(to / "kms")}
        name = sorted(b["backup"] for b in SM.backups_in(there) if b["files"].get("evidence"))[-1]
        got = SM.restore_in(there, name, to / "restored", keys=_keys(d), records=CD.Records(released=released))
        assert (f"{TRACE} of {d.trial}" in got["kept_by_a_legal_hold"]) is kept and (f"{TRACE} of {d.trial}" in got["ended"]) is not kept


def test_a_backup_that_an_older_kms_file_forgets_still_keeps_the_proof_waiting(both):
    d = both  # noqa: F811
    away = _away(d)
    d.dp.kms._c.execute("DELETE FROM away_copy")
    for f in d.dp.custody.root.glob("*.bin"):
        f.unlink()
    assert d.dp.kms.away_copies() == {} and d.dp.store.withheld("evd_x", ()) == [away.name]
    assert d.cp._old_away_copies(d.dp.store.proofs_withheld()) == []                                      # it still counts
    d.cp.clock.advance(days=9)
    assert away.name in d.cp._old_away_copies(d.dp.store.proofs_withheld())[0]                            # and is asked for when it does not
    d.dp.kms.note_away_copy(away.name, 1.0)
    d.dp.kms.away_copies_gone([away.name], "a line that only the runner wrote")
    assert d.dp.store.withheld("evd_y", ()) == [away.name]
    d.dp.expiry.service = d.off
    (why,) = d.dp.store.withheld("evd_z", ())
    assert "nobody can name now" in why


def test_only_the_owners_attestation_ends_a_backup_for_the_service(both):
    d = both  # noqa: F811
    from tests.dev.key_recovery_fixture import signed
    old = _away(d)
    d.cp.clock.advance(days=1)
    new = _away(d)
    demo = KR.demonstrate(d.dep.config, d.copy, PASS, new, now=d.cp.clock.dt, there=d.fold(), **d.kw)
    kept = json.loads((d.dep.etc / KR.DEMONSTRATION_FILE).read_text())
    d.cp.clock.advance(seconds=60)
    ops, target = KR.attestation_target(d.dep.etc / KR.DEMONSTRATION_FILE, {**SAID, "older_backups": KR.DESTROYED})
    c, at = d.svc.look(d.trial), d.cp.clock.dt()
    assert target["demonstration"] == record_digest(kept) and demo["events"]
    for env, what in ((signed(ops, {**target, "older_backups": KR.SOME_KEPT}, at=at), kept), (signed(ops, target, at=at), {**kept, "events": 0}),
                      (signed(ops, target, at=at, operation="reconcile"), kept)):
        with pytest.raises((PolicyDenied, ValidationError)):
            c.backups_gone(ops, env, what)
    assert c.deletion_records()["away"][old.name][1] is None
    assert c.backups_gone(ops, signed(ops, target, at=at), kept) == [old.name]
    assert c.deletion_records()["away"][old.name][1] is not None and c.deletion_records()["away"][new.name][1] is None


# ------------------------------------------------------------------------------------------------ the owner's statement
def _statement(of, at=None, *, key=None, project=OPS, **kw):
    target = CD.statement_target({"backup": of.digest, "deleted": "none", "revoked": "none", "held": "none", **kw.pop("said", {})})
    return reconciliation(project, target, at=at or datetime.fromtimestamp(CD.now(), timezone.utc), key=key, **kw)


@pytest.fixture
def owner(monkeypatch, svc):  # noqa: F811
    monkeypatch.setattr(S, "DEPLOYMENT", svc.path)
    monkeypatch.setattr(CD, "clock_check", lambda: None)
    return CD.Of("sha256:" + "a" * 64, time.time() - 3600, NAME)


def test_a_statement_counts_for_its_backup_its_day_and_the_owners_key_only(owner):
    of, doc = owner, {"operations_project": OPS}
    now = datetime.now(timezone.utc)
    gone = new_id("prj")
    ok = _statement(of, said={"deleted": gone})
    got = CD.established(doc, CD.Records(source=""), of, there=None, statement=ok)
    assert got.shredded == {gone} and got.source == CD.STATEMENT
    other = of._replace(digest="sha256:" + "b" * 64)
    for bad, why in ((_statement(other), "another backup"), (_statement(of, now - timedelta(hours=2)), "before the backup was made"),
                     (_statement(of._replace(made_at=1), now + timedelta(hours=1)), "dated in the future"), (_statement(of, project=new_id("prj")), "not exactly"),
                     (_statement(of, operation="attest"), "not KEY_RECOVERY reconcile"), (_statement(of, key=owner_key("somebody-else")), "key|signer|register"),
                     ({**ok, "body": {**ok["body"], "target": {**ok["body"]["target"], "deleted": "none"}}}, "sign|verif")):
        with pytest.raises((PolicyDenied, ValidationError), match=why):
            CD.established(doc, CD.Records(source=""), of, there=None, statement=bad)
    old = of._replace(made_at=time.time() - 10 * 86400)
    with pytest.raises(PolicyDenied, match="more than 24 hours ago"):
        CD.established(doc, CD.Records(source=""), old, there=None, statement=_statement(old, now - timedelta(hours=25)))
    with pytest.raises(PolicyDenied, match=f"(?s)nothing was restored.*--project {OPS} --target backup={of.digest}"):
        CD.established(doc, CD.Records(source="", destroyed=frozenset({"x"})), of, there=None)


def test_a_statement_takes_nothing_away_from_what_the_records_know(owner):
    prj, late = new_id("prj"), new_id("prj")
    there = {"since": owner.made_at + 5, "current": "", "orders": {prj: "SHREDDED"}, "ended": {"r": "plane"}, "away": {}, "holds": [[late, "project", False, 1.0, "x"]]}
    got = CD.established({"operations_project": OPS}, CD.Records(source=""), owner, there=there, statement=_statement(owner))
    assert got.shredded == {prj} and got.destroyed == {"r"} and got.released == frozenset() and got.source == CD.STATEMENT


@pytest.mark.parametrize("said", [{"deleted": "all"}, {"deleted": ""}, {"revoked": "none,prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {"backup": "sha256:abc"}, {"more": "none"},
                                  {"held": "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV", "deleted": "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"}])
def test_a_statement_that_says_nothing_clear_is_not_signed(said):
    with pytest.raises(ValidationError):
        CD.statement_target({"backup": "sha256:" + "a" * 64, "deleted": "none", "revoked": "none", "held": "none", **said})


def test_the_owners_command_signs_the_statement(tmp_path, owner):
    from argparse import Namespace
    from tools import reviewer_cli as C
    a = Namespace(capability="KEY_RECOVERY", operation="reconcile", project=OPS, ref="restore", hours=24, status=None, out=None,
                  target=[f"backup={owner.digest}", "deleted=none", "revoked=none", "held=none"])
    env = C.owner_operation(owner_key()[1], a, confirm=lambda shown: shown.strip().rsplit("Type exactly: ", 1)[1].strip("'\""))
    assert CD.established({"operations_project": OPS}, CD.Records(source=""), owner, there=None, statement=env).source == CD.STATEMENT


# ------------------------------------------------------------------------------------------------ the deployment's own way
def test_root_reads_the_records_as_the_services_user_and_a_lost_volume_covers_nothing(owner, svc):  # noqa: F811
    svc.now.clock_check = lambda: None
    svc.now.records.begin()
    there = CD.independent()
    assert there["current"] == "" and there["since"] is not None
    assert CD.not_covered(there, CD.Of("x", time.time() + 1)) == ""
    svc.now.close()
    kept = svc.root / "kept"
    (svc.root / "c").rename(kept)
    assert CD.independent()["current"] != "" and CD.independent()["orders"] == {}
    shutil.copytree(kept, svc.root / "c")
    assert CD.independent()["current"] == ""
    svc.start()


def test_a_recovery_that_went_by_this_computers_records_alone_counts_for_no_deployment(both, monkeypatch):
    d = both  # noqa: F811
    KR.demonstrate(d.dep.config, d.copy, PASS, _away(d), now=d.cp.clock.dt, **d.kw)
    demo = json.loads((d.dep.etc / KR.DEMONSTRATION_FILE).read_text())
    assert demo["deletions_applied"]["established_by"] == CD.OWN
    monkeypatch.setattr(SB, "zones", lambda: {"signer": {}})
    (d.dep.etc / KR.DEMONSTRATION_FILE).write_text(json.dumps({**demo, "services": {}}))
    (said,) = KR.recovery_problems(d.dep.config, d.dep.doc, trust_of=None, now=d.cp.clock.dt())
    assert "may be an old copy" in said
    with pytest.raises(PolicyDenied, match="were not tried"):
        KR.demonstrate(d.dep.config, d.copy, PASS, d.copy, services={}, **d.kw)


def test_the_restored_service_covers_only_what_comes_after_it(svc):  # noqa: F811
    """`restore-services` brings an older copy of the records too: they begin anew."""
    svc.now.clock_check = lambda: None
    svc.now.records.begin()
    made = time.time()
    copy = svc.root / "copy"
    shutil.copytree(svc.root / "c", copy)
    svc.now.records.add({"kind": R.ENDED, "record": "r", "by": R.PLANE})
    svc.now.close()
    shutil.rmtree(svc.root / "c"), copy.rename(svc.root / "c")
    svc.start().clock_check = lambda: None
    svc.now.records.begin()
    said = svc.now.records.said()
    assert said["current"] == "" and "begin after" in CD.not_covered(said, CD.Of("x", made))
