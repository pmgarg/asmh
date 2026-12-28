"""V-XBB-04 (NFR-PR-07; owner choice A, conditions 4 and 5): what the signer, the broker and the verification controller keep is in the owner's
backup away from the computer, is tried out and comes back.

Trusts: the custodian key (the seal), root's /etc/asmh/zones.json, the kernel's users. Probes: the runner's user with the outer file, a service at
work, a file nobody listed, a link in a service's directory, an altered part, a restoration that is cut off, one over content that is there, books
without the money spent since, a key revoked after the backup. Where the test is root the three services are three users; elsewhere one."""
from __future__ import annotations

import io
import json
import os
import pwd
import shutil
import sqlite3
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, new_id
from asmh.evals import away_backup as AB
from asmh.evals import current_deletions as CD
from asmh.evals import key_recovery as KR
from asmh.evals import service_backup as SB
from asmh.security import api as S
from asmh.security import zones
from asmh.security.broker_zone import SpendBook
from asmh.security.signer_deploy import keyring
from asmh.security.toolchain import cache_dir
from asmh.verify.api import deletion_records_of
from tests.dev import zone_services as Z
from tests.dev.as_root import needs_root
from tests.dev.key_recovery_fixture import nothing_since
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev.test_controller_retention import Session, _fill
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev.test_sec09_key_recovery import PASS, ROOT, _attest, _away as _whole_away, _copy, _demo, _problems, dep  # noqa: F401
from tests.dev.test_zones import _signs

KEY, OPS = b"c" * 32, new_id("prj")
NOW = datetime(2026, 12, 27, 9, tzinfo=timezone.utc)
NOTHING = {"projects_shredded": 0, "projects_revoked": 0, "ended": []}
OPEN = lambda _p: {"encrypted": True, "device": "x", "reason": ""}  # noqa: E731


def _chown(p: Path, user: str) -> None:
    u = pwd.getpwnam(user)
    for f in (p, *p.rglob("*")):
        os.chown(f, u.pw_uid, u.pw_gid, follow_symlinks=False)


@pytest.fixture
def host():
    """The three services after some work, stopped."""
    from tests.dev.policy_fixtures import ensure_tools
    ensure_tools()
    d = Path(tempfile.mkdtemp(prefix="sb-"))
    d.chmod(0o711)
    path = Z.deployment(d)
    doc = zones.deployment(path)
    (d / "k").mkdir(mode=0o700)
    (d / "seal.key").rename(d / "k" / "seal.key")
    doc["controller"]["seal_key_file"] = str(d / "k" / "seal.key")
    doc["python"] = str(d / "opt/venv/bin/python")
    (d / "opt/bin").mkdir(parents=True)
    for p in (d / "opt", d / "opt/bin"):
        p.chmod(0o755)
    for tool in cache_dir().glob("cosign*"):                                        # where another user can reach it
        try:
            os.link(tool, d / "opt/bin" / tool.name)
        except OSError:
            shutil.copy2(tool, d / "opt/bin")
    path.write_text(json.dumps(doc))
    h = SimpleNamespace(root=d, path=path, doc=doc, prj=new_id("prj"), users=("daemon", "bin", "sys") if os.geteuid() == 0 else None)
    signer = Z.start_signer(path)
    s = zones.ServiceSession("signer", {"project": h.prj, "lifecycle": []}, doc=doc)
    try:
        _signs(s.answer, h.prj)
    finally:
        s.close()
        signer.close()
    c = Z.start_controller(path, executor=SimpleNamespace(identity=dict))
    _, h.handles = _fill(c, h.prj)
    c.close()
    book = SpendBook(d / "b" / "spend.json", total_usd=8.0)
    book.open("res-1", 5.0)
    book.settle("res-1", book.reserve("res-1", 2.0, "s1"), 1.5)
    (d / "b" / "calls.jsonl").write_text(json.dumps({"event": "session", "reservation": "res-1"}) + "\n")
    if h.users:
        for who, where, user in (("signer", "s", h.users[0]), ("broker", "b", h.users[1]), ("controller", "c", h.users[2])):
            doc[who]["user"] = user
            _chown(d / where, user)
        _chown(d / "k", h.users[2])
        path.write_text(json.dumps(doc))
    yield h
    shutil.rmtree(d, ignore_errors=True)


def _away(h, tmp_path, **kw):
    """The outer file with the services' part only: what `make` adds beside it is not the matter here."""
    part, said = SB.take(h.doc, KEY, project=OPS, now=NOW, pause_s=0.01, **kw)
    out = tmp_path / "away.bin"
    with open(out, "wb") as f, part:
        sealer = AB.Sealer(f, KEY, {"operations_project": OPS, "made_at": NOW.timestamp()})
        with tarfile.open(fileobj=sealer, mode="w|") as tar:
            info = tarfile.TarInfo(AB.SERVICES)
            info.size = part.seek(0, os.SEEK_END)
            part.seek(0)
            tar.addfile(info, part)
        sealer.close()
    return out, said


def _lose(h, *what):
    for w in what:
        shutil.rmtree(h.root / w)


def _back(h, away, spent=0.0):
    return SB.put_back(h.doc, KEY, away, project=OPS, spent_since=spent, encryption_status=OPEN)


def _mine(h, *dirs):
    """The services' code runs as this test's user here."""
    if h.users:
        for d in dirs:
            _chown(h.root / d, "root")


def test_everything_comes_back_after_the_loss_of_both_volumes(host, tmp_path):
    away, said = _away(host, tmp_path)
    assert said["files"]["controller"] >= 5 and said["files"][SB.SEAL_KEY] == 1 and said["files"]["broker"] == 2 and said["not_in_it"] == {}, said
    tried = SB.try_out(host.doc, KEY, away, project=OPS, encryption_status=OPEN)
    assert tried == {"controller": {"projects": 1, "protected_tests": 2, "records": 2, "withheld": 0, "left_out": NOTHING},
                     "signer": {"signatures": 1, "keys": 1, "new_keys": 1, "signed_and_verified": 1},
                     "broker": {"reservations": 1}}
    assert not list(host.root.glob("services-recovery-*"))                          # nothing of the try-out is left
    old = {n: (host.root / n).read_bytes() for n in ("k/seal.key", "b/spend.json", "s/signature-log.jsonl")}
    (register,) = json.loads((host.root / "s/keys/keyring.json").read_text())
    _lose(host, "s", "b", "c", "k")
    out = _back(host, away)
    assert out["signer"]["new_keys"] == 1 and out["there and not touched"] == []
    for d, who in (("s", "signer"), ("b", "broker"), ("c", "controller")):
        uid = pwd.getpwnam(host.doc[who]["user"]).pw_uid
        for p in ((host.root / d), *(host.root / d).rglob("*")):
            assert p.stat().st_uid == uid and not p.stat().st_mode & 0o077, p
    assert {n: (host.root / n).read_bytes() for n in old} == old
    _mine(host, "s", "b", "c", "k")
    c = Z.start_controller(host.path, executor=SimpleNamespace(identity=dict))
    try:
        store = Session(c, host.prj).store
        assert len(store._tests) == 2
        assert [r["run"] for r in c.details.read(host.prj)] == ["vrun_1"]
    finally:
        c.close()
    assert SpendBook(host.root / "b" / "spend.json", total_usd=8.0).sessions("res-1") == {"s1": 1.5}
    ring = keyring(host.root / "s")
    old_key, new_key = ring.records()
    assert (old_key["keyid"], old_key["status"], new_key["status"]) == (register["keyid"], "RETIRED", "ACTIVE")      # what it signed still verifies
    host.doc["signer"]["user"] = pwd.getpwuid(os.geteuid()).pw_name
    signer = Z.start_signer(host.path)
    s = zones.ServiceSession("signer", {"project": host.prj, "lifecycle": []}, doc=host.doc)
    try:
        _signs(s.answer, host.prj)
    finally:
        s.close()
        signer.close()


def test_no_private_key_and_no_provider_key_is_in_it(host):
    part, _ = SB.take(host.doc, KEY, project=OPS, now=NOW)
    names = [m.name for m, _src in SB._members(part, KEY)]
    assert not [n for n in names if "cosign" in n or "provider" in n or n.startswith(("signer/kms", "signer/ca"))] and "signer/keys/keyring.json" in names


def test_the_runners_user_sees_a_sealed_part_only(host, tmp_path):
    """The outer file is written and unpacked by the runner's user: what lies in it opens with a key of its own."""
    away, _ = _away(host, tmp_path)
    AB.unpack(away, tmp_path / "x", KEY, project=OPS)
    assert not (tmp_path / "x").exists() or list((tmp_path / "x").rglob("*")) == []
    with open(tmp_path / "part", "w+b") as f:
        assert AB.part_of(away, KEY, f, project=OPS)
        f.seek(0)
        with pytest.raises(PolicyDenied, match="does not open"):
            AB.Opener(f, KEY).read(10)                                              # the outer key
        raw = (tmp_path / "part").read_bytes()
    seal = (host.root / "k" / "seal.key").read_bytes()
    assert seal not in raw and host.prj.encode() not in raw


@needs_root
def test_the_services_files_are_read_by_their_own_user(host):
    """A link that a service's user put there leads to what that user may read and no further."""
    secret = host.root / "roots-own"
    secret.write_text("SECRET")
    secret.chmod(0o600)
    link = host.root / "b" / "calls.jsonl"
    link.unlink()
    link.symlink_to(secret)
    with pytest.raises(PolicyDenied, match="neither a file nor a directory"):
        SB.take(host.doc, KEY, project=OPS, now=NOW)
    with SB.as_user(pwd.getpwnam("bin"), lambda out: out.write(json.dumps([*os.getresuid(), *os.getresgid(), *os.getgroups()]).encode())) as f:
        assert 0 not in json.loads(f.read())
    with pytest.raises(Unavailable, match="PermissionError"):
        with SB.as_user(pwd.getpwnam("bin"), lambda out: out.write(secret.read_bytes())) as f:
            f.read()


def test_a_service_at_work_gives_no_backup_of_two_moments(host, monkeypatch):
    asked, n, book = SB._asked, [], host.root / "b" / "spend.json"

    def later(zoned, unit):
        n.append(unit)
        if unit == "broker" and n.count("broker") in changes:
            book.write_text(book.read_text() + " ")
        return asked(zoned, unit)
    monkeypatch.setattr(SB, "_asked", later)
    changes = {2}                                                                    # once, between the copy and the second look
    part, _ = SB.take(host.doc, KEY, project=OPS, now=NOW, pause_s=0)
    assert {m.name: src.read() for m, src in SB._members(part, KEY)}["broker/spend.json"] == book.read_bytes() and n.count("broker") == 4
    changes = set(range(100))
    with pytest.raises(Unavailable, match="the services are at work.*when no trial and no daily job runs"):
        SB.take(host.doc, KEY, project=OPS, now=NOW, pause_s=0)


def test_a_database_in_the_middle_of_a_write_is_not_copied(host):
    db = next((host.root / "c" / "stores").glob("*.sqlite"))
    beside = db.with_name(db.name + "-journal")
    beside.write_bytes(b"")
    if host.users:
        _chown(beside, host.users[2])
    with pytest.raises(Unavailable, match="the services are at work .a service is writing"):
        SB.take(host.doc, KEY, project=OPS, now=NOW, pause_s=0)


def test_what_a_write_ahead_log_holds_is_in_it(host):
    """A database whose service was killed: the newest rows are in the log beside it."""
    db = next((host.root / "c" / "stores").glob("*.sqlite"))
    pid = os.fork()
    if pid == 0:
        c = sqlite3.connect(db, isolation_level=None)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA wal_autocheckpoint=0")
        c.execute("CREATE TABLE marked (x)")
        os._exit(0)
    os.waitpid(pid, 0)
    assert (db.parent / f"{db.name}-wal").stat().st_size
    if host.users:
        _chown(host.root / "c", host.users[2])
    part, _ = SB.take(host.doc, KEY, project=OPS, now=NOW)
    got = {m.name: src.read() for m, src in SB._members(part, KEY)}
    c = sqlite3.connect(":memory:")
    c.deserialize(got[f"controller/stores/{db.name}"].replace(b"\x02\x02", b"\x01\x01", 1))
    assert c.execute("SELECT count(*) FROM marked").fetchone() == (0,) and not [n for n in got if n.endswith(("-wal", "-shm"))]


def test_a_file_that_nobody_listed_is_named(host, tmp_path):
    (host.root / "s" / "new-ledger.db").write_text("x")
    (host.root / "s" / "keys" / "other.json").write_text("x")
    _, said = _away(host, tmp_path)
    assert said["not_in_it"] == {"signer": ["keys/other.json", "new-ledger.db"]}


def test_without_the_seal_key_there_is_no_backup(host):
    (host.root / "k" / "seal.key").unlink()
    with pytest.raises(Unavailable, match="seal.key is not there: is the custody volume open"):
        SB.take(host.doc, KEY, project=OPS, now=NOW)


@pytest.mark.parametrize("what, why", [("log", "whole lines|not what was written"), ("store", "another master key"),
                                       ("books", "cannot be counted|broker's books")])
def test_the_try_out_opens_what_it_brings_back(host, tmp_path, what, why):
    if what == "log":
        p = host.root / "s" / "signature-log.jsonl"
        p.write_bytes(b"")
    elif what == "store":
        (host.root / "k" / "seal.key").write_bytes(b"z" * 32)
    else:
        (host.root / "b" / "spend.json").write_text('{"res-1": {"limit": 5}}')
    away, _ = _away(host, tmp_path)
    with pytest.raises(PolicyDenied, match=f"does not open: .*({why})"):
        SB.try_out(host.doc, KEY, away, project=OPS, encryption_status=OPEN)
    assert not list(host.root.glob("services-recovery-*"))


# ------------------------------------------------------------------------------------------------ put back
def test_what_is_there_is_never_replaced(host, tmp_path):
    away, _ = _away(host, tmp_path)
    log = host.root / "s" / "signature-log.jsonl"
    before = {p: p.read_bytes() for d in ("s", "c", "k") for p in (host.root / d).rglob("*") if p.is_file()}
    _lose(host, "b")
    out = _back(host, away)
    assert out["there and not touched"] == ["controller", "signer", SB.SEAL_KEY] and out["broker"]["files"] == 2
    assert {p: p.read_bytes() for p in before} == before and log in before


def test_the_books_come_back_only_with_what_was_spent_since(host, tmp_path):
    away, _ = _away(host, tmp_path)
    _lose(host, "b", "s")
    for bad in (None, -1.0, float("nan")):
        with pytest.raises(ValidationError, match="--spent-since N"):
            _back(host, away, bad)
    assert not (host.root / "b").exists() and not (host.root / "s").exists()        # refused before the first write
    _back(host, away, 6.0)
    _mine(host, "b")
    book = SpendBook(host.root / "b" / "spend.json", total_usd=8.0)
    with pytest.raises(PolicyDenied, match="has USD 0.5000 left"):                  # 8 - 1.5 - 6
        book.open("res-2", 1.0)


@pytest.mark.parametrize("log, named, left", [
    ("open", 1.0, 2.5), ("open", 0.0, 3.5), ("ended", 1.0, 3.5), ("cut", 1.0, 2.5), ("later one open", 1.0, 2.5), ("open", 3.5, None)])
def test_what_was_spent_since_the_backup_counts_for_the_trial_that_was_working(host, tmp_path, log, named, left):
    """V-OAA-01: USD 1.5 of 5 are spent when the backup is made. A trial whose session was open then may have spent what the owner names, so it
    counts for its own limit; one that had ended its session has not. In the total the amount stands once."""
    end = json.dumps({"event": "end", "session": "s1", "reservation": "res-1"})
    lines = {"open": [], "ended": [end], "cut": [end[:-9]], "later one open": [end]}[log]
    _mine(host, "b")
    book = SpendBook(host.root / "b" / "spend.json", total_usd=8.0)
    for s in ("s1", "s2") if log == "later one open" else ("s1",):
        book.open("res-1", 5.0, session=s)
    with open(host.root / "b" / "calls.jsonl", "a") as f:
        f.write("".join(x + "\n" for x in lines))
    if host.users:
        _chown(host.root / "b", host.users[1])
    away, _ = _away(host, tmp_path)
    _lose(host, "b")
    _back(host, away, named)
    _mine(host, "b")
    for _ in range(2):                                                    # and after the service was started again
        book = SpendBook(host.root / "b" / "spend.json", total_usd=8.0)
        if left is None:
            with pytest.raises(PolicyDenied, match="has spent its limit .*named as spent since a backup.*new reservation"):
                book.open("res-1", 5.0, look=True)
            continue
        assert book.open("res-1", 5.0, session="s3") == {"limit_usd": 5.0, "spent_usd": 5.0 - left}
        assert book.sessions("res-1")["s1"] == 1.5                      # the trial's count goes by session and stays as it was
        with pytest.raises(PolicyDenied, match="leaves no room"):
            book.reserve("res-1", left + 0.01, "s3")
        book.settle("res-1", book.reserve("res-1", left, "s3"), 0.0)
    book.total = 1.5 + named + 1.0
    with pytest.raises(PolicyDenied, match="has USD 1.0000 left"):        # counted once
        book.open("res-2", 1.5)


def test_a_key_revoked_after_the_backup_stays_revoked(host, tmp_path):
    away, _ = _away(host, tmp_path)
    register = Path(host.doc["signer"]["register"])
    rows = json.loads(register.read_text())
    rows[0] |= {"status": "REVOKED", "reason": "stolen", "revoked_at": "2026-12-27T10:00:00Z"}
    register.write_text(json.dumps(rows))
    _lose(host, "s")
    assert _back(host, away)["signer"] == {"files": 4, "new_keys": 0, "register's public copy": "used"}
    _mine(host, "s")
    (e,) = keyring(host.root / "s").records()
    assert e["status"] == "REVOKED"
    register.write_text('[{"half')
    _lose(host, "s")
    with pytest.raises(Unavailable, match="public copy of the key register .move it away to go on without it."):
        _back(host, away)
    rows[0]["keyid"] = "SHA256:of-another-signer"
    register.write_text(json.dumps(rows))
    with pytest.raises(Unavailable, match="names another key 1 of .* than the backup: it is of another signer"):
        _back(host, away)
    register.unlink()
    assert _back(host, away)["signer"]["register's public copy"] == "not there"


def test_a_restoration_that_is_cut_off_begins_again_and_no_service_starts_on_it(host, tmp_path, monkeypatch):
    away, _ = _away(host, tmp_path)
    _lose(host, "s")

    def cut(*_a, **_k):
        raise OSError("cut off")
    with monkeypatch.context() as m:
        m.setattr(S, "keys_after_a_loss", cut)
        with pytest.raises(Unavailable, match="cut off"):
            _back(host, away)
    with pytest.raises(PolicyDenied, match="finish it first"):
        SB.take(host.doc, KEY, project=OPS, now=NOW)
    if host.users is None or os.geteuid() == 0:
        copy = tmp_path / "s"
        shutil.copytree(host.root / "s", copy)
        copy.chmod(0o700)
        with pytest.raises(Unavailable, match="was cut off: run restore-services again"):
            S.own_state(copy)
    assert _back(host, away)["signer"]["new_keys"] == 1 and not (host.root / "s" / S.RESTORING).exists()


def test_the_key_that_an_install_made_gives_way_only_beside_an_empty_store(host, tmp_path):
    away, _ = _away(host, tmp_path)
    old = (host.root / "k" / "seal.key").read_bytes()
    _lose(host, "c")
    (host.root / "k" / "seal.key").write_bytes(b"n" * 32)
    out = _back(host, away)
    assert (host.root / "k" / "seal.key").read_bytes() == old and "controller" in out
    (host.root / "k" / "seal.key").write_bytes(b"n" * 32)
    assert SB.SEAL_KEY in _back(host, away)["there and not touched"]


def test_running_services_and_a_strange_directory_are_refused(host, tmp_path):
    away, _ = _away(host, tmp_path)
    if host.users is None:
        signer = Z.start_signer(host.path)
    else:
        _mine(host, "s")
        signer = Z.start_signer(host.path)
    try:
        with pytest.raises(PolicyDenied, match="the signer runs: stop the services first"):
            _back(host, away)
    finally:
        signer.close()
    if host.users:
        _chown(host.root / "s", host.users[0])
        with pytest.raises(PolicyDenied, match="is not a directory of daemon"):
            _lose(host, "s")
            (host.root / "s").symlink_to(tmp_path)
            _back(host, away)
        assert sorted(p.name for p in tmp_path.iterdir()) == ["away.bin"]


@pytest.mark.parametrize("how", ["other key", "altered", "cut short", "none in it", "other deployment"])
def test_only_the_whole_part_of_this_deployment_counts(host, tmp_path, how):
    away, _ = _away(host, tmp_path)
    key, project = KEY, OPS
    if how == "other key":
        key = b"d" * 32
    elif how == "other deployment":
        project = new_id("prj")
    elif how == "none in it":
        with open(away, "wb") as f:
            sealer = AB.Sealer(f, KEY, {"operations_project": OPS, "made_at": NOW.timestamp()})
            with tarfile.open(fileobj=sealer, mode="w|") as tar:
                tar.addfile(tarfile.TarInfo("backups"), io.BytesIO())
            sealer.close()
    else:
        raw = away.read_bytes()
        away.write_bytes(raw[:-20] if how == "cut short" else raw[:-20] + bytes([raw[-20] ^ 1]) + raw[-19:])
    _lose(host, "s")
    with pytest.raises(PolicyDenied):
        SB.put_back(host.doc, key, away, project=project, spent_since=0.0, encryption_status=OPEN)
    assert not (host.root / "s").exists()


def test_nothing_is_put_on_a_volume_that_is_not_encrypted(host, tmp_path):
    away, _ = _away(host, tmp_path)
    _lose(host, "s")
    closed = lambda _p: {"encrypted": False, "device": "x", "reason": "closed"}  # noqa: E731
    with pytest.raises(PolicyDenied, match="nothing was written"):
        SB.put_back(host.doc, KEY, away, project=OPS, spent_since=0.0, encryption_status=closed)
    with pytest.raises(PolicyDenied, match="nothing was written"):
        SB.try_out(host.doc, KEY, away, project=OPS, encryption_status=closed)
    assert not (host.root / "s").exists()


# ------------------------------------------------------------------------------------------------ the owner's commands
def test_the_owners_steps_with_the_three_services(host, dep, monkeypatch):  # noqa: F811
    """Recovery copy, backup, try-out, signature, loss, restoration, through what tools/data_protection_job.py calls. A backup, a try-out and a
    demonstration that leave the services out are refused as soon as they are set up."""
    _copy(dep)
    old = _whole_away(dep)
    _demo(dep, old)
    _attest(dep)
    assert _problems(dep) == []                                                      # no services on this computer
    monkeypatch.setattr(S, "DEPLOYMENT", host.path)
    assert "made without the files of the signer, the broker and the verification controller" in _problems(dep)[0]
    kw = {"checkout": ROOT, "encryption_status": dep.status}
    with pytest.raises(PolicyDenied, match="are not in it"):
        _whole_away(dep)
    with pytest.raises(PolicyDenied, match="were not tried"):
        _demo(dep, old)
    with pytest.raises(PolicyDenied, match="made before they were set up"):
        KR.try_services(dep.config, dep.copy, PASS, old, statement=nothing_since(dep.config, old, datetime.now(timezone.utc))["statement"],
                        **{**kw, "encryption_status": OPEN})
    at = datetime.fromtimestamp(AB.header(open(old, "rb"))["made_at"] + 60, timezone.utc)
    with pytest.raises(PolicyDenied, match="section 4, then this command again"):
        KR.services_part(dep.config, checkout=ROOT, now=lambda: at)
    Z.with_key_files(host.path, dep.doc)
    for name in KR.KEY_FILES:
        os.chown(dep.doc[name], pwd.getpwnam(host.doc["signer"]["user"]).pw_uid, -1)

    def begin_anew(_out):
        """The service wrote its first line today, and these steps have another date: its records begin with the backup, as they are set up just before it."""
        kept = deletion_records_of(host.doc["controller"], clock=at.timestamp, clock_check=lambda: None)
        for f in (kept.path, kept.log.count, kept.head):
            f.unlink()
    with SB.as_user(SB._user(host.doc, "controller"), begin_anew):
        pass
    part = KR.services_part(dep.config, checkout=ROOT, now=lambda: at)
    made = KR.make_away_backup(dep.config, dep.drive, now=lambda: at, services=part, **kw)
    assert made["services"]["files"]["controller"] == 8
    there = CD.independent()
    assert there["current"] == "" and Path(made["written"]).name in there["away"]
    tried = KR.try_services(dep.config, dep.copy, PASS, made["written"], there=there, checkout=ROOT, encryption_status=OPEN)
    demo = KR.demonstrate(dep.config, dep.copy, PASS, made["written"], now=lambda: at, services=tried, there=there, **kw)
    assert demo["deletions_applied"]["established_by"] == CD.CHECKPOINT
    assert demo["services"]["controller"]["protected_tests"] == 2
    assert _problems(dep) != []                                                      # the old signature is of the old demonstration
    _attest(dep)
    assert _problems(dep) == []
    assert not (Path(KR.unpack_away(dep.config, dep.copy, PASS, made["written"], dep.enc / "back", there=there, **kw)["written"]) / AB.SERVICES).exists()
    _lose(host, "s", "b", "c", "k")
    monkeypatch.setattr(S, "refuse_foreign_code_as_root", lambda: None)              # this test's checkout is not the matter
    again = {"spent_since": 0.0, "checkout": ROOT, "encryption_status": OPEN}
    with pytest.raises(PolicyDenied, match="nothing was restored"):                   # the records went with the volume
        KR.restore_services(dep.config, dep.copy, PASS, made["written"], **again)
    signed = nothing_since(dep.config, Path(made["written"]), datetime.now(timezone.utc))["statement"]
    out = KR.restore_services(dep.config, dep.copy, PASS, made["written"], statement=signed, **again)
    assert out["controller"]["files"] == 8 and out["there and not touched"] == []


def test_restore_services_refuses_a_foreign_tree_before_it_asks_for_the_passphrase(monkeypatch, tmp_path, capsys):
    from tools import data_protection_job as job

    def refuse():
        raise PolicyDenied("not root's alone")
    monkeypatch.setattr(job, "refuse_foreign_code_as_root", refuse)
    assert job.main(["restore-services", "--copy", "x", "--away", "y", "--config", str(tmp_path / "c")]) == 1
    assert "REFUSED: not root's alone" in capsys.readouterr().err
    monkeypatch.setattr("asmh.security.api.refuse_foreign_code_as_root", refuse)
    with pytest.raises(PolicyDenied, match="not root's alone"):
        KR.restore_services(tmp_path / "c", tmp_path / "x", PASS, tmp_path / "y")


@needs_root
def test_the_runners_user_is_told_to_use_sudo(host):
    with SB.as_user(pwd.getpwnam("nobody"), lambda out: out.write(_refusal(host).encode())) as f:
        assert "run this command with sudo" in f.read().decode()


def _refusal(host) -> str:
    try:
        SB._user(host.doc, "controller")
    except PolicyDenied as e:
        return str(e)
    return "nothing"
