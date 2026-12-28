"""Owner choice A of 27 December 2026: two encrypted containers on one disk are enough for phase 1 only if the key container has its own
access and unlock credentials, the runner cannot retrieve the wrapping keys, a recovery copy and independent backups exist away from the
computer, and a restoration from them was shown. Synthetic keys and content only.

Probes: ABSENT (no service, no backup, no evidence in it), EMPTY, OLDER COPY (a backup past its days, a KMS file and key copies from
before), ALTERED (a piece, the header, the order, the length), ALTERNATE PATH (another project's key, the key files read beside the
service, the drive on a volume of the deployment)."""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import stat
import tempfile
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, ValidationError, canonical_json, new_id
from asmh.evals import away_backup as AB
from asmh.evals import key_recovery as KR
from asmh.evals import standing_maintenance as SM
from asmh.security.api import Kms, KmsCustody, ProjectCipher, RemoteWrappingKeys, WrappingKeys, wrapping_service, wrapping_summary
from asmh.security.privacy import KeyUnavailable
from tests.dev.as_root import needs_root
from tests.dev.key_recovery_fixture import key_service, nothing_since
from tests.dev.test_at_production_root import NOT_HERE, ROOT, _project, lifecycle_signer  # noqa: F401
from tests.dev.test_sec09_key_recovery import LATER, PASS, _attest, _away, _copy, _demo, _plane, _problems, dep  # noqa: F401

M, C = os.urandom(32), os.urandom(32)
A, B = new_id("prj"), new_id("prj")


def _client(*projects, keys=None, seen=None):
    handle = wrapping_service(keys or WrappingKeys(M, C))

    def call(name, body):
        out = handle(name, body, projects=frozenset(projects))
        if seen is not None:
            seen.append((name, body, out))
        return out
    return RemoteWrappingKeys(call)


def _stored(path, project):
    c = sqlite3.connect(path)
    try:
        return c.execute("SELECT key FROM kek WHERE project=?", (project,)).fetchone()[0]
    finally:
        c.close()


# ------------------------------------------------------------------------------------------------ condition 2: the service
def test_a_plane_works_through_the_service_and_the_wrapping_keys_never_cross(tmp_path):
    seen = []
    keys = _client(A, seen=seen)
    kms, custody = Kms(tmp_path / "kms.sqlite", master=keys), KmsCustody(tmp_path / "c", keys, master=keys)
    sealed = ProjectCipher(kms).seal(A, {"a": 1}, b"content")
    name = custody.export(kms)
    again = _client(A, seen=seen)                                                   # another process
    assert ProjectCipher(Kms(tmp_path / "kms.sqlite", master=again)).open(A, {"a": 1}, sealed) == b"content"
    back = KmsCustody(tmp_path / "c", again, master=again).restore(name, tmp_path / "back.sqlite")
    assert ProjectCipher(back).open(A, {"a": 1}, sealed) == b"content"
    again.facts()
    assert {n for n, _b, _o in seen} >= {"wrap", "unwrap", "mark", "is-mark", "seal", "open", "facts"}
    everything = b"".join(b + o for _n, b, o in seen)
    for key in (M, C):
        assert not any(form in everything for form in (key, key.hex().encode(), base64.b64encode(key)))
    # the owner's own commands, with the key files, open the same
    assert ProjectCipher(Kms(tmp_path / "kms.sqlite", master=M)).open(A, {"a": 1}, sealed) == b"content"


def test_a_session_gets_the_keys_of_its_own_projects_only(tmp_path):
    kms = Kms(tmp_path / "kms.sqlite", master=M)
    ProjectCipher(kms).seal(B, {}, b"theirs")
    theirs = _stored(tmp_path / "kms.sqlite", B)
    mine = _client(A)
    for ask in (lambda: mine.unwrap(B, theirs), lambda: mine.wrap(B, os.urandom(32))):
        with pytest.raises(PolicyDenied, match="this session is not for project"):
            ask()
    with pytest.raises(PolicyDenied, match="not a key of project"):                 # ALTERNATE PATH: B's key presented as A's own
        mine.unwrap(A, theirs)
    # the shared file altered so that B's wrapped key stands as A's
    c = sqlite3.connect(tmp_path / "kms.sqlite", isolation_level=None)
    c.execute("INSERT INTO kek VALUES (?, ?)", (A, theirs))
    c.close()
    with pytest.raises(KeyUnavailable, match="forged or damaged"):
        Kms(tmp_path / "kms.sqlite", master=mine).project_content_key(A, create=True)


def test_a_copy_opened_through_the_service_holds_no_project_key(tmp_path):
    kms, custody = Kms(tmp_path / "kms.sqlite", master=M), KmsCustody(tmp_path / "c", C, master=M)
    ProjectCipher(kms).seal(B, {}, b"theirs")
    raw = (tmp_path / "c" / custody.export(kms)).read_bytes()
    body = json.loads(_client(A).open(raw))
    key = WrappingKeys(M).unwrap(B, _stored(tmp_path / "kms.sqlite", B))
    assert key.hex() not in json.dumps(body) and body["kek"][0][1] == _stored(tmp_path / "kms.sqlite", B).hex()


def _old_copy(custody, kms, project):
    """A custodian copy as it was written before: the project keys in clear under the custodian key."""
    body = {"taken_at": 1.0, **kms.export_state(), "kek": [[project, kms._kek(project).hex()]]}
    del body["wrapped_kek"]
    custody._write("kms-custody-000000000001000-AAAAAA.bin", custody._key.seal(canonical_json(body)))


def test_what_is_from_before_the_service_is_refused_by_it_and_brought_up_to_date_with_the_key_files(tmp_path):
    kms, custody = Kms(tmp_path / "kms.sqlite", master=M), KmsCustody(tmp_path / "c", C, master=M)
    sealed = ProjectCipher(kms).seal(A, {}, b"content")
    _old_copy(custody, kms, A)
    c = sqlite3.connect(tmp_path / "kms.sqlite", isolation_level=None)
    c.execute("UPDATE kek SET key=? WHERE project=?", (aes_key_wrap(M, kms._kek(A)), A))     # wrapped, but without its project's name
    c.close()
    mine = _client(A)
    with pytest.raises(PolicyDenied, match="OWNER: .*wrapping-keys"):
        Kms(tmp_path / "kms.sqlite", master=mine)
    with pytest.raises(PolicyDenied, match="OWNER: .*wrapping-keys"):
        KmsCustody(tmp_path / "c", mine, master=mine).content_keys(custody.backups()[0])
    old, M2, C2 = _stored(tmp_path / "kms.sqlite", A), os.urandom(32), os.urandom(32)
    assert Kms(tmp_path / "kms.sqlite", master=M).renew_master(M2) == [] and custody.renew(C2, M2) == 1 and custody.renew(C2, M2) == 0
    assert _stored(tmp_path / "kms.sqlite", A) != old
    with pytest.raises(KeyUnavailable, match="another master key"):
        Kms(tmp_path / "kms.sqlite", master=M)
    assert custody.unreadable() == custody.backups()                                        # nothing is left under the old keys
    handle = wrapping_service(WrappingKeys(M2, C2))
    mine = RemoteWrappingKeys(lambda n, b: handle(n, b, projects=frozenset({A})))
    assert ProjectCipher(Kms(tmp_path / "kms.sqlite", master=mine)).open(A, {}, sealed) == b"content"
    back = KmsCustody(tmp_path / "c", mine, master=mine).restore(custody.backups()[0], tmp_path / "back.sqlite")
    assert ProjectCipher(back).open(A, {}, sealed) == b"content"


def test_a_file_with_keys_in_clear_is_not_taken_over_by_the_service(tmp_path):
    ProjectCipher(Kms(tmp_path / "kms.sqlite")).seal(A, {}, b"x")
    with pytest.raises(PolicyDenied, match="OWNER: .*wrapping-keys"):
        Kms(tmp_path / "kms.sqlite", master=_client(A))
    c = sqlite3.connect(tmp_path / "kms.sqlite")
    assert c.execute("SELECT count(*) FROM master_check").fetchone() == (0,) and len(_stored(tmp_path / "kms.sqlite", A)) == 32


@pytest.mark.parametrize("name,body", [("unwrap", b""), ("unwrap", b"[]"), ("unwrap", b"[" * 100000), ("unwrap", b'{"project": 1, "value": ""}'),
                                       ("unwrap", b'{"project": "%s"}' % A.encode()), ("unwrap", b'{"project": "%s", "value": "?"}' % A.encode()),
                                       ("keys", b"{}"), ("unwrap_legacy", b"{}"), ("_master", b"{}"), ("seal", b'{"value": "e30="}'),
                                       ("open", b'{"value": ""}'), ("wrap", b'{"project": "%s", "value": "AAAA"}' % A.encode())])
def test_a_request_the_service_does_not_know_is_refused_with_an_error_of_ours(name, body):
    with pytest.raises(AsmhError):
        wrapping_service(WrappingKeys(M, C))(name, body, projects=frozenset({A}))
    assert "value" not in wrapping_summary(name, body)


def test_the_log_line_of_a_request_names_the_project_and_no_key():
    key = os.urandom(32)
    line = wrapping_summary("wrap", canonical_json({"project": A, "value": base64.b64encode(key).decode()}))
    assert line == f"wrap {A}"


def test_a_service_that_is_away_is_no_word_about_the_copies(tmp_path):
    """"Could not be read" is never "nothing there": an outage must not read as a damaged copy, which would be left out and replaced."""
    kms, custody = Kms(tmp_path / "kms.sqlite", master=M), KmsCustody(tmp_path / "c", C, master=M)
    ProjectCipher(kms).seal(A, {}, b"x")
    custody.export(kms)

    def away(_name, _body):
        raise Unavailable("the service does not answer")
    gone = KmsCustody(tmp_path / "c", RemoteWrappingKeys(away))
    for ask in (gone.unreadable, lambda: list(gone.readable()), lambda: gone.holding([A]), lambda: gone.purge_project(A)):
        with pytest.raises(Unavailable):
            ask()


def test_a_trial_s_drill_and_jobs_pass_with_a_session_for_its_own_projects(dep, lifecycle_signer):  # noqa: F811
    """The volumes are shared by all trials, a session is not: another trial's evidence is that trial's drill's."""
    from tests.dev.test_sec09_key_recovery import with_evidence
    cp = dep.plane()
    from tests.dev.test_at_production_root import compose
    st = compose(cp, dep.config, signer=lifecycle_signer, qualified=False, checkout=ROOT, encryption_status=dep.status,
                 keys=key_service(dep.doc, dep.status, projects=[dep.ops, dep.trial]))
    assert st.composed
    with_evidence(cp, dep.trial, lifecycle_signer)
    other = new_id("prj")
    (dep.enc / "evidence" / f"{other}.sqlite").write_bytes((dep.enc / "evidence" / f"{dep.trial}.sqlite").read_bytes())
    ProjectCipher(Kms(dep.enc / "data" / "kms.sqlite", master=dep.wrapping_key.read_bytes())).seal(other, {}, b"x")
    assert not cp.data_protection.cipher.readable(other) and cp.data_protection.cipher.readable(dep.trial)
    ran = cp.maintenance(dep.ops).run_due()
    assert ran["backup"] == ran["restore_drill"] == ran["data_lifecycle"] == ran["kms_backup"] == "RAN", ran
    cp.store.close()


# ------------------------------------------------------------------------------------------------ conditions 1 and 2: whose the files are
def test_protection_does_not_hold_while_the_runner_reads_the_keys(dep, lifecycle_signer):  # noqa: F811
    _copy(dep), _demo(dep), _attest(dep)
    assert _problems(dep) == []
    assert any("the runner reads the wrapping keys itself" in p for p in _problems(dep, keys=None))
    said = _problems(dep, key_readable=KR.readable_here)                              # this process is root: it can
    assert [("can read or replace" in p, n in p) for p, n in zip(said, KR.KEY_FILES, strict=True)] == [(True, True)] * 2
    with pytest.raises(PolicyDenied, match="the runner reads the wrapping keys itself"):
        _plane(dep, lifecycle_signer, keys=None)
    cp, st = _plane(dep, lifecycle_signer, qualified=False, keys=None)                # a trial without spend still runs, and says it
    assert st.composed and not st.as_report()["holds"]
    cp.store.close()


@needs_root
def test_what_another_user_can_read_or_replace():
    cases = {"theirs": (0o1771, 0o600, 0), "open": (0o1771, 0o604, 0), "own": (0o1771, 0o600, 65534), "folder without sticky": (0o777, 0o600, 0),
             "closed folder": (0o755, 0o600, 0), "own folder": (0o1755, 0o600, 0), "gone": (0o1777, None, 0)}
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:                              # one that another user can pass through
        os.chmod(tmp, 0o755)
        for name, (folder, mode, uid) in cases.items():
            d = Path(tmp) / name
            d.mkdir()
            if mode is not None:
                (d / "k").write_bytes(M)
                os.chown(d / "k", uid, uid)
                os.chmod(d / "k", mode)
            if name == "own folder":
                os.chown(d, 65534, 65534)
            os.chmod(d, folder)
        r, w = os.pipe()
        child = os.fork()
        if child == 0:                                                               # the runner: a user without rights
            try:
                os.setgroups([]), os.setgid(65534), os.setuid(65534)
                os.write(w, json.dumps({n: KR.readable_here(f"{tmp}/{n}/k") for n in cases}).encode())
            finally:
                os._exit(0)
        os.close(w)
        os.waitpid(child, 0)
        got = json.loads(os.read(r, 65536))
        os.close(r)
    assert got == {"theirs": False, "open": True, "own": True, "folder without sticky": True, "closed folder": False, "own folder": True, "gone": True}


@needs_root
def test_the_files_may_belong_to_another_user_only_where_they_are_not_read(dep):
    from asmh.evals import deployment as D
    for key in (dep.key, dep.wrapping_key):
        os.chown(key, 12345, 12345)
    assert len(D.data_protection_config_problems(dep.config, checkout=ROOT)[1]) == 2
    for how in ("held", "away"):
        assert D.data_protection_config_problems(dep.config, checkout=ROOT, key_files=how)[1] == []
    assert SM.backups(dep.config, checkout=ROOT)                                      # the runner still lists its backups
    dep.key.unlink()
    assert D.data_protection_config_problems(dep.config, checkout=ROOT, key_files="held")[1] != []


# ------------------------------------------------------------------------------------------------ conditions 4 and 5: the backup away
def test_the_backup_away_brings_everything_back_after_the_loss_of_the_disk(dep, tmp_path, lifecycle_signer):  # noqa: F811
    import shutil
    _copy(dep)
    away = _away(dep)
    assert stat.S_IMODE(away.stat().st_mode) == 0o600
    raw = away.read_bytes()
    assert not any(x in raw for x in (b"SYNTHETIC", b"SQLite format", dep.key.read_bytes(), dep.wrapping_key.read_bytes(), dep.trial.encode()))
    shutil.rmtree(dep.enc / "backups"), shutil.rmtree(dep.enc / "data"), shutil.rmtree(dep.custody)
    with pytest.raises(PolicyDenied, match="only you can say what was deleted.*(?s:.*)--operation reconcile"):               # DEC28-05
        KR.unpack_away(dep.config, dep.copy, PASS, away, dep.enc / "back", checkout=ROOT, encryption_status=dep.status)
    assert not (dep.enc / "back").exists()
    out = KR.unpack_away(dep.config, dep.copy, PASS, away, dep.enc / "back", **nothing_since(dep.config, away), checkout=ROOT, encryption_status=dep.status)
    assert out["kms_copies"] >= 1
    from asmh.security.api import open_recovery_copy
    keys = open_recovery_copy(dep.copy.read_bytes(), PASS)
    there = {"backups_root": str(dep.enc / "back" / "backups"), "kms_custody_root": str(dep.enc / "back" / "kms")}
    got = SM.restore_in(there, out["backups"][0], dep.enc / "restored", keys=(keys[KR.KEY_FILES[0]], keys[KR.KEY_FILES[1]]))
    assert got["content_problems"] == [] and got["trees"]["evidence"] == 1 and got["trees"]["artifacts"] >= 1
    with pytest.raises(PolicyDenied, match="exists: nothing was written"):
        KR.unpack_away(dep.config, dep.copy, PASS, away, dep.enc / "back", checkout=ROOT, encryption_status=dep.status)
    with pytest.raises(PolicyDenied, match="the target"):                              # never outside an encrypted volume
        KR.unpack_away(dep.config, dep.copy, PASS, away, tmp_path / "plain", checkout=ROOT, encryption_status=dep.status)
    assert not (tmp_path / "plain").exists()


@pytest.mark.parametrize("what", ["cut", "cut at a piece", "a bit", "two pieces swapped", "date", "empty", "longer", "other key"])
def test_an_altered_backup_does_not_open_and_leaves_nothing(tmp_path, monkeypatch, what):
    monkeypatch.setattr(AB, "PIECE", 4096)
    root = tmp_path / "b"
    (root / "backup-1").mkdir(parents=True)
    (root / "backup-1" / "f").write_bytes(os.urandom(50000))
    (tmp_path / "kms").mkdir()
    doc = {"operations_project": A, "backups_root": str(root), "kms_custody_root": str(tmp_path / "kms"), "drills_root": str(tmp_path)}
    f = Path(AB.make(doc, tmp_path, C, backups=[{"log": "x", "backup": "backup-1"}], now=LATER)["written"])
    AB.unpack(f, tmp_path / "good", C, project=A)
    assert (tmp_path / "good" / "backups" / "backup-1" / "f").read_bytes() == (root / "backup-1" / "f").read_bytes()
    raw, head = f.read_bytes(), f.read_bytes().index(b"\n") + 1
    size = 4096 + 16
    one, two = raw[head:head + size], raw[head + size:head + 2 * size]
    bad = {"cut": raw[:-100], "cut at a piece": raw[:head + 8 * size], "a bit": raw[:head + 99] + bytes([raw[head + 99] ^ 1]) + raw[head + 100:],
           "two pieces swapped": raw[:head] + two + one + raw[head + 2 * size:], "empty": b"", "longer": raw + b"x" * size, "other key": raw,
           "date": raw.replace(str(int(LATER.timestamp())).encode(), str(int(LATER.timestamp()) + 86400).encode(), 1)}[what]
    assert bad != raw or what == "other key"
    f.write_bytes(bad)
    with pytest.raises(ValidationError if what == "empty" else PolicyDenied):
        AB.unpack(f, tmp_path / "out", M if what == "other key" else C, project=A)
    assert not (tmp_path / "out").exists()


def test_a_backup_past_its_days_counts_no_more_and_the_older_ones_are_removed(dep):
    """Owner choice G, backup expiry: it holds the content keys, which no deletion on the computer reaches."""
    _copy(dep), _demo(dep), _attest(dep)
    assert _problems(dep, now=LATER + timedelta(days=7)) == []
    (said,) = _problems(dep, now=LATER + timedelta(days=7, seconds=1))
    assert said.startswith("OWNER: the backup away from the computer is from 2026-12-11 and counts for 7 days")
    old = next(iter(dep.drive.glob("*.bin")))
    foreign, note = dep.drive / f"{AB.NAME}20200101T000000Z.bin", dep.drive / "holiday.jpg"
    foreign.write_bytes(old.read_bytes().replace(dep.ops.encode(), new_id("prj").encode(), 1))
    note.write_bytes(b"theirs")
    new = _away(dep, LATER + timedelta(days=8))
    assert set(dep.drive.iterdir()) == {new, foreign, note}                            # another deployment's and other files stay
    with pytest.raises(PolicyDenied, match="of another deployment"):                    # nor is a foreign one taken for ours
        _demo(dep, foreign)
    foreign.unlink()


def test_an_old_backup_is_no_demonstration(dep):
    _copy(dep)
    with pytest.raises(PolicyDenied, match="counts for 7 days"):
        _demo(dep, _away(dep, LATER - timedelta(days=8)))
    assert not (dep.etc / KR.DEMONSTRATION_FILE).exists() and list((dep.enc / "drills").iterdir()) == []


@pytest.mark.parametrize("where", ["enc", "custody", "nowhere"])
def test_the_backup_is_not_written_beside_what_it_is_for(dep, where):
    dep.drive = getattr(dep, where) if where != "nowhere" else dep.etc / "not-connected"
    before = set(dep.drive.iterdir()) if dep.drive.exists() else None
    with pytest.raises(AsmhError, match="would be lost with what it is for|is the drive connected"):
        _away(dep)
    assert (set(dep.drive.iterdir()) if dep.drive.exists() else None) == before


def test_a_restoration_without_evidence_shows_nothing_about_evidence(tmp_path, lifecycle_signer):  # noqa: F811
    from tests.dev.test_at_production_root import Deployment
    dep = Deployment(tmp_path)  # noqa: F811
    cp, _st = _plane(dep, lifecycle_signer)
    _project(cp, dep.ops)
    cp.data_protection.backups.backup()
    cp.store.close()
    dep.copy, dep.drive = dep.etc / "recovery.json", tmp_path / "drive"
    dep.drive.mkdir()
    _copy(dep)
    with pytest.raises(PolicyDenied, match="no backup in it holds evidence"):
        _demo(dep)


def test_a_backup_whose_evidence_does_not_come_back_is_no_demonstration(dep):
    _copy(dep)
    (b,) = SM.backups(dep.config, checkout=ROOT)
    f = dep.enc / "backups" / b["backup"] / "trees" / "evidence" / f"{dep.trial}.sqlite"
    f.write_bytes(f.read_bytes()[:-4096] + bytes(4096))
    (dep.etc / KR.DEMONSTRATION_FILE).unlink(missing_ok=True)
    with pytest.raises(PolicyDenied):
        _demo(dep)
    assert not (dep.etc / KR.DEMONSTRATION_FILE).exists()
