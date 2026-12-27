"""V-XE-01 to 05 and 07 (verify/r9-ci-class.md, 27 December 2026). One rule: what could not be read is never "nothing there", and one bad
file never stops the others. Synthetic data only.

Not trusted here: the machine's clock where nothing synchronises it, the word of a directory listing that leaves out what it may not
read, a file that a writer left behind half written, the date of a file, and the object database of an agent's repository."""
from __future__ import annotations

import hashlib
import os
import struct
import subprocess
import time
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import Conflict, GitObjects, TreeRefused, Unavailable, listing, tree_archive
from asmh.evals import data_admission_channel as DA
from asmh.evals import review_files as RF
from asmh.evals import standing_maintenance as SM
from asmh.security import machine_clock as MC
from asmh.security.api import Kms, KmsCustody, unsealed_files
from asmh.thread.api import ArtifactStore
from asmh.verify.redaction_marks import marks_for_values, require_no_mark_for_a_value
from tests.dev.owner_signing import owner_register
from tests.dev.test_at_production_root import lifecycle_signer, lived_in  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_sec01_content_expiry import TEXT, _records, w  # noqa: F401
from tests.dev.test_standing_data_protection import idle  # noqa: F401
from tests.dev.test_vub_data_protection import _box, _counts, _signed_trial


@pytest.fixture
def unreadable(monkeypatch):
    """Directories nobody may list (the tests may run as root, whom no mode keeps out)."""
    closed, real = set(), os.scandir

    def scandir(path="."):
        if not isinstance(path, int) and os.path.abspath(os.fspath(path)) in closed:
            raise PermissionError(13, "Permission denied", os.fspath(path))
        return real(path)
    monkeypatch.setattr(os, "scandir", scandir)
    return lambda p, on=True: (closed.add if on else closed.discard)(os.path.abspath(os.fspath(p)))


# ------------------------------------------------------------------------------------------------ V-XE-03: a clock that was ahead
def test_every_standing_job_runs_again_after_a_clock_that_was_ahead_is_corrected(w):  # noqa: F811
    w.cp.clock.advance(days=700)
    w.dp.kms.clock_check = lambda: "ahead"                       # nothing is destroyed by a wrong clock, the jobs are dated in the future
    w.jobs.run_due()
    w.cp.clock.advance(days=-699)
    w.dp.kms.clock_check = None
    ran = w.jobs.run_due()
    assert {"data_lifecycle", "backup", "restore_drill", "data_protection_check"} <= set(ran) and set(ran.values()) == {"RAN"}, ran
    assert "backup" not in w.jobs.run_due()                      # and then on its schedule
    w.cp.clock.advance(days=1.01)
    assert w.jobs.run_due()["backup"] == "RAN"


@pytest.mark.parametrize("ahead_s, due", [(700 * 86400, True), (5, False)])
def test_a_claim_dated_in_the_future_does_not_hold_the_job(w, ahead_s, due):  # noqa: F811
    job, now = w.jobs.jobs["backup"], w.cp.clock.ts()
    assert w.jobs.is_due(job, {"status": "RUNNING", "started_at": now + ahead_s}, now) is due      # a few seconds: another process holds it


def test_nothing_is_destroyed_while_the_clock_cannot_be_believed(w):  # noqa: F811
    w.dp.kms.clock_check = lambda: "the machine's clock is not synchronised"
    assert w.jobs.run_due() == {}
    w.cp.clock.advance(days=700)                                 # the jump
    copies = w.dp.custody.backups()
    ran = w.jobs.run_due()
    assert ran["data_lifecycle"].startswith("FAILED") and "not synchronised" in ran["data_lifecycle"], ran
    assert _records(w) == [] and w.dp.artifact_store(w.trial).get(w.shot) == TEXT.encode()
    assert set(copies) <= set(w.dp.custody.backups()) and ran["backup"] == "RAN"
    w.dp.kms.clock_check = lambda: None                          # the same time, and it is right
    w.cp.clock.advance(days=1.01)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and _records(w)


def test_a_wrong_clock_is_no_failure_while_nothing_is_due(w):  # noqa: F811
    w.dp.kms.clock_check = lambda: "the machine's clock is not synchronised"
    w.cp.clock.advance(days=1.01)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN"


@pytest.mark.parametrize("state, says", [(0, False), (1, False), (5, True), (-1, True)])
def test_the_machines_clock_is_believed_when_the_kernel_says_it_is_synchronised(monkeypatch, state, says):
    monkeypatch.setattr(MC, "kernel_clock_state", lambda: state)
    assert (MC.clock_problem() is not None) is says


def test_the_kernel_is_asked():
    assert MC.kernel_clock_state() in range(6)


@pytest.mark.parametrize("state", [0, 5])
def test_the_standing_job_asks_the_kernel_whenever_it_uses_the_machines_time(idle, monkeypatch, state):  # noqa: F811
    seen = []
    monkeypatch.setattr(MC, "kernel_clock_state", lambda: seen.append(1) or state)
    idle.run(clock_check=None)
    assert seen


# ------------------------------------------------------------------------------------------------ V-XE-04: one damaged file
def test_one_damaged_backup_stops_neither_the_copies_nor_the_list(w):  # noqa: F811
    root = Path(w.b.backups_root)
    bad = root / "backup-1-aaaaaa"
    bad.mkdir()
    for raw in (b'{"taken_at": 1, "eve', b"", b"[]", b"\xff\xfe"):
        (bad / "manifest.json").write_bytes(raw)
        w.b.copy_idle()
        assert w.b.backup() and w.b.damaged() == [bad.name]
        listed = SM.backups(w.dep.config)
        assert len(listed) >= 2 and [b["backup"] for b in listed if "damaged" in b] == [bad.name]
    assert w.b.drill()["verdict"] == "PASS"
    assert any(bad.name in p and "manifest" in p for p in w.cp.data_protection_problems())
    (bad / "manifest.json").unlink()                             # interrupted while it was taken: no backup, and no problem
    assert w.b.damaged() == [] and not any(bad.name in p for p in w.cp.data_protection_problems())


def test_one_damaged_key_copy_stops_neither_the_rotation_nor_a_recovery(tmp_path):
    now = [1.0e9]
    custody = KmsCustody(tmp_path / "custody", b"k" * 32, clock=lambda: now[0])
    kms = Kms(tmp_path / "kms.sqlite", clock=lambda: now[0], backup_window_s=100)
    kms.custody = custody
    kms._kek("prj_a")
    custody.export(kms)
    now[0] += 10
    custody.export(kms)
    bad = tmp_path / "custody" / custody.backups()[0]
    bad.write_bytes(bad.read_bytes()[:20])
    now[0] += 500
    custody.export(kms)
    assert kms.rotate_backups() is not None
    left = custody.backups()
    assert len(left) == 2 and bad.name in left and custody.unreadable() == [bad.name]      # the old good one went, the damaged one is named
    assert [*custody.readable()] == [n for n in left if n != bad.name]


def test_a_writer_that_dies_leaves_no_half_backup_and_no_half_key_copy(tmp_path, monkeypatch):
    now = [1.0e9]
    custody = KmsCustody(tmp_path / "custody", b"k" * 32, clock=lambda: now[0])
    kms = Kms(tmp_path / "kms.sqlite", clock=lambda: now[0])
    kms._kek("prj_a")
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    with pytest.raises(OSError):
        custody.export(kms)
    monkeypatch.setattr(os, "replace", real)
    assert custody.backups() == []
    custody.export(kms)
    assert len(custody.backups()) == 1 and custody.unreadable() == []
    assert not list((tmp_path / "custody").glob(".*.tmp"))       # what the dead one left holds keys, so it goes first


# ------------------------------------------------------------------------------------------------ V-XE-02: a directory that cannot be read
def test_a_listing_says_when_it_cannot_read_and_finds_what_glob_finds(tmp_path, unreadable):
    for f in ("a/x.json", "a/y.txt", "b/z.json", "c.json"):
        (tmp_path / f).parent.mkdir(exist_ok=True)
        (tmp_path / f).write_text("")
    assert listing.entries(tmp_path, "*", "*.json") == sorted(tmp_path.glob("*/*.json")) and len(listing.entries(tmp_path, "*", "*.json")) == 2
    assert listing.entries(tmp_path / "absent", "*") == []
    unreadable(tmp_path / "b")
    with pytest.raises(PermissionError):
        listing.entries(tmp_path, "*", "*.json")


@pytest.mark.parametrize("what", ["the inbox", "a box in it"])
def test_nothing_is_destroyed_while_the_place_of_the_holds_cannot_be_read(tmp_path, lifecycle_signer, unreadable, what):  # noqa: F811
    t = _signed_trial(tmp_path, lifecycle_signer)
    box = _box(t, t.trial, t.env).parent
    closed = box if what == "a box in it" else box.parent
    unreadable(closed)
    said = t.run(now=t.later, signer=lifecycle_signer)[t.state.name]
    assert said["data_lifecycle"].startswith("FAILED") and "cannot be read" in said["data_lifecycle"], said
    assert _counts(t) == {"legal_hold": 0, "content_expiry": 0}
    unreadable(closed, False)
    assert t.run(now=lambda: t.later(100.02), signer=lifecycle_signer)[t.state.name]["data_lifecycle"] == "RAN" and _counts(t)["legal_hold"] == 1


def test_a_trial_or_a_state_root_that_cannot_be_read_is_a_problem_and_no_empty_answer(idle, unreadable, monkeypatch):  # noqa: F811
    from asmh.evals import standing_maintenance
    closed, real = idle.root / "bbbbbb", standing_maintenance.os.stat
    closed.mkdir()

    def stat(p, *a, **k):
        if Path(os.fspath(p)).parent == closed and isinstance(p, (str, os.PathLike)):
            raise PermissionError(13, "Permission denied", os.fspath(p))
        return real(p, *a, **k)
    with monkeypatch.context() as m:
        m.setattr(standing_maintenance.os, "stat", stat)
        ran = idle.run()
    assert "Permission denied" in ran["bbbbbb"]["refused"] and ran[idle.state.name]["backup"] == "RAN" and SM.problems(ran)
    assert set(idle.run()) == {idle.state.name}                  # a directory that holds no trial is none
    unreadable(idle.root)
    ran = idle.run()
    assert "cannot be read" in ran[SM.DEPLOYMENT]["refused"] and SM.problems(ran)


def test_a_store_directory_that_cannot_be_read_is_never_said_to_be_sealed(tmp_path, unreadable):
    (tmp_path / "prj_a" / "ab").mkdir(parents=True)
    (tmp_path / "prj_a" / "ab" / "x").write_bytes(b"in clear")
    assert len(unsealed_files(tmp_path)) == 1
    unreadable(tmp_path / "prj_a" / "ab")
    with pytest.raises(PermissionError):
        unsealed_files(tmp_path)


# ------------------------------------------------------------------------------------------------ V-XE-05: the date of a file
class _Plane:
    taken = 0

    def admit_project_data(self, _project, _signed):
        self.taken += 1


@pytest.mark.parametrize("off_s", [-60, 0, 3600, 86400])
def test_a_whole_admission_is_taken_whatever_its_date(tmp_path, off_s):
    ch, cp = DA.DataAdmissionChannel(tmp_path, provenance="p", dataset={}, wait_s=1, log=lambda _s: None), _Plane()
    f = tmp_path / DA.SIGNED_FILE
    f.write_text("{}")
    os.utime(f, (time.time() + off_s,) * 2)
    assert ch._take(cp, "prj", tmp_path) is True and cp.taken == 1


@pytest.mark.parametrize("off_s, waits", [(-60, False), (0, True), (86400, True)])
def test_a_file_that_is_not_whole_waits_and_is_then_refused_whatever_its_date(tmp_path, monkeypatch, off_s, waits):
    said = []
    ch, cp = DA.DataAdmissionChannel(tmp_path, provenance="p", dataset={}, wait_s=1, log=said.append), _Plane()
    f = tmp_path / DA.SIGNED_FILE
    f.write_text('{"payl')
    os.utime(f, (time.time() + off_s,) * 2)
    assert ch._take(cp, "prj", tmp_path) is False and f.exists() is waits
    if waits:
        real, wall = time.monotonic, time.time
        monkeypatch.setattr(RF.time, "monotonic", lambda: real() + RF.DECISION_SETTLE_S + 1)
        monkeypatch.setattr(RF.time, "time", lambda: wall() + RF.DECISION_SETTLE_S + 1)
        assert ch._take(cp, "prj", tmp_path) is False
    assert not f.exists() and (tmp_path / DA.REFUSAL_FILE).exists() and said and cp.taken == 0


# ------------------------------------------------------------------------------------------------ V-XE-07: a writer that is killed
DATA, TAG = b"log line\n" * 1000, "SOURCE_CODE"


@pytest.mark.parametrize("at", ["before the bytes", "before the object is in place", "as the old writer left it"])
def test_the_bytes_of_a_writer_that_was_killed_can_be_put_again(tmp_path, at):
    p = ArtifactStore(tmp_path)._path("sha256:" + hashlib.sha256(DATA).hexdigest())
    if at == "as the old writer left it":
        p.parent.mkdir()
        p.write_bytes(b"")
        p.with_name(p.name + ".class").write_text(TAG)
        os.chmod(p, 0o400)
    else:
        class Dies(ArtifactStore):
            def _stored(self, *a):
                if at == "before the bytes":
                    os._exit(9)
                return super()._stored(*a)
        pid = os.fork()
        if pid == 0:
            if at != "before the bytes":
                real = os.replace
                os.replace = lambda a, b: os._exit(9) if Path(b) == p else real(a, b)
            Dies(tmp_path).put(DATA, data_class=TAG)
            os._exit(0)
        assert os.waitpid(pid, 0)[1] >> 8 == 9
    for _ in range(2):
        st = ArtifactStore(tmp_path)
        assert st.get(st.put(DATA, data_class=TAG)) == DATA
    assert sorted(f.name for f in p.parent.iterdir()) == [p.name, p.name + ".class"]


def test_an_altered_object_is_still_refused_and_the_empty_one_is_an_object(tmp_path):
    st = ArtifactStore(tmp_path)
    d = st.put(DATA, data_class=TAG)
    os.chmod(st._path(d), 0o600)
    st._path(d).write_bytes(DATA[:-1])                           # cut off, not empty: that is no writer of ours, who writes whole files
    with pytest.raises(Exception, match="digest|altered|match"):
        st.put(DATA, data_class=TAG)
    e = st.put(b"", data_class=TAG)
    before = os.stat(st._path(e)).st_ino
    assert st.put(b"", data_class=TAG) == e and st.get(e) == b"" and os.stat(st._path(e)).st_ino == before
    with pytest.raises(Conflict):
        st.put(b"", data_class="SPEC")


# ------------------------------------------------------------------------------------------------ V-XE-01: the agent's object database
MAIL = "contact = 'jane.roe@corp-mail.com'\n"
MARK = "contact = '[REDACTED_EMAIL]'\n"


def _git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=a", "-c", "user.email=a@a", *a], check=True, capture_output=True,
                          text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    r = SimpleNamespace(dir=tmp_path / "ws")
    r.dir.mkdir()
    _git(r.dir, "init", "-q", "-b", "main")

    def commit(text, name="app.py"):
        (r.dir / name).write_text(text)
        _git(r.dir, "add", "-A")
        _git(r.dir, "commit", "-qm", "c")
        return _git(r.dir, "rev-parse", "HEAD")
    r.commit = commit
    r.base, r.mid, r.bad = commit(MAIL), commit("contact = ''  # x\n"), commit(MARK)
    return r


def _forge(repo, oid, kind, body):
    f = repo.dir / ".git/objects" / oid[:2] / oid[2:]
    os.chmod(f, 0o644)
    f.write_bytes(zlib.compress(kind + b" %d\0" % len(body) + body))


def test_the_mark_is_found_in_an_honest_repository(repo):
    assert marks_for_values(repo.dir, repo.base, repo.bad) == [("app.py", "[REDACTED_EMAIL]")]
    with pytest.raises(TreeRefused, match="hidden from you"):
        require_no_mark_for_a_value(repo.dir, repo.base, repo.bad)
    good = repo.commit(MAIL + "RATE = 2\n")
    require_no_mark_for_a_value(repo.dir, repo.base, good)


@pytest.mark.parametrize("what", ["blob", "tree", "commit", "absent"])
def test_a_forged_or_missing_object_of_the_start_is_refused(repo, what):
    if what == "commit":
        body = subprocess.run(["git", "-C", str(repo.dir), "cat-file", "commit", repo.base], capture_output=True, check=True).stdout
        tree = _git(repo.dir, "rev-parse", repo.base + "^{tree}")
        _forge(repo, repo.base, b"commit", body.replace(tree.encode(), _git(repo.dir, "rev-parse", repo.bad + "^{tree}").encode()))
    elif what == "tree":
        oid = _git(repo.dir, "rev-parse", repo.base + "^{tree}")
        _forge(repo, oid, b"tree", b"100644 app.py\0" + bytes.fromhex(_git(repo.dir, "rev-parse", repo.bad + ":app.py")))
    else:
        oid = _git(repo.dir, "rev-parse", repo.base + ":app.py")
        _forge(repo, oid, b"blob", b"contact = 1\n")
        if what == "absent":
            (repo.dir / ".git/objects" / oid[:2] / oid[2:]).unlink()
    with pytest.raises(TreeRefused, match="missing or altered"):
        require_no_mark_for_a_value(repo.dir, repo.base, repo.bad)


@pytest.mark.parametrize("what", ["tree", "parent"])
def test_a_forged_commit_graph_changes_nothing(repo, what):
    xt, bt = (_git(repo.dir, "rev-parse", c + "^{tree}") for c in (repo.bad, repo.base))
    _git(repo.dir, "commit-graph", "write", "--reachable")
    f = repo.dir / ".git/objects/info/commit-graph"
    b = bytearray(f.read_bytes())
    i = b.index(bytes.fromhex(xt))
    if what == "tree":
        b[i:i + 20] = bytes.fromhex(bt)
    else:
        b[i + 20:i + 24] = struct.pack(">I", 0x70000000)
    b[-20:] = hashlib.sha1(bytes(b[:-20])).digest()
    os.chmod(f, 0o644)
    f.write_bytes(b)
    assert marks_for_values(repo.dir, repo.base, repo.bad) == [("app.py", "[REDACTED_EMAIL]")]
    assert tree_archive(repo.dir, repo.bad)[1] == xt


def test_the_history_is_followed_to_where_the_change_began(repo):
    """A start that moved on meanwhile, a merge, and a history that shares nothing with the start."""
    _git(repo.dir, "checkout", "-q", "-b", "other", repo.base)
    moved = repo.commit("x\n", "other.py")
    with GitObjects(repo.dir) as g:
        assert g.fork(repo.base, repo.bad) == repo.base == g.fork(moved, repo.bad)
    assert marks_for_values(repo.dir, moved, repo.bad) == [("app.py", "[REDACTED_EMAIL]")]
    _git(repo.dir, "merge", "-q", "-m", "m", repo.bad)
    assert marks_for_values(repo.dir, repo.base, _git(repo.dir, "rev-parse", "HEAD")) == [("app.py", "[REDACTED_EMAIL]")]
    _git(repo.dir, "checkout", "-q", "--orphan", "fresh")
    alone = repo.commit(MARK)
    assert marks_for_values(repo.dir, repo.base, alone) == [("app.py", "[REDACTED_EMAIL]")]       # against the start itself
    _git(repo.dir, "mv", "app.py", "renamed.py")
    assert marks_for_values(repo.dir, repo.base, repo.commit(MARK, "renamed.py")) == [("renamed.py", "[REDACTED_EMAIL]")]


def test_a_git_that_does_not_run_is_no_finding_about_the_candidate(repo, monkeypatch):
    from asmh.core import gitobjects
    monkeypatch.setattr(gitobjects.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError("no git")))
    with pytest.raises(Unavailable):
        marks_for_values(repo.dir, repo.base, repo.bad)
