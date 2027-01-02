"""Round 12 of the review (V-YBB-01, V-YBB-06; owner choices A and B; SEC-09, NFR-PR-02, NFR-PR-07; CR-0086, CR-0087 clause 4): the commands that
the owner runs with sudo give the runner's user nothing, and a backup or a deletion does not fail for what another trial's job does meanwhile.

What the checks rest on: the kernel's file permissions, its change of user and its rule for looking into another process; for a file that
vanished, its note of deletion and the destroyed key. Synthetic data only. The tests of the change of user need root and are skipped elsewhere."""
from __future__ import annotations

import multiprocessing as mp
import os
import pwd
import re
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, Unavailable
from asmh.evals import deployment as D
from asmh.evals import current_deletions as CD
from asmh.evals import key_recovery as KR
from asmh.evals import standing_maintenance as SM
from asmh.security import restore as R
from asmh.security import zones
from asmh.security.api import Kms, refuse_foreign_code_as_root
from tests.dev.as_root import needs_root
from tests.dev.owner_signing import owner_register
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev.test_sec09_key_recovery import PASS, _away, _copy, dep  # noqa: F401
from tests.dev.test_vzb_data_protection import _run, _two

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "setup_data_protection.sh"
OWN = "/opt/asmh-zones/"


# ------------------------------------------------------------------------------------------------ V-YBB-01: what the guides say
def foreign_sudo(text: str) -> list[str]:
    """The commands with sudo in `text` that run a file of this repo from anywhere but root's own copy."""
    out = []
    for m in re.finditer(r"\bsudo ((?:[^`\n#]|(?<=\S)#)+)", text):
        words = m[1].split()
        ours = [w for w in words if re.search(r"(^|/)(tools|tests|asmh|\.venv)/|\basmh\.\w", w) and not w.startswith(("/srv/", "/etc/", "/var/"))]
        python = next((w for w in words if re.search(r"(^|/)python[\d.]*$", w)), None)
        module = "-m" in words and any(w.startswith("asmh.") for w in ours)
        if any(not w.startswith(OWN) for w in ours if not w.startswith("asmh.")) or module and (python != OWN + "venv/bin/python" or "-I" not in words):
            out.append(m[0].strip())
    return out


def test_every_documented_sudo_command_runs_roots_own_copy():
    files = [p for d in ("tools", "asmh", "implementation", "docs") if (ROOT / d).is_dir() for p in (ROOT / d).rglob("*")
             if p.suffix in (".md", ".sh", ".py") and p.is_file()]
    found = {str(p.relative_to(ROOT)): bad for p in files if (bad := foreign_sudo(p.read_text(encoding="utf-8")))}
    assert found == {}
    guide = (ROOT / "tools/restore.md").read_text()
    job = re.search(r'^cd / && JOB="(.*)"$', guide, re.M)[1]
    assert job == f"{OWN}venv/bin/python -I -B {OWN}src/tools/data_protection_job.py"
    assert len(re.findall(r"`sudo \$JOB (?:recovery-copy|away-backup|recovery-demo|recover-keys|unpack-away|restore|restore-services) ", guide)) == 7
    assert "-m asmh" in "".join(re.findall(r"sudo .*", (ROOT / "tools/setup_zones.md").read_text()))


@pytest.mark.parametrize("line, bad", [
    ("`sudo .venv/bin/python tools/data_protection_job.py restore`", True), ("sudo tools/setup_data_protection.sh open", True),
    ("sudo ./tools/x.sh", True), ("sudo -u asmh-signer python -m asmh.security.signer_deploy rotate", True),
    ("sudo /home/me/asmh/tools/x.sh", True), ("sudo python3 /opt/asmh-zones/src/tools/setup_zones.py check", False),
    ("cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_acceptance F", False),
    ("cd / && sudo /opt/asmh-zones/venv/bin/python -m asmh.verify.controller_acceptance F", True), ("sudo apt install chrony", False)])
def test_the_scan_of_the_guides_sees_what_it_is_for(line, bad):
    assert bool(foreign_sudo(line)) is bad


# ------------------------------------------------------------------------------------------------ V-YBB-01: the tools refuse
@needs_root
@pytest.mark.parametrize("what", ["file of another user", "file others may write", "folder above it", "nothing"])
def test_a_command_as_root_refuses_a_tree_that_is_not_roots(tmp_path, monkeypatch, what):
    monkeypatch.setattr(zones.sys, "prefix", zones.sys.base_prefix)                          # this test's environment is not the matter
    monkeypatch.setattr(zones.sys, "executable", os.path.realpath(zones.sys.executable))
    for p in (tmp_path, *tmp_path.parents):
        if p.stat().st_uid != 0:
            pytest.skip("the test's own folder is not root's")
    top = tmp_path / "a" / "src"
    (top / "tools").mkdir(parents=True, mode=0o755)
    f = top / "tools" / "job.py"
    f.write_text("")
    f.chmod(0o644)
    if what == "file of another user":
        os.chown(f, 65534, 65534)
    elif what == "file others may write":
        f.chmod(0o666)
    elif what == "folder above it":
        os.chown(tmp_path / "a", 65534, 65534)
    if what == "nothing":
        return refuse_foreign_code_as_root(top)
    with pytest.raises(PolicyDenied, match="is not root's alone.*sudo /opt/asmh-zones/venv"):
        refuse_foreign_code_as_root(top)


@needs_root
def test_the_setup_script_refuses_the_same(tmp_path):
    copy = tmp_path / "a" / "tools"
    copy.mkdir(parents=True, mode=0o755)
    (copy / SCRIPT.name).write_text(SCRIPT.read_text())
    ask = f"source <(sed '$d' {copy / SCRIPT.name}) && REPO_ROOT={tmp_path / 'a'} CMD=open && need_root && echo WENT ON"
    run = lambda: subprocess.run(["bash", "-c", ask], capture_output=True, text=True, timeout=60)  # noqa: E731
    r = run()
    assert "WENT ON" in r.stdout, r.stderr
    os.chown(copy / SCRIPT.name, 65534, 65534)
    r = run()
    assert r.returncode == 2 and "not root's alone" in r.stderr and "WENT ON" not in r.stdout


@needs_root
def test_the_setup_script_follows_no_link_of_the_runners_user(tmp_path):
    """The tops of the volumes are open to the runner's group: a link there, or in the runner's home, led root to another file."""
    for p in (tmp_path, *tmp_path.parents[:-1]):
        if p.stat().st_uid == 0 and not p.stat().st_mode & 0o001:
            p.chmod(p.stat().st_mode | 0o011)
    theirs, base, home = tmp_path / "root-only", tmp_path / "base", tmp_path / "home"
    theirs.mkdir(mode=0o700)
    (theirs / "secret.json").write_text('{"secret": 1}')
    before = {p: (p.stat().st_uid, p.stat().st_mode, p.is_file() and p.read_text()) for p in (theirs, theirs / "secret.json")}
    group = pwd.getpwnam("nobody").pw_gid
    for d in (base, base / "data", base / "custody"):
        d.mkdir()
        os.chown(d, 0, group)
        d.chmod(0o1771)
    home.mkdir()
    os.chown(home, 65534, group)
    (base / "data" / "backups").symlink_to(theirs)
    (base / "custody" / "kms-wrapping.key").symlink_to(theirs / "secret.json")
    (home / "dp.json").symlink_to(theirs / "secret.json")
    for link in (base / "data" / "backups", base / "custody" / "kms-wrapping.key", home / "dp.json"):
        os.chown(link, 65534, group, follow_symlinks=False)

    def do(step):
        text = (f"source <(sed '$d' {SCRIPT}); RUN_USER=nobody BASE={base} CONFIG={home}/dp.json PYTHON=python3 CMD=setup; "
                f"OPS_PROJECT=$(new_project); {step}")
        return subprocess.run(["bash", "-c", text], capture_output=True, text=True, timeout=60, cwd="/")
    assert do("make_dirs").returncode != 0                                                    # stops at the first link
    (base / "data" / "backups").unlink()
    assert do("make_dirs").returncode != 0
    (base / "custody" / "kms-wrapping.key").unlink()
    r = do("make_dirs")
    assert r.returncode == 0, r.stderr
    assert [p.name for p in (base / "custody").iterdir()] == ["kms"] and r.stdout.count("wrapping-keys' makes it") == 2         # V-RAA-03: no key
    (base / "data/data/kms.sqlite").touch()
    r = do("make_dirs")
    assert r.returncode == 0 and r.stdout.count("Put it back from your recovery copy") == 2
    r = do("write_config")                                               # FR-17-2: a file there that cannot be read is never replaced
    assert r.returncode != 0 and "secret" not in r.stdout + r.stderr.replace("secret.json", "") and (home / "dp.json").is_symlink()
    (home / "dp.json").unlink()
    r = do("write_config")
    assert r.returncode == 0 and "secret" not in (home / "dp.json").read_text() and (home / "dp.json").stat().st_uid == 65534, r.stderr
    assert {p: (p.stat().st_uid, p.stat().st_mode, p.is_file() and p.read_text()) for p in before} == before


# ------------------------------------------------------------------------------------------------ V-YBB-01: the key commands leave root
def _forked(work, q, hold):
    try:
        q.put(("ok", work()))
    except BaseException as e:  # noqa: BLE001 - the test looks at it
        q.put((type(e).__name__, str(e)))
    hold.wait(60)


@pytest.fixture
def runners(dep, tmp_path, monkeypatch):  # noqa: F811
    """The deployment as after tools/setup_zones.md: everything is the runner's (nobody here), the two keys are another user's."""
    for p in (tmp_path, *tmp_path.parents[:-1]):
        if p.stat().st_uid == 0 and not p.stat().st_mode & 0o001:
            p.chmod(p.stat().st_mode | 0o011)
    for d in (dep.enc, dep.etc, dep.drive, dep.key.parent):
        for p in (d, *d.rglob("*")):
            os.chown(p, 65534, 65534, follow_symlinks=False)
    for key in (dep.key, dep.wrapping_key):
        os.chown(key, pwd.getpwnam("daemon").pw_uid, 0)
        os.chown(key.parent, 0, 65534)
        key.parent.chmod(0o1771)
    monkeypatch.setattr(zones.sys, "prefix", zones.sys.base_prefix)
    dep.zoned = {"runner_uid": 65534, "signer": {"user": "daemon", "state": str(dep.key.parent / "asmh-signer"), "key_files": {n: str(dep.doc[n]) for n in KR.KEY_FILES}}}
    monkeypatch.setattr("asmh.evals.service_backup.zones", lambda *a: dep.zoned)
    import asmh.security.api as A
    monkeypatch.setattr(A, "refuse_foreign_code_as_root", lambda: None)                       # this checkout is not the matter here
    ctx, held = mp.get_context("fork"), []

    def run(work):
        q, hold = ctx.Queue(), ctx.Event()
        p = ctx.Process(target=_forked, args=(work, q, hold))
        p.start()
        held.append((p, hold))
        return p, q.get(timeout=100)
    dep.fork = run
    yield dep
    for p, hold in held:
        hold.set()
        p.join(20)


def _as_nobody(work):
    def there():
        os.setgroups([]), os.setresgid(65534, 65534, 65534), os.setresuid(65534, 65534, 65534)
        return work()
    return there


@needs_root
def test_the_key_commands_read_the_keys_and_are_the_runners_user_from_then_on(runners, monkeypatch):
    d = runners
    monkeypatch.setattr(CD, "established", lambda *_a, **_kw: CD.Records())                    # whose word counts: test_dec28_current_records.py

    def work():
        D.leave_root(d.config)
        keys = D.key_bytes(d.doc)
        for key in (d.key, d.wrapping_key):
            with pytest.raises(PermissionError):
                key.read_bytes()                                                              # only what was read before
        with pytest.raises(PermissionError):
            os.setresuid(0, 0, 0)
        d.zoned = None                                                                        # what the services add: test_service_backup.py
        _copy(d)
        away = _away(d, datetime.now(timezone.utc))
        KR.demonstrate(d.config, d.copy, PASS, away, checkout=ROOT, encryption_status=d.status)
        name = SM.backups(d.config, checkout=ROOT)[0]["backup"]
        SM.restore(d.config, name, d.enc / "restored", checkout=ROOT)
        return os.getresuid(), os.getgroups(), keys
    p, (said, got) = d.fork(work)
    assert said == "ok", got
    assert got == ((65534,) * 3, os.getgrouplist("nobody", pwd.getpwnam("nobody").pw_gid), (d.key.read_bytes(), d.wrapping_key.read_bytes()))
    made = [*(d.enc / "data").glob("kms.sqlite*"), *Path(d.doc["kms_custody_root"]).glob("*.bin"), d.copy, d.etc / KR.DEMONSTRATION_FILE, d.enc / "restored", *(d.enc / "restored").rglob("*"), *d.drive.iterdir()]
    assert len(made) > 6 and {m.lstat().st_uid for m in made} == {65534}

    def look():
        out = []
        for f in ("mem", "environ", "fd"):
            try:
                os.listdir(f"/proc/{p.pid}/{f}") if f == "fd" else open(f"/proc/{p.pid}/{f}", "rb").close()
                out.append(f)
            except PermissionError:
                pass
        return out
    assert d.fork(_as_nobody(look))[1] == ("ok", [])                                          # its memory has the keys


@needs_root
def test_a_link_of_the_runners_user_leads_the_key_commands_nowhere(runners, tmp_path, monkeypatch):
    d, theirs = runners, tmp_path / "root-only"
    theirs.mkdir(mode=0o700)
    (d.enc / "restored").symlink_to(theirs)
    monkeypatch.setattr(CD, "established", lambda *_a, **_kw: CD.Records())

    def work():
        D.leave_root(d.config)
        name = SM.backups(d.config, checkout=ROOT)[0]["backup"]
        SM.restore(d.config, name, d.enc / "restored", checkout=ROOT)
    said, why = d.fork(work)[1]
    assert said == "PermissionError", why
    assert list(theirs.iterdir()) == [] and theirs.stat().st_uid == 0


@needs_root
def test_leaving_root_fails_closed_and_leaves_a_deployment_of_roots_own_alone(runners, tmp_path):
    d = runners
    said, why = d.fork(lambda: D.leave_root(tmp_path / "none"))[1]
    assert said == "PolicyDenied" and "cannot be read" in why
    os.chown(d.config, 1, 1)
    said, why = d.fork(lambda: D.leave_root(d.config))[1]
    assert said == "PolicyDenied" and "not a file of the runner's user" in why
    d.zoned = None                                                                            # before the services are set up
    os.chown(d.config, 54321, 54321)
    said, why = d.fork(lambda: D.leave_root(d.config))[1]
    assert said == "PolicyDenied" and "its user is not known" in why
    os.chown(d.config, 0, 0)
    assert d.fork(lambda: (D.leave_root(d.config), os.geteuid())[1])[1] == ("ok", 0)


@needs_root
def test_no_key_is_read_from_a_tree_that_is_not_roots(runners, monkeypatch):
    import asmh.security.api as A
    monkeypatch.setattr(A, "refuse_foreign_code_as_root", lambda: (_ for _ in ()).throw(PolicyDenied("not root's alone")))

    def work():
        with pytest.raises(PolicyDenied, match="not root's alone"):
            D.leave_root(runners.config)
        return D._held
    assert runners.fork(work)[1] == ("ok", {})


def test_the_tool_leaves_root_before_any_command(monkeypatch, tmp_path, capsys):
    from tools import data_protection_job as job

    def refuse(config, _first=None):
        raise PolicyDenied(f"first {config}")
    monkeypatch.setattr(job, "leave_root", refuse)
    monkeypatch.setattr(job, "refuse_foreign_code_as_root", lambda: refuse(tmp_path / "c"))             # the two that stay root to their end
    for cmd in (["recovery-copy", "--to", "x"], ["away-backup", "--to", "x"], ["recovery-demo", "--copy", "x", "--away", "x"], ["recover-keys", "--copy", "x"],
                ["unpack-away", "--copy", "x", "--away", "x", "--to", "x"], ["restore", "--backup", "x", "--to", "x"], ["restore-services", "--copy", "x", "--away", "x"], ["renew-keys"], ["backups"], ["run"]):
        assert job.main([*cmd, "--config", str(tmp_path / "c")]) == 1 and "REFUSED: first " in capsys.readouterr().err, cmd
    assert list(tmp_path.iterdir()) == []


# ------------------------------------------------------------------------------------------------ list first, read later
def _tree(tmp_path):
    root = tmp_path / "artifacts"
    d = root / "prj_a" / "ab"
    d.mkdir(parents=True)
    for n in ("ab1", "ab2", "ab3"):
        (d / n).write_bytes(b"x" * 600)
    return root, d


@pytest.mark.parametrize("recorded", [True, False])
def test_a_file_that_vanishes_during_a_backup_needs_a_recorded_deletion(tmp_path, monkeypatch, recorded):
    root, d = _tree(tmp_path)
    (d / ".ab4.tmp").write_bytes(b"half")                                                       # of a writer that is at work
    listed, asked = R.tree_files, []

    def then_one_goes(at):
        out = listed(at)
        (d / "ab2").unlink()
        return out
    monkeypatch.setattr(R, "tree_files", then_one_goes)

    def gone(tree, file, since):
        asked.append((tree, file.name, since <= (tmp_path / "copy").stat().st_mtime_ns))
        return recorded
    if recorded:
        assert sorted(R._backup_tree("artifacts", root, tmp_path / "copy", gone)) == ["prj_a/ab/ab1", "prj_a/ab/ab3"]
    else:
        with pytest.raises(Unavailable, match="artifacts/prj_a/ab/ab2 was there when the backup began and is gone, and no deletion"):
            R._backup_tree("artifacts", root, tmp_path / "copy", gone)
    assert asked == [("artifacts", "ab2", True)]


def test_an_unreadable_file_is_no_vanished_one(tmp_path, monkeypatch):
    root, d = _tree(tmp_path)
    monkeypatch.setattr(R.shutil, "copy2", lambda *_: (_ for _ in ()).throw(PermissionError("no")))
    with pytest.raises(PermissionError):
        R._backup_tree("artifacts", root, tmp_path / "copy", lambda *_: True)
    assert (d / "ab1").exists()


@pytest.mark.parametrize("how", ["ended by the other's job", "gone without a word", "a note of an earlier deletion"])
def test_the_daily_backup_beside_the_job_of_another_trial(tmp_path, lifecycle_signer, monkeypatch, how):  # noqa: F811
    """The order of phase 1's finding, forced: this trial's backup has listed the shared folder, then the other trial's job ends what is over."""
    dep_, ts = _two(tmp_path, lifecycle_signer, ("DONE", "DONE"), shared=True)
    base, listed, went = datetime.now(timezone.utc), R.tree_files, []
    assert SM.problems(_run(dep_, ts[0], lifecycle_signer, base)) == []
    at = base + timedelta(days=90)
    from asmh.sched.content_expiry import ContentExpiry
    (shared,) = [f for f in (dep_.enc / "artifacts" / dep_.ops).rglob("*") if f.is_file() and f.suffix == ""]
    note, real = shared.with_name(shared.name + ".expired"), ContentExpiry.run

    def between(root):
        out = listed(root)
        if Path(root).name == "artifacts" and not went:
            went.append(root)
            if how == "ended by the other's job":
                ContentExpiry.run = real
                assert job(ts[1])["data_lifecycle"] == "RAN"
                ContentExpiry.run = lambda self: []
            else:
                if how != "gone without a word":
                    Kms(dep_.enc / "data" / "kms.sqlite", master=dep_.wrapping_key.read_bytes()).destroy_scope(dep_.ops, "PROMPT_TRACE/d2001-01-01")
                    note.write_text("PROMPT_TRACE/d2001-01-01")
                    os.utime(note, (1, 1))
                shared.unlink()
        return out

    def job(t):
        return SM.maintain_store(t.state, dep_.config, signer=lifecycle_signer, owner_trust_of=owner_register, now=lambda: at,
                                 **{k: v for k, v in t.kw.items() if k in ("checkout", "encryption_status", "keys")})
    monkeypatch.setattr(R, "tree_files", between)
    monkeypatch.setattr(ContentExpiry, "run", lambda self: [])                                 # this trial's own deletion comes after its backup
    said = job(ts[0])["backup"]
    assert went and not shared.exists()
    if how == "ended by the other's job":
        assert said == "RAN"
    else:
        assert said.startswith("FAILED") and shared.name in said and "no deletion of it is recorded" in said
        assert all((b / "manifest.json").is_file() for b in (dep_.enc / "backups").glob("backup-*"))      # nothing half made is left


def test_the_stores_read_what_another_job_deletes_meanwhile(tmp_path, monkeypatch):
    from asmh.core.api import NotFound
    from asmh.security.api import ProjectCipher, unsealed_files
    from asmh.security.retention_scan import _artifacts
    from asmh.thread.stores import ArtifactStore
    prj, scope = "prj_00000000000000000000000001", "PROMPT_TRACE/d2001-09-09"
    kms = Kms(tmp_path / "kms.sqlite", master=b"m" * 32, clock=lambda: 1e9)
    cipher = ProjectCipher(kms)
    cipher.today = lambda: 1e9
    store = ArtifactStore(tmp_path / "artifacts" / prj, project_id=prj, cipher=cipher)
    digests = [store.put(bytes([i]) * 40, data_class="PROMPT_TRACE") for i in range(2)]
    first = store._path(digests[0])
    looked, is_file, lstat = [], Path.is_file, os.lstat

    def then_it_goes(p):
        """The other job deletes it between the look and the reading."""
        if Path(p) == first and lstat_ok(p) and p not in looked:
            looked.append(p)
            store._remove(first, scope)

    def lstat_ok(p):
        try:
            return bool(lstat(p))
        except FileNotFoundError:
            return False

    def look(self, *a, **kw):
        out = is_file(self, *a, **kw)
        then_it_goes(self)
        return out

    def stat_(p, *a, **kw):
        out = lstat(p, *a, **kw)
        if Path(p) == first and first not in looked:
            looked.append(first)
            store._remove(first, scope)
        return out

    def again():
        looked.clear()
        first.with_name(first.name + ".expired").unlink(missing_ok=True)
        store.put(bytes([0]) * 40, data_class="PROMPT_TRACE")
    with monkeypatch.context() as m:
        m.setattr(Path, "is_file", look)
        assert store.named()[scope] >= {digests[0]} and looked                                 # its note says so
    again()
    with monkeypatch.context() as m:
        m.setattr(Path, "is_file", look)
        assert unsealed_files(tmp_path / "artifacts") == [] and looked
    again()
    with monkeypatch.context() as m:
        m.setattr(os, "lstat", stat_)
        with pytest.raises(NotFound, match="not found"):
            store.get(digests[0])
        assert looked
    again()
    first.unlink()
    assert [i.ident for i in _artifacts(tmp_path / "artifacts")] == [digests[1]]


def test_a_backup_that_was_rotated_away_is_not_a_damaged_one(tmp_path):
    s = R.BackupSchedule.__new__(R.BackupSchedule)
    s.backups_root = tmp_path
    for n in ("backup-1", "backup-2"):
        (tmp_path / n).mkdir()
        (tmp_path / n / "manifest.json").write_text("{")
    listed = s._backups()
    (tmp_path / "backup-1" / "manifest.json").unlink()
    s._backups = lambda: listed
    assert s.damaged() == ["backup-2"]


def test_a_failed_backup_leaves_nothing(tmp_path):
    from asmh.core.api import SqliteStateStore
    SqliteStateStore(tmp_path / "state.db").close()
    with pytest.raises(sqlite3.Error):
        R.backup_all({"state": tmp_path / "state.db", "data": tmp_path}, tmp_path / "b")
    assert not (tmp_path / "b").exists()
