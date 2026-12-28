"""Round 15 (V-TBB-01, V-TBB-02; owner choices A and B, FR-PL-09, NFR-PR-03, NFR-PR-07): what root seals with, orders that a backup is older than, and
what a killed command leaves.

Trusts: root's /etc/asmh/zones.json, the signer's user, the owner's signature, the service's own check of an order. Probes: the runner's file that names
a key of the runner, the controller's own seal key, a link, another user's file; a key file that is gone or the runner's again; a service put back from
before a shred and a revocation; one that does not answer; a try-out killed at work beside another command's and the controller's directory."""
from __future__ import annotations

import json
import os
import pwd
import shutil
import signal
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from asmh.core import workdirs
from asmh.core.api import PolicyDenied, Unavailable
from asmh.evals import deployment as D
from asmh.evals import key_recovery as KR
from asmh.evals import service_backup as SB
from asmh.verify import controller_orders as O
from tests.dev.as_root import needs_root
from tests.dev.test_controller_orders import plane, svc, world  # noqa: F401
from tests.dev.test_sec09_key_recovery import ROOT, dep  # noqa: F401
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev.test_ybb_owner_commands import runners  # noqa: F401

DAEMON = pwd.getpwnam("daemon").pw_uid


def _file(path: Path, content: bytes, uid: int, mode: int = 0o600) -> Path:
    path.write_bytes(content)
    path.chmod(mode)
    os.chown(path, uid, -1)
    return path


# ------------------------------------------------------------------------------------------------ V-TBB-01: whose key root takes
@needs_root
def test_root_seals_with_no_key_that_the_runners_file_names(runners, monkeypatch):
    """The runner's own key, and one of another service: neither is read, nothing is sealed, and the refusal names both paths."""
    d, used = runners, []
    monkeypatch.setattr(SB, "take", lambda _zoned, key, **_kw: used.append(key) or key)
    monkeypatch.setattr(KR, "_name_there", lambda *_a: None)                            # no verification controller in this deployment
    first = lambda: KR.services_part(d.config, checkout=ROOT)  # noqa: E731
    assert d.fork(lambda: D.leave_root(d.config, first))[1] == ("ok", d.key.read_bytes())
    for name in KR.KEY_FILES:
        for uid in (65534, pwd.getpwnam("sys").pw_uid, DAEMON):
            other = _file(d.enc / f"other-{uid}.key", b"E" * 32, uid)
            _file(Path(d.config), json.dumps({**d.doc, name: str(other)}).encode(), 65534)

            def work():
                try:
                    D.leave_root(d.config, first)
                except PolicyDenied as e:
                    return str(e), dict(D._held), os.geteuid()
            said, held, uid_after = d.fork(work)[1][1]
            assert str(other) in said and str(d.doc[name]) in said and b"E" * 32 not in held.values() and uid_after == 0


@needs_root
def test_the_key_of_the_services_part_is_roots_choice_even_without_the_first_check(runners, monkeypatch):
    d = runners
    evil = _file(d.enc / "evil.key", b"E" * 32, 65534)
    _file(Path(d.config), json.dumps({**d.doc, D.KEY_FILE: str(evil)}).encode(), 65534)
    monkeypatch.setattr(SB, "take", lambda _zoned, key, **_kw: key)
    monkeypatch.setattr(KR, "_name_there", lambda *_a: None)
    monkeypatch.setattr(KR, "_doc", lambda *_a: {**d.doc, D.KEY_FILE: str(evil)})
    assert KR.services_part(d.config, checkout=ROOT) == d.key.read_bytes()


@needs_root
def test_only_a_file_of_the_signers_user_alone_is_a_key(tmp_path):
    good = {n: _file(tmp_path / n, os.urandom(32), DAEMON) for n in KR.KEY_FILES}
    zoned = {"runner_uid": 65534, "signer": {"user": "daemon", "key_files": {n: str(p) for n, p in good.items()}}}
    assert D.keys_of_the_signer(zoned) == {n: (str(p), p.read_bytes()) for n, p in good.items()}
    key = good[D.KEY_FILE]
    real = tmp_path / "real"

    def linked():
        key.rename(real)
        key.symlink_to(real)

    def pipe():
        key.unlink()
        os.mkfifo(key, 0o600)
        os.chown(key, DAEMON, 0)
    for change, why in ((lambda: key.chmod(0o640), "user alone"), (lambda: os.chown(key, pwd.getpwnam("sys").pw_uid, 0), "user alone"),
                        (lambda: os.chown(key, 65534, 0), "user alone"), (lambda: key.write_bytes(b"x" * 31), "32 bytes"),
                        (lambda: key.write_bytes(b"x" * 33), "32 bytes"), (linked, "cannot be read"), (pipe, "user alone")):
        change()
        for lost in (False, True):                                                            # never "it is not there"
            with pytest.raises(PolicyDenied, match=why):
                D.keys_of_the_signer(zoned, lost=lost)
        key.unlink()
        _file(key, b"k" * 32, DAEMON)
    key.unlink()
    with pytest.raises(PolicyDenied, match="is gone"):
        D.keys_of_the_signer(zoned)
    assert set(D.keys_of_the_signer(zoned, lost=True)) == {D.MASTER_KEY_FILE}
    zoned["signer"].pop("key_files")
    with pytest.raises(PolicyDenied, match="section 4"):
        D.keys_of_the_signer(zoned)
    assert D.keys_of_the_signer(zoned, lost=True) == {}


@needs_root
def test_the_way_back_after_a_loss_stays_open(runners):
    """The commands of the way back run while a key file is gone, as the runner's user; one that is the runner's is never taken."""
    d = runners
    d.key.unlink()
    assert d.fork(lambda: (D.leave_root(d.config), len(D._held), os.geteuid())[1:])[1] == ("ok", (1, 65534))
    _file(d.key, b"R" * 32, 65534)
    assert d.fork(lambda: D.leave_root(d.config))[1][0] == "PolicyDenied"


@needs_root
def test_without_the_services_root_reads_no_key_of_anyone(runners):
    d = runners
    d.zoned = None
    assert d.fork(lambda: (D.leave_root(d.config), dict(D._held))[1])[1] == ("ok", {})


# ------------------------------------------------------------------------------------------------ V-TBB-02: orders younger than the backup
def _older(svc, act):  # noqa: F811
    """`act` while the service works; then the service is as it was before."""
    svc.now.close()
    shutil.copytree(svc.root / "c", svc.root / "before")
    svc.start()
    act()
    svc.now.close()
    shutil.rmtree(svc.root / "c")
    (svc.root / "before").rename(svc.root / "c")
    svc.start()


def _named(w):
    return [p for p in w.cp.data_protection_problems() if "older backup" in p]


@pytest.mark.parametrize("way", ["job", "new order"])
def test_a_project_shredded_after_the_backup_is_destroyed_again(plane, svc, way):  # noqa: F811
    w = plane
    order = lambda: w.cp.shred_project(w.a, reason="erasure", authorization=w.sign("shred"))  # noqa: E731
    _older(svc, order)
    assert len(svc.look(w.a).holdings()["keys"]) == 2 and O.prepare(svc.now, w.a) is None                       # readable again
    (said,) = _named(w)
    assert w.a in said and "SHREDDED" in said and w.dp.expiry.pending()
    if way == "job":
        w.cp.run_data_lifecycle()
    else:
        assert order()["status"] == "SHREDDED"
    assert svc.look(w.a).holdings()["keys"] == [] and O.prepare(svc.now, w.a) == "SHREDDED" and _named(w) == []
    assert not w.dp.expiry.pending() and w.cp.finish_key_status() == []                                         # once
    with pytest.raises(PolicyDenied, match="already shredded"):
        order()


def test_a_project_revoked_after_the_backup_is_named_and_closed_again(plane, svc):  # noqa: F811
    w = plane
    _older(svc, lambda: w.cp.revoke_project_key(w.a, reason="incident", authorization=w.sign("revoke")))
    assert O.prepare(svc.now, w.a) is None and "REVOKED" in _named(w)[0] and w.dp.expiry.pending()
    w.cp.run_data_lifecycle()
    assert O.prepare(svc.now, w.a) == "REVOKED" and _named(w) == [] and not w.dp.expiry.pending()


@pytest.mark.parametrize("operation", ["revoke", "shred"])
def test_a_new_start_of_the_service_forgets_no_order(plane, svc, operation):  # noqa: F811
    """V-P1A-02: no session of the project has opened since; a finished trial never opens one."""
    w = plane
    {"revoke": w.cp.revoke_project_key, "shred": w.cp.shred_project}[operation](w.a, reason="incident", authorization=w.sign(operation))
    svc.restart()
    assert svc.look(w.a).holdings()["status"] == {"revoke": "REVOKED", "shred": "SHREDDED"}[operation]
    assert w.cp.undone_there() == [] and _named(w) == [] and not w.dp.expiry.pending()


def test_a_reinstatement_after_the_backup_is_named_and_can_be_ordered_again(plane, svc):  # noqa: F811
    """V-RAA-02: the owner's old order is not in force any more, so the job sends nothing and writes nothing; the owner signs once more."""
    w = plane
    w.cp.revoke_project_key(w.a, reason="incident", authorization=w.sign("revoke"))
    reinstate = lambda: w.cp.reinstate_project_key(w.a, reason="over", authorization=w.sign("reinstate"))  # noqa: E731
    _older(svc, reinstate)
    assert O.prepare(svc.now, w.a) == "REVOKED" and w.dp.kms.project_status(w.a) == "ACTIVE"
    assert "OWNER: sign the reinstatement once more" in _named(w)[0] and not w.dp.expiry.pending()
    assert w.cp.finish_key_status() == [] and w.cp.run_data_lifecycle() and _named(w)
    there, w.dp.expiry.service = w.dp.expiry.service, w.silent                                              # refused there: nothing changes here
    with pytest.raises(Unavailable, match="no connection"):
        reinstate()
    w.dp.expiry.service = there
    real, there.project_key = there.project_key, lambda *_a, **_kw: (_ for _ in ()).throw(Unavailable("it broke off"))
    with pytest.raises(Unavailable, match="broke off"):
        reinstate()
    assert w.dp.cipher.status(w.a) != "REVOKED" and w.dp.kms.project_status(w.a) == "ACTIVE"
    there.project_key = real
    reinstate()
    assert O.prepare(svc.now, w.a) is None and _named(w) == [] and w.dp.kms.project_status(w.a) == "ACTIVE"
    with pytest.raises(PolicyDenied, match="is not revoked"):
        reinstate()


def test_a_shred_order_too_old_for_the_service_is_said_and_a_new_one_ends_it(plane, svc):  # noqa: F811
    w = plane
    _older(svc, lambda: w.cp.shred_project(w.a, reason="erasure", authorization=w.sign("shred")))
    svc.days = 40
    with pytest.raises(PolicyDenied, match="sign a new one"):
        w.cp.finish_key_status()
    assert _named(w) and svc.look(w.a).holdings()["keys"]
    w.dp.cipher.today = svc.now.clock                                                # a waiting trial is not written to each day for nothing
    assert not w.dp.expiry.pending() and w.cp.orders_to_repeat() == []
    svc.days = 0
    assert w.dp.expiry.pending() and w.cp.orders_to_repeat()
    w.cp.shred_project(w.a, reason="erasure", authorization=w.sign("shred"))
    assert _named(w) == [] and svc.look(w.a).holdings()["keys"] == []


def test_an_order_from_before_the_service_is_owed_only_while_the_service_holds_something(plane, svc, monkeypatch):  # noqa: F811
    w, there = plane, svc.look(plane.a).holdings()
    w.cp.revoke_project_key(w.a, reason="incident", authorization=w.sign("revoke"))
    old = [{**r, "envelope": None} for r in w.cp._key_status_records()]
    monkeypatch.setattr(w.cp, "_key_status_records", lambda: old)
    nothing = {"items": [], "keys": [], "undated": {}, "periods": {}}
    for status in (None, "REVOKED"):
        monkeypatch.setattr(w.dp.expiry.service, "holdings", lambda status=status: {**nothing, "status": status})
        assert w.cp.undone_there() == [] and w.cp.finish_key_status() == []
    monkeypatch.setattr(w.dp.expiry.service, "holdings", lambda: {**there, "status": None})
    assert w.cp.undone_there() == old
    with pytest.raises(PolicyDenied, match="sign the operation anew"):
        w.cp.finish_key_status()


@pytest.mark.parametrize("operation", ["revoke", "shred"])
def test_a_service_that_does_not_answer_is_neither_said_to_know_an_order_nor_to_lack_it(plane, svc, operation):  # noqa: F811
    w = plane
    order = {"revoke": w.cp.revoke_project_key, "shred": w.cp.shred_project}[operation]
    order(w.a, reason="erasure", authorization=w.sign(operation))
    there, w.dp.expiry.service = w.dp.expiry.service, w.silent
    assert _named(w) == [] and any("cannot be said" in p and "no connection" in p for p in w.cp.data_protection_problems())
    for ask in (w.cp.undone_there, w.cp.finish_key_status, w.cp.run_data_lifecycle):
        with pytest.raises(Unavailable, match="no connection"):
            ask()
    w.dp.expiry.pending()
    assert "no connection" in w.dp.expiry.silent
    assert w.cp.undone_there(w.ops) == []                                                        # another project's: nothing to ask
    if operation == "shred":
        with pytest.raises(Unavailable, match="no connection"):
            order(w.a, reason="erasure", authorization=w.sign("shred"))
    w.dp.expiry.service = there
    assert w.cp.undone_there() == [] and not any("cannot be said" in p for p in w.cp.data_protection_problems())


def test_without_a_recorded_order_the_service_is_not_asked(plane, monkeypatch):  # noqa: F811
    w = plane
    monkeypatch.setattr(w.dp.expiry.service, "holdings", lambda: pytest.fail("asked"))
    assert w.cp.undone_there() == [] and w.cp.finish_key_status() == []


# ------------------------------------------------------------------------------------------------ what a killed command leaves
def test_what_a_killed_try_out_left_goes_with_the_next_and_nothing_else(tmp_path):
    code = ("import sys, time; from asmh.core import workdirs\n"
            "with workdirs.held_after_sweep(sys.argv[2], dir=sys.argv[1]) as d:\n (d / 'seal.key').write_text('k'); print(d, flush=True); time.sleep(100)")
    ps = [subprocess.Popen([sys.executable, "-c", code, str(tmp_path), what], stdout=subprocess.PIPE, text=True, cwd=ROOT)
          for what in ("services-recovery", "services-recovery", "keys-other")]
    try:
        killed, alive, other = (Path(p.stdout.readline().strip()) for p in ps)
        for p in (ps[0], ps[2]):
            p.send_signal(signal.SIGKILL)
            p.wait()
        controller = tmp_path / "asmh-verification-controller"
        controller.mkdir()
        away = tmp_path / "asmh-services-recovery-p1s1-link"
        away.symlink_to(controller)
        assert (killed / "seal.key").exists()
        with workdirs.held_after_sweep("services-recovery", dir=tmp_path) as mine:
            assert mine.is_dir() and mine.stat().st_mode & 0o077 == 0
        left = set(tmp_path.iterdir())
        assert left == {alive, other, controller, away} and (alive / "seal.key").exists()
        if os.geteuid() == 0:                                                                 # another user's is not touched
            theirs = tmp_path / "asmh-services-recovery-p1s1-theirs"
            theirs.mkdir()
            os.chown(theirs, DAEMON, 0)
            with workdirs.held_after_sweep("services-recovery", dir=tmp_path):
                pass
            assert theirs.is_dir()
    finally:
        for p in ps:
            p.kill()
            p.wait()
            p.stdout.close()


def test_the_commands_that_write_keys_or_content_for_a_moment_use_it():
    import ast
    import inspect

    from asmh.evals import away_backup as AB
    from asmh.security import restore
    for module, what, count in ((KR, "key-recovery", 1), (SB, "services-recovery", 1), (AB, "away", 1), (restore, "drill", 1)):
        tree = ast.parse(inspect.getsource(module))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "held_after_sweep"]
        assert [c.args[0].value for c in calls] == [what] * count
        assert not [n for n in ast.walk(tree) if getattr(n, "attr", "") == "mkdtemp"], module.__name__


def test_the_answers_name_a_date(dep):  # noqa: F811
    from tests.dev.key_recovery_fixture import nothing_since
    from tests.dev.test_sec09_key_recovery import PASS, _copy
    _copy(dep)
    kw = {"checkout": ROOT, "encryption_status": dep.status}
    made = KR.make_away_backup(dep.config, dep.drive, **kw)
    away = made["written"]
    back = KR.unpack_away(dep.config, dep.copy, PASS, away, dep.enc / "back", **nothing_since(dep.config, Path(away)), **kw)
    demo = KR.demonstrate(dep.config, dep.copy, PASS, away, **kw)
    for out in (made, back, demo):
        assert datetime.fromisoformat(out["backup made"]).tzinfo is not None
    assert isinstance(json.loads(Path(demo["written"]).read_text())["away"]["made_at"], float)           # the file's format is as before
