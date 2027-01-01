"""Final full review of 2026-12-27, the data protection thread's findings about one moment's fault (a full disk, no descriptor left, a kill)
that must not outlive that moment: FR-08-5, FR-10-6, FR-11-2, FR-11-4 to FR-11-7, FR-12-2 (NFR-RE-01, NFR-PR-02, NFR-PR-07)."""
from __future__ import annotations

import errno
import json
import os
import resource
import signal
import socket
import time
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, new_id
from asmh.evals import decision_acks as DA
from asmh.security import zones
from asmh.security.privacy import KeyUnavailable, Kms, KmsCustody
from asmh.security.project_crypto import ProjectCipher, SealedLog, unsealed_files
from asmh.security.project_signer import retire_project_keys
from asmh.security.retention_scan import items
from asmh.security.zones import ServiceSession, SessionDesk
from tests.dev.test_zones import Account, _body, _gateway, _open, broker, root, signer  # noqa: F401

D = "sha256:" + "a" * 64


class Killed(BaseException):
    pass


# ------------------------------------------------------------------------------------------------ FR-08-5: the acknowledgement store
@pytest.mark.parametrize("step", ["store", "claim"])
def test_a_kill_between_the_two_names_of_an_acknowledgement_does_not_close_the_channel(tmp_path, monkeypatch, step):
    d = tmp_path / "channel"
    d.mkdir(mode=0o700)
    if step == "claim":
        DA.ensure_store(d)

    def killed(*_a, **_k):
        raise Killed
    with monkeypatch.context() as m:
        m.setattr(DA.os, "unlink", killed)
        with pytest.raises(Killed):
            DA.ensure_store(d) if step == "store" else DA.claim(d, D, "decision.json")
    store = DA.ensure_store(d)                                      # what the consumer's next round does first
    assert not list(store.glob(".*"))
    if step == "store":
        assert DA.status(d, D)[0] == DA.NONE
    else:
        assert DA.pending_claims(d) == [(D, "decision.json")] and DA.status(d, D)[0] == DA.CLAIMED


def test_another_second_name_of_the_store_is_still_refused(tmp_path):
    store = DA.ensure_store(tmp_path)
    os.link(store / DA.STORE_FILE, tmp_path / "elsewhere")
    (store / ".x.json.tmp-1-ab").write_text("half")                 # never published: nobody's second name, and nothing breaks
    with pytest.raises(PermissionError):
        DA.ensure_store(tmp_path)


# ------------------------------------------------------------------------------------------------ FR-10-6: the broker's log
def _fails_once(service, monkeypatch, event):
    real, left = service._log, [1]

    def log(**entry):
        if entry["event"] == event and left:
            left.pop()
            raise OSError(errno.ENOSPC, "No space left on device")
        real(**entry)
    monkeypatch.setattr(service, "_log", log)


def test_a_session_line_that_cannot_be_written_refuses_that_session_and_no_other(broker, monkeypatch):  # noqa: F811
    path, service, _ = broker
    _fails_once(service, monkeypatch, "session")
    with pytest.raises(Unavailable, match="No space left"):
        _open(path)
    s = _open(path)
    assert _gateway(s).handle("/v1/messages", {}, _body(), authority=Account())[0] == 200
    s.close()


def test_a_call_line_that_cannot_be_written_costs_no_answer(broker, monkeypatch, capsys):  # noqa: F811
    path, service, provider = broker
    s, account = _open(path), Account()
    _fails_once(service, monkeypatch, "call")
    status, _, body = _gateway(s).handle("/v1/messages", {}, _body(), authority=account)
    assert status == 200 and b'"4"' in body and len(provider.calls) == 1
    assert account.settled == [pytest.approx(0.003)] == list(s.status()["spent_by_session"].values())       # both books say the same
    assert "could not write calls.jsonl" in capsys.readouterr().err
    s.close()


# ------------------------------------------------------------------------------------------------ FR-12-2: the desk of every service
def _desk_asks(path):
    with socket.socket(socket.AF_UNIX) as c:
        c.settimeout(5)
        c.connect(str(path))
        try:
            c.sendall(b'{"x": 1}\n')
        except BrokenPipeError:                                     # refused before it asked: the answer is there all the same
            pass
        return c.recv(1000)


def test_the_desk_serves_again_when_descriptors_are_free_again(root):  # noqa: F811
    desk = SessionDesk(root / "s", uids=(os.getuid(),), open_=lambda *_: ({"ok": 1}, dict, lambda: None))
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        assert b"ok" in _desk_asks(root / "s")
        time.sleep(0.3)                                             # the first session's descriptors are back
        with socket.socket(socket.AF_UNIX) as c, socket.socket(socket.AF_UNIX) as second:
            held = [os.open(os.devnull, os.O_RDONLY)]
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(soft, held[0] + 20), hard))
            try:
                while True:
                    held.append(os.open(os.devnull, os.O_RDONLY))
            except OSError as e:
                assert e.errno == errno.EMFILE
            for client in (c, second):                              # the waiting accept has its descriptor already, the next has none
                client.connect(str(root / "s"))
            time.sleep(0.3)
            for fd in held:
                os.close(fd)
        assert b"ok" in _desk_asks(root / "s")
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        desk.close()


def test_a_thread_that_cannot_start_refuses_one_session_and_takes_no_place(root, monkeypatch):  # noqa: F811
    desk = SessionDesk(root / "s", uids=(os.getuid(),), open_=lambda *_: ({"ok": 1}, dict, lambda: None))
    try:
        with monkeypatch.context() as m:
            def none(*_a, **_k):
                raise RuntimeError("can't start new thread")
            m.setattr(zones.threading.Thread, "start", none)
            for _ in range(zones.MAX_SESSIONS + 1):
                assert b"can't start new thread" in _desk_asks(root / "s")
        assert b"ok" in _desk_asks(root / "s")
    finally:
        desk.close()
    desk._closed.wait(1)
    assert not (root / "s").exists()


# ------------------------------------------------------------------------------------------------ FR-11-6: the data protection job's own signer
def _job(tmp_path, monkeypatch, projects):
    """(the job's module, its arguments): only what this host has no volumes for is replaced."""
    from tools import data_protection_job as T
    (tmp_path / "c.json").write_text(json.dumps({"operations_project": projects[0]}))
    monkeypatch.setattr(T.SM, "deployment_problems", lambda *a, **kw: [])
    monkeypatch.setattr("asmh.security.api.unencrypted_paths", lambda *a, **kw: [])
    monkeypatch.setattr("asmh.security.api.logged_projects", lambda _db: projects)
    state = tmp_path / "state" / "trial"
    state.mkdir(parents=True)
    (state / T.SM.STORE_FILE).touch()
    return T, SimpleNamespace(signer=None, signer_zone=str(tmp_path / "zone"), state_root=str(tmp_path / "state"), config=str(tmp_path / "c.json"))


def _proof(signer, project):
    from asmh.thread.evidence import REVOCATION_PREDICATE
    return signer.sign(signer.identity, json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [],
                                               "predicateType": REVOCATION_PREDICATE, "predicate": {"project_id": project}}).encode(), "application/vnd.in-toto+json")


def test_the_jobs_signer_starts_again_after_it_was_killed_and_takes_no_living_ones_place(tmp_path, monkeypatch):
    from asmh.security.api import LIFECYCLE
    from asmh.security.signer_deploy import LocalZone
    from tests.dev.policy_fixtures import ensure_tools
    ensure_tools()
    ops = new_id("prj")
    zone = LocalZone(tmp_path / "zone", {LIFECYCLE: [ops]})
    os.kill(zone.proc.pid, signal.SIGKILL)
    zone.proc.wait()
    assert (tmp_path / "zone" / "sock" / "signer.sock").is_socket()
    T, a = _job(tmp_path, monkeypatch, [ops])
    with T._signer(a) as (signer, _keys, bad):
        assert bad == [] and _proof(signer, ops)
        with pytest.raises(Unavailable, match="did not start"):     # one that lives keeps its socket
            LocalZone(tmp_path / "zone", {LIFECYCLE: [ops]})
        assert "signer.sock exists" in (tmp_path / "zone" / "zone.log").read_text()
        with socket.socket(socket.AF_UNIX) as c:
            c.connect(str(tmp_path / "zone" / "sock" / "signer.sock"))


def test_what_is_no_socket_is_not_taken_away(tmp_path):
    from asmh.security.signer_server import SignerServer
    d = tmp_path / "sock"
    d.mkdir(mode=0o700)
    (d / "s").write_text("somebody's")
    with pytest.raises(ValidationError, match="exists"):
        SignerServer(None, d / "s", {})
    assert (d / "s").read_text() == "somebody's"


def test_a_retired_project_does_not_stop_the_jobs_signer_for_the_others(tmp_path, monkeypatch, capsys):
    from asmh.security import signer_deploy
    from asmh.security.api import LIFECYCLE
    from tests.dev.policy_fixtures import ensure_tools
    ensure_tools()
    ops, gone = new_id("prj"), new_id("prj")
    T, a = _job(tmp_path, monkeypatch, [ops, gone])
    with T._signer(a) as (signer, _keys, bad):
        assert bad == [] and _proof(signer, gone)
    assert capsys.readouterr().err == ""
    assert signer_deploy.main(["retire-project", "--state", str(tmp_path / "zone"), "--project", gone]) == 0
    with T._signer(a) as (signer, _keys, bad):
        assert bad == [] and _proof(signer, ops)
        with pytest.raises(Unavailable):
            _proof(signer, gone)
    assert f"{LIFECYCLE}@{gone}" in capsys.readouterr().err
    with pytest.raises(PolicyDenied, match="no active key"):        # when nobody is left to sign for, it is refused as before
        signer_deploy.LocalZone(tmp_path / "zone", {LIFECYCLE: [gone]})


def test_the_signer_service_serves_the_job_beside_a_retired_project_and_refuses_a_trial_of_one(signer):  # noqa: F811
    path, service = signer
    ops, gone = new_id("prj"), new_id("prj")
    doc = zones.deployment(path)
    ServiceSession("signer", {"project": gone, "lifecycle": [ops, gone]}, doc=doc).close()
    retire_project_keys(service.keyring, gone)
    s = ServiceSession("signer", {"project": None, "lifecycle": [ops, gone]}, doc=doc)
    assert [w.split("@")[1] for w in s.answer["without_active_key"]] == [gone]
    s.close()
    for ask in ({"project": gone, "lifecycle": [ops, gone]}, {"project": None, "lifecycle": [gone]}):
        with pytest.raises(Unavailable, match="retired"):
            ServiceSession("signer", ask, doc=doc)


# ------------------------------------------------------------------------------------------------ FR-11-7: a sealed log's cut last line
def test_a_cut_last_line_of_a_sealed_log_stops_neither_the_encryption_check_nor_the_retention_scan(tmp_path):
    cipher = ProjectCipher(Kms(tmp_path / "kms.sqlite"))
    log, p, other = SealedLog(tmp_path / "logs", cipher), new_id("prj"), new_id("prj")
    log.append(p, {"n": 0})
    before = log.path(p).read_bytes()
    log.append(p, {"n": 1})
    whole = log.path(p).read_bytes()

    def scanned():
        return len(list(items({"logs": tmp_path / "logs"}, operations_project=other)))
    assert scanned() == 2
    for cut in range(len(before), len(whole)):
        log.path(p).write_bytes(whole[:cut])
        assert unsealed_files(tmp_path / "logs") == [] and scanned() == 1 == len(list(log.read(p))), cut
    for clear in (b"a line in clear", b"passwordinclear", b"QVNN", b"QVNNSFBFMQ!"):       # but text in clear is no cut sealed line
        log.path(p).write_bytes(before + clear)
        assert unsealed_files(tmp_path / "logs") == ([] if clear == b"QVNN" else [str(log.path(p))])
    log.path(p).write_bytes(before)
    log.append(p, {"n": 1})
    assert [x["n"] for x in log.read(p)] == [0, 1]


# ------------------------------------------------------------------------------------------------ FR-11-5: the key file of the provider
def test_a_key_that_cannot_be_read_for_one_call_holds_and_costs_nothing(tmp_path):
    from asmh.security import gateway as G
    from asmh.security.secrets import file_secret
    key = tmp_path / "private" / "key"
    key.parent.mkdir(mode=0o700)
    key.write_text("test-provider-key")
    key.chmod(0o600)
    held, sent = [], []

    class Book(Account):
        def reserve(self, amount_usd):
            held.append(amount_usd)
            return "t"

    def transport(path, headers, body):
        sent.append(headers["x-api-key"])
        return 200, "application/json", json.dumps({"type": "message", "usage": {"input_tokens": 1, "output_tokens": 1}}).encode()
    transport.paid = False
    g = G.ModelGateway(G.GatewayConfig("api.anthropic.com", {"claude-test": G.Price(5, 25)}, 5.0, file_secret(key)), transport=transport)
    body = json.dumps({"model": "claude-test", "max_tokens": 32000, "messages": [{"role": "user", "content": "hi"}]}).encode()
    for broken in (lambda: key.rename(tmp_path / "away"), lambda: (tmp_path / "away").rename(key) and key.chmod(0o644)):
        broken()
        status, _, answer = g.handle("/v1/messages", {}, body, authority=Book())
        assert status == 403 and b"gateway_refused" in answer and str(key).encode() not in answer
        assert g.budget.reserved == 0 and held == sent == [] and g.records[-1].charged_usd == 0 and "cannot be read" in g.records[-1].refused
    key.chmod(0o600)
    assert g.handle("/v1/messages", {}, body, authority=Book())[0] == 200 and sent == ["test-provider-key"] and len(held) == 1


# ------------------------------------------------------------------------------------------------ FR-11-4: the custodian's last copy of a key
DAY = 86400.0


def _lost_kms(tmp_path, master):
    """(clock, the custodian, a new KMS in the place of a lost one): the only copy, of 8 days ago, has the keys of prj_P and prj_Q."""
    now = [1000 * DAY]
    custody = KmsCustody(tmp_path / "custody", b"c" * 32, clock=lambda: now[0], master=master)

    def kms():
        custody.require_same_binding(tmp_path / "kms.sqlite")
        k = Kms(tmp_path / "kms.sqlite", clock=lambda: now[0], master=master)
        k.custody = custody
        return k
    return now, custody, kms


@pytest.mark.parametrize("master", [None, b"m" * 32], ids=["plain", "wrapped"])
def test_the_rotation_brings_back_what_only_the_old_copies_hold(tmp_path, caplog, master):
    now, custody, make = _lost_kms(tmp_path, master)
    k = make()
    assert not caplog.records                                       # the first KMS of a deployment is no loss
    own = k.project_content_key("prj_P", create=True)
    day = k.scope_key("prj_P", "SPEC/2026-12-01", create=True)
    gone = k.scope_key("prj_P", "SPEC/2026-11-01", create=True)
    k.project_content_key("prj_Q", create=True)
    k.new_data_key("prj_P", "rec_1")
    custody.export(k)
    k._c.close()
    (tmp_path / "kms.sqlite").unlink()
    now[0] += 8 * DAY
    k = make()
    assert "it was lost" in caplog.text
    assert k.project_content_key("prj_Q", create=False)
    k.destroy_scope("prj_P", "SPEC/2026-11-01")                     # its period ended meanwhile
    assert k.rotate_backups() == 1 and len(custody.backups()) == 1
    for source in (k, custody.restore(custody.backups()[0], tmp_path / "again.sqlite")):
        assert source.project_content_key("prj_P", create=False) == own and source.scope_key("prj_P", "SPEC/2026-12-01", create=False) == day
        with pytest.raises(KeyUnavailable) as e:
            source.scope_key("prj_P", "SPEC/2026-11-01", create=False)
        assert "was destroyed" in str(e.value) and gone
        assert not source.has_data_key("rec_1")                     # a record's own key ends with the window, as before


def test_what_was_destroyed_on_purpose_does_not_come_back_with_the_rotation(tmp_path):
    now, custody, make = _lost_kms(tmp_path, None)
    k = make()
    k.project_content_key("prj_P", create=True)
    k.project_content_key("prj_Q", create=True)
    k.scope_key("prj_Q", "SPEC/2026-11-01", create=True)
    name = custody.export(k)
    old = (tmp_path / "custody" / name).read_bytes()
    k.shred_project("prj_P", reason="retired")
    k.destroy_scope("prj_Q", "SPEC/2026-11-01")
    (tmp_path / "custody" / name).write_bytes(old)                  # a copy the purge did not reach
    now[0] += 8 * DAY
    k.rotate_backups()
    assert k.project_status("prj_P") == "SHREDDED" and k.content_keys(["prj_P"]) == set()
    assert k.content_keys(["prj_Q"]) and k.scopes("prj_Q") == set()


# ------------------------------------------------------------------------------------------------ FR-11-2: what a restore gives back
def _store(path):
    from asmh.core.api import SqliteStateStore, TransitionEngine
    db = SqliteStateStore(path)
    return db, TransitionEngine(db, guards={}, effects={})


ACTOR = {"id": "asmh-integration-controller", "kind": "service"}


def _asks(eng, prj, n):
    from asmh.core.api import submit_intent
    return submit_intent(eng, "MERGE", "main", {"mr": n}, project_id=prj, actor=ACTOR, origin=f"mr:{n}", idempotency_key=f"k{n}")


def test_a_restore_gives_back_the_answers_since_the_backup_too(tmp_path):
    import sqlite3
    from asmh.security import event_shipping as ES
    from asmh.security.restore import Shipped, backup_all, restore_backup, restore_drill
    prj, live = new_id("prj"), tmp_path / "state.db"
    db, eng = _store(live)
    first = _asks(eng, prj, 0)
    backup_all({"state": live}, tmp_path / "bk")                    # the daily full backup
    said = {0: first, 1: _asks(eng, prj, 1), 2: _asks(eng, prj, 2)}
    with db.transaction() as u:                                     # an answer without an event, like the policy engine's release
        u.idempotency.put("asmh.policy.release", "d1", "sha256:x", {"id": "d1"})
    s = ES.EventShipper(db, tmp_path / "ship")
    s.close()                                                       # the last pass; no thread ships beside this test from here on
    assert s.problem is None and s.lag() == (0, 0.0)
    out = restore_backup(tmp_path / "bk", tmp_path / "back", shipped=s.path())
    assert out["events_shipped"] > 0 and ES.stored_answers(tmp_path / "back" / "state.db") == ES.stored_answers(live)

    def drill(name):
        shipped = Shipped(path=s.path(), lag=s.lag(), cipher=None)
        return restore_drill(tmp_path / "bk", tmp_path / name, live_state=live, rpo_target_s=60, rto_target_s=60, parse_ts=float, shipped=shipped)
    assert drill("d1")["problems"] == []
    with sqlite3.connect(s.path()) as c:                            # shipped by a version from before this fix
        c.execute("DELETE FROM idempotency")
    assert any("stored answers" in p for p in drill("d2")["problems"])
    s.ship()                                                        # the next pass copies them all
    assert drill("d3")["problems"] == []
    db.close()
    again, eng2 = _store(tmp_path / "back" / "state.db")
    assert {n: _asks(eng2, prj, n) for n in said} == said           # answered as before, no Conflict
    said[3] = _asks(eng2, prj, 3)
    s2 = ES.EventShipper(again, tmp_path / "ship")                  # and the restored plane goes on in the same shipped copy
    s2.ship()
    assert s2.problem is None and ES.stored_answers(s2.path()) == ES.stored_answers(again.path)
    again.close()


def test_a_shredded_projects_answers_leave_the_numbers_of_the_others_right(tmp_path):
    import sqlite3
    from asmh.security import event_shipping as ES
    prj = new_id("prj")
    db, eng = _store(tmp_path / "state.db")
    for n in range(4):
        _asks(eng, prj, n)
    s = ES.EventShipper(db, tmp_path / "ship")
    s.ship()
    with sqlite3.connect(tmp_path / "state.db") as c:               # as `drop_project` deletes them: the row numbers are given again
        c.execute("DELETE FROM idempotency WHERE key IN ('mr:2:k2', 'mr:3:k3')")
    for n in (7, 8, 9):
        _asks(eng, prj, n)
    s.ship()
    assert s.problem is None and ES.stored_answers(s.path()) == ES.stored_answers(tmp_path / "state.db")
    db.close()
