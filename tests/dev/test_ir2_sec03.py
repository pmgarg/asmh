"""SEC-03 (NFR-PR-03, NFR-PR-04, NFR-SE-02): stored answers (API, permission replies, transition results) and outbox arguments are sealed
under their project's key, end with its crypto-shred, and are scanned by the data-protection check. Before, the full answer of every API
call stood in clear in the state store's idempotency table and survived the shred, and the check reported no problem."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, ValidationError, new_id, thaw
from asmh.evals import deployment as D
from asmh.policy.api import HumanToken
from tests.dev.test_at_production_root import ROOT, SVC, Deployment, _project, lifecycle_signer  # noqa: F401 - fixture

CREATE = {"name": "SECRETNAME-ZEBRA", "scope": "s", "kind": "GREENFIELD", "owners": ["olivia"], "profile_ids": ["web-saas"],
          "risk_class": "LOW"}


def tables_holding(path, needle: str) -> list[str]:
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        return sorted(t for t in names if any(needle in str(x if isinstance(x, str) else x.decode("latin1") if isinstance(x, bytes)
                                                                else "") for row in c.execute(f'SELECT * FROM "{t}"') for x in row))
    finally:
        c.close()


class Api:
    def __init__(self, dep, signer):
        from asmh.api.compose import build_api
        self.dep, self.cp, self.roles = dep, dep.plane(), {}
        D.compose_data_protection(self.cp, dep.config, signer=signer, qualified=True, checkout=ROOT, encryption_status=dep.status)
        self.state = dep.enc / "state" / "state.db"
        self.build = lambda cp: build_api(cp.engine, verify_token=lambda b: HumanToken("olivia", frozenset({"org_admin"}), dict(self.roles)))
        self.app = self.build(self.cp)

    def post(self, path, key, body):
        return self.app.handle("POST", path, headers={"Authorization": "Bearer x", "Idempotency-Key": key}, body=body)


@pytest.fixture
def api(tmp_path, lifecycle_signer):  # noqa: F811
    a = Api(Deployment(tmp_path), lifecycle_signer)
    _project(a.cp, a.dep.ops)
    r = a.post("/v1/projects", "key-00001", CREATE)
    assert r.status == 201, r.body
    a.pid = r.body["id"]
    a.roles[a.pid] = frozenset({"owner", "product_owner", "contributor"})
    a.request = a.post(f"/v1/projects/{a.pid}/requests", "key-00002", {"text": "Patient ledger CUSTOMERTEXT-ZEBRA"})
    assert a.request.status in (200, 201, 202), a.request.body
    return a


def test_api_answers_are_sealed_replayed_and_end_with_the_projects_shred(api):
    assert tables_holding(api.state, "ZEBRA") == []
    assert api.cp.data_protection_problems() == []
    again = api.build(api.cp)                                                    # the answer survives a restart, as before
    r = again.handle("POST", f"/v1/projects/{api.pid}/requests", headers={"Authorization": "Bearer x", "Idempotency-Key": "key-00002"},
                     body={"text": "Patient ledger CUSTOMERTEXT-ZEBRA"})
    assert (r.status, thaw(r.body)) == (api.request.status, thaw(api.request.body))
    dp = api.cp.data_protection
    dp.kms.shred_project(api.pid, reason="erasure")
    dp.cipher.block(api.pid, "SHREDDED")
    with api.cp.store.transaction() as u:
        u.projections.drop_project(api.pid)
        u.outbox.drop_project(api.pid)
    b = dp.backups.backup()
    assert tables_holding(api.state, "ZEBRA") == [] == tables_holding(Path(api.dep.doc["backups_root"]) / b["dir"] / "state.db", "ZEBRA")
    for path, key, body in ((f"/v1/projects/{api.pid}/requests", "key-00002", {"text": "Patient ledger CUSTOMERTEXT-ZEBRA"}),
                            ("/v1/projects", "key-00001", CREATE)):
        r = api.post(path, key, body)                    # the used key is known: refused, neither replayed nor computed again
        assert r.status == 403 and "ZEBRA" not in str(r.body), (r.status, r.body)


def test_an_answer_moved_to_another_key_or_put_back_in_clear_is_refused(api):
    c = sqlite3.connect(api.state, isolation_level=None)
    rows = c.execute("SELECT scope, key, request_digest, response FROM idempotency WHERE scope LIKE 'k4:%' ORDER BY key").fetchall()
    c.execute("INSERT INTO idempotency VALUES (?,?,?,?)", (rows[1][0], "key-moved", rows[1][2], rows[1][3]))
    c.execute("INSERT INTO idempotency VALUES (?,?,?,?)", (rows[1][0], "key-plain", rows[1][2], '{"status":200,"body":{"forged":1}}'))
    c.close()
    with api.cp.store.read() as u:
        with pytest.raises(PolicyDenied, match="does not authenticate"):
            u.idempotency.get(rows[1][0], "key-moved")
        with pytest.raises(PolicyDenied, match="not sealed"):
            u.idempotency.get(rows[1][0], "key-plain")
    assert any("1 stored answers (idempotency) and 0 outbox items are not sealed" in p for p in api.cp.data_protection_problems())


def _event(cp, pid):
    """(event id, subject id) of a new event of the project."""
    n = new_id("art")
    cp.engine.put_record("note", n, {"project_id": pid, "text": "x"}, project_id=pid, actor=SVC, idempotency_key=n)
    with cp.store.read() as u:
        return u.events.of_subject("record:note", n)[-1].id, n


def test_effect_arguments_and_errors_are_sealed_and_a_shredded_projects_effects_end(api):
    s = api.cp.store
    (mine, _n), (ops, _m) = _event(api.cp, api.pid), _event(api.cp, api.dep.ops)
    with s.transaction() as u:
        u.outbox.add(mine, "notify(owner)", {"text": "ARGS-ZEBRA"})
        u.outbox.add(ops, "notify(owner)", {"text": "OPS"})
    with s.transaction() as u:
        u.outbox.record_failure(mine, "notify(owner)", "ERROR-ZEBRA", 0.0)
        item = u.outbox.get(mine, "notify(owner)")
        assert thaw(item.args) == {"text": "ARGS-ZEBRA"} and item.last_error == "ERROR-ZEBRA" and item.state == "PENDING"
    assert tables_holding(api.state, "ZEBRA") == []
    api.cp.data_protection.cipher.block(api.pid, "REVOKED")                    # withheld until reinstated; the others go on
    with s.read() as u:
        due = [i.event_id for i in u.outbox.due(1e12, 1)]
        assert mine not in due and len(due) == 1 and mine not in {i.event_id for i in u.outbox.items()}
    api.cp.data_protection.cipher.unblock(api.pid)
    with s.transaction() as u:
        assert u.outbox.drop_project(api.pid) >= 1
        assert u.outbox.get(mine, "notify(owner)") is None and u.outbox.get(ops, "notify(owner)") is not None


def test_a_store_written_before_the_fix_is_sealed_at_its_next_start_once(tmp_path, lifecycle_signer, monkeypatch):  # noqa: F811
    from asmh.core import store as S
    dep = Deployment(tmp_path)
    old, legacy_sealed = Api.__new__(Api), []
    # the version before the fix: answers and arguments in clear
    monkeypatch.setattr(S._SqlIdem, "_insert", lambda self, sc, k, d, r: self._u._x(
        "INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)", (sc, k, d, S._text(r)), write=True))
    monkeypatch.setattr(S, "_sealed_text", lambda t: None)
    monkeypatch.setattr(S._SqlIdem, "get", lambda self, sc, k: next((S.IdempotencyRecord(sc, k, d, S.freeze(S.json.loads(r))) for d, r in (
        self._u._x("SELECT request_digest, response FROM idempotency WHERE scope=? AND key=?", (sc, k)).fetchall())), None))
    monkeypatch.setattr(S._SqlOutbox, "_seal", lambda self, e, f, field, v: S._text(v) if field == "args" else v)
    monkeypatch.setattr(S._SqlOutbox, "_item", lambda self, row: S._row_outbox(row))
    monkeypatch.setattr(S.SqliteStateStore, "seal_answers", lambda self: legacy_sealed.append(1) or 0)
    Api.__init__(old, dep, lifecycle_signer)
    _project(old.cp, dep.ops)
    r = old.post("/v1/projects", "key-00001", CREATE)
    ev, _n = _event(old.cp, r.body["id"])
    with old.cp.store.transaction() as u:
        u.outbox.add(ev, "notify(owner)", {"text": "ARGS-ZEBRA"})
    assert tables_holding(old.state, "ZEBRA") == ["idempotency", "outbox"] and legacy_sealed
    old.cp.store.close()
    monkeypatch.undo()
    new = Api(dep, lifecycle_signer)
    assert tables_holding(new.state, "ZEBRA") == [] and b"ZEBRA" not in new.state.read_bytes() and new.cp.data_protection_problems() == []
    again = new.post("/v1/projects", "key-00001", CREATE)
    assert (again.status, thaw(again.body)) == (r.status, thaw(r.body))         # the same answer, no second project
    with new.cp.store.read() as u:
        assert thaw(u.outbox.get(ev, "notify(owner)").args) == {"text": "ARGS-ZEBRA"}
    # sealed once: a row planted in clear later is a downgrade, never taken in
    c = sqlite3.connect(new.state, isolation_level=None)
    c.execute("INSERT INTO idempotency VALUES ('k4:x', 'planted', 'sha256:0', '{}')")
    c.close()
    assert new.cp.store.seal_answers() == 0 and new.cp.data_protection_problems() != []


def test_a_plane_without_encryption_is_unchanged_and_an_answer_of_no_project_is_never_in_clear(tmp_path, identity_keys):
    from asmh.security.api import Kms, ProjectCipher
    s = SqliteStateStore(tmp_path / "s.db")
    with s.transaction() as u:
        u.idempotency.put("cmd", "a", "sha256:" + "1" * 64, {"ok": True})
    with s.read() as u:
        assert u.idempotency.get("cmd", "a").response["ok"] is True
    s.content_cipher = ProjectCipher(Kms(tmp_path / "kms.sqlite"))
    with pytest.raises(ValidationError, match="names no project"), s.transaction() as u:
        u.idempotency.put("cmd", "b", "sha256:" + "1" * 64, {"ok": True})
    s.content_cipher.operations_project = new_id("prj")
    with s.transaction() as u:
        u.idempotency.put("cmd", "b", "sha256:" + "1" * 64, {"text": "NO-PROJECT-ZEBRA"})
        assert u.idempotency.get("cmd", "b").response["text"] == "NO-PROJECT-ZEBRA"
    assert tables_holding(tmp_path / "s.db", "ZEBRA") == []


def test_the_permission_replies_of_a_run_are_sealed_under_its_project(api):
    """asmh/adapters/endpoints.py stores every permission reply under the scope b2:<run>:permission, with no event in the same unit."""
    _ev, run = _event(api.cp, api.pid)                        # any subject of the project stands for the run here
    with api.cp.store.transaction() as u:
        u.idempotency.put(f"b2:{run}:permission", "k", "sha256:" + "1" * 64, {"status": 200, "body": {"modified": "PARAM-ZEBRA"}})
    c = sqlite3.connect(f"file:{api.state}?mode=ro", uri=True)
    (text,) = c.execute("SELECT response FROM idempotency WHERE scope=?", (f"b2:{run}:permission",)).fetchone()
    c.close()
    assert f'"project":"{api.pid}"' in text and "ZEBRA" not in text
