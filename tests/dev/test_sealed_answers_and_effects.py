"""SEC-03 (NFR-PR-03, NFR-PR-04, NFR-SE-02): every place of the plane that keeps project content seals it under the project's
key: the stored API and run-endpoint answers, the arguments and errors of queued effects, and the protected tests.

Trusts: the project key in the KMS, the project id of the event that recorded an effect. Probes: ABSENT (no project),
OLDER COPY / DOWNGRADE (a value in clear), ALTERED WITH ITS OWN METADATA (a sealed value moved to another record),
ALTERNATE PATH (the memory of a loaded protected store, a new backup after the shred)."""
from __future__ import annotations

import json
import sqlite3

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id
from tests.dev import test_verify_protected_store as T
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev.test_cp23_fix_data import OK_ENC, key_authorization, w  # noqa: F401
from tests.dev.test_cp23_project_encryption import _svc, world  # noqa: F401

NAME, TEXT = "SECRETNAME-ZEBRA", "Patient ledger CUSTOMERTEXT-ZEBRA"


def _where(path, needle="ZEBRA"):
    """The tables of a store file that hold `needle` in clear."""
    c, out = sqlite3.connect(f"file:{path}?mode=ro", uri=True), []
    for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        if any(needle.encode() in (x if isinstance(x, bytes) else str(x).encode()) for row in c.execute(f'SELECT * FROM "{t}"')
               for x in row):
            out.append(t)
    c.close()
    return out


def _edit(w, sql, *params):  # noqa: F811
    c = sqlite3.connect(w.p.store.path, isolation_level=None)
    c.execute("DROP TRIGGER IF EXISTS idempotency_no_update")
    c.execute(sql, params)
    c.close()


@pytest.fixture
def api(w):  # noqa: F811
    from asmh.api.compose import build_api
    from asmh.policy.api import HumanToken
    roles = {}
    app = build_api(w.p.eng, verify_token=lambda b: HumanToken("olivia", frozenset({"org_admin"}), dict(roles)))

    def call(path, key, body):
        return app.handle("POST", path, headers={"Authorization": "Bearer x", "Idempotency-Key": key}, body=body)
    new = {"name": NAME, "scope": "s", "kind": "GREENFIELD", "owners": ["olivia", "olivia-owner"], "profile_ids": ["web-saas"], "risk_class": "LOW"}
    created = call("/v1/projects", "key-00001", new)
    assert created.status == 201, created.body
    pid = created.body["id"]
    roles[pid] = frozenset({"owner", "product_owner", "contributor"})
    asked = call(f"/v1/projects/{pid}/requests", "key-00002", {"text": TEXT})
    assert asked.status == 202, asked.body
    w.pid, w.call, w.new = pid, call, new
    return w


def test_a_stored_answer_is_sealed_replayed_and_gone_with_its_project(api):
    w, pid = api, api.pid  # noqa: F811
    assert _where(w.p.store.path) == []
    again = w.call("/v1/projects", "key-00001", w.new)
    assert again.status == 201 and again.body["id"] == pid and again.headers["Idempotent-Replay"] == "true"
    assert w.p.cp.data_protection_problems(encryption_status=OK_ENC) == []
    w.p.cp.revoke_project_key(pid, reason="leak", authorization=key_authorization(w, "revoke", pid))
    withheld = w.call(f"/v1/projects/{pid}/requests", "key-00002", {"text": TEXT})
    assert withheld.status >= 400 and "ZEBRA" not in json.dumps(withheld.body, default=str)
    out = w.p.cp.shred_project(pid, reason="erasure", authorization=key_authorization(w, "shred", pid))
    assert out["answers_dropped"] == 2
    with w.p.store.read() as u:
        assert u.idempotency.unsealed() == 0
    b = w.dp.backups.backup()
    assert _where(w.p.store.path) == [] and _where(w.tmp / "backups" / b["dir"] / "state.db") == []


def test_an_answer_about_no_project_is_kept_in_memory_only(api):
    w = api  # noqa: F811
    bad = {**w.new, "name": TEXT, "kind": "ZEBRA"}
    first = w.call("/v1/projects", "key-00003", bad)
    assert first.status >= 400
    assert w.call("/v1/projects", "key-00003", bad).body == first.body and _where(w.p.store.path) == []


def test_a_run_endpoints_answer_names_its_project_or_is_refused(w):  # noqa: F811
    reply = {"status": 200, "body": {"parameters": {"command": "echo ZEBRA"}}}
    with w.p.store.transaction() as u:
        u.idempotency.put("b2:run_1:permission", "k", "d", reply, project_id=w.a)
        u.idempotency.put("b2:run_1:permission:delivered", "k", "d", {"decision": "ALLOW"})      # ids only: in clear
    with pytest.raises(ValidationError, match="names no project"):
        with w.p.store.transaction() as u:
            u.idempotency.put("b2:run_1:permission", "k2", "d", reply)
    with w.p.store.read() as u:
        assert u.idempotency.get("b2:run_1:permission", "k").response["body"] == reply["body"]
    assert _where(w.p.store.path) == []
    # moved to another key: it does not authenticate; written in clear: it is not answered, and the check reports it
    _edit(w, "UPDATE idempotency SET key='k9' WHERE key='k' AND scope='b2:run_1:permission'")
    with w.p.store.read() as u, pytest.raises(PolicyDenied):
        u.idempotency.get("b2:run_1:permission", "k9")
    _edit(w, "INSERT INTO idempotency VALUES ('b2:run_1:permission', 'forged', 'd', ?)", json.dumps(reply))
    with w.p.store.read() as u, pytest.raises(PolicyDenied, match="not sealed"):
        u.idempotency.get("b2:run_1:permission", "forged")
    assert any("1 stored answers hold content" in p for p in w.p.cp.data_protection_problems(encryption_status=OK_ENC))


def _event(w, project):  # noqa: F811
    with w.p.store.read() as u:
        return u.events.since(0, project_id=project)[-1].id


def test_a_queued_effect_is_sealed_withheld_and_dropped_with_its_project(w):  # noqa: F811
    a, b = _event(w, w.a), _event(w, w.b)
    with w.p.store.transaction() as u:
        u.outbox.add(a, "test.effect", {"text": "ZEBRA a"}, next_at=1.0)
        u.outbox.add(b, "test.effect", {"text": "ZEBRA b"}, next_at=2.0)
        u.outbox.record_failure(a, "test.effect", "ValueError: ZEBRA is not a number", 1.0)
        assert u.outbox.add(a, "test.effect", {"text": "ZEBRA a"}).attempts == 1              # recorded once
    assert _where(w.p.store.path) == []

    def due(limit=100):
        with w.p.store.read() as u:
            return [i.args["text"] for i in u.outbox.due(9e9, limit) if i.effect == "test.effect"]
    assert due() == ["ZEBRA a", "ZEBRA b"]
    with w.p.store.read() as u:
        assert u.outbox.get(a, "test.effect").last_error == "ValueError: ZEBRA is not a number"
    w.p.cp.revoke_project_key(w.a, reason="leak", authorization=key_authorization(w, "revoke", w.a))
    with w.p.store.read() as u:
        assert [i.args["text"] for i in u.outbox.due(5.0, 1)] == ["ZEBRA b"]                   # a does not take b's place
        assert a not in {i.event_id for i in u.outbox.items()}
    out = w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    assert out["effects_dropped"] >= 1 and due() == ["ZEBRA b"]
    _edit(w, "UPDATE outbox SET args=? WHERE event_id=? AND effect='test.effect'", '{"text":"forged"}', b)
    with pytest.raises(PolicyDenied, match="not sealed"):
        due()
    assert any("outbox items hold content" in p for p in w.p.cp.data_protection_problems(encryption_status=OK_ENC))


def test_protected_tests_are_sealed_and_withheld_with_their_project(tmp_path, w):  # noqa: F811
    from asmh.verify.api import persistent_protected_store, unsealed_content
    root = tmp_path / "pts"
    plain = persistent_protected_store(root, T.PROJECT, T.clock, human_roles=T.roles)
    T.admit(plain)
    f = next(root.glob("*.sqlite"))
    assert unsealed_content(f) > 0
    with pytest.raises(PolicyDenied, match="not sealed"):                                     # a file from before
        persistent_protected_store(root, T.PROJECT, T.clock, human_roles=T.roles, cipher=w.dp.cipher)
    root = tmp_path / "sealed"
    s = persistent_protected_store(root, T.PROJECT, T.clock, human_roles=T.roles, cipher=w.dp.cipher)
    handle = T.admit(s)
    f = next(root.glob("*.sqlite"))
    assert unsealed_content(f) == 0 and _where(f, "assert") == [] and _where(f, "def test") == []
    again = persistent_protected_store(root, T.PROJECT, T.clock, human_roles=T.roles, cipher=w.dp.cipher)
    assert again._tests[handle].body == s._tests[handle].body and again._tests[handle].record == s._tests[handle].record
    # through the plane: checked, and withheld from memory with the key
    w.p.cp.protected_root = tmp_path / "pts"
    assert any("protected test store" in p for p in w.p.cp.data_protection_problems(encryption_status=OK_ENC))


def test_the_plane_withholds_a_loaded_protected_store(tmp_path, lifecycle_signer):  # noqa: F811
    from asmh.core.api import SqliteStateStore
    from tests.dev import test_at_production_root as R
    dep = R.Deployment(tmp_path)
    cp = R.ControlPlane(SqliteStateStore(dep.enc / "state" / "state.db"), R.DIRECTORY, R.Clock(),
                      protected_root=dep.enc / "protected-tests")
    R.compose(cp, dep.config, signer=lifecycle_signer, qualified=True, checkout=R.ROOT, encryption_status=dep.status)
    assert cp.data_protection.boundary["protected tests"] == dep.enc / "protected-tests"
    pid = new_id("prj")
    R._project(cp, dep.ops)
    R._project(cp, pid)
    s = cp.protected_store_of(pid)
    assert s.cipher is cp.data_protection.cipher and cp.data_protection_problems() == []
    cp.data_protection.cipher.block(pid, "REVOKED")
    with pytest.raises(PolicyDenied, match="withheld"):
        cp.protected_store_of(pid)
    cp.data_protection.cipher.unblock(pid)
    assert cp.protected_store_of(pid) is not s
