"""SEC-04 (NFR-PR-03, NFR-PR-04): legal holds and project key operations are ordered by the owner, with one signed file.

Trusts: the reviewer register (governance) the deployment composes (re-read at every use), the sealed records of the
operations project in the hash-chained log. Untrusted: the files, the caller, the protected store's own hold table.
Probes: ABSENT (no verifier, no register, no authorization), EMPTY (reason, target), OLDER COPY (a used authorization, a
key status that moved on), ALTERED WITH ITS OWN METADATA (a forged release record without the plane's cipher), ALTERNATE
PATH (the store's own place/release, another project's directory, another plane's authorization)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import NotFound, PolicyDenied, SqliteStateStore, Unavailable, ValidationError, new_id
from asmh.sched.api import OwnerOperations
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.k5_fixtures import k5_project
from tests.dev.owner_signing import owner_key, owner_register
from tests.dev.test_cp23_fix2_data import _attacker_put
from tests.dev.test_cp23_fix_data import hold, key_authorization, w  # noqa: F401
from tests.dev.test_cp23_project_encryption import CUSTODIAN_KEY, _owner_authorizer, world  # noqa: F401
from tests.dev.test_integration_flow import SVC, Clock, Platform


def _holds(w, project):  # noqa: F811
    return [h["scope"] for h in w.p.cp.legal_holds(project)]


def test_a_hold_is_the_owners_signed_decision_in_the_log(w):  # noqa: F811
    cp, store = w.p.cp, w.dp.store
    rid = store.write(w.a, "PROMPT_TRACE", b"trace")
    made_up = {"kind": "human", "id": "nobody-registered"}
    with pytest.raises(PolicyDenied, match="owner's signed decisions"):
        store.place_hold(w.a, rid, by=made_up, reason="x")
    placed = hold(w, "place", w.a, rid)
    with pytest.raises(PolicyDenied, match="owner's signed decisions"):
        store.release_hold(w.a, rid, by=made_up)
    store.drop_hold_row(w.a, rid)                                   # the store file's own table decides nothing
    assert cp.legal_holds(w.a) == [{"scope": rid, "by": "olivia-owner", "reason": "litigation", "record": placed}]
    assert _holds(w, w.b) == []
    out = store.delete(w.a, [rid], reason="r", signer=w.signer)
    assert out["proof"]["records"][0]["outcome"] == "RETAINED_LEGAL_HOLD"
    hold(w, "release", w.a, rid)
    assert _holds(w, w.a) == []
    with w.p.store.read() as u:
        kept = [r.data for r in u.projections.list("record:legal_hold")]
    assert sorted(r["operation"] for r in kept) == ["place", "release"] and all(r["envelope"] for r in kept)
    hold(w, "place", w.a, "project")                                # everything of the project
    out = store.delete(w.a, [rid], reason="r", signer=w.signer)
    assert out["proof"]["records"][0]["outcome"] == "RETAINED_LEGAL_HOLD"
    with pytest.raises(PolicyDenied, match="legal hold"):
        cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))


def test_a_hold_needs_the_right_authorization_every_time(w):  # noqa: F811
    cp = w.p.cp
    target = {"plane": w.ops, "scope": "class:SPEC", "reason": "r"}

    def env(op="place", project=w.a, **kw):
        return key_authorization(w, op, project, capability="LEGAL_HOLD", **{"target": target, **kw})

    def place(e, scope="class:SPEC", reason="r"):
        return cp.place_legal_hold(w.a, scope, reason=reason, authorization=e)
    for bad in (None, env("release"), env(project=w.b), env(target={**target, "plane": "prj_other"}), env(nonce=""),
                env(target={**target, "scope": "project"}), env(projects=[w.a, w.b]), env(hours=(-3, -1)),
                env(hours=(-1, 30)), key_authorization(w, "place", w.a, target=target)):
        with pytest.raises((PolicyDenied, ValidationError)):
            place(bad)
    with pytest.raises(PolicyDenied):
        place(env(), reason="another reason")
    with pytest.raises(ValidationError):
        place(env(), reason=" ")
    for scope in (new_id("art"), "class:NOTHING", ""):
        with pytest.raises(NotFound):
            place(env(target={**target, "scope": scope}), scope=scope)
    with pytest.raises(NotFound, match="no legal hold"):
        cp.release_legal_hold(w.a, "class:SPEC", reason="r", authorization=env("release"))
    assert _holds(w, w.a) == []
    used = env()
    place(used)
    hold(w, "release", w.a, "class:SPEC")
    with pytest.raises(PolicyDenied, match="single use"):
        place(used)
    w.dp.owner_authorizer = None
    with pytest.raises(PolicyDenied, match="no owner-authorization verifier"):
        place(env())


def test_a_forged_release_in_the_store_file_frees_nothing(w):  # noqa: F811
    rid = w.dp.store.write(w.a, "SPEC", b"HELD")
    hold(w, "place", w.a, rid)
    _attacker_put(w, "legal_hold", new_id("art"), {"project_id": w.ops, "subject_project": w.a, "operation": "release",
                                                   "scope": rid, "reason": "forged", "by": {"id": "olivia-owner"}}, w.ops)
    with pytest.raises(PolicyDenied, match="not sealed"):
        w.dp.store.delete(w.a, [rid], reason="r", signer=w.signer)
    with pytest.raises(PolicyDenied, match="not sealed"):
        w.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(w, "shred", w.a))
    assert w.dp.store.read(w.a, rid) == b"HELD"
    assert any("legal hold" in p for p in w.p.cp.data_protection_problems())


# ------------------------------------------------------------------------------------------------ the owner's files
@pytest.fixture
def channel(w):  # noqa: F811
    from asmh.policy.api import data_protection_authorizer
    w.trust = owner_register()
    w.dp.owner_authorizer = data_protection_authorizer(lambda: w.trust)
    w.p.cp.owner_operations = OwnerOperations(w.p.cp, w.tmp / "owner", trust_of=lambda: w.trust)
    w.dir = w.tmp / "owner" / w.ops
    return w


def _sign(c, capability, operation, project, *target, name="op.json"):
    """What the owner does on their own machine: the plane's status file and their key."""
    import tools.reviewer_cli as T
    args = ["owner-operation", "--project", project, "--capability", capability, "--operation", operation, "--status",
            str(c.dir / "status.txt"), "--ref", "case 7", "--credential-file", str(owner_key()[2]), "--hours", "1",
            "--out", str(c.dir / name)]
    return T.main(args + [x for t in target for x in ("--target", t)], confirm=lambda s: s.split("Type exactly: ")[1])


def test_the_owner_orders_holds_and_key_operations_with_files(channel, capsys):
    c, cp = channel, channel.p.cp
    job = cp.maintenance(c.ops).jobs["owner_operations"].fn
    assert job() == []
    status = json.loads((c.dir / "status.txt").read_text())
    assert status["plane"] == c.ops and status["projects"][c.a] == {"prior": None, "key": "ACTIVE", "legal_holds": []}
    _sign(c, "LEGAL_HOLD", "place", c.a, "scope=project", "reason=case 7")
    assert "applied" in job()[0] and _holds(c, c.a) == ["project"]
    assert json.loads((c.dir / "status.txt").read_text())["projects"][c.a]["legal_holds"] == ["project"]
    _sign(c, "PROJECT_KEY_CONTROL", "shred", c.a, "reason=erasure")
    assert "legal hold" in job()[0] and c.dp.kms.project_status(c.a) == "ACTIVE"
    _sign(c, "PROJECT_KEY_CONTROL", "revoke", c.a, "reason=leak")
    assert "applied" in job()[0] and c.dp.kms.project_status(c.a) == "REVOKED"
    _sign(c, "PROJECT_KEY_CONTROL", "reinstate", c.a, "reason=false alarm")
    assert "applied" in job()[0] and c.dp.kms.project_status(c.a) == "ACTIVE"
    _sign(c, "LEGAL_HOLD", "release", c.a, "scope=project", "reason=closed")
    assert "applied" in job()[0]
    _sign(c, "PROJECT_KEY_CONTROL", "shred", c.a, "reason=erasure")
    assert "applied" in job()[0] and c.dp.kms.project_status(c.a) == "SHREDDED"
    assert c.dp.kms.project_status(c.b) == "ACTIVE"
    assert _sign(c, "PROJECT_KEY_CONTROL", "revoke", new_id("prj"), "reason=x") != 0 and "names no project" in capsys.readouterr().err


def test_a_file_in_the_wrong_place_or_time_changes_nothing(channel):
    c, ops = channel, channel.p.cp.owner_operations
    ops.step(c.ops)
    _sign(c, "PROJECT_KEY_CONTROL", "revoke", c.a, "reason=leak")
    (c.tmp / "owner" / c.a).mkdir()
    (c.dir / "op.json").rename(c.tmp / "owner" / c.a / "op.json")
    assert "directory of the operations project" in ops.step(c.a)[0]
    _sign(c, "PROJECT_KEY_CONTROL", "revoke", c.a, "reason=leak", name="1.json")
    _sign(c, "PROJECT_KEY_CONTROL", "shred", c.a, "reason=old", name="2.json")        # bound to the status before it
    first, second = ops.step(c.ops)
    assert "applied" in first and "prior" in second and c.dp.kms.project_status(c.a) == "REVOKED"
    c.trust = None
    _sign(c, "PROJECT_KEY_CONTROL", "reinstate", c.a, "reason=x")
    assert "waits" in ops.step(c.ops)[0] and (c.dir / "op.json").exists()
    with pytest.raises(Unavailable):
        c.dp.owner_authorizer({}, {"capability": "LEGAL_HOLD"})
    c.trust = owner_register({**owner_key()[0], "status": "REVOKED"})                 # no longer the owner's key
    assert "revoked" in ops.step(c.ops)[0] and c.dp.kms.project_status(c.a) == "REVOKED"


def test_a_crash_before_the_file_is_moved_applies_the_operation_once(channel, monkeypatch):
    from asmh.evals import api as evals_api
    c, ops = channel, channel.p.cp.owner_operations
    ops.step(c.ops)
    _sign(c, "LEGAL_HOLD", "place", c.a, "scope=class:SPEC", "reason=case 7")

    def crash(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(evals_api, "move_aside", crash)
    with pytest.raises(KeyboardInterrupt):
        ops.step(c.ops)
    monkeypatch.undo()
    assert "applied" in ops.step(c.ops)[0]
    with c.p.store.read() as u:
        assert len(u.projections.list("record:legal_hold")) == 1


def test_a_malformed_file_is_refused_and_stops_no_other(channel, monkeypatch):
    """V-SB-02: each of these raised out of the job and kept every later file waiting."""
    c, ops = channel, channel.p.cp.owner_operations
    ops.step(c.ops)
    body = {"format": "asmh-owner-operation/1", "capability": "LEGAL_HOLD", "operation": "place", "projects": [c.a],
            "target": {"plane": c.ops, "scope": "project", "reason": "r"}}
    bad = {"a1": json.dumps({"body": {**body, "capability": ["LEGAL_HOLD"]}}), "a2": json.dumps({"body": body, "x": float("nan")}),
           "a3": json.dumps({"body": {**body, "projects": ["\ud800"]}}), "a4": "[" * 200000, "a5": '{"body": 7}', "a6": "[]",
           "a7": json.dumps({"body": {**body, "target": [1]}}), "a8": json.dumps({"body": {**body, "projects": [c.a, 5]}})}
    for name, text in bad.items():
        (c.dir / f"{name}.json").write_text(text)
    (c.dir / "b.json").mkdir()
    _sign(c, "LEGAL_HOLD", "place", c.a, "scope=project", "reason=case 7", name="z.json")
    said = ops.step(c.ops)
    assert len(said) == 10 and all("refused" in x for x in said[:8]) and "not a file" in said[8] and "applied" in said[9], said
    assert _holds(c, c.a) == ["project"]
    # an error nobody foresaw: that file waits, is said, and the next one is applied
    real = ops.apply
    monkeypatch.setattr(ops, "apply", lambda p, e: 1 / 0 if e["body"]["operation"] == "place" else real(p, e))
    _sign(c, "LEGAL_HOLD", "place", c.a, "scope=class:SPEC", "reason=case 7", name="y.json")
    _sign(c, "LEGAL_HOLD", "release", c.a, "scope=project", "reason=closed", name="z.json")
    said = ops.step(c.ops)
    assert "waits: ZeroDivisionError" in said[1] and "applied" in said[2] and (c.dir / "y.json").exists()


def _another_plane(w):  # noqa: F811
    """A second trial of the same deployment: its own log, the same data, keys, custody, evidence and artifacts."""
    p, ops, a = Platform(SqliteStateStore(w.tmp / "other.db"), Clock()), new_id("prj"), new_id("prj")
    dp = p.cp.compose_data_protection(
        data_root=w.tmp / "data", signer=w.signer, operations_project=ops, backups_root=w.tmp / "backups",
        drills_root=w.tmp / "drills2", kms_custody_root=w.tmp / "custodian" / "kms", kms_custodian_key=CUSTODIAN_KEY,
        evidence_root=w.tmp / "evidence", artifacts_root=w.tmp / "artifacts", temp_dir=w.tmp / "tmp2", logs_dir=w.tmp / "logs2",
        owner_authorizer=_owner_authorizer())
    for pid in (ops, a):
        p.eng.create("project", pid, project_id=pid, actor=SVC, idempotency_key="c",
                     data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "o", "risk_class": "LOW",
                                        "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
    return SimpleNamespace(p=p, dp=dp, ops=ops, a=a, tmp=w.tmp, signer=w.signer)


def test_only_the_plane_whose_log_has_a_project_decides_about_it(w, tmp_path):  # noqa: F811
    """V-SB-01: the trials of a deployment share the data volume and the key store; a hold is in one log. Another plane's
    retention deleted the held record, and a shred the holding plane refuses was applied when its file was given to another."""
    rid = w.dp.store.write(w.a, "PROMPT_TRACE", b"held")
    hold(w, "place", w.a, rid)
    o = _another_plane(w)
    mine = o.a
    theirs = o.dp.store.write(mine, "PROMPT_TRACE", b"due")
    o.p.clock.advance(days=400)
    o.dp.lifecycle.run()
    assert w.dp.store.read(w.a, rid) == b"held" and o.dp.store.get(theirs).status != "ACTIVE"
    with o.p.store.read() as u:
        assert {r.data["project_id"] for r in u.projections.list("record:deletion_proof")} == {mine}
    assert all(r["project_id"] == mine or r["project_id"] == w.ops for r in o.p.cp.overdue_records())
    for order in (lambda: o.p.cp.shred_project(w.a, reason="erasure", authorization=key_authorization(o, "shred", w.a)),
                  lambda: hold(o, "place", w.a, "project"), lambda: hold(o, "release", w.a, rid)):
        with pytest.raises(NotFound, match="not in this plane's log"):
            order()
    assert w.dp.kms.project_status(w.a) == "ACTIVE" and _holds(w, w.a) == [rid]
