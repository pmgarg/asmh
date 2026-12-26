"""SEC-04 (NFR-PR-03, NFR-PR-04): legal holds and project key operations are ordered by the owner, with one signed file.

Trusts: the owner-provisioned signer register the deployment composes (re-read at every use), the sealed records of the
operations project in the hash-chained log. Untrusted: the files, the caller, the protected store's own hold table.
Probes: ABSENT (no verifier, no register, no authorization), EMPTY (reason, target), OLDER COPY (a used authorization, a
key status that moved on), ALTERED WITH ITS OWN METADATA (a forged release record without the plane's cipher), ALTERNATE
PATH (the store's own place/release, another project's directory, another plane's authorization)."""
from __future__ import annotations

import argparse
import json

import pytest

from asmh.core.api import NotFound, PolicyDenied, Unavailable, ValidationError, new_id
from asmh.sched.api import OwnerOperations
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.test_approvals import owner_key, owner_trust
from tests.dev.test_cp23_fix2_data import _attacker_put
from tests.dev.test_cp23_fix_data import hold, key_authorization, w  # noqa: F401
from tests.dev.test_cp23_project_encryption import world  # noqa: F401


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
    w.trust = owner_trust()
    w.dp.owner_authorizer = data_protection_authorizer(lambda: w.trust)
    w.p.cp.owner_operations = OwnerOperations(w.p.cp, w.tmp / "owner", trust_of=lambda: w.trust)
    w.dir = w.tmp / "owner" / w.ops
    return w


def _sign(c, capability, operation, project, *target, name="op.json"):
    """What the owner does on their own machine: the plane's status file and their key."""
    import tools.owner_operation as T
    k = owner_key()
    T.sign(argparse.Namespace(project=project, capability=capability, operation=operation, target=list(target),
                              status=str(c.dir / "status.txt"), principal="olivia-owner", decision_ref="case 7",
                              key=str(k.private_key), pub=None, hours=1, yes=True, out=str(c.dir / name)),
           prompt=lambda _p: k.password())


def test_the_owner_orders_holds_and_key_operations_with_files(channel):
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
    with pytest.raises(ValidationError, match="names no project"):
        _sign(c, "PROJECT_KEY_CONTROL", "revoke", new_id("prj"), "reason=x")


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
    c.trust = owner_trust(roles=("security_approver",))                               # no longer an owner's key
    assert "no human owner key" in ops.step(c.ops)[0] and c.dp.kms.project_status(c.a) == "REVOKED"


def test_a_crash_before_the_file_is_moved_applies_the_operation_once(channel, monkeypatch):
    from asmh.evals import review_files
    c, ops = channel, channel.p.cp.owner_operations
    ops.step(c.ops)
    _sign(c, "LEGAL_HOLD", "place", c.a, "scope=class:SPEC", "reason=case 7")

    def crash(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(review_files, "move_aside", crash)
    with pytest.raises(KeyboardInterrupt):
        ops.step(c.ops)
    monkeypatch.undo()
    assert "applied" in ops.step(c.ops)[0]
    with c.p.store.read() as u:
        assert len(u.projections.list("record:legal_hold")) == 1
