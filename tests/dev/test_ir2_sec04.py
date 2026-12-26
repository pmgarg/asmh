"""SEC-04 (NFR-PR-03, NFR-PR-04, S1.13.2): legal holds, their release and the project key operations have a production route, the
owner's signed packet (data_protection_ops owner-request, policy_sign authorize-data, data_protection_ops owner-apply), verified by the
plane and kept in its hash-chained log. Before, the deployment composed no verifier (every key operation refused), no command placed a
hold, any caller-made person placed or released one, and a release left no trace."""
from __future__ import annotations

import base64
import json
import sqlite3

import pytest

from asmh.core.api import Conflict, NotFound, PolicyDenied, ValidationError, new_id, thaw
from asmh.evals import data_protection_ops as O
from asmh.evals import deployment as D
from asmh.security.api import generate_key_pair
from tests.dev.test_at_production_root import ROOT, Deployment, _project, lifecycle_signer  # noqa: F401 - fixture
from tests.dev.test_ir2_sec07 import composed, note
from tests.dev.test_policy_sign_cli import _cli, _register


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """Synthetic keys: the owner's, and one of a person who is only a security approver."""
    from tests.dev.policy_fixtures import ensure_tools
    ensure_tools()
    d = tmp_path_factory.mktemp("owner-keys")
    return d, {n: generate_key_pair(d / f"machine-{n}", f"pw-{n}") for n in ("olivia", "sasha")}


@pytest.fixture
def world(tmp_path, keys, lifecycle_signer, capsys):  # noqa: F811
    dep = Deployment(tmp_path)
    reg = _register(_cli(), keys[0], keys[1], capsys, {"olivia": "owner", "sasha": "security_approver"})
    dep.doc[D.OWNER_REGISTER] = str(dep.etc / "policy-signers.json")
    (dep.etc / "policy-signers.json").write_bytes(reg.read_bytes())
    dep.write(dep.doc)
    cp = composed(dep, lifecycle_signer)
    pid = new_id("prj")
    _project(cp, dep.ops)
    _project(cp, pid)
    note(cp, pid)
    rid = cp.data_protection.store.write(pid, "SPEC", b"synthetic spec")
    kept = dep.enc / "run-state" / "abc123"
    cp.store.close()
    kept.parent.mkdir(mode=0o700)
    (dep.enc / "state").rename(kept)
    kept.chmod(0o700)
    (kept / "state.db").rename(kept / "trial.db")
    return dep, pid, rid


def operate(dep, project, operation, **kw):
    return O.owner_operation(project, operation, **{"config": dep.config, "states": dep.enc / "run-state", "checkout": ROOT,
                                                    "encryption_status": dep.status, **kw})


def signed(dep, keys, request, *, who="olivia", name=None, typed=None, hours="1"):
    """The owner's own machine: the real command over the request file, with the phrase typed on the terminal."""
    name = name or new_id("art")
    req, out = dep.etc / f"{name}.request.json", dep.etc / f"{name}.signed.json"
    req.write_text(json.dumps(request))
    code = _cli().main(["authorize-data", "--request", str(req), "--principal", who, "--decision-ref", "card 1", "--hours", hours,
                        "--key", str(keys[0] / f"machine-{who}" / "cosign.key"), "--out", str(out)], prompt=lambda _t: f"pw-{who}",
                       confirm=lambda _t: typed if typed is not None else f"{request['operation']} {request['project']}")
    return json.loads(out.read_text()) if code == 0 else None


def test_the_owner_places_and_releases_a_hold_with_signed_packets(world, keys, monkeypatch, capsys, lifecycle_signer):  # noqa: F811
    dep, pid, rid = world
    monkeypatch.setenv(D.DATA_PROTECTION_ENV, str(dep.config))
    monkeypatch.setattr(O.D, "compose_data_protection", lambda *a, _c=D.compose_data_protection, **k: _c(*a, **{**k, "encryption_status": dep.status}))
    base = ["owner-request", "--operation", "hold", "--project", pid, "--scope", rid, "--reason", "litigation L-1"]
    assert O.main(base) == 0
    env = signed(dep, keys, json.loads(capsys.readouterr().out), name="hold")
    capsys.readouterr()
    assert O.main(["owner-apply", "--authorization", str(dep.etc / "hold.signed.json")]) == 0
    done = json.loads(capsys.readouterr().out)
    assert done["holds_now"] == [{"scope": rid, "by": "olivia", "reason": "litigation L-1"}]
    # what is held is retained, and a second use of the packet places nothing
    store, cp = O._plane(dep.config, dep.doc, None, encryption_status=dep.status, signer=lifecycle_signer)
    dp = cp.data_protection
    assert dp.store.delete(pid, [rid], reason="erasure", signer=lifecycle_signer)["proof"]["records"][0]["outcome"] == "RETAINED_LEGAL_HOLD"
    store.close()
    release = signed(dep, keys, operate(dep, pid, "release_hold", scope=rid, reason="case closed"))
    assert operate(dep, pid, "release_hold", scope=rid, reason="case closed", authorization=release)["holds_now"] == []
    with pytest.raises(PolicyDenied):
        operate(dep, pid, "hold", scope=rid, reason="litigation L-1", authorization=env)
    # both decisions stay in the hash-chained log with the owner's envelope
    store, cp = O._plane(dep.config, dep.doc, None, encryption_status=dep.status)
    rows = cp.legal_hold_records(pid)
    assert [(r["operation"], r["scope"], r["by"]["id"]) for r in rows] == [("hold", rid, "olivia"), ("release_hold", rid, "olivia")]
    assert rows[0]["envelope"] == env and rows[1]["prior"] == rows[0]["_id"]
    assert cp.data_protection.store.delete(pid, [rid], reason="x", signer=lifecycle_signer)["proof"]["records"][0]["outcome"] == "DELETED"
    store.close()


def test_nobody_elses_word_places_or_releases_a_hold(world, keys):
    dep, pid, rid = world
    ask = dict(scope="class:SPEC", reason="litigation")
    req = operate(dep, pid, "hold", **ask)
    with pytest.raises(ValidationError, match="no signature by a registered key"):     # a registered person who is not the owner
        operate(dep, pid, "hold", authorization=signed(dep, keys, req, who="sasha"), **ask)
    good = signed(dep, keys, req)
    for change in ({"scope": rid}, {"reason": "another reason"}):            # what is done is what was signed
        with pytest.raises(PolicyDenied, match="names"):
            operate(dep, pid, "hold", authorization=good, **{**ask, **change})
    st = json.loads(base64.b64decode(good["payload"]))
    st["predicate"]["scope"] = rid
    forged = {**good, "payload": base64.b64encode(json.dumps(st).encode()).decode()}
    with pytest.raises(Exception, match="(?i)signature"):
        operate(dep, pid, "hold", authorization=forged, scope=rid, reason="litigation")
    for bad in ("class:SPECS", "art_unknown"):                              # a scope that would hold nothing
        with pytest.raises((ValidationError, NotFound)):
            operate(dep, pid, "hold", scope=bad, reason="x", authorization=good)
    operate(dep, pid, "hold", authorization=good, **ask)
    with pytest.raises(Conflict):
        operate(dep, pid, "hold", authorization=good, **ask)
    # the store itself takes no person's word, and a removed row does not lift a recorded hold
    store, cp = O._plane(dep.config, dep.doc, None, encryption_status=dep.status)
    s = cp.data_protection.store
    with pytest.raises(PolicyDenied, match="owner-signed"):
        s.release_hold(pid, "class:SPEC", record=cp.legal_hold_records(pid)[0]["_id"])
    with pytest.raises(PolicyDenied, match="owner-signed"):
        s.place_hold(pid, rid, record=new_id("art"))
    with sqlite3.connect(s.path) as c:
        c.execute("DELETE FROM hold")
    assert [h["scope"] for h in s.holds(pid)] == ["class:SPEC"]
    store.close()


def test_a_hold_binds_every_plane_and_is_released_where_it_was_placed(world, keys, lifecycle_signer):  # noqa: F811
    dep, pid, rid = world
    ask = dict(scope=rid, reason="litigation")
    operate(dep, pid, "hold", authorization=signed(dep, keys, operate(dep, pid, "hold", **ask)), **ask)
    trial = dict(state="trial-abc123", signer=lifecycle_signer)
    shred = signed(dep, keys, operate(dep, pid, "shred", reason="erasure", **trial))
    with pytest.raises(PolicyDenied, match="legal hold"):
        operate(dep, pid, "shred", reason="erasure", authorization=shred, **trial)
    off = signed(dep, keys, operate(dep, pid, "release_hold", **ask, **trial))
    with pytest.raises(PolicyDenied, match="another plane"):
        operate(dep, pid, "release_hold", authorization=off, **ask, **trial)
    operate(dep, pid, "release_hold", authorization=signed(dep, keys, operate(dep, pid, "release_hold", **ask)), **ask)
    out = operate(dep, pid, "shred", reason="erasure", authorization=shred, **trial)
    assert out["key_status_now"] == "SHREDDED" and out["result"]["proof_id"].startswith("evd_")


def test_the_owner_revokes_and_reinstates_a_kept_trials_key_and_a_shred_needs_the_proofs_signer(world, keys):
    dep, pid, _rid = world
    on = dict(state="trial-abc123", reason="suspected leak")
    revoke = signed(dep, keys, operate(dep, pid, "revoke", **on))
    assert operate(dep, pid, "revoke", authorization=revoke, **on)["key_status_now"] == "REVOKED"
    with pytest.raises(PolicyDenied):                                       # single use, and bound to the status the owner saw
        operate(dep, pid, "revoke", authorization=revoke, **on)
    back = signed(dep, keys, operate(dep, pid, "reinstate", **on))
    assert operate(dep, pid, "reinstate", authorization=back, **on)["key_status_now"] == "ACTIVE"
    shred = signed(dep, keys, operate(dep, pid, "shred", **on))
    with pytest.raises(PolicyDenied, match="OWNER: a shred ends with a deletion proof"):
        operate(dep, pid, "shred", authorization=shred, **on)
    assert operate(dep, pid, "shred", **on)["key_status_now"] == "ACTIVE"     # nothing was destroyed


def test_an_interrupted_hold_is_made_good_from_the_log(world, keys, monkeypatch):
    dep, pid, rid = world
    from asmh.security.privacy import ProtectedStore
    ask = dict(scope=rid, reason="litigation")
    env = signed(dep, keys, operate(dep, pid, "hold", **ask))
    with monkeypatch.context() as m:
        m.setattr(ProtectedStore, "place_hold", lambda *a, **k: (_ for _ in ()).throw(OSError("power loss")))
        with pytest.raises(OSError):
            operate(dep, pid, "hold", authorization=env, **ask)
    path = O.Path(dep.doc["data_root"]) / "protected.sqlite"
    count = lambda: sqlite3.connect(path).execute("SELECT COUNT(*) FROM hold").fetchone()[0]  # noqa: E731
    assert count() == 0
    assert operate(dep, pid, "release_hold", **ask)["holds_now"][0]["scope"] == rid and count() == 1


def test_no_register_or_one_of_the_checkout_refuses_every_operation(world, keys):
    dep, pid, rid = world
    ask = dict(scope=rid, reason="litigation")
    env = signed(dep, keys, operate(dep, pid, "hold", **ask))
    dep.write({k: v for k, v in dep.doc.items() if k != D.OWNER_REGISTER})
    with pytest.raises(PolicyDenied, match="OWNER: policy_signer_register"):
        operate(dep, pid, "hold", authorization=env, **ask)
    dep.write({**dep.doc, D.OWNER_REGISTER: str(ROOT / "governance/policies/policy-signers.json")})
    with pytest.raises(PolicyDenied, match="inside the dispatched checkout"):
        operate(dep, pid, "hold", authorization=env, **ask)
    dep.write(dep.doc)
    assert operate(dep, pid, "hold", authorization=env, **ask)["holds_now"]


def test_the_signing_command_signs_only_what_the_owner_confirmed(world, keys, capsys):
    dep, pid, rid = world
    req = operate(dep, pid, "hold", scope=rid, reason="litigation")
    assert signed(dep, keys, req, typed="yes") is None and "nothing signed" in capsys.readouterr().err
    assert signed(dep, keys, req, hours="48") is None and signed(dep, keys, {**req, "capability": "WAIVERS"}) is None
    assert signed(dep, keys, req, name="once") and signed(dep, keys, req, name="once") is None       # never overwritten
    assert thaw(req)["capability"] == "LEGAL_HOLD_CONTROL"
