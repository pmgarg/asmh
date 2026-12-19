"""Checkpoint 23, independent review CP22-03 (P1 audit; blocks qualified execution on invalid history): the signed
event-log checkpoint inventory could be stripped.

Before: `LogAnchor.checkpoints()` returned whatever list the anchor file held and verify_chain checked only the
checkpoints presented, so the same file with its list emptied (or entries removed, or an older valid copy put back)
let a cut log start. Pre-fix evidence (unchanged checkpoint-22 source, probe in the builder report): reviewer's case
and older-snapshot case both `Failed: DID NOT RAISE Unavailable` at `Platform(...).cp.start()`.

Every test here runs on a persistent SQLite store; the plane is (re)started in a fresh interpreter (`_proc`), so each
step is a real process restart, and crashes are real `os._exit` at a write boundary.

TRUST-ANCHOR SECTION (owner standing rule)
  Trusted inputs and who can write them:
    * the checkpoint MAC key - the control plane's credential (outside the store and every sandbox); nobody else;
    * the anchor file - written only by the control plane (owner-only 0600, outside every sandbox root);
    * the witness - written only by the control plane, in ANOTHER directory than the anchor file (0600);
    * the owner's signer register (PolicyTrust) - for adopt/restore authorizations only (human `owner` key).
  Not trusted: the state store (it is what is being checked), any list/count/generation not under the MAC.
  Probes:
    ABSENT      anchor gone (witness kept) / witness gone (anchor kept) / both gone with events / anchor+store gone:
                refused, read-only (test_*missing*, test_anchor_and_store_lost_*); both gone on an EMPTY store is the
                recorded first bootstrap (test_first_legitimate_empty_bootstrap).
    EMPTY       the reviewer's case: file kept, list emptied (test_reviewer_case_*), entries removed.
    OLDER COPY  older anchor vs witness (ROLLBACK), witness rolled back two generations; residual: an older
                consistent PAIR of anchor+witness together with the store is indistinguishable (no external monotonic
                counter in Phase 1) - stated in asmh/core/log_anchor.py and the report as OPEN residual.
    ALTERED WITH ITS OWN METADATA  list edited and generation/witness edited to match without the key: MAC fails
                (test_invalid_signature_*); key-holder-consistent duplicates/malformed entries still refused
                (test_duplicate_malformed_*).
    ALTERNATE PATH/ROOT/ROUTE  another store's anchor+witness copied in (first-event identity), another store id,
                a symlinked anchor, witness inside the anchor's directory or a sandbox root, the qualified path's
                recovery_problems() after the witness is removed post-start (test_wrong_identity_*,
                test_alternate_paths_*, test_qualified_path_*).
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core import log_anchor as LA
from asmh.core.api import (LogAnchor, PolicyDenied, SqliteStateStore, Unavailable, ValidationError, rebuild,
                           store_head)
from tests.dev.k5_fixtures import k5_project

KEY = b"k" * 32
STORE_ID = "cp23-test-store"
REPO = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------------------------------- owner authorization

def recovery_authorization(operation, head, *, store=STORE_ID, decided_by="olivia-owner", expires_in_h=1,
                           replaces=None, nonce=None):
    """The owner's signed LOG_ANCHOR_RECOVERY authorization (test owner key; production keys come from the owner's
    key ceremony). A restore also names what it replaces (LogAnchor.recovery_binding(): the exact damaged anchor and
    witness bytes the owner inspected) and a nonce (checkpoint 23 fix Fpolicy-07)."""
    from asmh.core.api import canonical_json
    from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, sign_envelope
    from tests.dev.test_approvals import owner_key
    now = datetime.now(timezone.utc)
    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")                           # noqa: E731
    st = {"_type": "https://in-toto.io/Statement/v1", "subject": [],
          "predicateType": "urn:asmh:predicate:owner-authorization:v1",
          "predicate": {"capability": "LOG_ANCHOR_RECOVERY", "projects": [store], "decided_by": decided_by,
                        "decision_ref": "owner decision (CP22-03 contract test)",
                        "granted_at": iso(now - timedelta(hours=2)), "expires_at": iso(now + timedelta(hours=expires_in_h)),
                        "operation": operation, "head": dict(head),
                        **({"replaces": replaces} if replaces is not None else {}),
                        **({"nonce": nonce} if nonce is not None else {})}}
    return sign_envelope(canonical_json(st), IN_TOTO_PAYLOAD_TYPE, [owner_key()])


def authorizer(**kw):
    from asmh.policy.api import log_anchor_recovery_authorizer
    from tests.dev.test_approvals import owner_trust
    return log_anchor_recovery_authorizer(owner_trust(**kw))


# ------------------------------------------------------------------------------------------------- composition

def _lay(tmp_path):
    for d in ("state", "anchor", "witness"):
        (tmp_path / d).mkdir(mode=0o700, parents=True, exist_ok=True)
    return {"db": str(tmp_path / "state" / "s.db"), "anchor": str(tmp_path / "anchor" / "log-anchor.json"),
            "witness": str(tmp_path / "witness" / "log-anchor-witness.json")}


def _anchor(lay, **kw):
    kw.setdefault("store_id", STORE_ID)
    return LogAnchor(lay["anchor"], KEY, witness=lay["witness"], **kw)


def _more(p):
    """New committed events: a new project (request accepted, project created, P01, a scheduler tick)."""
    from asmh.core.interfaces import new_id
    from asmh.sched.api import fire_project
    from tests.dev.test_integration_flow import PROJECT_BUDGET, SVC, accept_request
    prj = new_id("prj")
    ref = accept_request(p.eng, prj)
    p.eng.create("project", prj, project_id=prj, actor=SVC, idempotency_key="c-" + prj,
                 data=k5_project(**{"project_id": prj, "request_accepted": True, "request_ref": ref, "owner": "olivia",
                       "risk_class": "LOW", "budget": PROJECT_BUDGET}))
    fire_project(p.eng, prj, "P01", actor=SVC, key="p01-" + prj)
    p.prj = prj
    p.tick()                                         # re-dispatch: the scheduler leases the new DISCOVERY task
    return prj


def _child(args):
    """One control-plane process: open the store, start (recovery against the anchor), optionally add work and run
    the anchor job (optionally crashing at a write boundary). Prints one JSON line."""
    from tests.dev.test_integration_flow import Platform
    lay = args["lay"]
    s = SqliteStateStore(lay["db"])
    anchor = _anchor(lay, store_id=args.get("store_id", STORE_ID))
    if args.get("crash_bootstrap"):
        LA._FAULT_HOOK = lambda st: os._exit(17) if st == args["crash_bootstrap"] else None
    p = Platform(s, log_anchor=anchor)
    out = {}
    try:
        o = p.cp.start()
        out.update(started=True, chain_ok=o.chain_ok, outbox_done=o.outbox_done)
    except Unavailable as exc:
        out.update(started=False, refused=str(exc), read_only=s.read_only)
        print(json.dumps(out))
        return
    out["leased"] = []
    for _ in range(args.get("more", 0)):
        prj = _more(p)
        out["leased"] += [t.entity_id for t in p.tasks("DISCOVERY")
                          if t.data.get("project_id") == prj and t.state == "LEASED"]
    if args.get("crash"):
        LA._FAULT_HOOK = lambda st: os._exit(17) if st == args["crash"] else None
    if args.get("anchor"):
        out["new"] = anchor.anchor(s)
    out["state"] = anchor.state().as_dict()
    out["head"] = store_head(s)
    out["problems"] = p.cp.recovery_problems()
    s.close()
    print(json.dumps(out))


def _proc(lay, *, expect_exit=0, **args):
    r = subprocess.run([sys.executable, "-c", "import sys, json\nfrom tests.dev.test_cp23_anchor_inventory import "
                        "_child\n_child(json.loads(sys.argv[1]))", json.dumps({"lay": lay, **args})],
                       cwd=REPO, env={**os.environ, "PYTHONPATH": str(REPO)}, capture_output=True, text=True,
                       timeout=300)
    assert r.returncode == expect_exit, (r.returncode, r.stdout[-2000:], r.stderr[-4000:])
    return json.loads(r.stdout.strip().splitlines()[-1]) if expect_exit == 0 else None


def _cut(lay, keep_until):
    """An attacker with write access to the store file: cut the log's tail, then rebuild the projections so they
    agree with the cut log (invisible to the projection-divergence check)."""
    c = sqlite3.connect(lay["db"])
    c.execute("DROP TRIGGER IF EXISTS events_no_delete")
    c.execute("DELETE FROM events WHERE seq > ?", (keep_until,))
    c.commit()
    c.close()
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    rebuild(s)
    s.close()


def _doc(lay, which="anchor"):
    return json.loads(Path(lay[which]).read_text())


def _put(lay, doc, which="anchor"):
    Path(lay[which]).write_text(json.dumps(doc))
    os.chmod(lay[which], 0o600)


def _anchored_twice(tmp_path):
    """Process 1 bootstraps and anchors work; process 2 restarts, adds work and anchors again. Returns the layout,
    the head after process 1 and the anchor bytes of process 1's generation."""
    lay = _lay(tmp_path)
    one = _proc(lay, more=1, anchor=True)
    assert one["started"] and one["state"]["status"] == "VALID", one
    old = (Path(lay["anchor"]).read_bytes(), Path(lay["witness"]).read_bytes())
    two = _proc(lay, more=1, anchor=True)
    assert two["started"] and two["state"]["generation"] > one["state"]["generation"], two
    return lay, one["head"], two["head"], old


def _refused(lay, match, **args):
    before = (Path(lay["anchor"]).read_bytes() if os.path.lexists(lay["anchor"]) else None,
              Path(lay["witness"]).read_bytes() if os.path.lexists(lay["witness"]) else None)
    out = _proc(lay, **args)
    assert out["started"] is False and out["read_only"] is True, out
    assert match in out["refused"], out["refused"]
    assert "human action" in out["refused"] or "adopt" in out["refused"], out["refused"]     # actionable
    after = (Path(lay["anchor"]).read_bytes() if os.path.lexists(lay["anchor"]) else None,
             Path(lay["witness"]).read_bytes() if os.path.lexists(lay["witness"]) else None)
    assert after == before                          # never re-anchored, adopted or cleared automatically
    return out


# ------------------------------------------------------------------------------------------------- EMPTY / removed

def test_reviewer_case_file_kept_list_emptied_is_refused_after_restart(tmp_path):
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    doc = _doc(lay)
    assert doc["checkpoints"]
    doc["checkpoints"] = []                          # the file still exists; its list is empty
    _put(lay, doc)
    _cut(lay, h1["seq"] - 3)                         # and the log is cut below every anchored head
    _refused(lay, "signature")


def test_reviewer_case_without_any_log_change_is_refused_too(tmp_path):
    lay, *_ = _anchored_twice(tmp_path)
    doc = _doc(lay)
    doc["checkpoints"] = []
    _put(lay, doc)
    _refused(lay, "does not verify")


def test_one_entry_removed_is_refused(tmp_path):
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    doc = _doc(lay)
    assert len(doc["checkpoints"]) >= 2
    doc["checkpoints"] = [c for c in doc["checkpoints"] if c["seq"] != max(x["seq"] for x in doc["checkpoints"])]
    _put(lay, doc)
    _cut(lay, h1["seq"])
    _refused(lay, "entries removed")


# --------------------------------------------------------------------------------------------------- OLDER COPY

def test_older_valid_anchor_snapshot_is_refused_as_rollback(tmp_path):
    lay, h1, h2, (old_anchor, _old_witness) = _anchored_twice(tmp_path)
    Path(lay["anchor"]).write_bytes(old_anchor)       # an older, individually valid, whole-list-MACed copy
    _cut(lay, h1["seq"])                              # cut exactly to what the older copy anchored
    _refused(lay, "ROLLBACK")


def test_older_anchor_snapshot_without_log_change_is_refused(tmp_path):
    lay, h1, h2, (old_anchor, _old_witness) = _anchored_twice(tmp_path)
    Path(lay["anchor"]).write_bytes(old_anchor)
    _refused(lay, "ROLLBACK")


def test_witness_rolled_back_two_generations_is_refused_one_is_an_interrupted_write(tmp_path):
    lay = _lay(tmp_path)
    _proc(lay, more=1, anchor=True)
    w_old = Path(lay["witness"]).read_bytes()                       # generation g
    _proc(lay, more=1, anchor=True)
    w_mid = Path(lay["witness"]).read_bytes()
    _proc(lay, more=1, anchor=True)
    st = _anchor(lay).state()
    Path(lay["witness"]).write_bytes(w_mid)                         # exactly one behind, anchor.prev links to it:
    assert _anchor(lay).state().interrupted                         # the crash state (the anchor is newer and
    out = _proc(lay)                                                # authenticated): rolled forward at start
    assert out["started"] and not out["state"]["interrupted"] and out["state"]["generation"] == st.generation
    Path(lay["witness"]).write_bytes(w_old)                         # two or more behind: refused
    _refused(lay, "not the successor")


# ------------------------------------------------------------------------------------------------------ ABSENT

def test_witness_missing_after_initialization_is_refused(tmp_path):
    lay, *_ = _anchored_twice(tmp_path)
    os.unlink(lay["witness"])
    _refused(lay, "witness")


def test_witness_corrupt_or_edited_is_refused(tmp_path):
    lay, *_ = _anchored_twice(tmp_path)
    good = Path(lay["witness"]).read_bytes()
    Path(lay["witness"]).write_text("{not json")
    os.chmod(lay["witness"], 0o600)
    _refused(lay, "witness is unreadable")
    w = json.loads(good)
    w["generation"] = 1                                  # altered together with nothing else: MAC fails
    _put(lay, w, "witness")
    _refused(lay, "witness does not verify")


def test_anchor_file_missing_with_witness_kept_is_refused(tmp_path):
    lay, *_ = _anchored_twice(tmp_path)
    os.unlink(lay["anchor"])
    _refused(lay, "anchor file is missing")


def test_anchor_and_store_lost_with_witness_present_is_refused_not_bootstrapped(tmp_path):
    lay, *_ = _anchored_twice(tmp_path)
    os.unlink(lay["anchor"])
    for sfx in ("", "-wal", "-shm"):
        if os.path.exists(lay["db"] + sfx):
            os.unlink(lay["db"] + sfx)
    _refused(lay, "anchor file is missing")              # a fresh empty store is NOT a first bootstrap here


def test_store_with_events_and_neither_anchor_nor_witness_is_refused(tmp_path):
    lay, *_ = _anchored_twice(tmp_path)
    os.unlink(lay["anchor"])
    os.unlink(lay["witness"])
    _refused(lay, "anchor file is missing for a store that already has events")


# ---------------------------------------------------------------------------- ALTERED / identity / signature

def test_invalid_signature_altered_list_with_matching_metadata_is_refused(tmp_path):
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    doc = _doc(lay)
    doc["checkpoints"] = doc["checkpoints"][:1]          # stripped list, generation bumped, witness made to match
    doc["generation"] += 1
    _put(lay, doc)
    w = _doc(lay, "witness")
    w["generation"] = doc["generation"]
    w["digest"] = LA._digest(doc)                         # consistent metadata, but neither MAC can be recomputed
    _put(lay, w, "witness")
    _cut(lay, h1["seq"])
    out = _refused(lay, "signature")
    assert "witness does not verify" in out["refused"]


def test_invalid_signature_other_key_is_refused(tmp_path):
    lay, *_ = _anchored_twice(tmp_path)
    doc = _doc(lay)
    doc["mac"] = "hmac-sha256:" + "0" * 64
    _put(lay, doc)
    _refused(lay, "does not verify")


def test_duplicate_malformed_and_conflicting_entries_are_refused_even_when_key_signed(tmp_path):
    """Defence in depth: the inventory checks hold even for a list signed with the key (a key-holder bug)."""
    lay, *_ = _anchored_twice(tmp_path)
    base = _doc(lay)

    def signed(cps):
        body = {k: v for k, v in base.items() if k != "mac"}
        body["checkpoints"] = cps
        doc = {**body, "mac": LA._mac(KEY, body)}
        _put(lay, doc)
        wb = {k: v for k, v in _doc(lay, "witness").items() if k != "mac"}
        wb["digest"] = LA._digest(doc)
        _put(lay, {**wb, "mac": LA._mac(KEY, wb)}, "witness")

    cps = base["checkpoints"]
    for bad, match in ((cps + [cps[0]], "duplicates"), (cps + ["x"], "malformed"), (cps + [{"seq": 1}], "malformed"),
                       (list(reversed(cps)), "out of order"),
                       ([{**cps[0], "signature": "0" * 64}] + cps[1:], "invalid signature")):
        signed(bad)
        st = _anchor(lay).state()
        assert st.status == "INVALID" and any(match in p for p in st.problems), (match, st.problems)
    signed(cps + [{**LA.sign_checkpoint(LA.checkpoint("prj-other", cps[0]["seq"], "sha256:" + "a" * 64), KEY)}])
    _refused(lay, "conflicts")


def test_wrong_identity_other_store_id_and_other_stores_files_are_refused(tmp_path):
    lay, *_ = _anchored_twice(tmp_path)
    _refused(lay, "belongs to store", store_id="another-store")
    other = _lay(tmp_path / "other")                     # another store, same key, its own valid anchor+witness
    _proc(other, more=1, anchor=True)
    shutil.copy2(other["anchor"], lay["anchor"])
    shutil.copy2(other["witness"], lay["witness"])
    _refused(lay, "wrong store/project identity")


def test_alternate_paths_symlink_legacy_format_and_witness_placement(tmp_path):
    lay, *_ = _anchored_twice(tmp_path)
    real = tmp_path / "elsewhere.json"
    shutil.move(lay["anchor"], real)
    os.symlink(real, lay["anchor"])
    _refused(lay, "not a regular file")
    os.unlink(lay["anchor"])
    shutil.move(real, lay["anchor"])
    doc = _doc(lay)
    _put(lay, {"format": "asmh.eventlog.anchors/v1", "checkpoints": doc["checkpoints"]})
    _refused(lay, "legacy format")
    with pytest.raises(ValidationError, match="outside the anchor file's directory"):
        LogAnchor(lay["anchor"], KEY, witness=Path(lay["anchor"]).parent / "w.json")
    with pytest.raises(ValidationError):
        LogAnchor(lay["anchor"], KEY, witness=None)
    from tests.dev.test_integration_flow import Platform
    s = SqliteStateStore(tmp_path / "state2.db")
    with pytest.raises(PolicyDenied, match="witness"):
        Platform(s, sandbox_roots=(str(tmp_path / "sandboxes"),),
                 log_anchor=LogAnchor(tmp_path / "anchor2" / "a.json", KEY, witness=tmp_path / "sandboxes" / "w.json"))
    s.close()


# ---------------------------------------------------------------------------------------------- crash safety

@pytest.mark.parametrize("stage", ["anchor-temp", "anchor-replaced", "witness-temp", "witness-replaced"])
def test_crash_at_each_write_boundary_restarts_valid_and_keeps_detecting_truncation(tmp_path, stage):
    lay = _lay(tmp_path)
    one = _proc(lay, more=1, anchor=True)
    g = one["state"]["generation"]
    _proc(lay, expect_exit=17, more=1, anchor=True, crash=stage)     # dies inside the anchor job's write
    st = _anchor(lay).state()
    assert st.status == "VALID", st.problems
    assert st.generation == (g if stage == "anchor-temp" else g + 1)
    assert st.interrupted == (stage in ("anchor-replaced", "witness-temp"))
    out = _proc(lay)                                                  # restart: recovers the interrupted write
    assert out["started"] and out["state"]["status"] == "VALID" and not out["state"]["interrupted"], out
    _cut(lay, one["head"]["seq"] - 2)                                 # a later cut below the anchored heads
    _refused(lay, "")


@pytest.mark.parametrize("stage", ["anchor-temp", "anchor-replaced", "witness-temp"])
def test_crash_during_first_bootstrap_of_an_empty_store_restarts(tmp_path, stage):
    lay = _lay(tmp_path)
    _proc(lay, expect_exit=17, crash_bootstrap=stage)
    out = _proc(lay, more=1, anchor=True)
    assert out["started"] and out["state"]["status"] == "VALID" and out["state"]["init"]["op"] == "bootstrap", out


def test_concurrent_anchor_processes_keep_one_valid_complete_inventory(tmp_path):
    lay = _lay(tmp_path)
    _proc(lay)                                                       # first bootstrap
    procs = [subprocess.Popen([sys.executable, "-c", "import sys, json\nfrom tests.dev.test_cp23_anchor_inventory "
                               "import _child\n_child(json.loads(sys.argv[1]))",
                               json.dumps({"lay": lay, "more": 3, "anchor": True})],
                              cwd=REPO, env={**os.environ, "PYTHONPATH": str(REPO)}, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) for _ in range(3)]
    outs = []
    for p in procs:
        so, se = p.communicate(timeout=300)
        assert p.returncode == 0, se[-3000:]
        outs.append(json.loads(so.strip().splitlines()[-1]))
    assert all(o["started"] for o in outs), outs
    st = _anchor(lay).state()
    assert st.status == "VALID" and not st.interrupted, st.problems
    held = {(c["project_id"], c["seq"]) for c in st.checkpoints}
    for o in outs:                                                    # no writer's checkpoints were lost
        assert {(c["project_id"], c["seq"]) for c in o["new"]} <= held
    assert _proc(lay)["started"]


# ------------------------------------------------------------------------------------- adopt / restore / boot

def test_first_legitimate_empty_bootstrap_is_recorded_and_owner_only(tmp_path):
    lay = _lay(tmp_path)
    out = _proc(lay)
    assert out["started"] and out["state"]["status"] == "VALID", out
    assert out["state"]["generation"] == 1 and out["state"]["init"]["op"] == "bootstrap" \
        and out["state"]["init"]["events"] == 0
    for f in (lay["anchor"], lay["witness"]):
        assert oct(os.stat(f).st_mode & 0o777) == "0o600"
    assert os.path.dirname(lay["anchor"]) != os.path.dirname(lay["witness"])
    with pytest.raises(ValidationError):
        s = SqliteStateStore(lay["db"])
        try:
            _anchor(lay).bootstrap(s, by="again")                    # never over existing state
        finally:
            s.close()


def test_healthy_restart_and_re_dispatch(tmp_path):
    lay = _lay(tmp_path)
    a = _proc(lay, more=1, anchor=True)
    b = _proc(lay, more=1, anchor=True)                               # real restart: new process, same store
    assert b["started"] and b["chain_ok"] and b["leased"], b          # the scheduler dispatches new work
    assert b["state"]["generation"] > a["state"]["generation"] and b["head"]["seq"] > a["head"]["seq"]
    c = _proc(lay)
    assert c["started"] and c["state"]["status"] == "VALID"


def test_adopt_with_and_without_owner_authorization(tmp_path):
    lay = _lay(tmp_path)
    _proc(lay, more=1, anchor=True)
    os.unlink(lay["anchor"])                          # stands in for a store from before anchors (neither file)
    os.unlink(lay["witness"])
    _refused(lay, "adopt")
    s = SqliteStateStore(lay["db"])
    head = store_head(s)
    with pytest.raises(PolicyDenied):
        _anchor(lay).adopt(s)                                                         # no verifier composed
    with pytest.raises(PolicyDenied):
        _anchor(lay, authorize=authorizer()).adopt(s)                                 # no authorization
    n = {"nonce": "owner-nonce-bad"}            # each negative carries a nonce: refused for its own reason
    for bad in (recovery_authorization("restore", head, **n),                         # another operation
                recovery_authorization("adopt", {**head, "seq": head["seq"] - 1}, **n),   # another (older) head
                recovery_authorization("adopt", head, store="another-store", **n),    # another store
                recovery_authorization("adopt", head, expires_in_h=-1, **n)):         # not in force
        with pytest.raises((PolicyDenied, ValidationError)):
            _anchor(lay, authorize=authorizer()).adopt(s, authorization=bad)
    with pytest.raises(PolicyDenied):                                                  # signer is not an owner
        _anchor(lay, authorize=authorizer(roles=("security_approver",))).adopt(
            s, authorization=recovery_authorization("adopt", head, **n))
    assert not os.path.lexists(lay["anchor"]) and not os.path.lexists(lay["witness"])
    with pytest.raises(PolicyDenied, match="nonce"):           # checkpoint 23 fix wave 2: adopt is single use too
        _anchor(lay, authorize=authorizer()).adopt(s, authorization=recovery_authorization("adopt", head))
    new = _anchor(lay, authorize=authorizer()).adopt(s, authorization=recovery_authorization("adopt", head,
                                                                                            nonce="owner-nonce-a"))
    assert new
    st = _anchor(lay).state()
    assert st.status == "VALID" and st.doc["init"]["op"] == "adopt" and st.doc["init"]["by"] == "olivia-owner" \
        and st.doc["init"]["head"] == head and st.doc["init"]["authorization"].startswith("sha256:")
    s.close()
    assert _proc(lay)["started"]


def test_restore_with_and_without_owner_authorization_validates_history(tmp_path):
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    doc = _doc(lay)
    doc["checkpoints"] = []
    _put(lay, doc)
    _refused(lay, "signature")
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    head = store_head(s)
    with pytest.raises(PolicyDenied):
        _anchor(lay, authorize=authorizer()).restore(s)
    with pytest.raises(PolicyDenied):
        _anchor(lay, authorize=authorizer()).restore(s, authorization=recovery_authorization("adopt", head))
    with pytest.raises(PolicyDenied):           # checkpoint 23 fix Fpolicy-07: a restore names what it replaces
        _anchor(lay, authorize=authorizer()).restore(s, authorization=recovery_authorization("restore", head))
    binding = {"replaces": _anchor(lay).recovery_binding(), "nonce": "owner-nonce-1"}
    new = _anchor(lay, authorize=authorizer()).restore(s, authorization=recovery_authorization("restore", head,
                                                                                              **binding))
    assert new
    st = _anchor(lay).state()
    assert st.status == "VALID" and st.doc["init"]["op"] == "restore" and st.doc["init"]["by"] == "olivia-owner"
    assert any("does not verify" in r for r in st.doc["init"]["replaced"])    # names what it replaced
    with pytest.raises(ValidationError):
        _anchor(lay, authorize=authorizer()).restore(s, authorization=recovery_authorization("restore", head,
                                                                                             **binding))
    s.close()
    out = _proc(lay, more=1, anchor=True)
    assert out["started"] and out["state"]["generation"] > st.generation


def test_restore_refuses_a_history_that_contradicts_surviving_signed_checkpoints(tmp_path):
    lay, h1, h2, _ = _anchored_twice(tmp_path)
    os.unlink(lay["witness"])                         # inventory INVALID (witness lost) but its checkpoints survive
    _cut(lay, h1["seq"])                              # and the log was cut below a surviving checkpoint
    s = SqliteStateStore(lay["db"], verify_on_open=False)
    head = store_head(s)
    with pytest.raises(Unavailable, match="history itself is damaged"):
        _anchor(lay, authorize=authorizer()).restore(s, authorization=recovery_authorization("restore", head))
    s.close()
    assert not os.path.lexists(lay["witness"])


# --------------------------------------------------------------------------------------------- qualified path

def test_qualified_path_refuses_without_anchor_and_witness(tmp_path):
    from tests.dev.test_integration_flow import Platform
    lay = _lay(tmp_path)
    roots = (str(tmp_path / "sandboxes"),)
    s = SqliteStateStore(lay["db"])
    p = Platform(s, sandbox_roots=roots, log_anchor=_anchor(lay))
    p.cp.start()
    _more(p)
    p.cp.log_anchor.anchor(s)                          # history exists (an empty store's gen-1 bootstrap without a
    assert p.cp.recovery_problems() == []              # witness is the interrupted-bootstrap case, rolled forward)
    os.unlink(lay["witness"])                          # removed after start: the qualified gate re-checks
    probs = p.cp.recovery_problems()
    assert probs and "CP22-03" in probs[0] and "witness" in probs[0], probs

    class NoWitness:                                   # a checkpoint-22 style anchor object (no witness)
        path, key, witness = Path(lay["anchor"]), KEY, None
    q = Platform(s, sandbox_roots=roots, log_anchor=NoWitness())
    assert any("no separately located witness" in x for x in q.cp.recovery_problems())
    r = Platform(s, sandbox_roots=roots)
    assert any("no signed event-log anchor" in x for x in r.cp.recovery_problems())
    s.close()
    out = _proc(lay)                                   # and a fresh process refuses to start at all
    assert out["started"] is False and "witness" in out["refused"]
