"""Checkpoint 21 review CP21-03 (P1): authenticated run-archive inventory and replay completeness.

Per-directory seals (format 4) detected partial corruption, but deleting a whole committed ``run-*`` directory, or the
whole archive root, made the $0 replay gate pass (vacuously): missing historical authority looked like a first
bootstrap. The runner now keeps an authenticated, append-only inventory of every committed format 4 archive (root, run,
digest) beside its seal key, outside the archive tree (asmh.evals.run_archive: MACed with the seal key, a contiguous
hash chain, written atomically, mirrored by a MACed head copy in the archive root). The write is one transaction:
staging -> sealed -> inventory ``prepare`` -> installed -> inventory ``commit``.

Composed: a zero-cost scripted development trial (TEST_DOUBLE agents; B's synthetic signing keys; no model, no provider,
no credential) is archived by the production writer; its format 4 PASS cases are validated against their exact binding
and inventory entry, and a replay regression is refused. Synthetic (the CP20/CP21 fixtures, B's synthetic keys): whole
archive deletion, rename, root loss, partial files, inventory rewrite / omission / rollback, key loss and mismatch,
staging crash and restart, the permitted first bootstrap, explicit retirement, and legacy runs (45/46 shape) that stay
UNCONFIRMED. Every per-test seal key and inventory lives under tmp_path (never the runner's config directory)."""
from __future__ import annotations

import json
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

import asmh.verify.api as VAPI
from asmh.core.api import SqliteStateStore
from asmh.evals import run_archive as RA
from asmh.evals.run_archive import load, replay, write_archive
from asmh.verify.api import CONTROLLER
from tests.dev.test_cp20_replay_authority import (BODY, H, PRJ, _archive, _case, _Engine, _evidence, _Protected,
                                                  _rows, _test_record, run, seal_key)  # noqa: F401 (fixtures)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, trial  # noqa: F401 (the composed scripted trial)

CRASH = 77


def _owner(tmp_path, monkeypatch):
    """Checkpoint 22 CP22-04: the owner's archive-authority steps (--first-bootstrap, --record-inventory --yes,
    --retire-archive --yes, --retire-key --yes) and the gate pass need the owner's signature on a test governance
    register (synthetic keys, tmp_path only): setup only, no assertion changes."""
    from tests.dev.test_cp23_archive_roots import owner_authority_for
    return owner_authority_for(tmp_path, monkeypatch)


def _rc():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import replay_checks
    return replay_checks


def _main(capsys, *argv) -> tuple[int, str]:
    rc = _rc().main([str(a) for a in argv])
    return rc, capsys.readouterr().out


def _accepting(monkeypatch):
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": True, "checks": {"operation": {"ok": True, "detail": ""}}})


def _inv() -> dict:
    return json.loads(RA.inventory_path().read_text())


def _crash_in_child(fn) -> int:
    pid = os.fork()
    if pid == 0:                                                    # pragma: no cover - child
        try:
            fn()
        except BaseException:                                       # noqa: BLE001
            os._exit(3)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def _no_secret(out: str, key_path: Path) -> None:
    if key_path.is_file():
        assert key_path.read_bytes().hex() not in out
    assert str(key_path) not in out and str(key_path.parent) not in out and RA.INVENTORY not in out


# ------------------------------------------------------------------------------------- 1. composed positive case
@pytest.fixture
def sqlite_store(tmp_path):
    s = SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


def test_composed_trial_format4_pass_is_inventory_bound_and_a_replay_regression_is_refused(
        sqlite_store, evidence, base_registry, tmp_path, monkeypatch, capsys, seal_key):  # noqa: F811
    """Positive authority from an actual composed development run (zero cost: scripted TEST_DOUBLE agents, B's
    synthetic signer): every case of the format 4 archive is PASS authority by its signed record and D's binding, the
    archive is the exact digest its inventory entry committed, and a stricter current check is a REGRESSION that the
    gate refuses. Then the whole committed archive, and the whole root, are deleted: both FAIL (pre-fix: PASS)."""
    p, rec, _, _ = trial(sqlite_store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                         policy_registry=base_registry)
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers)
    root = tmp_path / "archive"
    d = write_archive(root, "c1", p.store, p.prj, p.cp.protected_store_of(p.prj), CONTROLLER,
                      evidence_store=evidence.store(p.prj))
    a = load(d)
    assert a["format"] == RA.FORMAT and a["seal"] == {"status": "SEALED", "problems": []}
    r = replay(root)
    assert r["ok"] and not r["vacuous"] and r["bound_positives"] == len(a["tests"]) > 0
    for t in r["runs"][0]["tests"]:                                 # the exact binding of every positive case
        assert t["evidence_authority"] == "PASS" and t["bound_positive"], t["unbound"]
        for eid in t["evidence_ids"]:
            rec_ = a["evidence"]["records"][eid]
            b = a["evidence"]["tests"][eid]
            assert rec_["obligation_id"] == t["obligation"] and rec_["result"]["outcome"] == "PASS"
            assert rec_["subject"]["source_commit"] == t["candidate"]
            assert b["problems"] == [] and b["attempt_id"] == t["attempt"]
            assert {"handle": t["handle"], "test_digest": t["test_digest"], "outcome": "PASS"} in [
                {k: v for k, v in x.items() if k != "behaviour"} for x in b["tests"]]      # phase 2: what the verifier observed
    # ... and the archive is the one the runner's inventory committed, outside the archive tree
    inv = RA.inventory_path()
    assert not inv.resolve().is_relative_to(root.resolve()) and inv.parent == seal_key.parent
    assert stat.S_IMODE(os.stat(inv).st_mode) == 0o600
    st = RA.inventory_state(root)
    assert st["status"] == "VALID" and st["committed"]["c1"]["digest"] == RA._content_digest(d)
    assert [e["op"] for e in _inv()["entries"]] == ["genesis", "prepare", "commit"]
    assert r["inventory"]["status"] == "VALID" and r["inventory"]["committed"] == 1 and r["missing"] == []

    real = VAPI.analyse_test                                        # a check made stricter: REGRESSION, refused
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        **real(rec, body, ob, comp, **kw), "ok": False,
        "checks": {**real(rec, body, ob, comp, **kw)["checks"], "operation": {"ok": False, "detail": "x"}}})
    rc, out = _main(capsys, root)
    assert rc == 1 and "REPLAY: FAIL" in out and "regression" in out and "REPLAY INVENTORY: VALID" in out

    backup = tmp_path / "backup-c1"
    shutil.copytree(d, backup)
    shutil.rmtree(d)                                                # the whole committed archive deleted
    r = replay(root)
    assert not r["ok"] and r["archives"] == 0 and r["vacuous"]
    assert [x["archive"] for x in r["missing"]] == ["run-c1"] and r["missing"][0]["classification"] == "ARCHIVE_LOST"
    rc, out = _main(capsys, root)
    assert rc == 1 and "ARCHIVE_LOST (blocking)" in out and "REPLAY: FAIL" in out and "REPLAY: PASS" not in out

    shutil.copytree(backup, d)                                      # restored exactly: authority comes back with it
    r = replay(root)
    assert r["missing"] == [] and not r["ok"] and r["false_refusals"]

    moved = tmp_path / "moved-archive"                              # the whole root moved away (or lost)
    os.rename(root, moved)
    rc, out = _main(capsys, root)
    assert rc == 1 and "ROOT_LOST" in out and "REPLAY: FAIL" in out and "NO_ARCHIVE" not in out
    rc, out = _main(capsys, moved)                                  # ... and is not the committed root elsewhere
    assert rc == 1 and "another archive root" in out
    shutil.rmtree(moved)
    rc, out = _main(capsys, root)
    assert rc == 1 and "ROOT_LOST" in out
    _no_secret(out, seal_key)


# ----------------------------------------------------------------------------------- 2. deletion, rename, files
def test_deleting_a_committed_archive_fails_closed_never_vacuous(run, capsys):
    """Pre-fix: the regressed archive deleted, the replay was ok (vacuous) and the gate passed."""
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    d = _archive(run, "del")
    r = replay(root)
    assert not r["ok"] and [x["handle"] for x in r["false_refusals"]] == [H]
    shutil.rmtree(d)
    r = replay(root)
    assert not r["ok"], "a deleted committed archive must never pass"
    assert r["vacuous"] and [x["archive"] for x in r["missing"]] == ["run-del"]
    rc, out = _main(capsys, root)
    assert rc == 1 and "REPLAY: FAIL" in out and "1 committed archive(s) lost" in out


def test_losing_the_whole_archive_root_fails_closed(run, capsys, seal_key):
    """Pre-fix: the root deleted, replay_checks printed NO_ARCHIVE and exited 0."""
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    _archive(run, "gone")
    shutil.rmtree(root)
    rc, out = _main(capsys, root)
    assert rc == 1, out
    assert "ROOT_LOST" in out and "REPLAY: FAIL" in out
    assert not replay(root)["ok"]
    os.unlink(seal_key)                                             # key and root both lost: still not a bootstrap
    rc, out = _main(capsys, root)
    assert rc == 1 and "KEY_LOST" in out


def test_a_renamed_archive_fails_closed(run, monkeypatch):
    """Pre-fix: a committed archive renamed to another run name replayed as if it were that run (ok)."""
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    d = _archive(run, "a")
    assert replay(root)["ok"]
    os.rename(d, root / "run-b")
    r = replay(root)
    assert not r["ok"]
    assert [x["archive"] for x in r["missing"]] == ["run-a"]
    probs = " ".join(r["incomplete"][0]["problems"])
    assert r["incomplete"][0]["archive"] == "run-b" and "renamed" in probs and "not committed" in probs


def test_a_sealed_archive_the_inventory_never_committed_is_refused(run, monkeypatch, tmp_path):
    """An archive sealed with this runner's key but copied from another root (an unexpected identity) is never
    replayed. Pre-fix: replayed as one more archive."""
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    other = write_archive(tmp_path / "elsewhere", "x", _Engine(_rows()), PRJ,
                          _Protected({H: (_test_record(), BODY)}), CONTROLLER, evidence_store=run.ev)
    root = run.tmp / "archive"
    _archive(run, "mine", evidence_store=None)
    shutil.copytree(other, root / "run-x")
    r = replay(root)
    assert not r["ok"] and [x["archive"] for x in r["incomplete"]] == ["run-x"]
    assert "not committed in the runner's archive inventory" in " ".join(r["incomplete"][0]["problems"])


def test_an_older_sealed_copy_of_a_committed_archive_is_refused(run):
    """Rollback of one archive: an earlier sealed copy of the run (no bound positive) put back over the later one
    whose case regressed. Pre-fix: the older copy replayed, the regression vanished and the gate passed."""
    root = run.tmp / "archive"
    d = _archive(run, "r", evidence_store=None)                     # v1: no signed evidence, no positive
    v1 = run.tmp / "v1"
    shutil.copytree(d, v1)
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "r")                                              # v2: the bound positive that regressed
    assert not replay(root)["ok"]
    shutil.rmtree(d)
    shutil.copytree(v1, d)
    r = replay(root)
    assert not r["ok"] and r["false_refusals"] == []
    assert "differs from the digest the runner's inventory committed" in " ".join(r["incomplete"][0]["problems"])


@pytest.mark.parametrize("how", ["one_file", "all_files"])
def test_partial_files_of_a_committed_archive_fail_closed(run, how):
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    d = _archive(run, "p")
    for f in (["evidence.json"] if how == "one_file" else [x.name for x in d.iterdir()]):
        (d / f).unlink()
    r = replay(root)
    assert not r["ok"] and r["quarantined"] == [] and [x["archive"] for x in r["incomplete"]] == ["run-p"]


# ------------------------------------------------------------------------------------- 3. inventory manipulation
def _write_raw(m: dict) -> None:
    RA.inventory_path().write_text(json.dumps(m))


def test_a_rewritten_omitted_or_self_declared_empty_inventory_fails_closed(run, monkeypatch, capsys, seal_key):
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    _archive(run, "m")
    assert replay(root)["ok"]
    saved = RA.inventory_path().read_bytes()
    m = json.loads(saved)
    m["entries"] = [e for e in m["entries"] if e.get("run") != "m"]   # the committed archive omitted (no key)
    m["head"] = {"seq": 0, "hash": RA._entry_hash(m["entries"][0])}
    _write_raw(m)
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "INVENTORY_INVALID"
    assert [x["archive"] for x in r["incomplete"]] == ["run-m"]
    _write_raw({"format": RA.INVENTORY_FORMAT, "key_id": m["key_id"], "entries": [], "head": None, "mac": "x"})
    assert not replay(root)["ok"]                                   # a self-declared empty inventory: never trusted
    RA.inventory_path().unlink()                                    # the inventory removed: lost, never empty
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "INVENTORY_LOST"
    rc, out = _main(capsys, root)
    assert rc == 1 and "INVENTORY_LOST" in out and "--record-inventory" in out
    with pytest.raises(RA.InventoryError):                          # no archive is written over a lost inventory
        _archive(run, "next")
    assert not (root / "run-next").exists()
    RA.inventory_path().write_bytes(saved)                          # restored from the runner's backup
    assert replay(root)["ok"]
    _no_secret(out, seal_key)


def test_an_inventory_rolled_back_to_an_earlier_valid_version_fails_closed(run, monkeypatch, capsys):
    """An earlier, validly MACed inventory put back (a restore from an old backup, or a rollback) with the archives it
    does not name deleted: the root's MACed head copy is ahead of it."""
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    _archive(run, "one")
    old = RA.inventory_path().read_bytes()
    two = _archive(run, "two")
    assert replay(root)["ok"]
    RA.inventory_path().write_bytes(old)
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "INVENTORY_ROLLBACK"
    shutil.rmtree(two)                                              # ... and the later archive deleted with it
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "INVENTORY_ROLLBACK"
    assert [x["archive"] for x in r["incomplete"]] == ["run-one"]  # its identity cannot be confirmed either
    rc, out = _main(capsys, root)
    assert rc == 1 and "INVENTORY_ROLLBACK" in out


def test_an_altered_or_foreign_head_copy_fails_closed_and_a_missing_one_is_rewritten(run, monkeypatch):
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    _archive(run, "h")
    f = root / RA.INVENTORY_HEAD
    saved = f.read_bytes()
    h = json.loads(saved)
    f.write_text(json.dumps({**h, "seq": h["seq"] + 5}))
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "INVENTORY_INVALID"
    f.unlink()                                                      # absent: stale; rewritten from the inventory
    r = replay(root)
    assert r["ok"] and json.loads(f.read_bytes())["seq"] == h["seq"]


# ------------------------------------------------------------------------------------------ 4. key loss / mismatch
def test_key_loss_or_a_different_key_fails_closed(run, seal_key, tmp_path, capsys):
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    _archive(run, "k")
    key = seal_key.read_bytes()
    os.unlink(seal_key)
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "KEY_LOST" and r["key"]["status"] == "KEY_LOST"
    fd = os.open(seal_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # another key in the same place
    os.write(fd, os.urandom(32))
    os.close(fd)
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "INVENTORY_INVALID"
    assert "FOREIGN_KEY" in " ".join(r["incomplete"][0]["problems"])
    with pytest.raises(RA.InventoryError):
        _archive(run, "k2")
    os.unlink(seal_key)
    fd = os.open(seal_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, key)
    os.close(fd)
    r = replay(root)                                                # the runner's own key restored
    assert r["inventory"]["status"] == "VALID" and [x["handle"] for x in r["false_refusals"]] == [H]


def test_a_lost_key_is_retired_traceably_and_recreates_no_authority(run, seal_key, capsys, monkeypatch):
    """The owner's --retire-key after a key lost for good: the old inventory is kept aside (digest, key id, head in
    the new chain's rekey entry), a committed archive that went missing with it is listed and recorded as lost, and
    every archive the lost key sealed replays UNCONFIRMED, never PASS."""
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    kept = _archive(run, "kept")
    gone = _archive(run, "gone")
    old_head = _inv()["head"]
    shutil.rmtree(gone)
    os.unlink(seal_key)
    rc, out = _main(capsys, "--retire-key", root)
    assert rc == 0 and "RETIRE: LOST run-gone" in out and "RETIRE: run-kept" in out and "DRY RUN" in out
    ow = _owner(run.tmp, monkeypatch)                               # CP22-04: the owner's signed step
    rc, out = _main(capsys, "--retire-key", "--yes", "--authorization",
                    ow.file(ow.sign(RA.retire_key(root)["request"])), root)
    assert rc == 0 and seal_key.is_file()
    rekey = _inv()["entries"][0]
    assert rekey["op"] == "rekey" and rekey["lost_committed_archives"] == ["run-gone"]
    assert rekey["previous"]["head"] == old_head and rekey["retired_archives"] == ["run-kept"]
    assert (RA.inventory_path().parent / rekey["previous"]["kept_as"]).is_file()
    r = replay(root)
    assert r["ok"] and r["bound_positives"] == 0 and r["vacuous"] and r["seals"] == {"RETIRED_KEY": 1}
    assert _case(kept)["evidence_authority"] == "UNCONFIRMED"
    _no_secret(out, seal_key)


def test_a_committed_archive_resealed_under_another_key_is_never_retirable(run, capsys):
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    d = _archive(run, "c")
    (d / RA.SEAL).unlink()
    RA._seal(d, "c", os.urandom(32))                                # re-sealed under a key nobody recorded
    rc, out = _main(capsys, "--retire-key", root)
    assert rc == 0 and "NOT RETIRABLE run-c" in out and "RETIRE: run-c" not in out
    _main(capsys, "--retire-key", "--yes", root)
    r = replay(root)
    assert not r["ok"] and [x["archive"] for x in r["incomplete"]] == ["run-c"]


# --------------------------------------------------------------------------------- 5. staging crash and restart
def test_a_crash_before_the_inventory_prepare_leaves_an_uncommitted_stage(run, monkeypatch):
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    _archive(run, "s")
    entries = len(_inv()["entries"])
    real = RA._write

    def die():
        def write(path, data):
            if Path(path).name == RA.SEAL:
                os._exit(CRASH)
            real(path, data)
        RA._write = write
        write_archive(root, "s", _Engine(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}), CONTROLLER,
                      evidence_store=None)
    assert _crash_in_child(die) == CRASH
    assert len(_inv()["entries"]) == entries                        # nothing prepared
    r = replay(root)
    assert r["ok"] and len(r["quarantined"]) == 1 and r["inventory"]["resolved"] == [] and r["bound_positives"] == 1


@pytest.mark.parametrize("point", ["before_install", "between_renames", "before_commit"])
def test_a_crash_after_the_inventory_prepare_is_settled_by_recovery(run, monkeypatch, capsys, point):
    """Prepared but not installed: the previous committed archive is put back and the write aborted. Installed but
    not committed: recovery commits it. Either way the inventory names what is in place and the next write works."""
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    old = _archive(run, "y")
    before = RA._content_digest(old)
    real_rename, real_append = os.rename, RA._append

    def die():
        calls = []

        def rename(a, b):
            calls.append(b)
            if (point == "before_install" and len(calls) == 1) or (point == "between_renames" and len(calls) == 2):
                os._exit(CRASH)
            real_rename(a, b)

        def append(key, inv, *new):
            if point == "before_commit" and any(e.get("op") == "commit" for e in new):
                os._exit(CRASH)
            return real_append(key, inv, *new)
        RA.os.rename = rename
        RA._append = append
        write_archive(root, "y", _Engine(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}), CONTROLLER,
                      evidence_store=None)
    assert _crash_in_child(die) == CRASH
    assert _inv()["entries"][-1]["op"] == "prepare"
    assert not RA.inventory_state(root)["committed"].get("y") or RA.inventory_state(root)["pending"]
    r = replay(root)
    assert r["ok"] and r["missing"] == [] and r["incomplete"] == []
    resolution = r["inventory"]["resolved"][0]["resolution"]
    assert resolution == ("committed" if point == "before_commit" else "aborted")
    now = RA._content_digest(root / "run-y")
    assert (now == before) == (point != "before_commit")
    assert RA.inventory_state(root)["committed"]["y"]["digest"] == now and not RA.inventory_state(root)["pending"]
    assert r["bound_positives"] == (0 if point == "before_commit" else 1)
    ow = _owner(run.tmp, monkeypatch)
    ow.adopt(root)                                                  # CP22-04: a gate pass needs the owner's root
    ow.checkpoint(root)                                             # cp23 fix wave 2: and its signed chain head
    rc, out = _main(capsys, root)
    assert rc == 0
    _archive(run, "y")                                              # restart: the next write commits normally
    assert replay(root)["ok"] and _inv()["entries"][-1]["op"] == "commit"


def test_concurrent_archive_writers_are_serialized_by_the_inventory_lock(run):
    """Two writers at once (forked processes): both archives are committed, the chain stays contiguous."""
    root = run.tmp / "archive"
    _archive(run, "base", evidence_store=None)                      # the key and the genesis exist

    def writer(name):
        def go():
            write_archive(root, name, _Engine(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}), CONTROLLER,
                          evidence_store=None)
        return go
    pids = []
    for name in ("w1", "w2", "w3"):
        pid = os.fork()
        if pid == 0:                                                # pragma: no cover - child
            try:
                writer(name)()
            except BaseException:                                   # noqa: BLE001
                os._exit(3)
            os._exit(0)
        pids.append(pid)
    assert [os.waitstatus_to_exitcode(os.waitpid(p, 0)[1]) for p in pids] == [0, 0, 0]
    st = RA.inventory_state(root)
    assert st["status"] == "VALID" and set(st["committed"]) == {"base", "w1", "w2", "w3"} and not st["pending"]
    assert [e["seq"] for e in _inv()["entries"]] == list(range(len(_inv()["entries"])))
    r = replay(root)
    assert r["missing"] == [] and r["incomplete"] == [] and r["archives"] == 4


# ---------------------------------------------------------------------------- 6. first bootstrap and legacy runs
def _legacy_dir(root: Path, name: str) -> Path:
    """An unsealed archive of the pre-seal writer (format 3), as runs 45/46 are on the KVM runner."""
    d = root / f"run-{name}"
    d.mkdir(parents=True, mode=0o700)
    (d / "archive.json").write_text(json.dumps({"format": "asmh-run-archive/3", "run": name, "project_id": PRJ,
                                                "projections": 0, "protected_tests": 0, "revoked_evidence": [],
                                                "expected": {"files": list(RA.FILES), "projections": 0,
                                                             "protected_tests": [], "evidence_ids": []}}))
    (d / "projections.jsonl").write_text("")
    (d / "protected-tests.json").write_text("[]")
    (d / "evidence.json").write_text(json.dumps({"authority": None, "records": {}, "not_in_store": [],
                                                 "rejected": {}}))
    return d


def test_a_first_bootstrap_is_permitted_and_reported_vacuous(run, seal_key, capsys, monkeypatch):
    """Checkpoint 22 cold review C1-05: permitted only as the owner's explicit act (--first-bootstrap); without it
    nothing anywhere is BOOTSTRAP_UNCONFIRMED and blocks (a wiped runner looks the same)."""
    root = run.tmp / "archive"
    rc, out = _main(capsys, root)                                   # nothing anywhere: never inferred
    assert rc == 1 and "BOOTSTRAP_UNCONFIRMED" in out and not seal_key.exists()
    _legacy_dir(root, "45")
    _legacy_dir(root, "46")
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "BOOTSTRAP" and r["inventory"]["bootstrap"] and r["vacuous"]
    rc, out = _main(capsys, root)
    assert rc == 1 and "BOOTSTRAP_UNCONFIRMED" in out and RA.VACUOUS in out and not seal_key.exists()
    ow = _owner(run.tmp, monkeypatch)                               # CP22-04: the owner's signed first bootstrap
    rc, out = _main(capsys, "--first-bootstrap", "--authorization",
                    ow.file(ow.sign(RA.owner_op_request("first_bootstrap", root))), root)
    # cp23 fix wave 2 (F-EVALS-01 R1/R2/R3): the new chain passes the gate only once the owner signed its head
    assert rc == 1 and "FIRST_BOOTSTRAP" in out and "NO_CHECKPOINT" in out and "REPLAY: PASS" not in out
    assert seal_key.exists()
    ow.checkpoint(root)
    rc, out = _main(capsys, root)
    assert rc == 0 and "REPLAY: PASS (VACUOUS)" in out
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "first")                                          # the first archive: commit under that genesis
    g = _inv()["entries"][0]
    assert g["op"] == "genesis" and "first bootstrap" in g["reason"] and g["by"] == "owner"
    assert set(RA.legacy_manifest(root)["archives"]) == {"run-45", "run-46"}
    st = RA.inventory_state(root)
    assert set(st["committed"]) == {"first"}                        # legacy runs are never committed
    r = replay(root)
    assert r["inventory"]["status"] == "VALID" and not r["inventory"]["bootstrap"]
    assert {c["run"]: c["evidence_authority"] for x in r["runs"] for c in x["tests"]} == {"first": "PASS"}


def test_a_key_without_an_inventory_is_lost_until_the_owner_baselines_it(run, seal_key, capsys, monkeypatch):
    """A runner that held a seal key before the inventory existed (checkpoint 21 writer): its replay FAILS (prior
    authority expected) until the owner's --record-inventory (dry run, then --yes) records the archives sealed with
    its key. Unsealed legacy runs (45/46) are never recorded and stay UNCONFIRMED; a format 4 copy of one without a
    seal is never recordable either."""
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    _legacy_dir(root, "45")
    sealed = _archive(run, "cp21")
    RA.inventory_path().unlink()                                    # the checkpoint 21 runner had none
    (root / RA.INVENTORY_HEAD).unlink()
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "INVENTORY_LOST"
    rc, out = _main(capsys, root)
    assert rc == 1 and "INVENTORY_LOST (blocking)" in out
    promoted = _legacy_dir(root, "46")                              # a legacy run dressed up as format 4
    meta = json.loads((promoted / "archive.json").read_text())
    (promoted / "archive.json").write_text(json.dumps({**meta, "format": RA.FORMAT}))
    rc, out = _main(capsys, "--record-inventory", root)
    assert rc == 0 and "DRY RUN" in out and f"INVENTORY: run-cp21 {RA._content_digest(sealed)}" in out
    assert "NOT RECORDED run-45" in out and "NOT RECORDED run-46" in out and not RA.inventory_path().exists()
    ow = _owner(run.tmp, monkeypatch)                               # CP22-04: the owner's signed step
    auth = ow.file(ow.sign(RA.record_inventory(root)["request"]))
    rc, out = _main(capsys, "--record-inventory", "--yes", "--authorization", auth, root)
    assert rc == 0 and "RECORDED 1" in out
    assert [e["op"] for e in _inv()["entries"]] == ["genesis", "baseline_root", "baseline"]
    r = replay(root)
    assert not r["ok"] and [x["archive"] for x in r["incomplete"]] == ["run-46"]     # format 4 without a seal
    shutil.rmtree(promoted)
    r = replay(root)
    assert r["ok"] and {c["run"]: c["evidence_authority"] for x in r["runs"] for c in x["tests"]} == {
        "cp21": "PASS"}
    rc, out = _main(capsys, "--record-inventory", "--yes", "--authorization", auth, root)
    assert rc == 2 and "already records this archive root" in out                  # never over committed history


# ----------------------------------------------------------------------------------------------- 7. retirement
def test_an_explicit_retirement_is_traceable_and_a_retired_copy_never_returns(run, capsys, monkeypatch):
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    d = _archive(run, "old")
    assert not replay(root)["ok"]                                   # its case is a REGRESSION
    copy = run.tmp / "copy-old"
    shutil.copytree(d, copy)
    rc, out = _main(capsys, "--retire-archive", "old", root)
    assert rc == 0 and "DRY RUN" in out and d.is_dir() and _inv()["entries"][-1]["op"] == "commit"
    ow = _owner(run.tmp, monkeypatch)                               # CP22-04: the owner's signed step
    auth = ow.file(ow.sign(RA.retire_archive(root, "old")["request"]))
    rc, out = _main(capsys, "--retire-archive", "old", "--yes", "--reason", "superseded by run 50", "--authorization",
                    auth, root)
    assert rc == 0 and "RETIRED at inventory entry" in out and not d.exists()
    e = _inv()["entries"][-1]
    assert e["op"] == "retire" and e["run"] == "old" and e["reason"] == "superseded by run 50" and e["by"] == "owner"
    assert e["present_digest_matched"] and (root / e["moved_to"] / "QUARANTINED.json").is_file()
    r = replay(root)
    assert r["ok"] and r["vacuous"] and r["inventory"]["retired"] == 1
    shutil.copytree(copy, d)                                        # the retired archive brought back
    r = replay(root)
    assert not r["ok"] and "never committed again" in " ".join(r["incomplete"][0]["problems"])
    shutil.rmtree(d)
    rc, out = _main(capsys, "--retire-archive", "nope", "--yes", "--authorization", auth, root)
    assert rc == 2 and "not a committed archive" in out                            # only a committed archive


def test_a_missing_committed_archive_can_be_retired_only_explicitly(run, capsys, monkeypatch):
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    shutil.rmtree(_archive(run, "lost"))
    assert not replay(root)["ok"]
    ow = _owner(run.tmp, monkeypatch)                               # CP22-04: the owner's signed step
    rc, out = _main(capsys, "--retire-archive", "lost", "--yes", "--authorization",
                    ow.file(ow.sign(RA.retire_archive(root, "lost")["request"])), root)
    assert rc == 0 and "MISSING" in out
    e = _inv()["entries"][-1]
    assert e["op"] == "retire" and e["moved_to"] is None and e["present_digest_matched"] is False
    assert replay(root)["ok"]
