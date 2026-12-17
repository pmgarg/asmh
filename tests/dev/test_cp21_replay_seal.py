"""Checkpoint 21 cold review P2-5 (CP20-04 residuals) of the $0 replay gate (asmh.evals.run_archive).

1. Re-authentication. B's EvidenceStore exposes no raw signed envelope, so the archive cannot carry envelopes to be
   re-verified at replay; it is SEALED instead: seal.json holds the SHA-256 of every other archive file and the run,
   HMACed with a runner-held key (a 0600 file under the runner config directory, path from ASMH_RUN_ARCHIVE_SEAL_KEY,
   never in the repository, an archive, a report or a log). A changed, added or removed file, or an altered seal, is
   ARCHIVE_INCOMPLETE (blocks); a runner without the key, a foreign key or an unsealed (format 3) archive is replayed
   with every case UNCONFIRMED: never PASS. This covers the unsigned parts too (attempt projections, D's binding).
2. Durable atomic writes: an interrupted write leaves the old complete archive, or a staging directory / unsealed
   directory that the replay quarantines with its reason (never blocking every later paid run). The crashes here are
   real: a forked child dies with os._exit at the named point.
3. A test filed under a sibling criterion C2 of a multi-criterion obligation O resolves against the signed O#C2 record.
4. The replay states how many cases are bound positives; with none it prints "REPLAY GATE VACUOUS: 0 bound positives"
   (non-blocking, loud).

Synthetic archives signed with B's synthetic-key fixtures; the per-test seal key lives under tmp_path."""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

import asmh.verify.api as VAPI
from asmh.evals import run_archive as RA
from asmh.evals.run_archive import archive_problems, load, public_summary, replay, seal_status, write_archive
from asmh.verify.api import CONTROLLER, evidence_id_for
from tests.dev.test_cp20_replay_authority import (AID, BODY, COMMIT, CRIT, EID, H, OB, XENV, _archive, _case,
                                                  _evidence, _Engine, _Protected, _rows, _suite, _test_record,
                                                  run, seal_key, unseal)  # noqa: F401 (fixtures)
from tests.dev.test_evidence import PRJ, REQ, producer, record, signer, verifier  # noqa: F401 (B's fixtures)

CRIT2 = REQ + ".AC2"
EID2 = evidence_id_for(AID, f"{OB}#{CRIT2}")
CRASH = 77


def _crash_in_child(fn) -> int:
    """Run ``fn`` in a forked child that dies (os._exit, no cleanup, no finally) at the point ``fn`` arranges; return
    the child's exit code (CRASH when it died there, 0 when it finished)."""
    pid = os.fork()
    if pid == 0:                                                    # pragma: no cover - child
        try:
            fn()
        except BaseException:                                       # noqa: BLE001
            os._exit(3)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def _accepting(monkeypatch):
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": True, "checks": {"operation": {"ok": True, "detail": ""}}})


def _key_bytes(path: Path) -> bytes:
    return path.read_bytes()


def _all_text(*paths: Path) -> str:
    return "".join(p.read_text(errors="replace") for d in paths for p in sorted(Path(d).rglob("*")) if p.is_file())


# ----------------------------------------------------------------------------------------------------- 1. the seal
def test_the_archive_is_sealed_with_a_private_runner_key_that_is_never_written_or_printed(run, seal_key, capsys):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "seal")
    assert seal_key.is_file() and stat.S_IMODE(os.stat(seal_key).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(seal_key.parent).st_mode) == 0o700 and len(_key_bytes(seal_key)) == 32
    s = json.loads((d / "seal.json").read_text())
    assert set(s["files"]) == set(RA.FILES) and s["run"] == "seal" and s["mac"].startswith("hmac-sha256:")
    assert seal_status(d) == {"status": "SEALED", "problems": []} and archive_problems(d) == []
    assert _case(d)["evidence_authority"] == "PASS"
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import replay_checks
    assert replay_checks.main([str(run.tmp / "archive")]) == 1                      # the fixture's REGRESSION
    out = capsys.readouterr().out
    key = _key_bytes(seal_key)
    for form in (key.hex(), key.hex().upper(), str(seal_key), seal_key.name):
        assert form not in out and form not in _all_text(run.tmp / "archive")


@pytest.mark.parametrize("forge", ["binding", "attempt", "archive", "added", "seal"])
def test_a_forged_or_altered_archive_is_archive_incomplete_never_a_bound_positive(run, forge):
    """The attempt ran another body of the test (EXCLUDED). Without the key, no edit makes it a positive: every edit
    of an unsigned part (D's binding, the attempt projection, the index) or of the seal fails the seal and blocks."""
    run.ev.append_evidence(_evidence(run.producer))
    other = {OB: [{"handle": H, "test_digest": "sha256:" + "0" * 64, "outcome": "PASS"}]}
    d = _archive(run, "forged", rows=_rows(ran=other))
    assert _case(d)["evidence_authority"] == "EXCLUDED"
    real = "sha256:" + __import__("hashlib").sha256(BODY).hexdigest()
    if forge == "binding":                                          # D's binding made to name the archived body
        ev = json.loads((d / "evidence.json").read_text())
        ev["tests"][EID]["tests"][0]["test_digest"] = real
        (d / "evidence.json").write_text(json.dumps(ev))
        want = ["seal: file evidence.json differs from its sealed digest"]
    elif forge == "attempt":                                        # the attempt projection made to list the body
        rows = [json.loads(x) for x in (d / "projections.jsonl").read_text().splitlines()]
        att = next(r for r in rows if r["type"] == RA.ATTEMPT)
        att["data"]["tests"][OB][0]["test_digest"] = real
        (d / "projections.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        want = ["seal: file projections.jsonl differs from its sealed digest"]
    elif forge == "archive":                                        # the revocation list emptied in the index
        meta = json.loads((d / "archive.json").read_text())
        (d / "archive.json").write_text(json.dumps({**meta, "revoked_evidence": []}, indent=2))
        want = ["seal: file archive.json differs from its sealed digest"]
    elif forge == "added":
        (d / "extra.json").write_text("{}")
        want = ["seal: file extra.json is not in the seal"]
    else:                                                           # the seal's digest edited to the forged file
        ev = json.loads((d / "evidence.json").read_text())
        ev["tests"][EID]["tests"][0]["test_digest"] = real
        (d / "evidence.json").write_text(json.dumps(ev))
        s = json.loads((d / "seal.json").read_text())
        s["files"]["evidence.json"] = RA._files_of(d)["evidence.json"]
        (d / "seal.json").write_text(json.dumps(s))
        want = ["seal: the seal's MAC does not verify (the seal was altered)"]
    assert archive_problems(d) == want
    assert load(d)["seal"]["status"] == "MISMATCH"
    c = _case(d)                                                    # read directly: still never PASS
    assert c["evidence_authority"] != "PASS" and not c["bound_positive"] and c["classification"] != "REGRESSION"
    r = replay(run.tmp / "archive")
    assert not r["ok"] and r["archives"] == 0 and r["bound_positives"] == 0 and r["vacuous"]
    assert r["incomplete"] == [{"archive": "run-forged", "classification": "ARCHIVE_INCOMPLETE", "problems": want}]
    assert (d / "seal.json").is_file() and not (run.tmp / "archive" / "quarantine").exists()   # a person inspects it


def test_without_the_runners_key_or_with_another_key_every_case_is_unconfirmed(run, seal_key, tmp_path):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "keyless")
    assert _case(d)["evidence_authority"] == "PASS"
    os.environ[RA.SEAL_KEY_ENV] = str(tmp_path / "no-such-config" / "seal.key")    # a runner without the key
    assert load(d)["seal"]["status"] == "KEY_UNAVAILABLE" and archive_problems(d) == []
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and "archive seal KEY_UNAVAILABLE" in " ".join(c["unbound"])
    assert c["classification"] == "UNCONFIRMED"
    r = replay(run.tmp / "archive")
    assert r["ok"] and r["bound_positives"] == 0 and r["vacuous"] and r["seals"] == {"KEY_UNAVAILABLE": 1}
    assert not (tmp_path / "no-such-config").exists()               # the replay never creates a key

    other = tmp_path / "other-runner" / "seal.key"                  # sealed with another runner's key
    other.parent.mkdir(mode=0o700)
    fd = os.open(other, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, os.urandom(32))
    os.close(fd)
    os.environ[RA.SEAL_KEY_ENV] = str(other)
    assert load(d)["seal"]["status"] == "FOREIGN_KEY"
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and "archive seal FOREIGN_KEY" in " ".join(c["unbound"])
    os.environ[RA.SEAL_KEY_ENV] = str(seal_key)
    assert _case(d)["evidence_authority"] == "PASS"


def test_an_archive_of_format_3_written_before_the_seal_is_unconfirmed(run):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "fmt3")
    meta = json.loads((d / "archive.json").read_text())
    (d / "archive.json").write_text(json.dumps({**meta, "format": "asmh-run-archive/3"}))
    unseal(d)
    assert archive_problems(d) == [] and load(d)["seal"]["status"] == "UNSEALED"
    c = _case(d)
    assert c["evidence_authority"] == "UNCONFIRMED" and "archive seal UNSEALED" in " ".join(c["unbound"])
    assert c["classification"] == "UNCONFIRMED"
    r = replay(run.tmp / "archive")
    assert r["ok"] and r["archives"] == 1 and r["vacuous"]          # replayed and listed, not quarantined


def test_an_unusable_seal_key_refuses_the_archive_and_writes_nothing(run, seal_key, tmp_path):
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "first")                                          # creates the key
    os.chmod(seal_key, 0o644)                                       # readable by others: refused
    with pytest.raises(RA.SealKeyError) as e:
        _archive(run, "second")
    assert "mode 0600" in str(e.value) and str(seal_key) not in str(e.value)
    assert sorted(p.name for p in (run.tmp / "archive").iterdir()) == ["run-first"]
    assert seal_status(run.tmp / "archive" / "run-first")["status"] == "KEY_UNAVAILABLE"
    os.chmod(seal_key, 0o600)

    inside = RA._REPO / "run-archive-seal.key"                      # a key path inside the repository
    os.environ[RA.SEAL_KEY_ENV] = str(inside)
    try:
        with pytest.raises(RA.SealKeyError) as e:
            _archive(run, "third")
        assert "inside the repository" in str(e.value) and not inside.exists()
    finally:
        os.environ[RA.SEAL_KEY_ENV] = str(seal_key)
    link = tmp_path / "link.key"                                    # a link to the key
    link.symlink_to(seal_key)
    os.environ[RA.SEAL_KEY_ENV] = str(link)
    with pytest.raises(RA.SealKeyError):
        _archive(run, "fourth")
    os.environ[RA.SEAL_KEY_ENV] = str(seal_key)


# ---------------------------------------------------------------------------------- 2. atomic and durable writes
def test_a_crash_while_a_file_is_written_leaves_the_old_file(tmp_path):
    f = tmp_path / "evidence.json"
    RA._write(f, "old complete content")

    def die():
        RA.os.replace = lambda *a: os._exit(CRASH)                  # dies after the fsync, before the rename
        RA._write(f, "new content")
    assert _crash_in_child(die) == CRASH
    assert f.read_text() == "old complete content" and stat.S_IMODE(os.stat(f).st_mode) == 0o600


@pytest.mark.parametrize("point", ["evidence.json", "archive.json", "seal.json"])
def test_a_crash_mid_archive_keeps_the_old_archive_and_quarantines_the_new_one(run, monkeypatch, point):
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    old = _archive(run, "x")
    before = {p.name: p.read_bytes() for p in old.iterdir()}
    real = RA._write

    def die():
        def write(path, data):
            if Path(path).name == point:
                os._exit(CRASH)
            real(path, data)
        RA._write = write
        write_archive(root, "x", _Engine(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}), CONTROLLER,
                      evidence_store=None)
    assert _crash_in_child(die) == CRASH
    assert {p.name: p.read_bytes() for p in old.iterdir()} == before            # the old archive is untouched
    stages = list(root.glob(".staging-run-x-*"))
    assert len(stages) == 1 and not (stages[0] / "seal.json").exists()
    r = replay(root)
    assert r["ok"] and r["archives"] == 1 and not r["incomplete"] and r["bound_positives"] == 1
    assert [q["archive"] for q in r["quarantined"]] == [stages[0].name] and not list(root.glob(".staging-*"))
    q = root / r["quarantined"][0]["moved_to"]
    assert "interrupted archive write" in json.loads((q / "QUARANTINED.json").read_text())["reason"]
    assert replay(root)["quarantined"] == [] and replay(root)["ok"]               # nothing blocks later runs


def test_a_crash_between_the_two_renames_restores_the_old_archive(run, monkeypatch):
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    old = _archive(run, "y")
    before = {p.name: p.read_bytes() for p in old.iterdir()}
    real = os.rename

    def die():
        calls = []

        def rename(a, b):
            calls.append(b)
            if len(calls) == 2:                                     # the old one is aside, the new one not in place
                os._exit(CRASH)
            real(a, b)
        RA.os.rename = rename
        write_archive(root, "y", _Engine(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}), CONTROLLER,
                      evidence_store=None)
    assert _crash_in_child(die) == CRASH
    assert not old.exists() and len(list(root.glob(".replaced-run-y-*"))) == 1
    r = replay(root)
    assert r["restored"] and r["restored"][0]["archive"] == "run-y" and len(r["quarantined"]) == 1
    assert {p.name: p.read_bytes() for p in old.iterdir()} == before and r["ok"] and r["bound_positives"] == 1


def test_an_interrupted_write_of_the_earlier_writer_or_an_uncommitted_archive_is_quarantined_not_blocking(run):
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    good = _archive(run, "good")
    torn = root / "run-torn"                                        # the non-atomic writer died before archive.json
    torn.mkdir()
    (torn / "projections.jsonl").write_text('{"type": "task"')
    uncommitted = _archive(run, "uncommitted")                      # format 4 without its seal (the commit point)
    unseal(uncommitted)
    assert archive_problems(uncommitted) == ["not committed: a format 4 archive without its seal"]
    r = replay(root)
    assert sorted(q["archive"] for q in r["quarantined"]) == ["run-torn", "run-uncommitted"]
    assert not r["incomplete"] and r["archives"] == 1 and good.is_dir()
    assert not torn.exists() and not uncommitted.exists()
    reasons = {json.loads((root / q["moved_to"] / "QUARANTINED.json").read_text())["from"]:
               json.loads((root / q["moved_to"] / "QUARANTINED.json").read_text())["reason"] for q in r["quarantined"]}
    assert "no archive.json" in reasons["run-torn"] and "no seal" in reasons["run-uncommitted"]
    assert [x["handle"] for x in r["false_refusals"]] == [H]        # the good archive is still replayed (REGRESSION)


def test_a_failed_write_leaves_no_staging_and_keeps_the_old_archive(run):
    run.ev.append_evidence(_evidence(run.producer))
    root = run.tmp / "archive"
    old = _archive(run, "z")
    before = {p.name: p.read_bytes() for p in old.iterdir()}

    class Broken(_Protected):
        def read_body(self, principal, handle, *, purpose):
            raise OSError("protected store unreadable")
    with pytest.raises(OSError):
        write_archive(root, "z", _Engine(_rows()), PRJ, Broken({H: (_test_record(), BODY)}), CONTROLLER,
                      evidence_store=run.ev)
    assert {p.name: p.read_bytes() for p in old.iterdir()} == before
    assert sorted(p.name for p in root.iterdir()) == ["run-z"]
    with pytest.raises(ValueError):
        write_archive(root, "../escape", _Engine(_rows()), PRJ, None, CONTROLLER)


# -------------------------------------------------------------------------- 3. multi-criterion obligation records
def _crit_evidence(producer, eid, crit):  # noqa: F811
    rec = record(id=eid, level=2, obligation_id=OB, environment_digest=XENV,
                 subject={"requirement": {"id": REQ, "version": 2, "criterion_id": crit}, "source_commit": COMMIT,
                          "artifact_digests": ["sha256:" + "1" * 64]},
                 test_suite={"tier": 2, "suite_id": "protected", "digest": _suite((H, BODY))},
                 result={"outcome": "PASS", "details": "1/1", "logs_digest": "sha256:" + "6" * 64, "gaps": []})
    return producer.produce(rec)


def _multi_rows(*, sibling=True):
    ids = {OB: EID, **({f"{OB}#{CRIT2}": EID2} if sibling else {})}
    rows = _rows(attempt_ids=ids)
    rows[0]["data"]["acceptance_criteria"].append(
        {"id": CRIT2, "given": "a stored item", "when": "the client deletes it", "then": "it is gone"})
    return rows


def test_a_test_filed_under_a_sibling_criterion_resolves_against_its_own_criterion_record(run):
    """O covers AC1 (the criterion its results name: the obligation-key record) and AC2 (record O#AC2). A test filed
    under AC2 is bound by the O#AC2 record, not EXCLUDED because the O record names AC1."""
    run.ev.append_evidence(_crit_evidence(run.producer, EID, CRIT))
    run.ev.append_evidence(_crit_evidence(run.producer, EID2, CRIT2))
    d = _archive(run, "multi", rows=_multi_rows(), tests={H: ({**_test_record(), "criterion": CRIT2}, BODY)})
    assert archive_problems(d) == []
    ev = load(d)["evidence"]
    assert set(ev["records"]) == {EID, EID2} and ev["tests"][EID2]["problems"] == []
    c = _case(d)
    assert c["criterion"] == CRIT2 and c["evidence_ids"] == [EID2] and c["obligation_evidence_ids"] == [EID]
    assert c["evidence_authority"] == "PASS" and c["unbound"] == [] and c["classification"] == "REGRESSION"
    # the same test filed under AC1 keeps the obligation-key record
    d = _archive(run, "own", rows=_multi_rows(), tests={H: (_test_record(), BODY)})
    c = _case(d)
    assert c["evidence_ids"] == [EID] and c["evidence_authority"] == "PASS"


def test_a_sibling_criterion_without_its_own_record_is_still_not_a_positive(run, tmp_path):
    run.ev.append_evidence(_crit_evidence(run.producer, EID, CRIT))
    d = _archive(run, "nosib", rows=_multi_rows(sibling=False), tests={H: ({**_test_record(), "criterion": CRIT2},
                                                                           BODY)})
    c = _case(d)
    assert c["evidence_ids"] == [EID] and c["evidence_authority"] == "EXCLUDED"
    assert "another requirement version or criterion" in " ".join(c["unbound"])
    # an invalidation of the obligation's own evidence also reaches the sibling record's case
    run.ev.append_evidence(_crit_evidence(run.producer, EID2, CRIT2))
    _archive(run, "inv", rows=_multi_rows(), tests={H: ({**_test_record(), "criterion": CRIT2}, BODY)})
    c = _case(run.tmp / "archive" / "run-inv", [{"run": "inv", "evidence_ids": [EID], "reason": "vacuous",
                                                 "ref": "RM-43"}])
    assert c["evidence_ids"] == [EID2] and c["evidence_authority"] == "EXCLUDED"


# ------------------------------------------------------------------------------------------------- 4. vacuity
def _replay_checks():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import replay_checks
    return replay_checks


def test_a_replay_with_no_bound_positive_says_the_gate_is_vacuous(run, capsys):
    _archive(run, "absent")                                         # the evidence id is not in the store
    r = replay(run.tmp / "archive")
    assert r["ok"] and r["tests"] == 1 and r["bound_positives"] == 0 and r["vacuous"]
    assert r["authority"] == {"PASS": 0, "UNCONFIRMED": 1, "EXCLUDED": 0}
    s = public_summary(r)
    assert s["vacuous"] and s["bound_positives"] == 0
    assert _replay_checks().main([str(run.tmp / "archive")]) == 0                 # non-blocking ...
    out = capsys.readouterr().out
    assert RA.VACUOUS == "REPLAY GATE VACUOUS: 0 bound positives"
    assert "REPLAY GATE VACUOUS: 0 bound positives" in out and "REPLAY: PASS (VACUOUS)" in out      # ... but loud
    assert "REPLAY AUTHORITY: 0 bound positive case(s) (PASS authority) of 1 case(s)" in out
    assert _replay_checks().main([str(run.tmp / "none")]) == 0
    assert "REPLAY GATE VACUOUS: 0 bound positives" in capsys.readouterr().out


def test_a_replay_with_bound_positives_states_their_number_and_is_not_vacuous(run, monkeypatch, capsys):
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "bound")
    _accepting(monkeypatch)
    r = replay(run.tmp / "archive")
    assert r["ok"] and r["bound_positives"] == 1 and not r["vacuous"] and r["seals"] == {"SEALED": 1}
    assert _replay_checks().main([str(run.tmp / "archive")]) == 0
    out = capsys.readouterr().out
    assert "REPLAY AUTHORITY: 1 bound positive case(s) (PASS authority) of 1 case(s)" in out
    assert "VACUOUS" not in out and out.rstrip().endswith("REPLAY: PASS")
