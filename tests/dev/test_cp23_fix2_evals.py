"""Checkpoint 23 fix wave 2, area EVALS (impl/phase1-ws-a/cp23/pass2-evals.md).

1. F-EVALS-01 class, residuals R1/R2/R3 (P1, P0 before paid). The runner's archive inventory chain is MACed with the
   runner's seal key, readable by every process of the runner's OS account. Such a process rolled the chain back to its
   genuine genesis (R1), cut the regressing run's entries out of the honest chain and re-MACed it (R2), or rebuilt it
   after a wipe with an old genuine bootstrap and a self-made archive (R3): each erased root A's REGRESSION and got a
   gate pass recorded and accepted (probe /tmp/w23-p2-probe/evals/test_p2_f01_chain_rewrite.py: 3 passed on d6a8bcb).
   Fix: an external anchor. The gate pass (replay_gate.record_gate_pass, written by tools/replay_checks.py) requires
   the OWNER-SIGNED ARCHIVE CHAIN-HEAD CHECKPOINT of this runner and archive root (asmh-archive-chain-checkpoint/1,
   OWNER_APPROVER of the governance register, signed with tools/reviewer_cli.py archive-checkpoint over the REQUEST of
   replay_checks.py --checkpoint-request; bound to runner, root, seal key id, genesis hash, head position and hash,
   generation, max_tail, validity window <= 7 days, nonce) from the protected governance ref's list
   ($ASMH_ARCHIVE_CHECKPOINTS), and the current chain must EXTEND the latest signed head by at most max_tail entries.
   The paid gate fails closed until the owner signs one.

TRUST ANCHORS (owner standing rule) of the checkpoint check (replay_gate.archive_checkpoint_status):
* the checkpoint list ($ASMH_ARCHIVE_CHECKPOINTS): the workflow's copy of governance/archive-chain-checkpoints.json from
  governance/phase1-controls (protected ref, owner-writable); a path inside the dispatched checkout is refused;
* each record's signature: the owner's OWNER_APPROVER key on the governance register ($ASMH_REVIEWER_REGISTER, same
  trust path as every other owner act); only the owner can write a verifying record;
* runner identity (run_archive.runner_binding) and root digest: recomputed, never read from the chain or the record;
* the chain (entries, MAC, hash chain): runner-writable; trusted ONLY up to the signed head (the hash chain makes the
  signed head hash commit to the whole prefix); entries after the head (at most max_tail) are protected by the runner
  key only (residual, bounded by max_tail; max_tail 0 = the owner signs before every paid gate).
Probes here: ABSENT (no list, path inside checkout), EMPTY (empty list), OLDER COPY (chain rolled back to an older
signed head while a newer generation exists; an older list against a grown chain), ALTERED WITH ITS OWN METADATA
(re-MACed cut chain R2, rebuilt chain R3, edited checkpoint, checkpoint signed by a non-owner registered key),
ALTERNATE RUNNER/ROOT (a checkpoint bound to another runner or root never applies), plus EXPIRED.

2-6: see the sections below.
Synthetic SSH keys in a test register under tmp_path only; no runner key, no model call, no credential."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.evals import replay_gate as RG
from asmh.evals import run_archive as RA
from asmh.evals.run_archive import replay
from tests.dev.test_cp20_replay_authority import _archive, _evidence, run, seal_key  # noqa: F401 (fixtures)
from tests.dev.test_cp23_archive_roots import _bootstrap, _root_a_regressing, _write, owner  # noqa: F401
from tests.dev.test_cp22d_replay_gate import trusted  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]


def _rechain(entries):
    out = []
    for e in entries:
        e = {k: v for k, v in e.items() if k not in ("seq", "prev")}
        out.append({**e, "seq": len(out), "prev": RA._entry_hash(out[-1]) if out else RA.INVENTORY_GENESIS_PREV})
    return out


def _refused(r, *needles, gate="owner-signed checkpoint") -> str:
    """The replay's checkpoint is not ok, and no gate pass is recorded (nor accepted)."""
    cp = r["inventory"]["checkpoint"]
    assert not cp["ok"], cp
    text = "; ".join(cp["problems"])
    for n in needles:
        assert n in text, text
    with pytest.raises(RG.ReplayGateError, match=gate):
        RG.record_gate_pass(r, commit=RG.checkout_commit(ROOT))
    with pytest.raises(RG.ReplayGateError):
        RG.require_gate_pass(repo=ROOT)
    return text


def _passes(r) -> dict:
    assert r["inventory"]["checkpoint"]["ok"], r["inventory"]["checkpoint"]
    rec = RG.record_gate_pass(r, commit=RG.checkout_commit(ROOT))
    assert RG.require_gate_pass(repo=ROOT) == rec and rec["checkpoint"]["id"] == r["inventory"]["checkpoint"]["id"]
    return rec


def _honest(run, owner) -> Path:
    """Root A with its regressing archive a1 and an honest later archive b1; the owner's checkpoint of that head."""
    a = _root_a_regressing(run, owner)
    _write(a, "b1", run, evidence=False)
    owner.checkpoint(a)
    return a


# ------------------------------------------------------------------------- 1. reviewer's residuals R1 / R2 / R3
def test_R1_rollback_to_the_genuine_genesis_is_refused_by_the_signed_head(run, owner):
    a = _honest(run, owner)
    key, _ = RA._seal_key(create=False)
    entries = RA.inventory_state(a)["_inv"]["entries"]
    head = RA._write_inventory(key, [entries[0]])          # also rewrites the witness
    RA._write_head(a, key, head)
    shutil.rmtree(a / "run-a1")
    shutil.rmtree(a / "run-b1")
    r = replay(a, trust=owner.trust)
    assert r["ok"] and r["inventory"]["owner_authorized"]   # the runner-local checks alone are fooled (R1) ...
    _refused(r, "CHECKPOINT_MISMATCH", "does not extend")    # ... the owner's signed head is not


def test_R2_cutting_the_regressing_commit_and_re_macing_is_refused(run, owner):
    a = _honest(run, owner)
    key, _ = RA._seal_key(create=False)
    entries = RA.inventory_state(a)["_inv"]["entries"]
    kept = _rechain([e for e in entries if e.get("run") != "a1"])
    RA._write_head(a, key, RA._write_inventory(key, kept))
    shutil.rmtree(a / "run-a1")
    r = replay(a, trust=owner.trust)
    assert r["ok"] and r["history"] == RA.HISTORY and r["inventory"]["owner_authorized"]
    _refused(r, "CHECKPOINT_MISMATCH")


def test_R3_wipe_and_rebuild_with_an_old_genuine_bootstrap_is_refused(run, owner, tmp_path):
    a = run.tmp / "archive"
    old = owner.sign(RA.owner_op_request("first_bootstrap", a), decided_at="2026-01-01T00:00:00Z",
                     expires_at="2026-01-01T12:00:00Z")
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "a1")
    assert not replay(a, trust=owner.trust)["ok"]
    owner.checkpoint(a)
    stash = tmp_path / "stash"
    stash.mkdir()
    for d in a.glob("run-*"):
        shutil.move(str(d), stash / d.name)
    for f in (RA.seal_key_path(), RA.inventory_path(), RA.witness_path(), a / RA.INVENTORY_HEAD, a / RA.LEGACY_MANIFEST):
        if os.path.lexists(f):
            os.unlink(f)
    key, _ = RA._seal_key(create=True)
    inv = RA._append(key, {"entries": []}, {"op": "genesis", "by": "owner", "root": RA._root_id(a),
                                            "authorization": old})
    inv["entries"][0]["at"] = "2026-01-01T06:00:00Z"
    RA._write_head(a, key, RA._write_inventory(key, inv["entries"]))
    _write(a, "self-made", run, evidence=False)
    r = replay(a, trust=owner.trust)
    assert r["ok"] and r["history"] == RA.HISTORY
    _refused(r, "CHECKPOINT_MISMATCH", "another seal key or genesis")


def test_the_reviewers_probe_without_any_checkpoint_fails_closed(run, owner, monkeypatch):
    """The probe as written (no checkpoint signed at all): the paid gate fails closed (ABSENT)."""
    monkeypatch.delenv(RG.CHECKPOINTS_ENV, raising=False)
    a = _root_a_regressing(run, owner)
    key, _ = RA._seal_key(create=False)
    entries = RA.inventory_state(a)["_inv"]["entries"]
    RA._write_head(a, key, RA._write_inventory(key, [entries[0]]))
    shutil.rmtree(a / "run-a1")
    r = replay(a, trust=owner.trust)
    _refused(r, "NO_CHECKPOINT", "absent or empty")


# ------------------------------------------------------------------------- 1. positive control and the 5 cases
def test_gate_passes_on_exactly_the_signed_head_and_within_max_tail(run, owner):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)                   # no bound positive: the replay passes
    owner.checkpoint(a)                                     # max_tail 0
    r = replay(a, trust=owner.trust)
    assert r["ok"] and r["inventory"]["checkpoint"]["tail"] == 0
    rec = _passes(r)
    assert rec["checkpoint"]["generation"] == 1
    _write(a, "x2", run, evidence=False)                   # 2 more entries (prepare, commit) past the signed head
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_STALE", "grew 2 entries")
    owner.checkpoint(a, max_tail=4)                         # generation 2, same head as now
    _write(a, "x3", run, evidence=False)
    r = replay(a, trust=owner.trust)
    assert r["inventory"]["checkpoint"]["tail"] == 2 and r["inventory"]["checkpoint"]["generation"] == 2
    _passes(r)


def test_absent_and_empty_and_inside_checkout_lists_are_refused(run, owner, monkeypatch, tmp_path):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    monkeypatch.delenv(RG.CHECKPOINTS_ENV, raising=False)
    _refused(replay(a, trust=owner.trust), "NO_CHECKPOINT")                     # ABSENT (no env)
    monkeypatch.setenv(RG.CHECKPOINTS_ENV, str(tmp_path / "missing.json"))
    _refused(replay(a, trust=owner.trust), "NO_CHECKPOINT")                     # ABSENT (no file)
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": []}))
    monkeypatch.setenv(RG.CHECKPOINTS_ENV, str(empty))
    _refused(replay(a, trust=owner.trust), "NO_CHECKPOINT")                     # EMPTY
    empty.write_text("")
    _refused(replay(a, trust=owner.trust), "NO_CHECKPOINT")                     # EMPTY file
    rec = owner.checkpoint_record(a)
    recs, probs = RG.governance_checkpoints(ROOT / "governance" / "archive-chain-checkpoints.json", checkout=ROOT)
    assert recs is None and "inside the dispatched checkout" in probs[0]       # ALTERNATE PATH (dispatched ref)
    assert RG.archive_checkpoint_status([rec], RA.inventory_state(a)["_inv"]["entries"], runner=RA.runner_binding(),
                                        root=RA._rid_digest(RA._root_id(a)), key_id=RA._key_id(RA._seal_key(
                                            create=False)[0]), trust=owner.trust)["ok"]   # the same record, valid


def test_an_older_checkpoint_never_anchors_while_a_newer_one_exists(run, owner):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    owner.checkpoint(a)                                     # generation 1 at head h1
    key, _ = RA._seal_key(create=False)
    h1_entries = list(RA.inventory_state(a)["_inv"]["entries"])
    _write(a, "x2", run, evidence=False)
    owner.checkpoint(a)                                     # generation 2 at head h2
    assert _passes(replay(a, trust=owner.trust))["checkpoint"]["generation"] == 2
    # OLDER COPY: roll the chain back to the generation-1 head (which it extends exactly): generation 2 is the anchor
    RA._write_head(a, key, RA._write_inventory(key, h1_entries))
    shutil.rmtree(a / "run-x2")
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_MISMATCH", "generation 2")


def test_an_older_list_against_a_grown_chain_is_stale_and_an_expired_checkpoint_is_refused(run, owner, monkeypatch):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    owner.checkpoint(a, decided_at="2026-01-01T00:00:00Z", expires_at="2026-01-02T00:00:00Z")
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_EXPIRED")
    old = owner.checkpoints.read_text()
    owner.checkpoint(a)
    _passes(replay(a, trust=owner.trust))
    _write(a, "x2", run, evidence=False)
    owner.checkpoints.write_text(old)                       # an older copy of the list
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_EXPIRED")


def test_forged_altered_and_non_owner_checkpoints_are_refused(run, owner):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    rec = owner.checkpoint(a)
    data = json.loads(owner.checkpoints.read_text())
    forged = json.loads(json.dumps(rec))
    forged["body"]["max_tail"] = 64                         # ALTERED (its confirmation phrase recomputed too)
    forged["body"]["generation"] = 9
    forged["confirmation"]["phrase"] = RG.checkpoint_phrase(forged["body"])
    owner.checkpoints.write_text(json.dumps({**data, "checkpoints": data["checkpoints"] + [forged]}))
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_REFUSED", "signature refused")
    dev = owner.checkpoint_record(a, cred_=owner.dev, generation=10)   # a registered key of another role
    owner.checkpoints.write_text(json.dumps({**data, "checkpoints": data["checkpoints"] + [dev]}))
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_REFUSED", "not the owner's OWNER_APPROVER")
    owner.checkpoints.write_text(json.dumps(data))
    _passes(replay(a, trust=owner.trust))
    # no register: no owner signature can be verified (fail closed)
    _refused(replay(a, trust=None), "CHECKPOINT_REFUSED", "no reviewer register", gate="no gate pass")


def test_another_runners_or_roots_checkpoint_never_applies(run, owner, monkeypatch, tmp_path):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    req = RA.checkpoint_request(a)
    other_runner = json.loads(json.dumps(req))
    other_runner["binding"]["runner"] = "sha256:" + "1" * 64
    owner.checkpoint(a, request=other_runner)
    _refused(replay(a, trust=owner.trust), "NO_CHECKPOINT", "another runner or root")
    other_root = json.loads(json.dumps(req))
    other_root["binding"]["root"] = RA._rid_digest(str(tmp_path / "elsewhere"))
    owner.checkpoints.unlink()
    owner.checkpoint(a, request=other_root)
    _refused(replay(a, trust=owner.trust), "NO_CHECKPOINT")
    # the same runner moved to another witness location is another runner (recomputed binding, never read)
    owner.checkpoints.unlink()
    owner.checkpoint(a)
    _passes(replay(a, trust=owner.trust))
    monkeypatch.setenv(RA.WITNESS_ENV, str(tmp_path / "other-state" / RA.WITNESS))
    r = replay(a, trust=owner.trust)
    assert not r["inventory"]["checkpoint"]["ok"]


def test_a_gate_pass_record_without_a_checkpoint_is_not_accepted(run, owner):
    """A gate pass written before this fix (no checkpoint binding) is never accepted by a paid entry point."""
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    owner.checkpoint(a)
    rec = _passes(replay(a, trust=owner.trust))
    key, _ = RA._seal_key(create=False)
    body = {k: v for k, v in rec.items() if k not in ("mac", "checkpoint")}
    RA._write(RG.gate_pass_path(), json.dumps({**body, "mac": RA._mac(key, body)}))
    with pytest.raises(RG.ReplayGateError, match="not anchored by an owner-signed archive chain checkpoint"):
        RG.require_gate_pass(repo=ROOT)


# ------------------------------------------------------------------------ 1. the owner's tools (CLI and dry run)
def _cli():
    sys.path.insert(0, str(ROOT / "tools"))
    import reviewer_cli
    return reviewer_cli


def _rc():
    sys.path.insert(0, str(ROOT / "tools"))
    import replay_checks
    return replay_checks


def test_checkpoint_request_and_reviewer_cli_archive_checkpoint(run, owner, tmp_path, monkeypatch, capsys):
    from asmh.core.api import PolicyDenied
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    assert _rc().main(["--checkpoint-request", str(a)]) == 0
    out = capsys.readouterr().out
    req = json.loads(out[out.index("{"):])
    assert req == {**RA.checkpoint_request(a), "extends": req["extends"]} and not req["extends"]["ok"]
    rf = tmp_path / "req.json"
    rf.write_text(json.dumps(req))
    with pytest.raises(PolicyDenied):
        _cli().archive_checkpoint(owner.dev, req, generation=1, max_tail=0, reason="r", ref="x",
                                  confirm=lambda s: "")
    cli = _cli()
    monkeypatch.setattr(cli, "load_credential", lambda p: owner.cred)
    seen = []

    def confirm(summary):
        seen.append(summary)
        return summary.rsplit("Type exactly: ", 1)[1].strip()
    out_f = tmp_path / "signed.json"
    # cp23 pass 3 P3-ER-01: the CLI reads the owner's own governance checkpoint list and register (here: none yet)
    owner.checkpoints.parent.mkdir(parents=True, exist_ok=True)
    owner.checkpoints.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": []}))
    assert cli.main(["archive-checkpoint", "--credential-file", str(tmp_path / "c"), "--request", str(rf),
                     "--generation", "1", "--reason", "after replay run 1", "--ref", "cp23-fix2",
                     "--checkpoints", str(owner.checkpoints), "--register", str(owner.reg),
                     "--out", str(out_f)], confirm=confirm) == 0
    assert "does NOT extend a verified earlier checkpoint" in seen[0]
    signed = json.loads(out_f.read_text())
    assert not RG.checkpoint_signature_problems(signed, owner.trust)
    assert signed["body"]["nonce"] and signed["body"]["binding"]["head"] == RA.inventory_state(a)["head"]
    owner.checkpoints.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": [signed]}))
    monkeypatch.setenv(RG.CHECKPOINTS_ENV, str(owner.checkpoints))
    assert _rc().main([str(a)]) == 0
    out = capsys.readouterr().out
    assert "REPLAY CHECKPOINT: the archive chain extends the owner's signed head (generation 1" in out
    assert "REPLAY: PASS" in out
    # a wrong typed phrase signs nothing
    with pytest.raises(Exception, match="did not confirm this exact checkpoint"):
        cli.archive_checkpoint(owner.cred, req, generation=2, max_tail=0, reason="r", ref="x", confirm=lambda s: "no",
                               checkpoints=[signed], trust=owner.trust)


# ------------------------------------------------------------------- 4. P2-EVALS-03: requirement rows without kind
# What it trusts: the archived requirement rows (sealed with the archive, committed by digest in the inventory, so
# anchored by the owner's checkpoint up to its head). K5 requirement.schema.json requires kind and statement (no
# default): a row without them cannot be routed by the current check; it is LEGACY_UNROUTABLE (listed, non-blocking,
# never a bound positive), never a REGRESSION of that check and never a positive either.
def test_the_shared_fixture_is_k5_conforming_and_d_criterion_texts_carry_the_binding(run):
    from tests.dev.test_cp20_replay_authority import CRIT, PRJ, REQ, _rows
    req = next(r for r in _rows() if r["entity_type"] == "requirement")["data"]
    assert req["kind"] in ("BUSINESS", "FUNCTIONAL", "NON_FUNCTIONAL") and req["statement"].strip()
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "k5")
    assert RA._criteria(RA.load(d)["rows"], PRJ)[CRIT]["requirement"]["kind"] == "FUNCTIONAL"
    assert RA._criteria(RA.load(d)["rows"], PRJ)[CRIT]["requirement"]["id"] == REQ


def test_an_archived_requirement_without_kind_is_legacy_unroutable_not_a_regression(run, owner, capsys):
    from tests.dev.test_cp20_replay_authority import _rows
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    rows = _rows()
    for r in rows:
        if r["entity_type"] == "requirement":
            r["data"].pop("kind", None)
            r["data"].pop("statement", None)
    _archive(run, "legacy", rows=rows)
    r = replay(a, trust=owner.trust)
    case = r["runs"][0]["tests"][0]
    assert case["classification"] == "LEGACY_UNROUTABLE" and "K5 kind/statement" in case["why"]
    assert case["evidence_authority"] == "UNCONFIRMED" and not case["bound_positive"] and not case["gate_bound_positive"]
    assert r["ok"] and r["false_refusals"] == [] and r["bound_positives"] == 0 and r["vacuous"]
    owner.checkpoint(a)
    assert _rc().main([str(a)]) == 0
    out = capsys.readouterr().out
    assert "LEGACY_UNROUTABLE 1 case(s)" in out and "REPLAY GATE VACUOUS" in out
    # control: the same archive with the K5 fields is replayed by the current checks (here: a REGRESSION)
    _archive(run, "current")
    r = replay(a, trust=owner.trust)
    assert [(x["run"], x["classification"]) for x in r["false_refusals"]] == [("current", "REGRESSION")]


# -------------------------------------------------------------- 5. P2-EVALS-04: a reader that returns no events
# What it trusts: D's evidence_tests over the run's event log (written by the controller) and the run's committed
# attempt projections (the same store). An empty read for evidence an attempt projection lists, or an event log that
# yields nothing at all for a run holding verified evidence, is a reader/store failure: BINDING_UNREADABLE, the archive
# is ARCHIVE_INCOMPLETE and blocks (never UNCONFIRMED and a VACUOUS pass). Archives written before this check are
# recognised at replay time from their archived binding and projections.
def test_an_empty_event_log_makes_the_archive_incomplete_never_a_vacuous_pass(run, owner):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "nolog", logged=False)                # the reader returns no events (no exception)
    probs = RA.archive_problems(d)
    assert any("could not be read when the archive was written" in p for p in probs), probs
    b = json.loads((d / "evidence.json").read_text())["tests"]
    assert all(x["problems"][0].startswith(RA.BINDING_UNREADABLE) for x in b.values())
    r = replay(a, trust=owner.trust)
    assert not r["ok"] and [x["archive"] for x in r["incomplete"]] == ["run-nolog"]


def test_a_reader_that_sees_other_events_but_not_the_attempt_is_incomplete(run, owner):
    from tests.dev.test_cp20_replay_authority import PRJ, H, BODY, _Engine, _Protected, _rows, _test_record
    from asmh.evals.run_archive import write_archive
    from asmh.verify.api import CONTROLLER

    class _OtherEvents(_Engine):                            # the log holds the attempt, but it lists no evidence
        def iter_events(self):
            log = _Engine([dict(r, data=dict(r["data"], evidence_ids={}))
                           if r["entity_type"] == "record:verification_attempt" else r for r in _rows()])
            events = list(log.iter_events())
            assert events                                   # not an empty read: the reader sees the attempt
            return iter(events)
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    d = write_archive(a, "other", _OtherEvents(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}), CONTROLLER,
                      evidence_store=run.ev)
    b = json.loads((d / "evidence.json").read_text())["tests"]
    assert all("committed attempt projection(s)" in x["problems"][0] for x in b.values()), b
    assert any("could not be read" in p for p in RA.archive_problems(d))
    assert not replay(a, trust=owner.trust)["ok"]


def test_an_archive_written_before_the_check_with_a_silent_read_is_incomplete_at_replay(run, owner):
    from tests.dev.test_cp20_replay_authority import reseal
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "old", logged=False)
    ev = json.loads((d / "evidence.json").read_text())
    for b in ev["tests"].values():                          # what d6a8bcb recorded for the same silent read
        b["problems"] = [p for p in b["problems"] if not p.startswith(RA.BINDING_UNREADABLE)]
        assert any("listed by 0 verification attempts" in p for p in b["problems"])
    (d / "evidence.json").write_text(json.dumps(ev))
    reseal(d)
    probs = RA.archive_problems(d)
    assert any("names no verification attempt, but the archived attempt projections list" in p for p in probs), probs
    r = replay(a, trust=owner.trust)
    assert not r["ok"] and [x["archive"] for x in r["incomplete"]] == ["run-old"]


def test_control_a_logged_attempt_is_bound_and_replayed(run, owner):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "logged")
    assert RA.archive_problems(d) == []
    r = replay(a, trust=owner.trust)
    assert r["bound_positives"] == 1 and [x["classification"] for x in r["false_refusals"]] == ["REGRESSION"]


# ---------------------------------------------------------- 2. P2-EVALS-01: planted bytecode and the interpreter pin
# What it trusts: the committed pin (governance/interpreter-pin.txt, owner-reviewed) whose manifest now covers EVERY
# file of the pinned roots, bytecode caches included; the installation bytes are compared, never trusted (root-owned
# for the system Python; runner-user-writable for a standalone one). The gate and the paid steps never load a cache
# of the installation: after the pin check they set -B and a fresh private pycache_prefix (execution_gate
# fresh_bytecode, execution_identity.isolate_bytecode). Probes: a planted .pyc stamped with its source's mtime and size
# (ALTERED WITH ITS OWN METADATA) is refused by the shell verifier and in-process; the same .pyc consistently re-pinned
# (forged pin on the dispatched branch: the N2-06 class, read from the checkout) is still never loaded by the gate's
# fetch run without -X pycache_prefix. ABSENT/EMPTY/OLDER/ALTERNATE pins: tests/dev/test_cp23_interpreter_pin.py.
from tests.dev.test_cp23_interpreter_pin import (_git, gate, pin_entry, pin_text, shell_step, w, world,  # noqa: E402,F401
                                                 WHEELS)


def _plant_pyc(w, marker: Path) -> Path:
    src = w.stdlib / "json" / "__init__.py"
    code = ("import os, marshal, importlib.util as u, sys\n"
            "src, marker = sys.argv[1], sys.argv[2]\nst = os.stat(src)\n"
            "evil = open(src).read() + '\\nimport posix as _p\\n_fd = _p.open(%r, _p.O_CREAT | _p.O_WRONLY | "
            "_p.O_APPEND, 0o644)\\n_p.write(_fd, b\"planted pyc ran\\\\n\")\\n_p.close(_fd)\\n' % marker\n"
            "data = bytearray(u.MAGIC_NUMBER) + (0).to_bytes(4, 'little') + (int(st.st_mtime) & 0xFFFFFFFF)"
            ".to_bytes(4, 'little') + (st.st_size & 0xFFFFFFFF).to_bytes(4, 'little') + "
            "marshal.dumps(compile(evil, src, 'exec'))\n"
            "p = os.path.join(os.path.dirname(src), '__pycache__', '__init__.cpython-312.pyc')\n"
            "tmp = p + '.tmp'\nopen(tmp, 'wb').write(data)\nos.replace(tmp, p)\nprint(p)\n")
    out = subprocess.run([str(w.exe), "-I", "-S", "-B", "-c", code, str(src), str(marker)], capture_output=True,
                         text=True, check=True).stdout.strip()
    return Path(out)



@pytest.fixture
def pyc(w):
    p = w.stdlib / "json" / "__pycache__" / "__init__.cpython-312.pyc"
    saved = p.read_bytes() if p.exists() else None
    yield p
    if saved is None:
        p.unlink(missing_ok=True)
    else:
        tmp = p.with_name(p.name + ".restore")
        tmp.write_bytes(saved)
        os.replace(tmp, p)


def test_a_planted_stdlib_pyc_is_refused_by_the_shell_verifier_and_in_process(w, pyc):
    marker = w.base / "PLANTED_pyc"
    assert shell_step(w).returncode == 0                   # positive control
    _plant_pyc(w, marker)
    s = shell_step(w)
    assert s.returncode == 1 and "differs from its pin" in s.stderr, (s.stdout, s.stderr)
    probs, entry = IP_check(w)
    assert entry is not None and any("differs from its pin" in p for p in probs), probs
    r = gate(w)
    assert r.returncode == 1 and "differs from its pin" in r.stderr, r.stderr[-1500:]
    f = subprocess.run([str(w.python), "-I", "-S", "tools/execution_gate.py", "fetch", "--wheels", str(WHEELS)],
                       cwd=w.checkout, capture_output=True, text=True, timeout=600)
    assert f.returncode == 1 and "differs from its pin" in f.stderr, f.stderr[-1500:]
    assert not marker.exists(), marker.read_text()


def IP_check(w):
    from asmh.evals import interpreter_pin as IP
    return IP.check_running(str(w.checkout), executable=str(w.exe))


def test_even_a_re_pinned_planted_pyc_is_never_loaded_by_the_gate_or_its_fetch(w, pyc):
    """CONSISTENT FORGERY: the pyc planted AND the checkout's pin rewritten to match (the dispatched-ref pin is the
    N2-06 class); the gate's processes still never read a bytecode cache of the installation."""
    marker = w.base / "PLANTED_pyc"
    _plant_pyc(w, marker)
    w.pin.write_text(pin_text(pin_entry(str(w.exe), "copied-cpython")))
    _git(w.checkout, "commit", "--allow-empty", "-qam", "forged re-pin")
    try:
        assert shell_step(w).returncode == 0
        f = subprocess.run([str(w.python), "-I", "-S", "tools/execution_gate.py", "fetch", "--wheels", str(WHEELS)],
                           cwd=w.checkout, capture_output=True, text=True, timeout=600)
        assert f.returncode == 0, f.stderr[-1500:]
        r = gate(w)
        assert r.returncode == 0, r.stderr[-1500:]
        assert not marker.exists(), marker.read_text()      # pre-fix: "planted pyc ran ... fetch"
        # control: an un-isolated start of the same interpreter does load it (the plant is real)
        subprocess.run([str(w.python), "-I", "-S", "-c", "import json"], check=True)
        assert marker.exists()
    finally:
        _git(w.checkout, "reset", "-q", "--hard", "HEAD~1")


def test_the_manifest_covers_bytecode_caches_and_the_shell_digest_matches(w):
    from asmh.evals import interpreter_pin as IP
    body, n, probs = IP.manifest([str(w.py)])
    assert b"/__pycache__/" in body and not probs
    sh = subprocess.run(["sh", "-c", IP.manifest_shell(), "sh", str(w.py)], capture_output=True, text=True,
                        check=True).stdout.split()[0]
    assert sh == IP.manifest_sha256([str(w.py)])[0]
    assert "__pycache__ -prune" not in Path(ROOT / "tools" / "verify_interpreter_pin.sh").read_text()


def test_the_replays_k5_kind_set_is_ds_and_the_schemas():
    from asmh.verify.capabilities import REQUIREMENT_KINDS
    schema = json.loads((ROOT / "asmh" / "schemas" / "k5" / "entities" / "requirement.schema.json").read_text())
    assert set(RA.K5_REQUIREMENT_KINDS) == set(REQUIREMENT_KINDS) == set(schema["properties"]["kind"]["enum"])
    assert {"kind", "statement"} <= set(schema["required"])
