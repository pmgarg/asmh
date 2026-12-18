"""Checkpoint 23 full review, area EVALS: F-EVALS-03 (the archive/replay regression evidence was red, and the replay
path disagreed with the live checks), F-EVALS-01 (an owner record embedded in the archive inventory was verified by
signature only at replay time), F-EVALS-05 (the paid gate's runner state shared with other accounts or free jobs).

F-EVALS-03 root causes (two, both production):
  * cp23 B1 made D's ``attempts_of`` read the OPENED payload (``Event.payload``). ``run_archive._test_bindings`` turned
    the reader's exception into a binding *problem*, so every case became UNCONFIRMED and the replay passed VACUOUS
    (fail open). Now a binding READ failure is ``BINDING_UNREADABLE`` and the archive is ARCHIVE_INCOMPLETE (blocks).
    The builder's test double now yields the production ``Event`` type (tests/dev/test_cp20_replay_authority.py).
  * CP22-05 made D's route check refuse a criterion text without its requirement {id, version} binding when the
    design pins requirement versions; ``run_archive._criteria`` was a private copy of D's ``criteria_texts`` without
    the binding, so every real case replayed as a ``route`` REGRESSION (the composed [sqlite] failure). The replay now
    calls D's ``criteria_texts`` itself.

TRUST-ANCHOR RULE (owner standing rule). What the checks here trust, and who can write it:
  * the owner's OWNER_APPROVER signature, verified against the reviewer register of the PROTECTED governance ref
    ($ASMH_REVIEWER_REGISTER): only the owner can sign.
  * the inventory chain, its witness and the gate pass: MACed with the runner's seal key; any process of the runner's
    OS account can write them (the reason F-EVALS-05 requires a separate account).
  * ``runner_binding()`` (seal key and witness locations, host name): recomputed, never read from the chain.
  Since CP22-04 the embedded owner record is now re-verified at EVERY replay against the entry it sits in
  (op, runner, root, the exact chain state before it, items, window at the entry's time, single use), and an empty
  history passes the gate only while its root of trust is current. Probes below:
  ABSENT (no authorization) / EMPTY (an empty record) -> no root of trust; OLDER COPY (a genuine record of THIS
  runner and root, reused after a wipe outside its window) -> refused at the gate; CONSISTENT FORGERY (a fresh
  key + genesis + a copied genuine record; a retire entry carrying a copied record of another operation, both
  re-MACed with the runner key as the attacker could) -> not owner-authorized; ALTERNATE ROOT/RUNNER (a record
  signed for another root or runner) -> refused.
  OPEN (needs an anchor outside the runner account, recorded in CR-DRAFT-cp23-FEVALS-archive-authority.md): a
  genuine first bootstrap of
  THIS runner and root reused within its own 24 h window, or a chain rebuilt with self-made archives after a wipe
  (history then not empty), cannot be told apart from the honest chain by runner-local state alone; F-EVALS-05's
  separate OS account for the paid runner is what keeps branch-code jobs from writing that state.
  CORRECTION (cp23 fix wave 2, pass 2 R1/R2/R3): "OLDER COPY -> refused at the gate" held only while the history was
  empty; one self-made archive (R3), a rollback within the window (R1) or a cut re-MACed chain (R2) passed. The class
  is now closed by the owner-signed archive chain-head checkpoint the gate requires
  (tests/dev/test_cp23_fix2_evals.py); this file's tests keep checking the per-entry owner-record binding.

Synthetic SSH keys under tmp_path (the repo's test helpers); no network, no model call, no real runner state."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

import asmh.verify.api as VAPI
from asmh.evals import replay_gate as RG
from asmh.evals import run_archive as RA
from asmh.evals.replay_gate import ReplayGateError
from asmh.evals.run_archive import load, replay, write_archive
from asmh.verify.capabilities import criteria_mapping_problem
from asmh.verify.api import CONTROLLER
from tests.dev import test_cp20_replay_authority as T20
from tests.dev.test_cp20_replay_authority import (CRIT, H, PRJ, REQ, BODY, _archive, _evidence, _Protected, _rows,
                                                  _test_record, reseal, run, seal_key)  # noqa: F401
from tests.dev.test_cp22d_replay_gate import trusted  # noqa: F401 (fixture: identity check stubbed)
from tests.dev.test_cp23_archive_roots import _main, _root_a_regressing, owner  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------------------------------------- F-EVALS-03
class _PreB1Engine(T20._Engine):
    """Events of the shape the builder's double had: an envelope and no ``payload`` attribute (the reader fails)."""

    def iter_events(self):
        from types import SimpleNamespace
        return iter(SimpleNamespace(envelope=e.envelope) for e in super().iter_events())


def test_a_binding_read_failure_makes_the_archive_incomplete_never_a_vacuous_pass(run):
    run.ev.append_evidence(_evidence(run.producer))
    d = write_archive(run.tmp / "archive", "rf", _PreB1Engine(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}),
                      CONTROLLER, evidence_store=run.ev)
    probs = RA.archive_problems(d)
    assert any("could not be read when the archive was written" in p for p in probs), probs
    r = replay(run.tmp / "archive")
    assert not r["ok"] and [x["archive"] for x in r["incomplete"]] == ["run-rf"], r["incomplete"]
    assert r["bound_positives"] == 0 and r["false_refusals"] == []


def test_an_archive_written_before_the_marker_with_an_unread_binding_is_incomplete_too(run):
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "old")
    ev = json.loads((d / "evidence.json").read_text())
    for b in ev["tests"].values():                    # what 59e8ba2 recorded for the same reader failure
        b.update(attempt_id=None, tests=[], suite={},
                 problems=["the test binding could not be read (AttributeError)"])
    (d / "evidence.json").write_text(json.dumps(ev))
    reseal(d)
    r = replay(run.tmp / "archive")
    assert not r["ok"] and [x["archive"] for x in r["incomplete"]] == ["run-old"]


def test_the_replay_gives_the_current_analysis_ds_criterion_texts_with_their_requirement_binding(run, monkeypatch):
    """CP22-05 at replay: the design pins requirement versions, so a criterion text without its {id, version} binding
    is refused by the route check (the composed [sqlite] failure). The replay hands the analysis D's own texts."""
    rows = _rows()
    for r in rows:
        if r["entity_type"] == "record:design_compilation":
            r["data"]["content"]["requirement_versions"] = [{"id": REQ, "version": 2}]
    seen = []

    def analyse(rec, body, ob, comp, **kw):
        seen.append(criteria_mapping_problem({**ob, "criteria": [CRIT]}, comp, kw["criteria_texts"]))
        return {"ok": True, "checks": {"operation": {"ok": True, "detail": ""}}}
    monkeypatch.setattr(VAPI, "analyse_test", analyse)
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "crit", rows=rows)
    r = RA.replay_archive(load(d))
    assert seen == [None], seen
    assert [t["classification"] for t in r["tests"]] == ["ACCEPTED"]
    # a stale requirement's criteria are not current texts (same set as D's criteria_texts)
    stale = [dict(x, data=dict(x["data"], stale=True)) if x["type"] == "requirement" else x for x in load(d)["rows"]]
    assert RA._criteria(stale, PRJ) == {}
    assert RA._criteria(load(d)["rows"], PRJ)[CRIT]["requirement"] == {
        "id": REQ, "version": 2, "kind": "FUNCTIONAL", "statement": "The service returns a stored item to the client.",
        "quality_characteristic": None, "target": None}


# ------------------------------------------------------------------------------------------------- F-EVALS-01
def _wipe_and_genesis(a: Path, stash: Path, authorization, *, at: str | None = None) -> None:
    """The attacker (runner-user file writes, no owner key): move root A's archives away, delete the authority state,
    write a fresh key and a genesis carrying ``authorization`` (optionally with a back-dated entry time)."""
    stash.mkdir(exist_ok=True)
    for d in a.glob("run-*"):
        shutil.move(str(d), stash / d.name)
    for f in (RA.seal_key_path(), RA.inventory_path(), RA.witness_path(), a / RA.INVENTORY_HEAD,
              a / RA.LEGACY_MANIFEST):
        if os.path.lexists(f):
            os.unlink(f)
    key, why = RA._seal_key(create=True)
    assert key, why
    e = {"op": "genesis", "by": "owner", "root": RA._root_id(a), "authorization": authorization}
    inv = RA._append(key, {"entries": []}, e)
    if at is not None:                                 # the attacker writes the chain: any entry time it likes
        inv["entries"][0]["at"] = at
        inv = {**inv, "head": RA._write_inventory(key, inv["entries"])}
    RA._write_head(a, key, inv["head"])


def _other_runner_record(owner, op="first_bootstrap"):
    return owner.sign({"op": op, "binding": {"runner": "sha256:" + "1" * 64, "root": "sha256:" + "2" * 64,
                                             "root_name": "some-other-runner", "inventory": None, "witness": None}},
                      decided_at="2025-01-01T00:00:00Z", expires_at="2025-01-01T01:00:00Z")


def test_a_forged_genesis_with_another_runners_expired_owner_record_is_no_root_of_trust(run, owner, tmp_path):
    a = _root_a_regressing(run, owner)
    _wipe_and_genesis(a, tmp_path / "stash", _other_runner_record(owner))
    r = replay(a, trust=owner.trust)
    assert not r["inventory"]["owner_authorized"], r["inventory"]
    assert any("another runner" in p for p in r["inventory"]["authorization_problems"])
    with pytest.raises(ReplayGateError, match="no owner-signed root of trust"):
        RG.record_gate_pass(r, commit=RG.checkout_commit(ROOT))
    assert not RG.gate_pass_path().exists()


def test_the_same_forgery_through_the_workflow_step_replay_checks_records_no_gate_pass(run, owner, tmp_path, trusted,
                                                                                      capsys):
    a = _root_a_regressing(run, owner)
    _wipe_and_genesis(a, tmp_path / "stash", _other_runner_record(owner))
    rc, _out = _main(capsys, a)
    assert rc != 0 and not RG.gate_pass_path().exists()


def test_absent_and_empty_authorizations_are_no_root_of_trust(run, owner, tmp_path):
    a = _root_a_regressing(run, owner)
    for n, auth in enumerate((None, {})):
        _wipe_and_genesis(a, tmp_path / f"stash{n}", auth)
        r = replay(a, trust=owner.trust)
        assert not r["inventory"]["owner_authorized"]


def test_a_genuine_bootstrap_of_this_runner_reused_after_a_wipe_outside_its_window_never_opens_the_gate(run, owner,
                                                                                                    tmp_path):
    """OLDER COPY: the owner's real first bootstrap of THIS runner and root (e.g. from the dispatched ref's history),
    expired, reused with a back-dated genesis: the chain verifies, but an empty history passes the gate only while
    its root of trust is current."""
    a = run.tmp / "archive"
    old = owner.sign(RA.owner_op_request("first_bootstrap", a), decided_at="2026-01-01T00:00:00Z",
                     expires_at="2026-01-01T12:00:00Z")
    RA.first_bootstrap(a, authorization=owner.sign(RA.owner_op_request("first_bootstrap", a)), trust=owner.trust)
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "a1")
    _wipe_and_genesis(a, tmp_path / "stash", old, at="2026-01-01T06:00:00Z")
    r = replay(a, trust=owner.trust)
    assert r["history"] == RA.NO_HISTORY and not r["inventory"].get("root_of_trust_current")
    with pytest.raises(ReplayGateError, match="not current"):
        RG.record_gate_pass(r, commit=RG.checkout_commit(ROOT))
    # the same reuse with the entry written now (not back-dated) is outside the window at the entry's time
    _wipe_and_genesis(a, tmp_path / "stash2", old)
    assert not replay(a, trust=owner.trust)["inventory"]["owner_authorized"]


def test_a_retire_entry_carrying_a_copied_record_of_another_operation_authorizes_nothing(run, owner):
    """CONSISTENT FORGERY on an honest chain: the attacker (holding the runner key) retires root A's regressing archive
    with a copy of the genesis' genuine first_bootstrap record, re-MACs the chain and moves the archive away."""
    a = _root_a_regressing(run, owner)
    key, _ = RA._seal_key(create=False)
    st = RA.inventory_state(a)
    genuine = st["_inv"]["entries"][0]["authorization"]
    c = st["committed"]["a1"]
    inv = RA._append(key, st["_inv"], {"op": "retire", "root": st["root"], "run": "a1", "digest": c["digest"],
                                       "by": "owner", "authorization": genuine})
    RA._write_head(a, key, inv["head"])
    shutil.rmtree(a / "run-a1")
    r = replay(a, trust=owner.trust)
    assert not r["inventory"]["owner_authorized"], r["inventory"]
    probs = " ".join(r["inventory"]["authorization_problems"])
    assert "authorizes 'first_bootstrap', not this 'retire'" in probs and "single use" in probs
    with pytest.raises(ReplayGateError):
        RG.record_gate_pass(r, commit=RG.checkout_commit(ROOT))


def test_a_genuine_retirement_signed_for_another_root_does_not_retire_here(run, owner, tmp_path):
    """ALTERNATE ROOT: a valid, current retire_archive record of the same run name in ANOTHER root."""
    a = _root_a_regressing(run, owner)
    other = tmp_path / "other-root"
    other.mkdir()
    key, _ = RA._seal_key(create=False)
    st = RA.inventory_state(a)
    c = st["committed"]["a1"]
    req = RA.owner_op_request("retire_archive", other, run="a1", digest=c["digest"])
    inv = RA._append(key, st["_inv"], {"op": "retire", "root": st["root"], "run": "a1", "digest": c["digest"],
                                       "by": "owner", "authorization": owner.sign(req)})
    RA._write_head(a, key, inv["head"])
    r = replay(a, trust=owner.trust)
    assert not r["inventory"]["owner_authorized"]
    assert any("another archive root" in p for p in r["inventory"]["authorization_problems"])


def test_honest_owner_retirement_still_authorizes(run, owner):
    """Positive control: the owner's own signed retirement, through the production step, stays authorized."""
    a = _root_a_regressing(run, owner)
    st = RA.inventory_state(a)
    req = RA.owner_op_request("retire_archive", a, run="a1", digest=st["committed"]["a1"]["digest"])
    RA.retire_archive(a, "a1", reason="t", write=True, authorization=owner.sign(req), trust=owner.trust)
    r = replay(a, trust=owner.trust)
    assert r["inventory"]["owner_authorized"], r["inventory"]["authorization_problems"]


# ------------------------------------------------------------------------------------------------- F-EVALS-05
def test_the_gate_refuses_runner_state_shared_with_free_jobs_or_writable_by_others(run, owner):
    a = _root_a_regressing(run, owner)
    RA.retire_archive(a, "a1", reason="t", write=True, trust=owner.trust, authorization=owner.sign(
        RA.owner_op_request("retire_archive", a, run="a1", digest=RA.inventory_state(a)["committed"]["a1"]["digest"])))
    owner.checkpoint(a)                                # cp23 fix wave 2: the owner's signed chain head (setup)
    r = replay(a, trust=owner.trust)
    assert r["ok"] and r["inventory"]["owner_authorized"]
    commit = RG.checkout_commit(ROOT)
    assert RG.runner_state_problems() == []
    RG.record_gate_pass(r, commit=commit)              # positive control: private state, history present
    RG.require_gate_pass(repo=ROOT)
    marker = RA.seal_key_path().parent / RG.FREE_RUNNER_MARKER
    marker.write_text("free runner account")
    with pytest.raises(ReplayGateError, match="free-runner marker"):
        RG.require_gate_pass(repo=ROOT)
    with pytest.raises(ReplayGateError, match="free-runner marker"):
        RG.record_gate_pass(r, commit=commit)
    marker.unlink()
    cfg = RA.seal_key_path().parent
    os.chmod(cfg, 0o777)
    try:
        with pytest.raises(ReplayGateError, match="writable by group or others"):
            RG.record_gate_pass(r, commit=commit)
    finally:
        os.chmod(cfg, 0o700)
