"""Checkpoint 22 internal cold review 1: C1-05 (CP21-03 archive inventory), C1-10 and C1-11 (CP21-01 liveness).

C1-05 (P2). The runner's archive inventory sits beside its seal key. Losing that one config directory plus the archive
root left nothing that said committed archives ever existed: the replay gate read it as a first bootstrap and exited 0
(VACUOUS). Now a first bootstrap is an explicit, visible owner act (``replay_checks.py --first-bootstrap``, carried by
a workflow dispatch input), never an inference from absence: without it, no key + no inventory + no archive is
BOOTSTRAP_UNCONFIRMED and blocks. The bootstrap itself creates the key and the inventory genesis (``by: owner``), so
from then on absence is never read as "nothing committed". A second witness of the inventory head is kept OUTSIDE both
the config directory and the archive root: after a wipe of those two it still says prior authority existed, so even
the explicit bootstrap is refused and only the owner's traceable lost-key retirement (a ``rekey`` naming the lost
witness) continues.

C1-10 (P3). A judged review (D's HumanJudgedReview) or the person's source review (RunnerSourceReviewer) whose verdict
record committed (DECIDED) but whose approval expired or went STALE before the decision was finished was stuck for
ever: a new request was opened that nobody could answer. Now the half-decided record is superseded (status back to
OPEN, the earlier verdict kept under ``superseded``) through the record's own versioned write, so a fresh request is
answered by a fresh decision; the earlier signed decision answers a superseded packet and is never applied to the new
request (never re-granted).

C1-11 (P3). On a pre-correction store, a qualification approval decided without its reviewer whose bound signed
decision file is gone was never asked again (``_still_answers`` True for ever) and a fresh decision hit "already
GRANTED". Now an unattributed decision answers its test only while the generation's decision file still holds the
signed decision bound to it (so recovery is possible); otherwise the test is asked again through the normal
reconciliation, with the reason recorded in the generation record, and the unattributed approval is never attributed
(no reviewer is inferred)."""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

from asmh.core.api import ReadView, ValidationError, record_digest
from asmh.evals import run_archive as RA
from asmh.evals.run_archive import replay
from asmh.evals.test_review_packet import DECISION_FILE
from asmh.verify.api import HumanJudgedReview
from tests.dev.test_cp20_replay_authority import _archive, _evidence, run, seal_key  # noqa: F401 (fixtures)
from tests.dev.test_cp21_source_review_files import REVIEW, Snap, _git
from tests.dev.test_cp22_approval_atomicity import (HANDLES, PRJ, VERDICTS, WHO, _legacy_decision, _packet_world,
                                                    _port, _source_lost_between, assert_attributed, decision_events)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_source_review import _signed


def _rc():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import replay_checks
    return replay_checks


def _main(capsys, *argv) -> tuple[int, str]:
    rc = _rc().main([str(a) for a in argv])
    return rc, capsys.readouterr().out


def _entries() -> list[dict]:
    return json.loads(RA.inventory_path().read_text())["entries"]


# ============================================================================ C1-05: first bootstrap is explicit
def test_a_wiped_runner_config_dir_and_archive_root_never_pass_as_a_first_bootstrap(run, seal_key, capsys):
    """The cold review probe (p03_dual_loss): a committed format 4 archive, then the runner's config directory (seal
    key, inventory, lock) and the archive root are both removed. Pre-fix: rc 0, "NO_ARCHIVE ... inventory BOOTSTRAP",
    and replay(empty root) ok."""
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "c1")
    root = d.parent
    assert RA.inventory_state(root)["status"] == "VALID"
    shutil.rmtree(seal_key.parent)
    shutil.rmtree(root)
    rc, out = _main(capsys, root)
    assert rc != 0, out
    assert "REPLAY: FAIL" in out and "VACUOUS" not in out.split("REPLAY: FAIL")[1]
    root.mkdir()
    r = replay(root)
    assert not r["ok"], "an empty root on a wiped runner is never a passing first bootstrap"
    rc, out = _main(capsys, root)
    assert rc != 0 and "REPLAY: FAIL" in out, out


def _owner(tmp_path, monkeypatch):
    """Checkpoint 22 CP22-04: the first bootstrap and the lost-key retirement are owner-SIGNED acts (synthetic keys on
    a test governance register under tmp_path): setup only."""
    from tests.dev.test_cp23_archive_roots import owner_authority_for
    return owner_authority_for(tmp_path, monkeypatch)


def test_a_genuinely_new_runner_bootstraps_only_through_the_explicit_owner_step(run, seal_key, capsys, monkeypatch):
    """Nothing anywhere (no key, no inventory, no witness, no archive): the gate blocks as BOOTSTRAP_UNCONFIRMED and
    writes nothing until the owner's explicit --first-bootstrap, which records the genesis (by the owner) and the
    unsealed legacy runs (45/46 shape) as pre-seal; from then on the runner needs no flag, and the flag is refused."""
    from tests.dev.test_cp22_archive_inventory import _legacy_dir
    root = run.tmp / "archive"
    rc, out = _main(capsys, root)                                   # pre-fix: rc 0, NO_ARCHIVE, VACUOUS
    assert rc == 1 and "BOOTSTRAP_UNCONFIRMED" in out and "--first-bootstrap" in out, out
    assert not seal_key.exists() and not RA.inventory_path().exists()
    _legacy_dir(root, "45")
    _legacy_dir(root, "46")
    r = replay(root)
    assert not r["ok"] and r["inventory"]["status"] == "BOOTSTRAP" and r["inventory"]["bootstrap"]
    rc, out = _main(capsys, root)
    assert rc == 1 and "BOOTSTRAP_UNCONFIRMED" in out and not seal_key.exists()
    ow = _owner(run.tmp, monkeypatch)                               # CP22-04: the owner's signed act
    auth = ow.file(ow.sign(RA.owner_op_request("first_bootstrap", root)))
    rc, out = _main(capsys, "--first-bootstrap", "--authorization", auth, root)   # the owner's explicit act
    # cp23 fix wave 2 (F-EVALS-01 R1/R2/R3): no gate pass until the owner signs the new chain's head
    assert rc == 1 and "FIRST_BOOTSTRAP" in out and RA.VACUOUS in out and "NO_CHECKPOINT" in out, out
    g = _entries()[0]
    assert g["op"] == "genesis" and g["by"] == "owner" and "--first-bootstrap" in g["reason"]
    assert set(RA.legacy_manifest(root)["archives"]) == {"run-45", "run-46"}
    assert RA.witness_path().is_file()
    assert RA.witness_path().parent != seal_key.parent and root not in RA.witness_path().parents
    r = replay(root)
    assert r["ok"] and r["inventory"]["status"] == "VALID" and not r["inventory"]["bootstrap"] and r["vacuous"]
    ow.checkpoint(root)                                             # cp23 fix wave 2: the owner's chain head
    rc, out = _main(capsys, root)                                   # bootstrapped: no flag needed any more
    assert rc == 0 and "REPLAY: PASS (VACUOUS)" in out
    before = RA.inventory_path().read_bytes()
    rc, out = _main(capsys, "--first-bootstrap", "--authorization", auth, root)   # never again over recorded authority
    assert rc == 2 and "FIRST_BOOTSTRAP REFUSED" in out and "not a new runner" in out
    assert RA.inventory_path().read_bytes() == before
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "first")                                          # the first archive commits under that genesis
    assert [e["op"] for e in _entries()][:1] == ["genesis"] and _entries()[-1]["op"] == "commit"
    r = replay(root)
    assert r["inventory"]["status"] == "VALID" and not r["missing"] and not r["incomplete"], r
    assert {c["run"]: c["evidence_authority"] for x in r["runs"] for c in x["tests"]} == {"first": "PASS"}


def test_the_witness_outside_the_config_dir_and_root_refuses_a_bootstrap_after_a_wipe(run, seal_key, capsys,
                                                                                     monkeypatch):
    """A second witness of the inventory head lives outside the config directory and the archive root: a wipe of
    those two leaves it, so even the explicit bootstrap is refused (the owner is told authority existed). The owner's
    traceable remedy for authority lost for good is the lost-key retirement: a new key whose rekey entry names the
    lost witness; the replay then passes vacuously, never as a first bootstrap."""
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "c1")
    root = d.parent
    head = RA.inventory_state(root)["head"]
    shutil.rmtree(seal_key.parent)
    shutil.rmtree(root)
    ow = _owner(run.tmp, monkeypatch)                               # CP22-04: even with the owner's signature
    auth = ow.file(ow.sign(RA.owner_op_request("first_bootstrap", root)))
    rc, out = _main(capsys, "--first-bootstrap", "--authorization", auth, root)   # pre-fix: flag read as root: rc 0
    assert rc == 2 and "FIRST_BOOTSTRAP REFUSED" in out and "not a new runner" in out, out
    assert not seal_key.parent.exists()                             # refused: nothing written
    rc, out = _main(capsys, root)
    assert rc == 1 and "KEY_LOST" in out and "witness" in out, out
    w = RA.witness_path()
    assert w.is_file() and w.parent != seal_key.parent and root not in w.parents
    root.mkdir()
    rc, out = _main(capsys, "--retire-key", root)                    # dry run
    assert rc == 0 and "DRY RUN" in out and not seal_key.exists()
    rc, out = _main(capsys, "--retire-key", "--yes", "--authorization",
                    ow.file(ow.sign(RA.retire_key(root)["request"])), root)
    assert rc == 0, out
    g = _entries()[0]
    assert g["op"] == "rekey" and g["by"] == "owner"
    assert g["lost_witness"]["seq"] == head["seq"] and g["lost_witness"]["hash"] == head["hash"]
    rc, out = _main(capsys, root)                                   # cp23 fix wave 2: a new key, a new chain:
    assert rc == 1 and "NO_CHECKPOINT" in out and "REPLAY: PASS" not in out   # no gate pass before the owner ...
    ow.checkpoint(root)                                             # ... signs its head
    rc, out = _main(capsys, root)
    assert rc == 0 and "REPLAY: PASS (VACUOUS)" in out and "BOOTSTRAP:" not in out


def test_a_rolled_back_inventory_and_root_head_are_caught_by_the_witness(run, seal_key, monkeypatch):
    """Rollback of BOTH runner-side copies (the inventory file and the root's head copy restored from an earlier
    state, both validly MACed): the witness outside them is ahead, so the inventory is INVENTORY_ROLLBACK."""
    import asmh.verify.api as VAPI
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": True, "checks": {"operation": {"ok": True, "detail": ""}}})
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "a1")
    root = d.parent
    old_inv, old_head = RA.inventory_path().read_bytes(), (root / RA.INVENTORY_HEAD).read_bytes()
    _archive(run, "a2")
    shutil.rmtree(root / "run-a2")
    RA.inventory_path().write_bytes(old_inv)
    (root / RA.INVENTORY_HEAD).write_bytes(old_head)
    st = RA.inventory_state(root)
    assert st["status"] == "INVENTORY_ROLLBACK", st
    assert not replay(root)["ok"]


# ======================================================================= C1-10: half-decided review, request lapsed
def _judge(w):
    snap = Snap(_git(w.repo, "rev-parse", "HEAD"), _git(w.repo, "rev-parse", "HEAD^{tree}"))
    return HumanJudgedReview(w.p.eng, w.p.cp.approvals).bind(w.p.prj, snap)


def _state(w, rid):
    return next(a for a in w.approvals() if a.entity_id == rid)


def _lapse(w, rid, how, monkeypatch):
    """The half-decided review's request lapses through B's own transitions: A03 (expire_due, the clock past
    expires_at) or A04 (mark_stale, the subject no longer bindable)."""
    ap = w.p.cp.approvals
    if how == "EXPIRED":
        from datetime import timedelta
        real = ap.clock
        monkeypatch.setattr(ap, "clock", lambda: real() + timedelta(days=30))
        assert rid in ap.expire_due()
        monkeypatch.setattr(ap, "clock", real)
    else:
        real = w.p.cp.subject_binds["judged_review"]
        w.p.cp.subject_binds["judged_review"] = lambda view, r: None
        ap.mark_stale(rid)
        w.p.cp.subject_binds["judged_review"] = real
    assert _state(w, rid).state == how


@pytest.mark.parametrize("how", ["EXPIRED", "STALE"])
def test_a_half_decided_source_review_whose_request_lapsed_is_asked_afresh_and_never_regranted(tmp_path, monkeypatch,
                                                                                               how):
    w = _source_lost_between(tmp_path, monkeypatch)               # record DECIDED, its approval still REQUESTED
    old = w.apr
    items = dict(w.record()["items"])
    _lapse(w, old, how, monkeypatch)
    out = _judge(w)(REVIEW, [])                                   # the judge port asks again
    assert not out["qualified"] and out["approval"] != old
    new = out["approval"]
    rec = w.record()
    assert rec["status"] == "OPEN", rec                           # pre-fix: DECIDED for ever (nobody can answer)
    (sup,) = rec["superseded"]
    assert sup["approval"] == old and sup["approval_state"] == how and sup["items"] == items
    assert sup["decided_by"] == {"kind": "human", "id": w.cred.identity}
    ask = {**w.ask, "id": new}
    r = w.reviewer()
    assert r.decide(ask) is None
    assert r.refused and not r.decided                            # the earlier signed decision is never applied again
    assert "another packet" in r.refused[0]["reason"]
    assert _state(w, new).state == "REQUESTED" and _state(w, old).state == how
    assert w.packet()["reopened"] == 1
    w.place(_signed(w.cred, packet=w.packet(), reviewed_at="2026-12-19T00:00:00Z"))      # the person decides afresh
    r2 = w.reviewer()
    assert r2.decide(ask) is None and r2.decided and not r2.refused
    assert_attributed(_state(w, new), "GRANTED", {"kind": "human", "id": w.cred.identity})
    assert _state(w, old).state == how and not decision_events(w.p.store, old)   # never re-granted
    assert len(decision_events(w.p.store, new)) == 1
    res = _judge(w)(REVIEW, [])
    assert res["qualified"] and res["approval"] == new
    assert w.reviewer().decide(ask) is None                       # decided: nothing twice
    assert len(decision_events(w.p.store, new)) == 1


def test_a_half_decided_judged_review_whose_request_expired_is_decided_afresh_through_the_api(tmp_path, monkeypatch):
    """The API path (D's HumanJudgedReview.decide): pre-fix "decided already (approval ...)" for ever. Now the
    half-decided record is superseded; no decision is taken without a live request (the old verdict is never applied
    to anything) and the person's fresh decision, with any verdict, answers the new request."""
    w = _source_lost_between(tmp_path, monkeypatch)
    old = w.apr
    _lapse(w, old, "EXPIRED", monkeypatch)
    port = HumanJudgedReview(w.p.eng, w.p.cp.approvals, human_roles=lambda i: ("reviewer",))
    who = {"kind": "human", "id": w.cred.identity}
    items = dict(w.record()["items"])
    with pytest.raises(ValidationError, match="no open REVIEW request"):
        port.decide(w.p.prj, w.rid, who, items)
    assert w.record()["status"] == "OPEN" and w.record()["superseded"][0]["approval"] == old
    new = _judge(w)(REVIEW, [])["approval"]
    port.decide(w.p.prj, w.rid, who, {k: "FAIL" for k in items})  # a fresh decision, otherwise than before
    assert_attributed(_state(w, new), "DENIED", who)
    assert _state(w, old).state == "EXPIRED"
    rec = w.record()
    assert rec["status"] == "DECIDED" and rec["approval"] == new and set(rec["items"].values()) == {"FAIL"}
    assert _judge(w)(REVIEW, [])["qualified"]


# ================================================== C1-11: unattributed pre-correction decision, signed file gone
def _world(tmp_path):
    """The CP21-01 packet world (three tests, one open request each), with B's revocation source wired (nothing
    revoked), so an attributed grant qualifies and only what C1-11 is about is asked again."""
    qw, reqs, body, mine = _packet_world(tmp_path / "s.db", VERDICTS)
    qw.approval_guards.revoked_evidence = lambda: set()
    return qw, reqs, body, mine


def _bind_all(port, gen, reqs, mine):
    answered = [{"decision": mine, "handle": h, "approval": reqs[h],
                 "verdict": "GRANTED" if VERDICTS[h] == "APPROVE" else "DENIED"} for h in HANDLES]
    assert port._put_generation(PRJ, gen, "answered", answered=answered, spent_decisions={mine: 1})
    return port.generation(PRJ)


def _still(port, qw, gen, h, rid) -> bool:
    with qw.store.read() as u:
        return port._still_answers(ReadView(u), PRJ, h, gen["tests"][h], qw.get(rid), gen)


@pytest.mark.parametrize("h,tid", [("t1", "A01"), ("t2", "A02")])
def test_an_unattributed_decision_whose_signed_file_is_gone_is_asked_again_and_decided_afresh(tmp_path, h, tid):
    qw, reqs, body, mine = _world(tmp_path)
    port = _port(qw, tmp_path)
    _bind_all(port, port.generation(PRJ), reqs, mine)
    _legacy_decision(qw, reqs[h], tid)                            # committed, its reviewer lost with its process
    gen = port.generation(PRJ)
    decision = port._gen_dir(PRJ, gen) / DECISION_FILE
    decision.parent.mkdir(parents=True, exist_ok=True)
    decision.write_text(json.dumps({"body": body}))
    assert _still(port, qw, gen, h, reqs[h])                      # its signed decision is there: recovered, kept
    decision.unlink()                                             # ... refused or moved aside: gone
    assert not _still(port, qw, gen, h, reqs[h]), "an unrecoverable unattributed decision is asked again"
    made = port._reconcile(PRJ, gen)
    gen = port.generation(PRJ)
    assert len(made) == 1 and gen["requests"][h] == made[0] != reqs[h]
    (u,) = gen["unattributed"]
    assert (u["handle"], u["approval"], u["state"], u["decision"]) == (h, reqs[h], qw.get(reqs[h]).state, mine)
    assert "no reviewer" in u["reason"]
    body2 = {**body, "reviewed_at": "2026-12-19T00:00:00Z"}       # the person's fresh signed decision
    mine2 = record_digest(body2)
    done, complete = port._apply(PRJ, gen, body2, WHO, mine2)
    assert complete and set(done) == set(HANDLES), done
    want = "GRANTED" if VERDICTS[h] == "APPROVE" else "DENIED"
    assert_attributed(qw.get(made[0]), want, WHO)
    assert qw.get(made[0]).data["decision_binding"]["decision"] == mine2
    assert "approver" not in qw.get(reqs[h]).data                 # never attributed: no reviewer is inferred
    assert port._reconcile(PRJ, port.generation(PRJ)) == []       # answered now: nothing asked again


def test_a_fresh_decision_after_the_bound_file_is_gone_waits_for_the_re_ask_instead_of_conflicting(tmp_path):
    """The cold review's exact sequence: the fresh decision arrives before reconciliation. Pre-fix: refused as a
    contradiction ("already GRANTED ... approver None"). Now the unattributed test is left for the re-ask (the rest is
    decided, the batch is not complete) and the next ask, after reconciliation, finishes it."""
    qw, reqs, body, mine = _world(tmp_path)
    port = _port(qw, tmp_path)
    _bind_all(port, port.generation(PRJ), reqs, mine)
    _legacy_decision(qw, reqs["t1"])
    body2 = {**body, "reviewed_at": "2026-12-19T00:00:00Z"}
    mine2 = record_digest(body2)
    done, complete = port._apply(PRJ, port.generation(PRJ), body2, WHO, mine2)
    assert not complete and set(done) == {"t2", "t3"}
    made = port._reconcile(PRJ, port.generation(PRJ))
    assert len(made) == 1
    done, complete = port._apply(PRJ, port.generation(PRJ), body2, WHO, mine2)
    assert complete and done == {"t1": "GRANTED"}
    assert_attributed(qw.get(made[0]), "GRANTED", WHO)
    assert "approver" not in qw.get(reqs["t1"]).data
