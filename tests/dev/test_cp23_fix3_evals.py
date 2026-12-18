"""Checkpoint 23 fix wave 3 (pass-3 review, area evals-runtime: impl/phase1-ws-a/cp23/pass3-evals-runtime.md).

1. P3-ER-01 (P2; P1 before paid). The paid gate (replay_gate.archive_checkpoint_status) compared the archive chain
   with the LATEST owner checkpoint only, and the owner's CLI (reviewer_cli archive-checkpoint) showed the request's
   runner-written ``extends`` as fact. A runner-user process that rebuilt the chain (pass-2 R3) edited that one field,
   the owner signed generation 2 of the rebuilt chain, and the regression of generation 1's chain was erased (probe
   /tmp/w23-p3-probe/evals-runtime/test_p3_checkpoint_extends.py: 1 passed on af93bcc).
   Fix: (a) the gate requires the chain to EXTEND EVERY verified checkpoint of this runner and root since the owner's
   latest signed re-root (all of them without one): same seal key and genesis, each signed head at its position with
   its hash; generations unique. A re-root is the owner's explicit signed ``reroot: true`` checkpoint body.
   (b) the request carries the chain (genesis to head); the CLI needs the owner's own governance checkpoint list and
   register, recomputes the hash chain, checks the extension itself (replay_gate.checkpoint_extension), refuses
   anything else and the wrong generation, and never reads or shows the request's ``extends``.

TRUST ANCHORS (owner standing rule) of the extension check:
* the owner's checkpoint list: on the runner $ASMH_ARCHIVE_CHECKPOINTS (the workflow's copy from the PROTECTED
  governance ref; inside the checkout refused); at the owner's CLI their own copy (--checkpoints). Writer: the owner
  (protected ref). Every record verified against the governance register (OWNER_APPROVER signature).
* the ``reroot`` flag: inside the signed body; only the owner can write a verifying one (CLI --reroot, refused when the
  head extends or there is nothing to re-root).
* the chain: runner-writable (seal key readable by the runner user); trusted only through the signed head hashes
  (sha256 hash chain: a chain that holds a signed head at its position holds the signed prefix).
* the request (binding, chain, extends): runner-writable. The CLI trusts only what it recomputes: the chain must be a
  hash chain whose genesis and head ARE the binding's; ``extends`` is ignored.
Probes here: ABSENT (no list / no register at the CLI: refused; no checkpoint: NO_CHECKPOINT), EMPTY (empty list:
first checkpoint only, shown as such; empty chain in the request: refused), OLDER COPY (chain rolled back to before an
earlier signed head; list missing the latest generation is the existing STALE/EXPIRED case), ALTERED TOGETHER WITH ITS
OWN METADATA (rebuilt chain plus forged ``extends``; cut chain re-MACed with the same key and genesis plus a body signed
for it; a request whose chain, binding and extends were all rewritten consistently; ``reroot`` added to a signed body),
ALTERNATE ROUTE (signing the body directly, bypassing the CLI: the gate refuses; a duplicate generation).

2. P3-ER-02: a VERIFIER_CAPABILITY_GAP escalation that lapses undecided (EXPIRED/REVOKED/STALE) had no disposition: not
   re-asked, not listed, P07 refusing, the run STALLED at DESIGN (probe test_p3_capgap_expired.py: 3 passed). Fix: with
   the plane's WaitBounds the gap ask IS a bounded wait (key capability-gap:<gid>): the owner's ESCALATION binds the
   wait's escalation digest (never the project's changing binds: no STALE by project writes), a lapsed ask is asked
   again (held() and the reask_lapsed sweep), GRANT/DENY with the hold released are consumed once (OWNER_CHANGE /
   revision task) and the wait disposed. Without WaitBounds (the bare escalation port) a lapsed ask is asked again
   through the port up to MAX_GAP_ASKS, then recorded UNDECIDED and listed in human_needs (never silent).
   What it trusts: the committed gap record and wait record (control-plane service writes, optimistic concurrency),
   the approval's K2 state (human owner decisions, expiry by the clock), the project's on_hold.

Synthetic SSH keys in a test register under tmp_path only; no runner key, no model call, no credential."""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from asmh.evals import replay_gate as RG
from asmh.evals import run_archive as RA
from asmh.evals.run_archive import replay
from tests.dev.test_cp20_replay_authority import _archive, _evidence, run, seal_key  # noqa: F401 (fixtures)
from tests.dev.test_cp23_archive_roots import _bootstrap, _write, owner  # noqa: F401
from tests.dev.test_cp22d_replay_gate import trusted  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_cp23_fix2_evals import _passes, _rechain, _refused

ROOT = Path(__file__).resolve().parents[2]


def _cli():
    sys.path.insert(0, str(ROOT / "tools"))
    import reviewer_cli
    return reviewer_cli


def _list(owner) -> list:
    return json.loads(owner.checkpoints.read_text())["checkpoints"]


def _regressing_gen1(run, owner) -> Path:
    """The honest chain with the regressing archive a1 (the replay fails), and the owner's generation-1 checkpoint."""
    a = run.tmp / "archive"
    # an old genuine first-bootstrap authorization (signed before the bootstrap, as in pass-2 R3), kept for _rebuild
    owner.old_bootstrap = owner.sign(RA.owner_op_request("first_bootstrap", a), decided_at="2026-01-01T00:00:00Z",
                                     expires_at="2026-01-01T12:00:00Z")
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "a1")
    assert not replay(a, trust=owner.trust)["ok"]
    owner.checkpoint(a)
    return a


def _rebuild(run, owner, a: Path, tmp_path: Path) -> None:
    """Pass-2 R3 by the runner user: wipe, new seal key, an old genuine bootstrap authorization, a self-made archive."""
    old = owner.old_bootstrap
    stash = tmp_path / "stash"
    stash.mkdir(exist_ok=True)
    for d in a.glob("run-*"):
        shutil.move(str(d), stash / d.name)
    for f in (RA.seal_key_path(), RA.inventory_path(), RA.witness_path(), a / RA.INVENTORY_HEAD, a / RA.LEGACY_MANIFEST):
        if os.path.lexists(f):
            os.unlink(f)
    key, _ = RA._seal_key(create=True)
    inv = RA._append(key, {"entries": []}, {"op": "genesis", "by": "owner", "root": RA._root_id(a), "authorization": old})
    inv["entries"][0]["at"] = "2026-01-01T06:00:00Z"
    RA._write_head(a, key, RA._write_inventory(key, inv["entries"]))
    _write(a, "self-made", run, evidence=False)


def _confirm(seen):
    def confirm(summary):
        seen.append(summary)
        return summary.rsplit("Type exactly: ", 1)[1].strip()
    return confirm


# ------------------------------------------------------------------------------- 1a. the gate (every generation)
def test_the_reviewers_probe_a_rebuilt_chain_signed_as_generation_2_on_a_forged_extends_is_refused(run, owner,
                                                                                                    tmp_path):
    a = _regressing_gen1(run, owner)
    gen1 = _list(owner)[0]
    _rebuild(run, owner, a, tmp_path)
    req = RA.checkpoint_request(a, checkpoints=_list(owner), trust=owner.trust)
    assert not req["extends"]["ok"]
    req["extends"] = {"ok": True, "generation": 1, "head": gen1["body"]["binding"]["head"], "tail": 0, "problems": []}
    owner.checkpoint(a, request=req, generation=2)          # the owner signed what an unfixed CLI showed
    r = replay(a, trust=owner.trust)
    assert r["ok"] and r["bound_positives"] == 0             # the rebuilt chain itself replays clean
    # BEFORE (af93bcc): checkpoint ok True, generation 2, gate pass recorded (the regression in a1 erased)
    _refused(r, "CHECKPOINT_MISMATCH", "generation 1", "another seal key or genesis")


def test_a_cut_chain_re_maced_with_the_same_key_and_genesis_is_refused_even_after_a_new_signature(run, owner):
    """ALTERED WITH ITS OWN METADATA: same seal key and genesis, the regressing archive's entries cut out, the chain
    re-MACed and grown with a clean archive; a generation-2 body signed for that head. Generation 1's signed head is
    not in the chain."""
    a = _regressing_gen1(run, owner)
    key, _ = RA._seal_key(create=False)
    entries = RA.inventory_state(a)["_inv"]["entries"]
    RA._write_head(a, key, RA._write_inventory(key, _rechain(entries[:1])))
    shutil.rmtree(a / "run-a1")
    _write(a, "clean", run, evidence=False)
    assert len(RA.inventory_state(a)["_inv"]["entries"]) >= len(entries)
    owner.checkpoint(a, generation=2)                       # signed directly (ALTERNATE ROUTE: bypassing the CLI)
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_MISMATCH", "generation 1", "cut, rolled back or rewritten")


def test_an_honest_chain_that_extends_every_generation_passes(run, owner):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    owner.checkpoint(a)
    _write(a, "x2", run, evidence=False)
    owner.checkpoint(a)
    _write(a, "x3", run, evidence=False)
    owner.checkpoint(a)
    assert _passes(replay(a, trust=owner.trust))["checkpoint"]["generation"] == 3


def test_a_duplicate_earlier_generation_is_refused(run, owner):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    owner.checkpoint(a, generation=1)
    owner.checkpoint(a, generation=1)
    owner.checkpoint(a, generation=2)
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_REFUSED", "generation 1", "unique")


def test_only_the_owners_signed_re_root_starts_a_new_chain(run, owner, tmp_path):
    a = _regressing_gen1(run, owner)
    _rebuild(run, owner, a, tmp_path)
    rec = owner.checkpoint_record(a, generation=2)          # a plain generation 2 of the rebuilt chain: refused
    data = {"format": RG.CHECKPOINTS_FORMAT, "checkpoints": _list(owner) + [rec]}
    # ALTERED: the runner (or anyone without the owner key) adds reroot to the signed body: the signature fails
    forged = json.loads(json.dumps(rec))
    forged["body"]["reroot"] = True
    forged["confirmation"]["phrase"] = RG.checkpoint_phrase(forged["body"])
    owner.checkpoints.write_text(json.dumps({**data, "checkpoints": _list(owner) + [forged]}))
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_REFUSED", "signature refused")
    owner.checkpoints.write_text(json.dumps(data))
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_MISMATCH", "generation 1")
    # the owner's own signed re-root (a key retirement they made) at generation 3
    owner.checkpoints.write_text(json.dumps({**data, "checkpoints": _list(owner)[:1]}))
    owner.checkpoint(a, generation=2, reroot=True)
    rec = _passes(replay(a, trust=owner.trust))
    assert rec["checkpoint"]["generation"] == 2
    # after the re-root the chain must extend the re-root and every later generation (OLDER COPY: rolled back)
    key, _ = RA._seal_key(create=False)
    before = list(RA.inventory_state(a)["_inv"]["entries"])
    _write(a, "later", run, evidence=False)
    owner.checkpoint(a, generation=3)
    _passes(replay(a, trust=owner.trust))
    RA._write_head(a, key, RA._write_inventory(key, before))
    shutil.rmtree(a / "run-later")
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_MISMATCH", "generation 3")


# ---------------------------------------------------------------------- 1b. the owner's CLI computes `extends` itself
def _cli_sign(owner, req, *, generation, seen=None, checkpoints="list", trust="owner", reroot=False):
    return _cli().archive_checkpoint(owner.cred, req, generation=generation, max_tail=0, reason="after replay",
                                     ref="cp23-fix3", confirm=_confirm(seen if seen is not None else []),
                                     checkpoints=_list(owner) if checkpoints == "list" else checkpoints,
                                     trust=owner.trust if trust == "owner" else trust, reroot=reroot)


def test_the_cli_never_trusts_the_requests_extends_and_refuses_a_rebuilt_chain(run, owner, tmp_path):
    from asmh.core.api import ValidationError
    a = _regressing_gen1(run, owner)
    gen1 = _list(owner)[0]
    honest_entries = json.loads(json.dumps(RA.inventory_state(a)["_inv"]["entries"]))
    _rebuild(run, owner, a, tmp_path)
    req = RA.checkpoint_request(a, checkpoints=_list(owner), trust=owner.trust)
    req["extends"] = {"ok": True, "generation": 1, "head": gen1["body"]["binding"]["head"], "tail": 0, "problems": []}
    seen: list = []
    with pytest.raises(ValidationError, match="nothing signed.*CHECKPOINT_MISMATCH.*generation 1"):
        _cli_sign(owner, req, generation=2, seen=seen)
    assert seen == []                                       # never even shown for signature
    # a request with a binding but no chain: nothing to check, refused
    req2 = {"kind": RG.CHECKPOINT_REQUEST_KIND, "binding": json.loads(json.dumps(gen1["body"]["binding"])),
            "extends": req["extends"]}
    with pytest.raises(ValidationError, match="carries no archive chain"):
        _cli_sign(owner, req2, generation=2)
    # CONSISTENT FORGERY: the whole request rewritten to the honest chain the runner kept a copy of (it extends
    # generation 1, binding and chain agree): the CLI signs THAT head, and the gate compares it with the chain the
    # runner really has: refused (the forgery only re-anchors the honest history)
    req3 = {"kind": RG.CHECKPOINT_REQUEST_KIND, "binding": json.loads(json.dumps(gen1["body"]["binding"])),
            "chain": honest_entries, "extends": req["extends"]}
    owner.checkpoints.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT,
                                             "checkpoints": _list(owner) + [_cli_sign(owner, req3, generation=2)]}))
    _refused(replay(a, trust=owner.trust), "CHECKPOINT_MISMATCH", "generation 2", "generation 1")


def test_the_cli_refuses_a_chain_inconsistent_with_its_own_binding(run, owner, tmp_path):
    from asmh.core.api import ValidationError
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    owner.checkpoint(a)
    _write(a, "x2", run, evidence=False)
    req = RA.checkpoint_request(a)
    bad = json.loads(json.dumps(req))
    bad["chain"][1]["run"] = "rewritten"                     # an entry altered, its successors not re-hashed
    with pytest.raises(ValidationError, match="not a hash chain at entry 2"):
        _cli_sign(owner, bad, generation=2)
    bad = json.loads(json.dumps(req))
    bad["binding"]["head"]["seq"] = 0                        # the binding names another head than its chain's
    with pytest.raises(ValidationError, match="another head"):
        _cli_sign(owner, bad, generation=2)
    bad = json.loads(json.dumps(req))
    bad["chain"] = []                                        # EMPTY
    with pytest.raises(ValidationError, match="carries no archive chain"):
        _cli_sign(owner, bad, generation=2)
    for gen in (1, 3):                                       # the wrong generation
        with pytest.raises(ValidationError, match="not the next one"):
            _cli_sign(owner, req, generation=gen)
    with pytest.raises(ValidationError, match="no governance checkpoint list"):     # ABSENT list
        _cli_sign(owner, req, generation=2, checkpoints=None)
    with pytest.raises(ValidationError, match="no reviewer register"):              # ABSENT register
        _cli_sign(owner, req, generation=2, trust=None)
    forged = _list(owner)
    forged[0] = json.loads(json.dumps(forged[0]))
    forged[0]["body"]["max_tail"] = 9                        # an altered record in the owner's list copy
    with pytest.raises(ValidationError, match="CHECKPOINT_REFUSED"):
        _cli_sign(owner, req, generation=2, checkpoints=forged)
    with pytest.raises(ValidationError, match="no re-root is needed"):
        _cli_sign(owner, req, generation=2, reroot=True)
    seen: list = []
    signed = _cli_sign(owner, req, generation=2, seen=seen)  # the honest case
    assert "checked by this CLI against your governance checkpoint list" in seen[0] and "generation 1" in seen[0]
    assert "reroot" not in signed["body"]


def test_the_cli_re_root_is_explicit_and_shown_as_such(run, owner, tmp_path):
    from asmh.core.api import ValidationError
    a = _regressing_gen1(run, owner)
    _rebuild(run, owner, a, tmp_path)
    req = RA.checkpoint_request(a)
    seen: list = []
    signed = _cli_sign(owner, req, generation=2, seen=seen, reroot=True)
    assert signed["body"]["reroot"] is True and "RE-ROOT" in seen[0] and "does NOT extend" in seen[0]
    owner.checkpoints.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT,
                                             "checkpoints": _list(owner) + [signed]}))
    _passes(replay(a, trust=owner.trust))
    owner.checkpoints.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": []}))
    with pytest.raises(ValidationError, match="no earlier checkpoint of this runner and root to re-root"):
        _cli_sign(owner, req, generation=1, reroot=True)
    seen = []
    _cli_sign(owner, req, generation=1, seen=seen)           # EMPTY list: a first checkpoint, shown as such
    assert "first checkpoint of this runner and archive root" in seen[0]


def test_the_cli_main_needs_the_governance_list_and_register(run, owner, tmp_path, monkeypatch, capsys):
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    rf = tmp_path / "req.json"
    rf.write_text(json.dumps(RA.checkpoint_request(a)))
    cli = _cli()
    monkeypatch.setattr(cli, "load_credential", lambda p: owner.cred)
    base = ["archive-checkpoint", "--credential-file", str(tmp_path / "c"), "--request", str(rf), "--generation", "1",
            "--reason", "r", "--ref", "x", "--out", str(tmp_path / "s.json")]
    with pytest.raises(SystemExit):
        cli.main(base, confirm=_confirm([]))                 # no --checkpoints / --register: refused by argparse
    owner.checkpoints.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": []}))
    assert cli.main(base + ["--checkpoints", str(owner.checkpoints), "--register", str(owner.reg)],
                    confirm=_confirm([])) == 0
    assert not RG.checkpoint_signature_problems(json.loads((tmp_path / "s.json").read_text()), owner.trust)


def test_the_checkpoint_request_out_file_is_the_request_alone_and_new_only(run, owner, tmp_path, capsys):
    sys.path.insert(0, str(ROOT / "tools"))
    import replay_checks
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    _write(a, "x1", run, evidence=False)
    out = tmp_path / "request.json"
    assert replay_checks.main(["--checkpoint-request", "--out", str(out), str(a)]) == 0
    req = json.loads(out.read_text())
    assert req["binding"] == RA.checkpoint_request(a)["binding"] and req["chain"]
    assert not req["extends"]["ok"] and "NO_CHECKPOINT" in " ".join(req["extends"]["problems"])
    assert replay_checks.main(["--checkpoint-request", "--out", str(out), str(a)]) == 1    # never overwritten


# ------------------------------------------------------------- 2. P3-ER-02: a lapsed capability-gap escalation
def _esc_open(w) -> list:
    from asmh.core.api import ReadView
    with w.engine.store.read() as u:
        return [a for a in ReadView(u).projections("approval") if a.data.get("kind") == "ESCALATION"
                and a.state == "REQUESTED"]


@pytest.mark.parametrize("lapse", ["EXPIRED", "REVOKED", "STALE"])
def test_the_reviewers_probe_a_lapsed_gap_ask_is_asked_again_then_listed(lapse):
    """Bare escalation port (no WaitBounds): asked again up to MAX_GAP_ASKS, then UNDECIDED and listed."""
    from tests.dev.test_cp23_fix2_review import _gap_world
    from asmh.sched import design_stage as DS
    w, ctl, tasks, records = _gap_world(lapse)
    out = ctl.step(w.prj)
    # BEFORE (af93bcc): no disposition, no open escalation, human_needs [], no task
    assert any("asked again" in x for x in out), out
    (g,) = records(w)
    assert g.data["asks"] == 2 and len(_esc_open(w)) == 1 and not g.data.get("disposition")
    assert not ctl.human_needs(w.prj) or all(n["kind"] != "VERIFIER_CAPABILITY_GAP_UNDECIDED"
                                             for n in ctl.human_needs(w.prj))
    for _ in range(DS.MAX_GAP_ASKS + 2):                     # every later ask lapses too
        w.patch("approval", records(w)[0].data["approval"], state=lapse)
        ctl.step(w.prj)
    (g,) = records(w)
    assert g.data["disposition"] == "UNDECIDED" and g.data["asks"] == DS.MAX_GAP_ASKS
    (need,) = ctl.human_needs(w.prj)
    assert need["kind"] == "VERIFIER_CAPABILITY_GAP_UNDECIDED" and need["gaps"]
    assert not tasks(w)


def _wait_gap_world():
    """The production composition: the design stage with the plane's WaitBounds (composition.py)."""
    from tests.dev.test_cr0022_capability_gap import World, in_design, unroutable, tasks, _records
    from tests.dev.test_design_stage import NOW
    from asmh.sched import design_stage as DS
    from asmh.sched.waits import WaitBounds
    w = World()
    in_design(w)
    w.design(unroutable(w))
    port: list = []
    waits = WaitBounds(w.engine, clock=lambda: NOW)
    ctl = DS.DesignStageController(w.engine, type("A", (), {"request": lambda self, **kw: "apr_x"})(), lambda: NOW,
                                   escalate=lambda pid, payload: port.append(payload) or "apr_port", waits=waits)
    out = ctl.step(w.prj)
    assert any("verifier capability gap escalated" in x for x in out), out
    return w, ctl, waits, tasks, _records, port


def _project(w):
    from asmh.core.api import ReadView
    with w.engine.store.read() as u:
        return ReadView(u).projection("project", w.prj)


def test_with_waitbounds_the_gap_ask_is_a_bounded_wait_and_a_lapsed_ask_is_asked_again():
    from asmh.sched import design_stage as DS
    w, ctl, waits, tasks, records, port = _wait_gap_world()
    (g,) = records(w)
    key = DS.capability_gap_wait_key(g.entity_id)
    assert port == [] and g.data["wait"] == key                 # the ask is the wait's, not the bare port's
    rec = waits.record(w.prj, key)
    assert rec["status"] == "ESCALATED" and g.data["approval"] == rec["escalation"]["approval"]
    assert not _project(w).data.get("on_hold") and len(_esc_open(w)) == 1     # ask-only: the project is not held
    assert rec["escalation"]["hold"] is False
    first = g.data["approval"]
    for lapse in ("EXPIRED", "REVOKED", "STALE"):
        w.patch("approval", waits.record(w.prj, key)["escalation"]["approval"], state=lapse)
        ctl.step(w.prj)                                        # held() asks again (as every wait)
        assert len(_esc_open(w)) == 1, lapse
    assert waits.record(w.prj, key)["escalation"]["approval"] != first
    assert records(w)[0].data["approval"] == waits.record(w.prj, key)["escalation"]["approval"]
    # the maintenance sweep asks again too, when nobody steps the design stage
    w.patch("approval", waits.record(w.prj, key)["escalation"]["approval"], state="EXPIRED")
    assert [x["action"] for x in waits.reask_lapsed(w.prj)] == ["ESCALATION_REASKED"]
    assert not records(w)[0].data.get("disposition") and not tasks(w)


@pytest.mark.parametrize("decision", ["DENIED", "GRANTED"])
def test_with_waitbounds_the_owners_decision_is_consumed_once(decision):
    from asmh.sched import design_stage as DS
    w, ctl, waits, tasks, records, port = _wait_gap_world()
    (g,) = records(w)
    key = DS.capability_gap_wait_key(g.entity_id)
    apr = waits.record(w.prj, key)["escalation"]["approval"]
    # ALTERNATE ROUTE: an ESCALATION of the project decided by the owner that is NOT this wait's ask never counts
    other = w.grant("ESCALATION", g.data["record"], "sha256:" + "f" * 64, state=decision)
    w.patch("record:" + DS.CAPABILITY_GAP_RECORD, g.entity_id, approval=other)
    out = ctl.step(w.prj)
    assert not any(f"owner {decision}" in x for x in out) and not records(w)[0].data.get("disposition"), out
    assert records(w)[0].data["approval"] == apr                # the record follows the wait's own ask again
    # another wait's shared project hold does not keep an ask-only decision from counting
    w.patch("project", w.prj, on_hold=True)
    w.patch("approval", apr, state=decision)
    out = ctl.step(w.prj)
    assert any(f"owner {decision}" in x for x in out), out
    g = records(w)[0]
    assert g.data["disposition"] == ("REVISION_TASK" if decision == "DENIED" else "OWNER_CHANGE")
    assert len(tasks(w)) == (1 if decision == "DENIED" else 0)
    assert waits.record(w.prj, key)["status"] == "DISPOSED" and waits.denied(w.prj) == []
    assert not any("capability gap" in x for x in ctl.step(w.prj))                     # once
    assert [n["kind"] for n in ctl.human_needs(w.prj)] == ([] if decision == "DENIED"
                                                           else ["VERIFIER_CAPABILITY_GAP_OWNER_CHANGE"])
