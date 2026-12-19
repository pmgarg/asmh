"""Checkpoint 23 independent review CP23-06 (P2, replay): bind the replay gate's authority to the run attempt, the
reservation and the CURRENT governance, and recheck it before paid composition.

Finding (asmh/evals/replay_gate.py record_gate_pass / require_gate_pass): the gate pass record bound the GitHub run
id, the commit, the time and the checkpoint id only. A rerun ATTEMPT of the same run reused attempt 1's pass; another
reservation or generation, another runner, a register in which the owner's key was since revoked, a changed checkpoint
set, another archive root and a changed check implementation all passed, because ``require_gate_pass`` compared the
record with itself and never re-derived the governance and checkpoint eligibility; and only the launch script
(``kvm_real_model_trial._drive``) called it, so a direct paid composition skipped it. A signed owner invalidation was
bound to the case and the check NAMES only: a same-named but materially changed check inherited it.

Fix: the record (``asmh-replay-gate-pass/2``) carries an ``authority``: commit, run id, run ATTEMPT, the dispatch's
reservation and generation, the runner binding, the digests of the governance reviewer register and the owner's
checkpoint list (the protected governance ref's copies, never the checkout's), the check implementation digest, the
archive roots (the replayed root, every root the verified inventory names, its head and seal key id) and the
re-derived owner checkpoint. ``require_gate_pass`` RECOMPUTES every one from the current sources (environment of this
dispatch, the caller's reservation, the runner's verified inventory, the governance copies, the code that runs) and
refuses on any difference or any current problem; the trial's paid composition (``test_integration_flow.PiRuntime``
with a real model) calls it again. A signed invalidation (``asmh-replay-invalidation/3``) binds the case's
``check_implementation`` too.

Zero cost: synthetic archives (test_cp20_replay_authority), synthetic SSH keys in a test register under tmp_path
(test_cp23_archive_roots.owner_authority_for), a per-test seal key; no model call, no runner key, no credential."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

import asmh.verify.api as VAPI
from asmh.evals import replay_gate as RG
from asmh.evals import run_archive as RA
from asmh.evals import trial_resume as TR
from asmh.evals.run_archive import INVALIDATIONS_FORMAT, replay
from tests.dev.test_cp20_replay_authority import _archive, _case, _evidence, run, seal_key  # noqa: F401
from tests.dev.test_cp23_archive_roots import owner_authority_for
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

ROOT = Path(__file__).resolve().parents[2]
RES = "r:cp24-trial"
NEW = "NEW_CHECK_REFUSES_BOUND_POSITIVE"


@pytest.fixture(autouse=True)
def dispatch(monkeypatch):
    """A clean dispatch environment: no inherited Actions, reservation, archive or governance variables."""
    for v in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_EVENT_PATH", "ASMH_LEDGER_RUN", "ASMH_RUN_ARCHIVE",
              TR.REVIEWER_REGISTER_ENV, RG.CHECKPOINTS_ENV):
        monkeypatch.delenv(v, raising=False)


def _accepting(rec, body, ob, comp, **kw):
    return {"ok": True, "checks": {"operation": {"ok": True, "detail": ""}}}


def _check_v1(rec, body, ob, comp, **kw):
    """A NEW check ``a_new_check`` refusing the bound positive (run 44's class)."""
    return {"ok": False, "checks": {"operation": {"ok": True, "detail": ""},
                                    "a_new_check": {"ok": False, "detail": "asserts an unobservable effect"}}}


def _check_v2(rec, body, ob, comp, **kw):
    """The same check NAME, materially changed (it now refuses for another reason)."""
    refuses = b"assert" in body
    return {"ok": not refuses, "checks": {"operation": {"ok": True, "detail": ""},
                                          "a_new_check": {"ok": not refuses, "detail": "names no status code"}}}


def _current(run, tmp_path, monkeypatch, *, attempt="1"):
    """A passing replay of an owner-adopted, owner-checkpointed archive root, recorded in run 4242 attempt
    ``attempt`` of the dispatch on reservation RES, with the governance copies named as the paid workflow names them."""
    monkeypatch.setattr(VAPI, "analyse_test", _accepting)
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "a1")
    a = run.tmp / "archive"
    owner = owner_authority_for(tmp_path, monkeypatch)           # sets $ASMH_REVIEWER_REGISTER (outside the checkout)
    owner.adopt(a)
    owner.checkpoint(a)                                          # sets $ASMH_ARCHIVE_CHECKPOINTS
    monkeypatch.setenv("ASMH_RUN_ARCHIVE", str(a))
    monkeypatch.setenv("GITHUB_RUN_ID", "4242")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", attempt)
    monkeypatch.setenv("ASMH_LEDGER_RUN", RES)
    r = replay(a, trust=owner.trust)
    assert r["ok"], r
    rec = RG.record_gate_pass(r, commit=RG.checkout_commit(ROOT))
    owner.root = a
    return owner, rec


def _refused(*match, reservation=RES, **kw):
    with pytest.raises(RG.ReplayGateError) as ei:
        RG.require_gate_pass(repo=ROOT, reservation=reservation, **kw)
    for m in match:
        assert m in str(ei.value), str(ei.value)
    return str(ei.value)


# ---------------------------------------------------------------------------------------------- positive control
def test_a_valid_current_pass_is_accepted_and_binds_the_whole_authority(run, tmp_path, monkeypatch):
    owner, rec = _current(run, tmp_path, monkeypatch)
    assert RG.require_gate_pass(repo=ROOT, reservation=RES) == rec
    assert RG.require_gate_pass(repo=ROOT) == rec                 # the dispatch's own reservation ($ASMH_LEDGER_RUN)
    a = rec["authority"]
    assert rec["format"] == "asmh-replay-gate-pass/2"
    assert a["github_run"] == "4242" and a["github_run_attempt"] == "1"
    assert a["reservation"] == {"id": RES, "base": RES, "generation": 0}
    assert a["runner"] == RA.runner_binding()
    assert a["governance"]["register"].startswith("sha256:") and a["governance"]["checkpoints"].startswith("sha256:")
    assert a["checks"] == RG.check_implementation()
    assert a["archive"]["root"] == RA._rid_digest(RA._root_id(owner.root))
    assert a["archive"]["roots"] == [RA._rid_digest(RA._root_id(owner.root))]
    assert a["archive"]["head"] == RA.inventory_state(owner.root)["head"]
    assert a["checkpoint"]["id"] == rec["checkpoint"]["id"]


def test_the_replay_step_takes_the_reservation_from_the_dispatch_event(run, tmp_path, monkeypatch):
    """The replay step of the paid workflows has no $ASMH_LEDGER_RUN: the dispatch's input (the Actions event
    payload) names the reservation; the two never disagree."""
    owner, _ = _current(run, tmp_path, monkeypatch)
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"inputs": {"ledger_run": RES}}))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(ev))
    monkeypatch.delenv("ASMH_LEDGER_RUN")
    rec = RG.record_gate_pass(replay(owner.root, trust=owner.trust), commit=RG.checkout_commit(ROOT))
    assert rec["authority"]["reservation"]["id"] == RES
    monkeypatch.setenv("ASMH_LEDGER_RUN", RES)
    assert RG.require_gate_pass(repo=ROOT, reservation=RES) == rec
    monkeypatch.setenv("ASMH_LEDGER_RUN", "r:another")              # the step's reservation is not the dispatch's
    _refused("reservation", reservation="r:another")
    with pytest.raises(RG.ReplayGateError, match="reservation"):
        RG.record_gate_pass(replay(owner.root, trust=owner.trust), commit=RG.checkout_commit(ROOT))


# ------------------------------------------------------------------------------------ run attempt and reservation
def test_a_rerun_attempt_never_reuses_the_pass_of_attempt_1(run, tmp_path, monkeypatch):
    _current(run, tmp_path, monkeypatch, attempt="1")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    _refused("github_run_attempt")
    monkeypatch.delenv("GITHUB_RUN_ATTEMPT")                        # an attempt the runner does not name
    _refused("github_run_attempt")


def test_another_reservation_or_generation_is_refused(run, tmp_path, monkeypatch):
    _current(run, tmp_path, monkeypatch)
    _refused("reservation", reservation="r:another-trial")
    _refused("reservation", reservation=f"{RES}-resume-1")        # the same trial's next generation
    monkeypatch.setenv("ASMH_LEDGER_RUN", f"{RES}-resume-1")
    _refused("reservation", reservation=None)
    _refused("reservation", reservation=RES)                       # the caller and the dispatch disagree


def test_another_runner_is_refused(run, tmp_path, monkeypatch):
    _current(run, tmp_path, monkeypatch)
    monkeypatch.setattr(RA.socket, "gethostname", lambda: "another-runner-host")
    _refused("runner")


# --------------------------------------------------------------------------------- current governance re-derived
def test_a_revoked_or_changed_governance_register_is_refused(run, tmp_path, monkeypatch):
    owner, _ = _current(run, tmp_path, monkeypatch)
    reg = owner.reg
    doc = json.loads(reg.read_text())
    keep = reg.read_text()
    for e in doc["entries"]:
        if e.get("role") == "OWNER_APPROVER":
            e["status"] = "REVOKED"                                  # the owner's key revoked on the governance ref
    reg.write_text(json.dumps(doc))
    _refused("governance")
    reg.write_text(keep)
    assert RG.require_gate_pass(repo=ROOT, reservation=RES)
    doc = json.loads(keep)
    doc["entries"] = doc["entries"][:1]                              # any other change of the register
    reg.write_text(json.dumps(doc))
    _refused("governance")
    reg.write_text(keep)
    monkeypatch.delenv(TR.REVIEWER_REGISTER_ENV)                     # ABSENT
    _refused("reviewer register")
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(ROOT / "governance/reviewers/register.json"))   # ALTERNATE PATH
    _refused("inside the dispatched checkout")


def test_a_changed_revoked_or_absent_checkpoint_set_is_refused(run, tmp_path, monkeypatch):
    owner, _ = _current(run, tmp_path, monkeypatch)
    cps = owner.checkpoints
    keep = cps.read_text()
    owner.checkpoint(owner.root)                                     # a newer owner checkpoint (generation 2)
    _refused("checkpoint")
    cps.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": []}))      # EMPTY (revoked)
    _refused("NO_CHECKPOINT")
    cps.write_text(keep)
    assert RG.require_gate_pass(repo=ROOT, reservation=RES)
    monkeypatch.delenv(RG.CHECKPOINTS_ENV)                           # ABSENT in the paid step
    _refused("checkpoint")


def test_a_changed_check_implementation_is_refused(run, tmp_path, monkeypatch):
    _current(run, tmp_path, monkeypatch)
    monkeypatch.setattr(VAPI, "analyse_test", _check_v2)
    _refused("checks")


# ------------------------------------------------------------------------------------------- archive roots
def test_an_alternate_archive_path_or_root_is_refused(run, tmp_path, monkeypatch):
    owner, _ = _current(run, tmp_path, monkeypatch)
    other = run.tmp / "archive-copy"
    shutil.copytree(owner.root, other)
    monkeypatch.setenv("ASMH_RUN_ARCHIVE", str(other))               # the paid step writes to a copy
    _refused("archive")
    monkeypatch.setenv("ASMH_RUN_ARCHIVE", str(owner.root))
    _refused("archive", archive_root=run.tmp / "elsewhere")
    assert RG.require_gate_pass(repo=ROOT, reservation=RES, archive_root=owner.root)


def test_an_older_valid_copy_of_the_record_is_refused_after_the_chain_moved_on(run, tmp_path, monkeypatch):
    """OLDER COPY: a genuine, MAC-valid record of an earlier head restored after a newer archive and replay."""
    owner, rec1 = _current(run, tmp_path, monkeypatch)
    old = RG.gate_pass_path().read_bytes()
    _archive(run, "a2")
    owner.checkpoint(owner.root)
    r = replay(owner.root, trust=owner.trust)
    assert r["ok"]
    rec2 = RG.record_gate_pass(r, commit=RG.checkout_commit(ROOT))
    assert RG.require_gate_pass(repo=ROOT, reservation=RES) == rec2
    RG.gate_pass_path().write_bytes(old)
    _refused("archive")


def test_a_record_altered_and_re_maced_with_the_runner_key_cannot_claim_other_governance(run, tmp_path, monkeypatch):
    """ALTERED WITH ITS OWN METADATA: whoever holds the runner key can MAC a record, but require_gate_pass re-derives
    the governance, checkpoint and archive authority from their sources, so a record naming any other is refused."""
    _current(run, tmp_path, monkeypatch)
    key, _ = RA._seal_key(create=False)
    p = RG.gate_pass_path()
    for field, value in (("checkpoint", {"id": "sha256:" + "0" * 64, "generation": 9, "head": None}),
                         ("governance", {"register": "sha256:" + "1" * 64, "checkpoints": "sha256:" + "2" * 64}),
                         ("github_run_attempt", "7")):
        rec = json.loads(p.read_text())
        body = {k: v for k, v in rec.items() if k != "mac"}
        body["authority"] = {**body["authority"], field: value}
        p.write_text(json.dumps({**body, "mac": RA._mac(key, body)}))
        _refused(field)
    p.write_text(json.dumps({**body, "authority": {**body["authority"], "github_run_attempt": "1"}}))
    _refused("does not verify")                                      # altered without the key


# ------------------------------------------------------------------------- signed invalidations bind the check
def test_a_same_named_but_changed_check_does_not_inherit_an_old_invalidation(run, tmp_path, monkeypatch):
    from tests.dev.test_cp22d_replay_gate import _sign
    owner = owner_authority_for(tmp_path, monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "inv")
    monkeypatch.setattr(VAPI, "analyse_test", _check_v1)
    case = _case(d)
    assert case["classification"] == NEW and case["check_implementation"] == RG.check_implementation(_check_v1)
    signed = _sign(case, owner.cred)
    assert signed["body"]["check_implementation"] == RG.check_implementation(_check_v1)
    f = tmp_path / "invalidated.json"
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": [signed]}))
    # control: the exact check the owner answered: released (CORRECT_REJECTION)
    released = _case_with(d, f, owner)
    assert released["classification"] == "CORRECT_REJECTION" and released["invalidations"]["released"]
    # the same check NAME, materially changed: the old decision releases nothing; the case blocks again
    monkeypatch.setattr(VAPI, "analyse_test", _check_v2)
    assert RG.check_implementation(_check_v2) != RG.check_implementation(_check_v1)
    blocked = _case_with(d, f, owner)
    assert blocked["refused_by"] == ["a_new_check"]
    assert blocked["classification"] == NEW and not blocked["invalidations"]["released"]
    assert "check implementation" in blocked["invalidations"]["refused"][0]["why"]
    r = replay(run.tmp / "archive", invalidations=f, trust=owner.trust)
    assert not r["ok"] and [x["classification"] for x in r["false_refusals"]] == [NEW]
    # a body without the implementation (a /2 record of before) never applies
    with pytest.raises(ValueError, match="check implementation"):
        RG.invalidation_body({k: v for k, v in case.items() if k != "check_implementation"}, checks=["a_new_check"],
                             reason="r", ref="x", defective_test=True, identity=owner.cred.identity,
                             role="OWNER_APPROVER", key_id=owner.cred.key_id)


def _case_with(d, f, owner):
    from asmh.evals.run_archive import load, load_invalidations, replay_archive
    r = replay_archive(load(d), load_invalidations(f), owner.trust)
    return r["tests"][0]


# ---------------------------------------------------------------------------- direct paid-composition path
def test_the_trial_paid_composition_refuses_without_a_current_pass(run, tmp_path, monkeypatch):
    """test_integration_flow.PiRuntime with a real model is the real-model trial's paid composition (F.trial, driven
    by kvm_real_model_trial.drive_trial): it re-checks the gate itself, so a path that skips _drive spends nothing."""
    from tests.dev.test_integration_flow import Clock, PiRuntime
    rm = {"ledger_run": RES, "budget_usd": 1.0}
    work = tmp_path / "w0"
    with pytest.raises(RG.ReplayGateError, match="no passing replay gate record"):
        PiRuntime(work, Clock(), real_model=rm)
    assert not work.exists()
    _current(run, tmp_path, monkeypatch)
    with pytest.raises(RG.ReplayGateError, match="reservation"):
        PiRuntime(tmp_path / "w1", Clock(), real_model={**rm, "ledger_run": "r:another-trial"})
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    with pytest.raises(RG.ReplayGateError, match="github_run_attempt"):
        PiRuntime(tmp_path / "w2", Clock(), real_model=rm)
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    runtime = PiRuntime(tmp_path / "w3", Clock(), real_model=rm)    # control: the current pass of this reservation
    assert runtime.real_model is rm
