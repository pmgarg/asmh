"""Checkpoint 22 independent review CP22-04 (P0 before paid): archive-root selection bypassed existing regressions;
with FEVALS-05 (owner decision 2026-12-18: a new check refusing a bound positive blocks; release only by an
owner-signed, exact, case-bound invalidation).

Reviewer's probe (reproduced on the unfixed code, see the CP23 report): root A holds one bound positive whose current
analysis regresses, replay(A) => ok False, bound_positives 1; select / initialize root B with A intact => inventory
VALID, other_roots 1, ok True, vacuous True, 0 positives. ``replay`` only enumerated ``run-*`` of the root it was
given and only checked the other roots' archives for presence.

Fix (asmh.evals.run_archive, asmh.evals.replay_gate, tools/replay_checks.py):
* ``replay(root)`` replays EVERY archive root the runner's inventory names (each root's archives, own head and lost
  archive checks; per-root counts in ``roots``); a root the inventory never named is ROOT_UNKNOWN (blocks).
* Root migration, archive retirement, key retirement, inventory baseline / adoption and the first bootstrap are
  authenticated owner operations: an ``asmh-run-archive-owner-op/1`` record signed with an ACTIVE OWNER_APPROVER key
  of the governance ref's reviewer register (the trust path of the FEVALS-05 invalidations), bound to this runner,
  root, the digests of the runner's inventory and witness bytes as they are and the listed items, valid <= 24 h.
* A gate pass requires the inventory chain to descend from an owner-signed root of trust with every later owner
  operation signed (``owner_authority``); a first bootstrap is reported as NO_HISTORY, never as coverage.

TRUST ANCHORS (owner standing rule). What the check trusts, who can write it, and the probes below:
* the runner's seal key, inventory and its witness (runner config dir / runner state dir, outside the checkout and
  every archive root; written by the runner's own code, MACed with the seal key): probes ABSENT (BOOTSTRAP/KEY_LOST,
  existing CP21/CP22 tests and ``test_separate_config_and_witness_is_a_fresh_runner_that_never_passes_the_gate``),
  EMPTY (an empty chain is INVENTORY_INVALID, existing), OLDER COPY (witness and root head detect rollback, existing;
  a signed owner operation bound to the old inventory bytes is refused once they changed:
  ``test_a_signed_owner_operation_applies_once_and_only_to_its_runner_and_root``), ALTERED WITH ITS OWN METADATA
  (anyone holding the runner key can MAC an entry: an owner-style entry without a verified owner signature makes the
  chain NOT owner-authorized and the gate refuses: ``test_an_unsigned_owner_style_entry_in_the_chain_fails_the_gate``),
  ALTERNATE ROOT / PATH (renamed, moved, copied, symlinked, missing, new and second roots below);
* the governance reviewer register ($ASMH_REVIEWER_REGISTER, fetched from the protected ref, refused inside the
  checkout: trial_resume.governance_register) and the owner's SSH key: only the owner can sign; probes: no register,
  another role, a key not on the register, another runner, root, operation or state, an expired record;
* archives and seals under the root (anyone with file access): every committed archive is found in its root by digest.
Synthetic SSH keys in a test register under tmp_path only; no runner key, no model call, no credential."""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import asmh.verify.api as VAPI
from asmh.evals import replay_gate as RG
from asmh.evals import run_archive as RA
from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, OWNER_APPROVER, REGISTER_FORMAT, ReviewerTrust,
                                  _provision_ssh, load_credential)
from asmh.evals.run_archive import INVALIDATIONS_FORMAT, InventoryError, replay, write_archive
from asmh.verify.api import CONTROLLER
from tests.dev.test_cp20_replay_authority import (BODY, H, PRJ, _archive, _case, _Engine, _evidence, _Protected,
                                                  _rows, _test_record, run, seal_key)  # noqa: F401 (fixtures)
from tests.dev.test_cp22d_replay_gate import trusted  # noqa: F401 (fixture: identity check stubbed)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

ROOT = Path(__file__).resolve().parents[2]
NEW = "NEW_CHECK_REFUSES_BOUND_POSITIVE"


# ---------------------------------------------------------------------------------------------------- helpers
def _rc():
    sys.path.insert(0, str(ROOT / "tools"))
    import replay_checks
    return replay_checks


def _main(capsys, *argv) -> tuple[int, str]:
    rc = _rc().main([str(a) for a in argv])
    return rc, capsys.readouterr().out


def _accepting(monkeypatch):
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": True, "checks": {"operation": {"ok": True, "detail": ""}}})


def _new_check(monkeypatch):
    monkeypatch.setattr(VAPI, "analyse_test", lambda rec, body, ob, comp, **kw: {
        "ok": False, "checks": {"operation": {"ok": True, "detail": ""}, "a_new_check": {"ok": False, "detail": "x"}}})


def _ssh(tmp_path: Path, identity: str, role: str = OWNER_APPROVER):
    path = tmp_path / "keys" / f"{identity}.cred"
    path.parent.mkdir(parents=True, exist_ok=True)
    return _provision_ssh(path, identity, role, now=None, passphrase=""), load_credential(path)


def owner_signed(request, cred) -> dict:
    """The owner (``cred``: an OWNER_APPROVER credential) signs an archive-authority request after typing its phrase."""
    body = RG.archive_op_body(request, reason="owner decision (test)", ref="CP22-04", identity=cred.identity,
                              role=OWNER_APPROVER, key_id=cred.key_id)
    return RG.sign_archive_op(body, cred, lambda s: RG.archive_op_phrase(body))


def owner_adopts(root: Path, cred, trust) -> None:
    """The owner's signed adoption of a writer-genesis inventory (a gate pass needs an owner root of trust)."""
    RA.adopt_inventory(root, write=True, authorization=owner_signed(RA.adopt_inventory(root)["request"], cred),
                       trust=trust)


def owner_checkpoint(root: Path, cred, tmp_path: Path, monkeypatch) -> dict:
    """cp23 fix wave 2: the owner (``cred``) signs a checkpoint of the runner's current archive chain head and adds it
    to the governance ref's list the workflow fetches ($ASMH_ARCHIVE_CHECKPOINTS, outside the checkout)."""
    cps = tmp_path / "runner-temp" / "archive-chain-checkpoints.json"
    cps.parent.mkdir(parents=True, exist_ok=True)
    have = json.loads(cps.read_text())["checkpoints"] if cps.exists() else []
    body = RG.checkpoint_body(RA.checkpoint_request(root), generation=1 + len(have), reason="owner checkpoint (test)",
                              ref="cp23-fix2", identity=cred.identity, role=OWNER_APPROVER, key_id=cred.key_id)
    rec = RG.sign_checkpoint(body, cred, lambda s: RG.checkpoint_phrase(body))
    cps.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": have + [rec]}))
    monkeypatch.setenv(RG.CHECKPOINTS_ENV, str(cps))
    return rec


def owner_authority_for(tmp_path: Path, monkeypatch):
    """The owner's OWNER_APPROVER key on a test governance register (outside the checkout), named by
    $ASMH_REVIEWER_REGISTER as the paid workflows do; a registered builder-side key of another role too. Synthetic
    keys under tmp_path only. Also used by earlier test files whose owner steps are signed acts since CP22-04."""
    keys = tmp_path / "cp23-owner"
    entry, cred = _ssh(keys, "the-owner")
    dev_entry, dev = _ssh(keys, "dev-signer", INDEPENDENT_VERIFIER)
    reg = tmp_path / "runner-temp" / "reviewer-register.json"
    reg.parent.mkdir(parents=True, exist_ok=True)
    reg.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry, dev_entry]}))
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(reg))
    trust = ReviewerTrust(TR.governance_register(reg, checkout=ROOT))

    def sign(request, cred_=None, **over):
        c = cred_ or cred
        body = RG.archive_op_body(request, reason="owner decision (test)", ref="CP22-04", identity=c.identity,
                                  role=OWNER_APPROVER, key_id=c.key_id)
        body.update(over)
        if c.role != OWNER_APPROVER:                 # a record a builder-side key signed (sign_archive_op refuses it)
            body["reviewer"] = {"identity": c.identity, "role": c.role, "key_id": c.key_id}
            return {"body": body, "confirmation": {"phrase": RG.archive_op_phrase(body), "method": "interactive"},
                    "signature": c.sign(body)}
        return RG.sign_archive_op(body, c, lambda s: RG.archive_op_phrase(body))

    def file(record) -> Path:
        f = tmp_path / f"auth-{time.monotonic_ns()}.json"
        f.write_text(json.dumps(record))
        return f

    def adopt(root: Path) -> None:
        """The owner's signed adoption of a writer-genesis inventory (a gate pass needs an owner root of trust)."""
        RA.adopt_inventory(root, write=True, authorization=sign(RA.adopt_inventory(root)["request"]), trust=trust)
    cps = tmp_path / "runner-temp" / "archive-chain-checkpoints.json"

    def checkpoint_record(root: Path, *, generation: int | None = None, max_tail: int = 0, cred_=None,
                          request=None, **over) -> dict:
        """cp23 fix wave 2: the owner signs a checkpoint of the runner's CURRENT archive chain head (as
        tools/reviewer_cli.py archive-checkpoint does over replay_checks.py --checkpoint-request)."""
        c = cred_ or cred
        req = request or RA.checkpoint_request(root)
        if generation is None:
            have = json.loads(cps.read_text())["checkpoints"] if cps.exists() else []
            generation = 1 + max([x["body"]["generation"] for x in have if RG.is_signed(x)] or [0])
        body = RG.checkpoint_body(req, generation=generation, max_tail=max_tail, reason="owner checkpoint (test)",
                                  ref="cp23-fix2", identity=c.identity, role=OWNER_APPROVER, key_id=c.key_id)
        body.update(over)
        if c.role != OWNER_APPROVER:
            body["reviewer"] = {"identity": c.identity, "role": c.role, "key_id": c.key_id}
            return {"body": body, "confirmation": {"phrase": RG.checkpoint_phrase(body), "method": "interactive"},
                    "signature": c.sign(body)}
        return RG.sign_checkpoint(body, c, lambda s: RG.checkpoint_phrase(body))

    def checkpoint(root: Path, **kw) -> dict:
        """... and adds it to the governance ref's list the workflow fetches ($ASMH_ARCHIVE_CHECKPOINTS)."""
        rec = checkpoint_record(root, **kw)
        have = json.loads(cps.read_text())["checkpoints"] if cps.exists() else []
        cps.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": have + [rec]}))
        monkeypatch.setenv(RG.CHECKPOINTS_ENV, str(cps))
        return rec
    return SimpleNamespace(cred=cred, dev=dev, trust=trust, reg=reg, sign=sign, file=file, adopt=adopt,
                           checkpoint=checkpoint, checkpoint_record=checkpoint_record, checkpoints=cps)


@pytest.fixture
def owner(tmp_path, monkeypatch):
    return owner_authority_for(tmp_path, monkeypatch)


def _bootstrap(root: Path, owner) -> None:
    """The owner's signed first bootstrap of this runner and root (CP22-04: never inferred, never unsigned)."""
    RA.first_bootstrap(root, authorization=owner.sign(RA.owner_op_request("first_bootstrap", root)),
                       trust=owner.trust)


def _write(root: Path, name: str, run, *, evidence=True):
    return write_archive(root, name, _Engine(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}), CONTROLLER,
                         evidence_store=run.ev if evidence else None)


def _root_a_regressing(run, owner) -> Path:
    """Root A: one archive whose bound positive the current analysis refuses (REGRESSION)."""
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "a1")
    r = replay(a, trust=owner.trust)
    assert not r["ok"] and r["bound_positives"] == 1 and [x["classification"] for x in r["false_refusals"]] == \
        ["REGRESSION"]
    assert r["inventory"]["owner_authorized"] and r["history"] == RA.HISTORY
    return a


def _covers_a(r, *, cls="REGRESSION") -> None:
    """The replay includes root A's regression (by root and run), never an ok/vacuous pass."""
    assert not r["ok"] and not r["vacuous"] and r["bound_positives"] >= 1
    assert any(x["run"] == "a1" and x["classification"] == cls for x in r["false_refusals"])
    assert [x["root"] for x in r["runs"] if x["run"] == "a1"] == ["archive"]
    row = next(x for x in r["roots"] if x["root"] == "archive" and not x["requested"])
    assert row["committed"] == 1 and row["archives"] == 1 and row["bound_positives"] == 1 and row["blocking"] == 1


# -------------------------------------------------------------------------------- 1. the reviewer's probe, fixed
def test_reviewer_case_selecting_or_initializing_root_b_never_drops_root_a_regression(run, owner, capsys):
    """Pre-fix: replay(B) with A intact => ok True, vacuous True, bound_positives 0, inventory VALID, other_roots 1."""
    a = _root_a_regressing(run, owner)
    b = run.tmp / "root-b"
    b.mkdir()
    r = replay(b, trust=owner.trust)                       # selected: an empty directory
    _covers_a(r)
    assert [x["classification"] for x in r["root_problems"]] == [RA.ROOT_UNKNOWN]
    assert [x["root"] for x in r["roots"]] == ["root-b", "archive"] and r["roots"][0]["requested"]
    rc, out = _main(capsys, b)
    assert rc == 1 and "ROOT_UNKNOWN (blocking)" in out and "REPLAY ROOT: archive" in out and "REPLAY: FAIL" in out
    assert not RG.gate_pass_path().exists()
    # initialized by an archive write of a run whose case passes: B is known now, A is still replayed with it
    _write(b, "b1", run, evidence=False)
    r = replay(b, trust=owner.trust)
    _covers_a(r)
    assert r["root_problems"] == [] and {x["root"] for x in r["roots"]} == {"root-b", "archive"}
    # initialized by the owner's baseline step: refused without the owner's signature; signed, A is still replayed
    c = run.tmp / "root-c"
    c.mkdir()
    with pytest.raises(InventoryError, match="OWNER_AUTHORIZATION refused"):
        RA.record_inventory(c, write=True)
    req = RA.record_inventory(c)["request"]
    RA.record_inventory(c, write=True, authorization=owner.sign(req), trust=owner.trust)
    _covers_a(replay(c, trust=owner.trust))
    # ... and from A itself the other roots are replayed as well
    r = replay(a, trust=owner.trust)
    assert {x["root"] for x in r["roots"]} == {"archive", "root-b", "root-c"} and r["archives"] == 2


def test_a_missing_root_with_history_is_refused_never_vacuous(run, owner, capsys):
    """Pre-fix: replay_checks on a path that does not exist printed NO_ARCHIVE, VACUOUS and recorded a gate pass."""
    _root_a_regressing(run, owner)
    nowhere = run.tmp / "nowhere"
    r = replay(nowhere, trust=owner.trust)
    _covers_a(r)
    assert [x["classification"] for x in r["root_problems"]] == [RA.ROOT_UNKNOWN]
    rc, out = _main(capsys, nowhere)
    assert rc == 1 and "NO_ARCHIVE" not in out and "REPLAY: FAIL" in out and "ROOT_UNKNOWN" in out
    assert not RG.gate_pass_path().exists() and not nowhere.exists()


@pytest.mark.parametrize("how", ["renamed", "moved", "copied"])
def test_a_renamed_moved_or_copied_root_is_refused_with_the_regression_or_its_loss(run, owner, how):
    a = _root_a_regressing(run, owner)
    other = run.tmp / ("archive-renamed" if how == "renamed" else "elsewhere/deep/archive")
    other.parent.mkdir(parents=True, exist_ok=True)
    (shutil.copytree if how == "copied" else os.rename)(a, other)
    r = replay(other, trust=owner.trust)
    assert not r["ok"] and [x["classification"] for x in r["root_problems"]] == [RA.ROOT_UNKNOWN]
    if how == "copied":                                     # A intact: its regression is replayed from the copy too
        _covers_a(r)
        assert "run-a1" in [x["archive"] for x in r["incomplete"] if "root" not in x]   # not committed in the copy
    else:                                                    # A gone: its committed archive is lost (blocking)
        assert [(x["archive"], x["classification"]) for x in r["missing"]] == [("run-a1", "ARCHIVE_LOST")]
        assert not replay(a, trust=owner.trust)["ok"]


def test_a_symlinked_root_or_linked_archive_is_the_same_authority(run, owner):
    a = _root_a_regressing(run, owner)
    link = run.tmp / "archive-link"
    link.symlink_to(a, target_is_directory=True)
    r = replay(link, trust=owner.trust)                     # the same resolved root: A, with its regression
    assert not r["ok"] and r["root_problems"] == [] and len(r["roots"]) == 1
    assert [x["classification"] for x in r["false_refusals"]] == ["REGRESSION"]
    c = run.tmp / "root-c"                                  # a new root holding a link to A's archive
    c.mkdir()
    (c / "run-a1").symlink_to(a / "run-a1", target_is_directory=True)
    r = replay(c, trust=owner.trust)
    _covers_a(r)
    assert "run-a1" in [x["archive"] for x in r["incomplete"] if "root" not in x]       # the given root C's entry


def test_separate_config_and_witness_is_a_fresh_runner_that_never_passes_the_gate(run, owner, tmp_path, capsys,
                                                                                  monkeypatch):
    """Another $ASMH_RUN_ARCHIVE_SEAL_KEY and $ASMH_RUN_ARCHIVE_WITNESS: a runner state anyone can create. Its replay is
    BOOTSTRAP_UNCONFIRMED; the owner's signed bootstrap of the real runner does not apply to it; a writer's own genesis
    there replays, but never records a gate pass (no owner-signed root of trust)."""
    _root_a_regressing(run, owner)
    signed_for_real = owner.sign(RA.owner_op_request("first_bootstrap", run.tmp / "root-b"))
    # not by monkeypatch: undone after the `seal_key` fixture, it left this test's key set for every later test (CI 53032448249)
    os.environ[RA.SEAL_KEY_ENV] = str(tmp_path / "other-config" / "asmh" / "run-archive-seal.key")
    monkeypatch.setenv(RA.WITNESS_ENV, str(tmp_path / "other-state" / "asmh" / RA.WITNESS))
    b = run.tmp / "root-b"
    r = replay(b, trust=owner.trust)
    assert not r["ok"] and r["inventory"]["status"] == "BOOTSTRAP"
    with pytest.raises(InventoryError, match="another runner"):                 # signed for the real runner's paths
        RA.first_bootstrap(b, authorization=signed_for_real, trust=owner.trust)
    assert not Path(os.environ[RA.SEAL_KEY_ENV]).exists()
    rc, out = _main(capsys, "--first-bootstrap", b)                             # no signature: refused, nothing written
    assert rc == 2 and "FIRST_BOOTSTRAP REFUSED" in out and "REQUEST" in out
    assert not Path(os.environ[RA.SEAL_KEY_ENV]).exists() and not b.exists()
    _accepting(monkeypatch)
    _write(b, "b1", run)                                                        # the writer's own genesis
    r = replay(b, trust=owner.trust)
    assert r["ok"] and not r["inventory"]["owner_authorized"]
    rc, out = _main(capsys, b)
    assert rc == 1 and "gate pass not recorded" in out and "NOT owner-authorized" in out
    with pytest.raises(RG.ReplayGateError, match="owner-signed root of trust"):
        RG.record_gate_pass(r, commit="c" * 40)
    assert not RG.gate_pass_path().exists()


def test_a_second_root_with_its_own_regression_is_replayed_and_reported_per_root(run, owner, capsys):
    a = _root_a_regressing(run, owner)
    b = run.tmp / "root-b"
    _write(b, "b1", run)                                      # B's own bound positive, also refused now
    for start in (a, b):
        r = replay(start, trust=owner.trust)
        assert not r["ok"] and sorted((x["run"], x["classification"]) for x in r["false_refusals"]) == \
            [("a1", "REGRESSION"), ("b1", "REGRESSION")]
        assert {x["root"]: (x["committed"], x["tests"], x["bound_positives"], x["blocking"]) for x in r["roots"]} == \
            {"archive": (1, 1, 1, 1), "root-b": (1, 1, 1, 1)}
    rc, out = _main(capsys, b)
    assert rc == 1 and out.count("REPLAY ROOT: ") == 2 and "2 regression(s)" in out


# ---------------------------------------------------------------------------------- 2. authenticated migration
def test_an_owner_signed_migration_moves_authority_and_an_old_root_restoration_is_refused(run, owner, capsys):
    a = _root_a_regressing(run, owner)
    b = run.tmp / "new-home"
    backup = run.tmp / "backup-of-a"
    shutil.copytree(a, backup)
    rc, out = _main(capsys, "--migrate-root", b, "--yes", a)          # unsigned: refused, nothing moved
    assert rc == 2 and "--authorization" in out and (a / "run-a1").is_dir() and not b.exists()
    dry = RA.migrate_root(a, b)
    assert dry["archives"] == {"run-a1": RA.inventory_state(a)["committed"]["a1"]["digest"]}
    for bad, why in ((owner.sign(dry["request"], owner.dev), "not the owner's"),
                     (owner.sign(RA.owner_op_request("retire_archive", a, run="a1", digest="x")), "authorizes"),
                     (owner.sign(RA.migrate_root(a, run.tmp / "elsewhere")["request"]), "to_root")):
        with pytest.raises(InventoryError, match=why):
            RA.migrate_root(a, b, write=True, authorization=bad, trust=owner.trust)
    assert (a / "run-a1").is_dir() and not b.exists()
    rc, out = _main(capsys, "--migrate-root", b, "--yes", "--authorization", owner.file(owner.sign(dry["request"])),
                    a)
    assert rc == 0 and "MIGRATED 1 archive(s)" in out
    assert not (a / "run-a1").exists() and (b / "run-a1").is_dir()
    for start in (b, a):                                     # the regression moved with it: still replayed, blocking
        r = replay(start, trust=owner.trust)
        assert not r["ok"] and [(x["root"], x["run"]) for x in r["runs"]] == [("new-home", "a1")]
        assert [x["classification"] for x in r["false_refusals"]] == ["REGRESSION"]
        assert r["inventory"]["owner_authorized"], r["inventory"]["authorization_problems"]
    shutil.copytree(backup / "run-a1", a / "run-a1")          # the old root restored from its backup
    r = replay(b, trust=owner.trust)
    old = [x for x in r["incomplete"] if x["root"] == "archive"]
    assert [x["archive"] for x in old] == ["run-a1"] and "migrated by the owner" in " ".join(old[0]["problems"])


def test_concurrent_archive_writes_into_another_root_and_replays_never_lose_coverage(run, owner):
    a = _root_a_regressing(run, owner)
    b = run.tmp / "root-b"
    pid = os.fork()
    if pid == 0:                                              # pragma: no cover - child: writes into root B
        try:
            for i in range(4):
                _write(b, f"b{i}", run, evidence=False)
        except BaseException:                                 # noqa: BLE001
            os._exit(3)
        os._exit(0)
    seen = []
    for _ in range(6):                                        # the parent replays A meanwhile
        r = replay(a, trust=owner.trust)
        seen.append(r)
        assert not r["ok"] and any(x["run"] == "a1" for x in r["false_refusals"])
        assert r["missing"] == [] and not [x for x in r["incomplete"] if x["archive"] != "(archive root)"]
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0
    r = replay(b, trust=owner.trust)
    assert sorted(x["run"] for x in r["runs"]) == ["a1", "b0", "b1", "b2", "b3"] and r["missing"] == []
    assert [x["run"] for x in r["false_refusals"]] == ["a1"]


# ---------------------------------------------------------------- 3. retirement and invalidation, authenticated
def test_unauthorized_retirement_and_invalidation_are_refused_and_the_block_holds(run, owner, capsys, tmp_path):
    a = _root_a_regressing(run, owner)
    b = run.tmp / "root-b"
    b.mkdir()
    rc, out = _main(capsys, "--retire-archive", "a1", "--yes", a)          # pre-fix: retired, the gate passed
    assert rc == 2 and "--authorization" in out
    with pytest.raises(InventoryError, match="no owner-signed"):
        RA.retire_archive(a, "a1", write=True)
    req = RA.retire_archive(a, "a1")["request"]
    stranger_entry, stranger = _ssh(tmp_path, "not-on-the-ref")           # an owner key only a checkout could list
    for bad, why in ((owner.sign(req, owner.dev), "not the owner's"),
                     (owner.sign(req, stranger), "not registered"),
                     ({**owner.sign(req), "body": {**owner.sign(req)["body"], "reason": "edited"}}, "signature"),
                     (owner.sign(RA.owner_op_request("retire_archive", a, run="a2", digest=req["binding"]["digest"])),
                      "another run"),
                     (owner.sign(req, decided_at="2026-01-01T00:00:00Z", expires_at="2026-01-01T01:00:00Z"),
                      "not valid now")):
        with pytest.raises(InventoryError, match=why):
            RA.retire_archive(a, "a1", write=True, authorization=bad, trust=owner.trust)
    with pytest.raises(InventoryError, match="no reviewer register"):
        RA.retire_archive(a, "a1", write=True, authorization=owner.sign(req), trust=None)
    for op, where in (("record_inventory", b), ("adopt_inventory", a)):  # other owner steps: never unsigned
        with pytest.raises(InventoryError, match="OWNER_AUTHORIZATION refused"):
            getattr(RA, op)(where, write=True)
    with pytest.raises(InventoryError, match="OWNER_AUTHORIZATION refused"):
        RA.migrate_root(a, run.tmp / "root-m", write=True)
    assert (a / "run-a1").is_dir()
    # an unsigned invalidation in the dispatched checkout's list releases nothing, from any root
    case = _case(a / "run-a1")
    f = tmp_path / "invalidated.json"
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": [
        {"run": "a1", "obligation": case["obligation"], "reason": "x", "ref": "y", "defective_test": True}]}))
    r = replay(b, invalidations=f, trust=owner.trust)
    assert not r["ok"] and [x["run"] for x in r["false_refusals"]] == ["a1"]
    # the owner's signed retirement of exactly this archive applies once
    good = owner.sign(req)
    rc, out = _main(capsys, "--retire-archive", "a1", "--yes", "--authorization", owner.file(good), a)
    assert rc == 0 and "RETIRED" in out
    r = replay(a, trust=owner.trust)
    assert r["false_refusals"] == [] and r["inventory"]["owner_authorized"] and r["history"] == RA.HISTORY


def test_an_owner_signed_invalidation_releases_only_its_exact_case_across_roots(run, owner, monkeypatch, tmp_path,
                                                                               capsys):
    """FEVALS-05 with CP22-04: two bound positives in two roots, both refused by a new check (run 44's class). The
    owner signs a defective-test invalidation of A's case only: B's case still blocks, from either root."""
    a = _root_a_regressing(run, owner)
    b = run.tmp / "root-b"
    _write(b, "b1", run)
    _new_check(monkeypatch)
    r = replay(b, trust=owner.trust)
    assert sorted((x["run"], x["classification"]) for x in r["false_refusals"]) == [("a1", NEW), ("b1", NEW)]
    case = _case(a / "run-a1")
    body = RG.invalidation_body(case, checks=["a_new_check"], reason="asserts an unobservable effect", ref="RM-x",
                                defective_test=True, identity=owner.cred.identity, role=OWNER_APPROVER,
                                key_id=owner.cred.key_id)
    signed = RG.sign_invalidation(body, owner.cred, lambda s: RG.invalidation_phrase(body))
    f = tmp_path / "invalidated.json"
    f.write_text(json.dumps({"format": INVALIDATIONS_FORMAT, "entries": [signed]}))
    for start in (a, b):
        r = replay(start, invalidations=f, trust=owner.trust)
        cls = {(x["run"], x["classification"]) for run_ in r["runs"] for x in run_["tests"]}
        assert cls == {("a1", "CORRECT_REJECTION"), ("b1", NEW)} and not r["ok"]
        assert [x["run"] for x in r["false_refusals"]] == ["b1"]
    rc, out = _main(capsys, a, "--invalidations", f)
    assert rc == 1 and "1 owner-signed release(s) applied" in out and f"{NEW} (blocking): run b1" in out


def test_an_unsigned_owner_style_entry_in_the_chain_fails_the_gate(run, owner, monkeypatch):
    """ALTERED TOGETHER WITH ITS OWN METADATA: whoever holds the runner key can MAC a ``retire`` entry and a matching
    root head. The replay then misses the archive, but the chain is no longer owner-authorized: no gate pass."""
    _accepting(monkeypatch)
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "a1")
    assert replay(a, trust=owner.trust)["inventory"]["owner_authorized"]
    key, _ = RA._seal_key(create=False)
    inv = RA._read_inventory(key)
    inv = RA._append(key, inv, {"op": "retire", "root": RA._root_id(a), "run": "a1", "digest": RA._content_digest(d),
                                "by": "owner", "reason": "forged"})
    RA._write_head(a, key, inv["head"])
    shutil.rmtree(d)
    r = replay(a, trust=owner.trust)
    assert r["ok"] and not r["inventory"]["owner_authorized"]
    assert "retire" in " ".join(r["inventory"]["authorization_problems"])
    with pytest.raises(RG.ReplayGateError, match="owner-signed root of trust"):
        RG.record_gate_pass(r, commit="c" * 40)


# ------------------------------------------------------------------- 4. the paid entry points and the positives
def test_a_new_check_blocks_every_paid_entry_point_before_reserve_or_provider_access(run, owner, monkeypatch,
                                                                                    tmp_path, trusted, capsys):
    """The replay is started from another (empty) root while A holds verified evidence a new check refuses: the gate
    fails, records no pass, and each paid entry point refuses before its ledger, key or provider is touched."""
    a = _root_a_regressing(run, owner)
    _new_check(monkeypatch)
    b = run.tmp / "root-b"
    b.mkdir()
    rc, out = _main(capsys, b)
    assert rc == 1 and f"{NEW} (blocking): run a1" in out and not RG.gate_pass_path().exists()
    rc, out = _main(capsys, a)
    assert rc == 1 and not RG.gate_pass_path().exists()
    from tests.dev import test_cp22d_replay_gate as G
    G.test_every_paid_entry_point_refuses_without_a_fresh_passing_replay(tmp_path / "paid", monkeypatch, None,
                                                                        capsys)


def test_a_valid_non_regression_passes_the_gate_with_per_root_counts(run, owner, monkeypatch, capsys):
    _accepting(monkeypatch)
    a = run.tmp / "archive"
    _bootstrap(a, owner)
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "a1")
    _write(run.tmp / "root-b", "b1", run)
    owner.checkpoint(a)                                  # cp23 fix wave 2: the owner's signed chain head (setup)
    rc, out = _main(capsys, a)
    assert rc == 0 and "REPLAY: PASS" in out and "VACUOUS" not in out and "REPLAY ROOT: root-b" in out
    assert "owner-signed root of trust at inventory entry 0" in out
    rec = RG.require_gate_pass(repo=ROOT)
    assert rec["bound_positives"] == 2 and rec["history"] == RA.HISTORY
    assert sorted((x["root"], x["committed"], x["bound_positives"]) for x in rec["roots"]) == \
        [("archive", 1, 1), ("root-b", 1, 1)]


def test_a_writer_genesis_inventory_passes_only_after_the_owner_signs_its_adoption(run, owner, monkeypatch, capsys):
    """An inventory written before CP22-04 (the writer's own genesis): replayed as before, but the gate needs the
    owner's signed adoption of the chain as it is."""
    _accepting(monkeypatch)
    run.ev.append_evidence(_evidence(run.producer))
    a = run.tmp / "archive"
    _archive(run, "a1")
    rc, out = _main(capsys, a)
    assert rc == 1 and "gate pass not recorded" in out
    rc, out = _main(capsys, "--adopt-inventory", a)
    assert rc == 0 and "ADOPT: REQUEST" in out
    req = RA.adopt_inventory(a)["request"]
    rc, out = _main(capsys, "--adopt-inventory", "--yes", "--authorization", owner.file(owner.sign(req)), a)
    assert rc == 0 and "ADOPTED" in out
    owner.checkpoint(a)                                  # cp23 fix wave 2: the owner's signed chain head (setup)
    rc, out = _main(capsys, a)
    assert rc == 0 and "REPLAY: PASS" in out


def test_a_true_first_bootstrap_is_owner_signed_and_reported_no_history(run, owner, capsys):
    a = run.tmp / "archive"
    rc, out = _main(capsys, a)
    assert rc == 1 and "BOOTSTRAP_UNCONFIRMED" in out
    rc, out = _main(capsys, "--first-bootstrap", a)                      # no signature: refused, nothing written
    assert rc == 2 and "FIRST_BOOTSTRAP REFUSED" in out and not RA.seal_key_path().exists() and not a.exists()
    req = json.loads(out.split("REQUEST (the owner signs it: tools/reviewer_cli.py archive-op --request FILE): ")[1]
                     .splitlines()[0])
    assert req == RA.owner_op_request("first_bootstrap", a) and str(a) not in json.dumps(req)
    other = owner.sign(RA.owner_op_request("first_bootstrap", run.tmp / "other-root"))
    rc, out = _main(capsys, "--first-bootstrap", "--authorization", owner.file(other), a)
    assert rc == 2 and "bound to another root" in out and not RA.seal_key_path().exists()
    signed = owner.sign(req)
    rc, out = _main(capsys, "--first-bootstrap", "--authorization", owner.file(signed), a)
    # cp23 fix wave 2: the bootstrap is written, but no gate pass until the owner signs the new chain's head
    assert rc == 1 and "NO_HISTORY" in out and "NOT regression coverage" in out and "NO_CHECKPOINT" in out
    owner.checkpoint(a)
    rc, out = _main(capsys, a)
    assert rc == 0 and "NO_HISTORY" in out and "NOT regression coverage" in out and "REPLAY: PASS (VACUOUS)" in out
    rec = RG.require_gate_pass(repo=ROOT)
    assert rec["history"] == RA.NO_HISTORY and rec["vacuous"] and rec["bound_positives"] == 0
    r = replay(a, trust=owner.trust)
    assert r["history"] == RA.NO_HISTORY and r["inventory"]["owner_authorized"] and r["vacuous"]
    run.ev.append_evidence(_evidence(run.producer))
    _archive(run, "a1")                                                  # the first committed archive: history now
    assert replay(a, trust=owner.trust)["history"] == RA.HISTORY


def test_a_signed_owner_operation_applies_once_and_only_to_its_runner_and_root(run, owner):
    """OLDER COPY / replay of a signed record: bound to the digests of the runner's inventory and witness bytes as they
    were at the dry run, so it applies once; another root or runner never matches."""
    a = _root_a_regressing(run, owner)
    _write(run.tmp / "root-b", "b1", run, evidence=False)
    req = RA.retire_archive(a, "a1")["request"]
    signed = owner.sign(req)
    RA.retire_archive(a, "a1", write=True, authorization=signed, trust=owner.trust)
    shutil.copytree(run.tmp / "archive" / RA.RETIRED_DIR / os.listdir(a / RA.RETIRED_DIR)[0], a / "run-a1",
                    ignore=shutil.ignore_patterns(RA.QUARANTINE_REASON))
    with pytest.raises(InventoryError):                                  # not committed any more, and the state moved
        RA.retire_archive(a, "a1", write=True, authorization=signed, trust=owner.trust)
    req_b = RA.retire_archive(run.tmp / "root-b", "b1")["request"]
    assert req_b["binding"]["root"] != req["binding"]["root"]
    with pytest.raises(InventoryError, match="another inventory"):       # signed before the state changed
        RA.retire_archive(run.tmp / "root-b", "b1", write=True,
                          authorization=owner.sign({**req_b, "binding": {**req_b["binding"],
                                                                         "inventory": req["binding"]["inventory"]}}),
                          trust=owner.trust)
