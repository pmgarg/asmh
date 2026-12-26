"""CR-0072 (CR-0070 under per-project encryption; phase 2's first paid run, 2026-12-25).

With data protection composed, the trial store is under per-project encryption and write_archive refuses it
(Fcold-05: an archive would copy the run's opened content outside the encryption, retention and crypto-shredding
boundary). So no ``prepare`` entry carried the store's log anchor, the owner's checkpoint witnessed nothing, and a
protected run that paused for review could never be resumed (CR-0070 has nothing to compare with). The run's anchor
summary (store id, generation, witness digest: no content) is now ONE ``anchor`` entry of the runner's inventory
(run_archive.write_log_anchor_entry); the owner's checkpoint covers it like a ``prepare`` entry.

Probes: Fcold-05 still refuses the archive of an encrypted store and writes no run directory; the anchor entry is
witnessed by the owner's checkpoint and a coherent rollback behind it is refused; an anchor entry after the signed
head refuses the resume until the owner checkpoints it; an anchor entry never starts an inventory, and a malformed
summary is refused; the entry holds no content; the paid driver writes it exactly for an encrypted store.
Synthetic keys under tmp_path only; no runner key, no model call."""
from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.evals import run_archive as RA
from asmh.evals import trial_resume as TR
from asmh.verify.api import CONTROLLER
from tests.dev.test_cp20_replay_authority import (BODY, H, PRJ, _Engine, _Protected, _rows, _test_record,  # noqa: F401
                                                  run, seal_key)
from tests.dev.test_cp22d_replay_gate import trusted  # noqa: F401
from tests.dev.test_cp23_archive_roots import _bootstrap, owner  # noqa: F401
from tests.dev.test_cp33_anchor_witness import _checkpointed
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
STORE = "asmh-trial:protected-1"
G2 = {"store_id": STORE, "generation": 2, "digest": "sha256:" + "2" * 64}
G5 = {"store_id": STORE, "generation": 5, "digest": "sha256:" + "5" * 64}


class _Encrypted(_Engine):
    """A store under per-project encryption (ControlPlane.compose_data_protection installs content_cipher)."""
    content_cipher = object()


def test_fcold_05_stands_the_encrypted_store_is_never_archived(run, owner):
    root = run.tmp / "archive"
    _bootstrap(root, owner)
    with pytest.raises(PolicyDenied, match="per-project encryption"):
        RA.write_archive(root, "enc-1", _Encrypted(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}),
                         CONTROLLER, log_anchor=G2)
    assert not list(root.glob("run-*")) and not list(root.glob(".staging*"))


def test_the_anchor_entry_is_witnessed_by_the_owner_checkpoint_and_a_rollback_behind_it_is_refused(run, owner):
    root = run.tmp / "archive"
    _bootstrap(root, owner)
    seq = RA.write_log_anchor_entry(root, "enc-gen-5", G5)
    st = RA.inventory_state(root)
    assert st["status"] == RA.INV_VALID and st["_inv"]["entries"][seq]["op"] == "anchor"
    assert not list(root.glob("run-*"))                                  # no content written
    owner.checkpoint(root)
    cp, probs = _checkpointed(root, STORE, owner)
    assert probs == [] and cp == G5
    assert TR.anchor_rollback_problems(G5, cp) == []                     # the honest resume
    probs = TR.anchor_rollback_problems(G2, cp)                          # store, anchor and witness put back
    assert len(probs) == 1 and probs[0].startswith("ANCHOR_ROLLBACK"), probs
    probs = TR.anchor_rollback_problems({**G5, "generation": 6}, cp)     # a generation that wrote no anchor entry
    assert len(probs) == 1 and probs[0].startswith("ANCHOR_UNARCHIVED"), probs


def test_an_anchor_entry_after_the_signed_head_needs_a_new_checkpoint(run, owner):
    root = run.tmp / "archive"
    _bootstrap(root, owner)
    RA.write_log_anchor_entry(root, "enc-gen-2", G2)
    owner.checkpoint(root, max_tail=4)
    RA.write_log_anchor_entry(root, "enc-gen-5", G5)                    # after the signed head
    cp, probs = _checkpointed(root, STORE, owner)
    assert cp is None and len(probs) == 1 and probs[0].startswith("ANCHOR_NOT_CHECKPOINTED"), probs
    owner.checkpoint(root)
    assert _checkpointed(root, STORE, owner) == (G5, [])


@pytest.mark.parametrize("bad", [None, {}, {"store_id": STORE, "generation": 0, "digest": "d"},
                                 {"store_id": STORE, "generation": 1, "digest": "d", "body": "plaintext"}])
def test_a_malformed_anchor_is_refused_and_nothing_is_appended(run, owner, bad):
    root = run.tmp / "archive"
    _bootstrap(root, owner)
    before = len(RA.inventory_state(root)["_inv"]["entries"])
    with pytest.raises(ValueError):
        RA.write_log_anchor_entry(root, "enc-bad", bad)
    assert len(RA.inventory_state(root)["_inv"]["entries"]) == before


def test_an_anchor_entry_never_starts_an_inventory(run):
    with pytest.raises((RA.InventoryError, RA.SealKeyError)):
        RA.write_log_anchor_entry(run.tmp / "archive", "enc-1", G2)
    assert not RA.inventory_path().exists()


def test_the_entry_holds_the_anchor_summary_and_no_content(run, owner):
    root = run.tmp / "archive"
    _bootstrap(root, owner)
    seq = RA.write_log_anchor_entry(root, "enc-gen-2", G2)
    e = RA.inventory_state(root)["_inv"]["entries"][seq]
    assert set(e) == {"op", "root", "run", "key_id", "content", "log_anchor", "seq", "prev", "at"}, sorted(e)
    assert e["log_anchor"] == G2 and e["content"].startswith("NOT_ARCHIVED")
    assert json.dumps(e).find(BODY.decode() if isinstance(BODY, bytes) else str(BODY)) == -1


def test_the_paid_driver_writes_the_anchor_entry_exactly_for_an_encrypted_store():
    """tests/dev/kvm_real_model_trial.py: _anchor_entry writes an encrypted store's entry and nothing else; the content archive
    (write_archive, which still refuses an encrypted store) is called for an unencrypted store only."""
    tree = ast.parse((ROOT / "tests/dev/kvm_real_model_trial.py").read_text("utf-8"))
    fns = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    entry, run_ = ast.unparse(fns["_anchor_entry"]), fns["_run_generation"]
    assert "write_log_anchor_entry(" in entry and "write_archive(" not in entry
    branch = [n for n in ast.walk(run_) if isinstance(n, ast.If) and "_content_archive(" in ast.unparse(n.body)][-1]   # innermost
    assert "content_cipher" in ast.unparse(branch.test) and "is None" in ast.unparse(branch.test)
    assert "write_archive(" in ast.unparse(fns["_content_archive"])
    assert sum("write_archive(" in ast.unparse(f) for f in fns.values()) == 1
