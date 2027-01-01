"""CR-0070 (E02 external rollback witness; owner decision 2026-12-25 01:36 UTC "Use your signed archive checkpoints").

The trial store's event-log anchor and its witness (asmh.core.log_anchor) are MACed with keys the runner's OS account
holds: a coherent rollback of the store, the anchor file and the witness passes every local check. Each run archive's
inventory ``prepare`` entry now carries the anchor summary of its store (run_archive.log_anchor_summary), and the
owner's signed archive chain checkpoint on the protected governance ref fixes the chain prefix that holds it. A paid
resume compares the local anchor with the latest summary under the signed head (trial_resume.anchor_rollback_problems)
and refuses a store behind it.

Probes: an honest resume passes; a coherent rollback of store + anchor + witness (all three restored from an older
copy, locally VALID) is refused; an archive of the store after the signed head refuses the resume until the owner
checkpoints it; a diverged inventory at the same generation, a foreign store, no checkpointed archive
(none, or only after the signed head) and an invalid anchor are refused; a malformed summary is never archived.
Synthetic keys under tmp_path only; no runner key, no model call."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from asmh.core.api import SqliteStateStore
from asmh.evals import replay_gate as RG
from asmh.evals import run_archive as RA
from asmh.evals import trial_resume as TR
from asmh.verify.api import CONTROLLER
from tests.dev.test_cp20_replay_authority import (BODY, H, PRJ, _Engine, _Protected, _rows, _test_record,  # noqa: F401
                                                  run, seal_key)
from tests.dev.test_cp22d_replay_gate import trusted  # noqa: F401
from tests.dev.test_cp23_anchor_inventory import _anchor, _lay, _more
from tests.dev.test_cp23_archive_roots import _bootstrap, owner  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]


def _archive(root: Path, name: str, anchor_summary):
    return RA.write_archive(root, name, _Engine(_rows()), PRJ, _Protected({H: (_test_record(), BODY)}), CONTROLLER,
                            log_anchor=anchor_summary)


def _checkpointed(root: Path, store_id: str, owner):
    records, probs = RG.governance_checkpoints(os.environ.get(RG.CHECKPOINTS_ENV), checkout=ROOT)
    assert probs == [], probs
    return RA.checkpointed_log_anchor(root, store_id, checkpoints=records, trust=owner.trust)


def _plane(lay):
    from tests.dev.test_integration_flow import Platform
    s = SqliteStateStore(lay["db"])
    a = _anchor(lay)
    p = Platform(s, log_anchor=a)
    p.cp.start()
    return s, a, p


def _advance(p, a, s):
    _more(p)
    a.anchor(s)
    return RA.log_anchor_summary(a)


def test_a_coherent_rollback_of_store_anchor_and_witness_is_refused_by_the_owner_checkpoint(run, owner, tmp_path):
    lay = _lay(tmp_path / "plane")
    s, a, p = _plane(lay)
    g1 = _advance(p, a, s)
    snap = tmp_path / "snapshot"                       # what a runner-account process could keep and put back
    for d in ("state", "anchor", "witness"):
        shutil.copytree(tmp_path / "plane" / d, snap / d)
    g2 = _advance(p, a, s)
    assert g1 and g2 and g2["generation"] > g1["generation"] and g2["store_id"] == a.store_id
    root = run.tmp / "archive"
    _bootstrap(root, owner)
    _archive(root, "gen-2", g2)
    owner.checkpoint(root)                             # the owner's signed head now holds g2
    cp, probs = _checkpointed(root, a.store_id, owner)
    assert probs == [] and cp == g2
    assert TR.anchor_rollback_problems(RA.log_anchor_summary(a), cp) == []
    s.close()
    # CR-0070 clause 4: had another generation run (its start and rounds anchor the store) without its archive, the
    # resume after it is refused: the anchor is past the last checkpointed archive
    s3, a3, p3 = _plane(lay)
    unarchived = _advance(p3, a3, s3)
    assert unarchived["generation"] > cp["generation"]
    probs = TR.anchor_rollback_problems(unarchived, cp)
    assert len(probs) == 1 and probs[0].startswith("ANCHOR_UNARCHIVED"), probs
    s3.close()
    for d in ("state", "anchor", "witness"):           # store, anchor and witness rolled back together
        shutil.rmtree(tmp_path / "plane" / d)
        shutil.copytree(snap / d, tmp_path / "plane" / d)
    rolled = _anchor(lay)
    assert rolled.state().status == "VALID"            # every local check passes
    local = RA.log_anchor_summary(rolled)
    assert local == g1
    probs = TR.anchor_rollback_problems(local, cp)
    assert len(probs) == 1 and probs[0].startswith("ANCHOR_ROLLBACK"), probs


def test_an_archive_after_the_signed_head_is_never_trusted_and_needs_a_new_checkpoint(run, owner):
    root = run.tmp / "archive"
    _bootstrap(root, owner)
    first = {"store_id": "asmh-trial:resv", "generation": 3, "digest": "sha256:" + "a" * 64}
    later = {"store_id": "asmh-trial:resv", "generation": 7, "digest": "sha256:" + "b" * 64}
    _archive(root, "g3", first)
    owner.checkpoint(root, max_tail=4)
    _archive(root, "g7", later)                        # after the signed head: protected by the runner key only
    cp, probs = _checkpointed(root, "asmh-trial:resv", owner)
    assert cp is None and len(probs) == 1 and probs[0].startswith("ANCHOR_NOT_CHECKPOINTED"), probs
    assert _checkpointed(root, "asmh-trial:other", owner) == (None, [])
    owner.checkpoint(root)                             # the owner signs the head that holds g7
    assert _checkpointed(root, "asmh-trial:resv", owner) == (later, [])


def test_no_checkpoint_no_anchor_diverged_and_foreign_are_refused(run, owner, monkeypatch):
    root = run.tmp / "archive"
    _bootstrap(root, owner)
    g = {"store_id": "asmh-trial:resv", "generation": 4, "digest": "sha256:" + "c" * 64}
    _archive(root, "g4", g)
    monkeypatch.delenv(RG.CHECKPOINTS_ENV, raising=False)
    records, _ = RG.governance_checkpoints(None, checkout=ROOT)
    cp, probs = RA.checkpointed_log_anchor(root, g["store_id"], checkpoints=records, trust=owner.trust)
    assert cp is None and any("NO_CHECKPOINT" in p for p in probs), probs
    assert TR.anchor_rollback_problems(g, None)[0].startswith("NO_CHECKPOINTED_ANCHOR")
    assert TR.anchor_rollback_problems(None, g)[0].startswith("ANCHOR_INVALID")
    assert TR.anchor_rollback_problems({**g, "digest": "sha256:" + "d" * 64}, g)[0].startswith("ANCHOR_DIVERGED")
    assert TR.anchor_rollback_problems({**g, "store_id": "asmh-trial:x"}, g)[0].startswith("ANCHOR_FOREIGN")
    # CR-0070 clause 4 (phase 2 reviewer, Dec 25): a generation whose archive was not written cannot be resumed
    assert TR.anchor_rollback_problems({**g, "generation": 5}, g)[0].startswith("ANCHOR_UNARCHIVED")


@pytest.mark.parametrize("bad", [{"store_id": "s", "generation": 0, "digest": "d"},
                                 {"store_id": "", "generation": 1, "digest": "d"},
                                 {"store_id": "s", "generation": True, "digest": "d"},
                                 {"store_id": "s", "generation": 1, "digest": "d", "extra": 1},
                                 {"store_id": "s", "generation": 1}])
def test_a_malformed_anchor_summary_is_never_archived(run, owner, bad):
    root = run.tmp / "archive"
    _bootstrap(root, owner)
    with pytest.raises(ValueError, match="log anchor"):
        _archive(root, "bad", bad)


@pytest.mark.parametrize("name, call", [("kvm_rm_research_slice", "S.drive"), ("kvm_rm_slice2_t2", "P.drive")])
def test_every_other_paid_driver_composes_the_check_too(name, call):
    """Phase 2: the research slice and the simdjson pair start the same trial; their drive() hands its arguments to drive_trial."""
    import ast
    tree = ast.parse((ROOT / f"tests/dev/{name}.py").read_text("utf-8"))
    (made,) = [c for c in ast.walk(tree) if isinstance(c, ast.Call) and ast.unparse(c.func) == call]
    assert [ast.unparse(k.value) for k in made.keywords if k.arg == "anchor_witness"] == ["K.owner_checkpointed_anchor_problems"]


def test_the_paid_resume_composes_the_check_before_the_kept_store_is_opened():
    """tests/dev/kvm_real_model_trial.py: _drive passes owner_checkpointed_anchor_problems to drive_trial, and
    _open_generation runs it on a resume before the kept store, its reconciliation or any carried state is read."""
    import ast
    src = (ROOT / "tests/dev/kvm_real_model_trial.py").read_text("utf-8")
    tree = ast.parse(src)
    drive = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_drive")
    kws = [k for c in ast.walk(drive) if isinstance(c, ast.Call) and ast.unparse(c.func) == "drive_trial"
           for k in c.keywords if k.arg == "anchor_witness"]
    assert [ast.unparse(k.value) for k in kws] == ["owner_checkpointed_anchor_problems"]
    og = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_open_generation")
    body = ast.unparse(og)
    assert body.index("anchor_witness(state, reservation)") < body.index("_reconciliation(state)") \
        < body.index("SqliteStateStore(")
