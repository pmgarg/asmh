"""Phase 2's first paid run (2026-12-25) composed data protection on the runner for the first time: its store was under
per-project encryption, so no archive carried its log anchor and it could never have been resumed (CR-0070). CR-0072 records
the anchor alone. Here the whole path at $0, one process per generation, through the paid trial's own driver: an encrypted
trial pauses for each decision of a person, the owner signs the archive chain head it left, the replay gate passes on it, and
the next process opens the same encrypted store, whose keys come from the deployment's data-protection directories, up to DONE.

Synthetic keys, a scripted model and directories under tmp_path (no dm-crypt volume: the run is DEVELOPMENT and says so)."""
from __future__ import annotations

import json
import sys

import pytest

from asmh.core.api import new_id
from asmh.evals import deployment as D
from asmh.evals import run_archive as RA
from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import OWNER_APPROVER, ReviewerTrust, load_credential
from asmh.security import toolchain
from tests.dev import test_p2_real_trial_people as P
from tests.dev.key_recovery_fixture import attest, new_key
from tests.dev.test_cp23_archive_roots import owner_checkpoint, owner_signed

sys.path.insert(0, str(P.ROOT / "tools"))


def _data_protection(tmp_path):
    enc, custody = tmp_path / "enc", tmp_path / "custody"
    for d in (enc / "tmp", custody):
        d.mkdir(parents=True)
    config = tmp_path / "data-protection.json"
    doc = {
        "format": D.DATA_PROTECTION_FORMAT, "operations_project": new_id("prj"), "temp_dir": str(enc / "tmp"),
        **{k: str(enc / k) for k in ("data_root", "backups_root", "drills_root", "evidence_root", "artifacts_root", "logs_dir")},
        "kms_custody_root": str(custody / "kms"), D.KEY_FILE: str(new_key(tmp_path / "kms-custodian.key")),
        D.MASTER_KEY_FILE: str(new_key(tmp_path / "kms-wrapping.key"))}
    config.write_text(json.dumps(doc))
    attest(config, doc)
    return config


@pytest.fixture
def runner(tmp_path, monkeypatch):
    """The paid runner as its owner left it: the data-protection file, and a first archive bootstrap under a signature."""
    root, cred, register = P.people(tmp_path)
    home = root / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("ASMH_TOOL_CACHE", str(toolchain.cache_dir()))        # the pinned tools stay where this machine has them
    monkeypatch.setenv("HOME", str(home))
    for name in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", RA.SEAL_KEY_ENV, RA.WITNESS_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(D.DATA_PROTECTION_ENV, str(_data_protection(tmp_path)))
    monkeypatch.setenv("TMPDIR", str(tmp_path / "enc" / "tmp"))         # the driver sweeps it: never this machine's /tmp
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(register))
    monkeypatch.setenv("ASMH_DRILL_OWNER_CHECKPOINT", "1")
    owner = load_credential(cred)
    assert owner.role == OWNER_APPROVER
    archive = root / "archive"
    RA.first_bootstrap(archive, trust=ReviewerTrust(TR.governance_register(register, checkout=P.ROOT)),
                       authorization=owner_signed(RA.owner_op_request("first_bootstrap", archive), owner))

    def checkpoint():
        owner_checkpoint(archive, owner, tmp_path, monkeypatch)
    checkpoint()
    return root, cred, register, archive, checkpoint


def _gate(archive) -> int:
    """The $0 replay step of the next dispatch, over the governance list of checkpoints it fetched."""
    import replay_checks
    return replay_checks.main([str(archive)])


def test_an_encrypted_trial_resumes_after_every_pause_under_the_owners_checkpoint(runner, tmp_path):
    root, cred, register, archive, checkpoint = runner
    state, asked = root / "s", []
    for n in range(9):
        run = P.BASE if n == 0 else f"{P.BASE}-resume-{n}"
        g = P.drill(state, run, register)
        r = g["report"]
        assert r["data_protection"]["composed"], r["data_protection"]
        assert r["run_archive"].startswith("ANCHOR ONLY (CR-0072)"), r["run_archive"]
        assert not list(archive.glob("run-*"))                              # nothing of an encrypted store leaves it
        if r["outcome"] != "AWAITING_HUMAN":
            break
        assert g["record"]["status"] == TR.SUSPENDED and TR.resumable(g["record"]), g["record"]
        assert P.answer(g, root, cred, register, tmp_path / "owner" / str(n), asked), g
        if n == 0:                                                          # unsigned: the next generation may not start
            assert _gate(archive) == 1
        checkpoint()
        assert _gate(archive) == 0
    P._finished(asked, g)
