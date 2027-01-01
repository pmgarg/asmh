"""CR-0094 clause 5 (owner decision 20): recovery of a paid generation that was killed before its archive was written. The runner states what
it holds at USD 0, the owner signs exactly that, one entry marked LATE goes into the archive inventory, and the owner's normal checkpoint
covers it; its money stays spent until the owner reconciles it. Off until the owner accepts it on the protected governance ref (clause 1).

The generations are separate processes of the paid driver's own code on scripted agents (cp21_trial_drive_drill); synthetic owner keys."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from asmh.evals import late_recovery as LR
from asmh.evals import replay_gate as RG
from asmh.evals import run_archive as RA
from asmh.evals import trial_resume as TR
from tests.dev.test_cp23_archive_roots import owner  # noqa: F401 (fixture)
from tests.dev.test_ir_core_stop_resume import BASE, ROOT, drill, runner  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader

SPENT = 0.25


def accept(owner, said="ACCEPTED") -> None:
    doc = json.loads(owner.checkpoints.read_text())
    owner.checkpoints.write_text(json.dumps({**doc, "late_recovery": said}))


def off() -> list[str]:
    return RG.late_recovery_problems(os.environ.get(RG.CHECKPOINTS_ENV), checkout=ROOT)


def kept(state: Path) -> dict[str, bytes]:
    return {p.relative_to(state).as_posix(): p.read_bytes() for p in sorted(state.rglob("*")) if p.is_file() and p.name != ".trial.lock"}


def reconcile(state: Path, owner, usd: float) -> None:
    body = TR.reconciliation_body(TR.read_record(state), accept={}, reason="the provider's usage page", identity=owner.cred.identity,
                                  role=owner.cred.role, key_id=owner.cred.key_id, lost_process_charged_usd=usd)
    (state / "reconciliation.json").write_text(json.dumps(TR.sign_reconciliation(body, owner.cred, lambda _s: TR.reconciliation_phrase(body))))


@pytest.fixture
def killed(runner, owner):  # noqa: F811
    """A trial whose second generation was killed: the first is archived and under the owner's checkpoint."""
    st, archive = runner / "st", runner / "archive"
    assert drill(st, BASE, "none")["error"] is None
    owner.adopt(archive)
    owner.checkpoint(archive)
    drill(st, f"{BASE}-resume-1", "kill-early", owner_witness=True)
    assert TR.read_record(st)["status"] == TR.RUNNING
    return st, archive


@needs_grader
def test_a_killed_generation_is_stated_signed_recorded_late_checkpointed_and_then_resumes(runner, killed, owner):  # noqa: F811
    st, archive = killed
    before = kept(st)
    r = LR.state_late(st, archive)
    said = r["statement"]
    assert kept(st) == before, "a statement changes nothing"
    assert said["reservation"] == BASE and said["lost_reservation"] == f"{BASE}-resume-1" and said["run"] == f"{BASE}-resume-1-late"
    assert said["log_anchor"]["generation"] > said["last_recorded_anchor"]["generation"] and said["store_head"]["seq"] > 0
    assert said["lost_allowance_usd"] == 5.0 - said["charged_usd"] > 0

    signed = owner.sign(r["request"])
    accept(owner, "yes")
    with pytest.raises(LR.LateRefused, match="LATE_RECOVERY_OFF"):                  # clause 1: off, whatever is signed
        LR.record_late(st, archive, authorization=signed, trust=owner.trust, accepted=off())
    accept(owner)
    for bad in (None, {**signed, "body": {**signed["body"], "reason": "x"}}, owner.sign(r["request"], owner.dev),
                owner.sign({**r["request"], "binding": {**r["request"]["binding"], "lost_allowance_usd": 0}})):
        with pytest.raises(LR.LateRefused, match="OWNER_AUTHORIZATION refused"):
            LR.record_late(st, archive, authorization=bad, trust=owner.trust, accepted=off())
    LR.record_late(st, archive, authorization=signed, trust=owner.trust, accepted=off())
    entry = json.loads(RA.inventory_path().read_text())["entries"][-1]
    assert entry["op"] == "late_anchor" and entry["content"].startswith("LATE, NOT_ARCHIVED") and entry["store_head"] == said["store_head"]
    assert kept(st) == before
    with pytest.raises(LR.LateRefused, match="recorded already"):
        LR.state_late(st, archive)

    run = f"{BASE}-resume-2"
    g = drill(st, run, "none", owner_witness=True)                                  # the owner's checkpoint does not cover it yet
    assert "CHECKPOINT_STALE" in g["error"] and not (runner / f"plane-composed-{run}").exists()
    owner.checkpoint(archive)
    accept(owner, None)
    assert "LATE_RECOVERY_OFF" in drill(st, run, "none", owner_witness=True)["error"]
    accept(owner)
    g = drill(st, run, "none", owner_witness=True)                                  # its money is spent until the owner says otherwise
    assert "budget" in g["error"] and not (runner / f"plane-composed-{run}").exists()
    reconcile(st, owner, SPENT)
    g = drill(st, run, "none", owner_witness=True)
    assert g["error"] is None and g["record"]["status"] != TR.RUNNING, g
    lost = g["record"]["history"][-1] if g["record"]["history"][-1].get("ended") == "LOST" else g["record"]["history"][1]
    assert lost["ended"] == "LOST" and lost["unaccounted_usd"] == SPENT and g["record"]["charged_usd"] >= said["charged_usd"] + SPENT
    # the recovered trial goes on as any other: archived in order, then checkpointed, then resumable without the late step
    owner.checkpoint(archive)
    assert drill(st, f"{BASE}-resume-3", "none", owner_witness=True)["error"] is None


@needs_grader
def test_a_store_changed_after_the_owner_signed_is_refused(runner, killed, owner):  # noqa: F811
    from tests.dev import kvm_real_model_trial as K
    st, archive = killed
    accept(owner)
    signed = owner.sign((r := LR.state_late(st, archive))["request"])
    copy = runner / "copy"
    shutil.copytree(st, copy)

    def cut(state: Path) -> None:
        db = sqlite3.connect(state / LR.STORE_FILE)
        with db:                                                                    # the store's own guard is a trigger in the same file
            db.execute("DROP TRIGGER events_no_delete")
            db.execute("DELETE FROM events WHERE seq = (SELECT MAX(seq) FROM events)")
        db.close()
    cut(st)
    with pytest.raises(LR.LateRefused):                                             # between the signature and the entry
        LR.record_late(st, archive, authorization=signed, trust=owner.trust, accepted=off())
    for d in (st, *(x for x in st.rglob("*") if x.is_dir() and not x.is_symlink())):       # an evidence tree is closed: only root removes it so
        d.chmod(0o700)
    shutil.rmtree(st)
    shutil.copytree(copy, st)
    st.chmod(0o700)
    LR.record_late(st, archive, authorization=signed, trust=owner.trust, accepted=off())
    owner.checkpoint(archive)
    accept(owner)
    assert K.owner_checkpointed_anchor_problems(st, BASE) == []
    cut(st)                                                                         # between the checkpoint and the resume
    (why,) = K.owner_checkpointed_anchor_problems(st, BASE)
    assert why.startswith("ANCHOR_LATE_CHANGED") and str(r["statement"]["store_head"]["seq"]) in why


@needs_grader
def test_only_a_lost_generation_can_be_stated(runner, owner):  # noqa: F811
    st, archive = runner / "st", runner / "archive"
    with pytest.raises(LR.LateRefused):
        LR.state_late(st, archive)                                                  # no trial at all
    drill(st, BASE, "archive")                                                      # ended in order, only its archive failed
    with pytest.raises(LR.LateRefused, match="ended in order"):
        LR.state_late(st, archive)


@needs_grader
def test_the_command_prints_the_request_and_writes_only_with_the_signature(killed, owner, capsys):  # noqa: F811
    from tools import replay_checks as RC
    st, archive = killed
    entries = RA.inventory_path().read_bytes()
    assert RC.main(["--late-anchor", str(st), str(archive)]) == 0
    out = capsys.readouterr().out
    assert "DRY RUN" in out and "LATE_RECOVERY_OFF" in out and str(st) not in out and RA.inventory_path().read_bytes() == entries
    request = json.loads(next(x for x in out.splitlines() if "LATE: REQUEST" in x).split("FILE): ", 1)[1])
    assert RC.main(["--late-anchor", str(st), "--yes", str(archive)]) == 2                                   # no signature
    f = str(owner.file(owner.sign(request)))
    assert RC.main(["--late-anchor", str(st), "--yes", "--authorization", f, str(archive)]) == 2                # not accepted
    assert RA.inventory_path().read_bytes() == entries
    accept(owner)
    assert RC.main(["--late-anchor", str(st), "--yes", "--authorization", f, str(archive)]) == 0
    assert "RECORDED at inventory entry" in capsys.readouterr().out
    assert RC.main(["--late-anchor"]) == 2


def test_the_code_alone_never_switches_it_on(tmp_path):
    assert off()                                                                    # no governance list on this machine
    assert RG.late_recovery_problems(ROOT / RG.CHECKPOINTS_GOVERNANCE_PATH, checkout=ROOT)              # the checkout's is never the anchor
    f = tmp_path / "list.json"
    for said, ok in ((None, False), ("accepted", False), (True, False), ("ACCEPTED", True)):
        f.write_text(json.dumps({"format": RG.CHECKPOINTS_FORMAT, "checkpoints": [], **({"late_recovery": said} if said else {})}))
        assert (RG.late_recovery_problems(f, checkout=ROOT) == []) is ok
