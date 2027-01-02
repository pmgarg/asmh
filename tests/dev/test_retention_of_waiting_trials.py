"""Owner choice G of 27 December 2026: a trial that waits, was stopped or was killed stays under the retention periods (NFR-PR-02,
NFR-PR-03). Too early, overdue, legal holds, the backups, and that a resume still works. Synthetic data only.

What this rests on: the machine's time as the one clock of retention, while the kernel says that it is synchronised; the trial record
MACed with the runner's key; the runner's archive inventory for whether a resume was possible before the job wrote."""
from __future__ import annotations

import json
import shutil
from contextlib import closing
from datetime import timedelta
from types import SimpleNamespace

import pytest

from asmh.core.api import NotFound, SqliteStateStore
from asmh.evals import run_archive as RA
from asmh.evals import standing_maintenance as SM
from asmh.evals import trial_resume as TR
from asmh.security.api import Kms, ProjectCipher
from tests.dev.key_recovery_fixture import nothing_since
from tests.dev.owner_signing import owner_register
from tests.dev.test_at_production_root import SVC, Deployment, compose, lifecycle_signer  # noqa: F401
from tests.dev.test_cp20_trial_identity import RES, runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev.test_integration_flow import DIRECTORY, Clock, ControlPlane
from tests.dev.test_sec01_content_expiry import TEXT
from tests.dev.test_standing_data_protection import _trial
from tests.dev.test_vub_data_protection import _box, _counts, _hold_file, new_id


@pytest.fixture
def inventory(monkeypatch):
    """The runner's archive inventory: what is recorded in it for this store, and whether it takes an entry."""
    inv = SimpleNamespace(entries=[], broken=False)

    def write(_root, run, summary):
        if inv.broken:
            raise OSError("no space left on device")
        inv.entries.append(dict(summary))
    monkeypatch.setattr(RA, "recorded_log_anchor", lambda _store: inv.entries[-1] if inv.entries else None)
    monkeypatch.setattr(RA, "write_log_anchor_entry", write)
    return inv


def _waiting(tmp_path, lifecycle, inv, *, how="AWAITING_HUMAN", archived=True, hold=None):
    seen = {}

    def use(cp, trial):
        seen["rid"] = new_id("art")
        cp.engine.put_record("run_context", seen["rid"], {"project_id": trial, "prompt": TEXT}, project_id=trial, actor=SVC, idempotency_key="t")
        seen["shot"] = cp.data_protection.artifact_store(trial).put(TEXT.encode(), data_class="PROMPT_TRACE")
        seen["spec"] = cp.data_protection.artifact_store(trial).put(b"the specification", data_class="SPEC")
        if hold is not None:
            seen["hold"] = _hold_file(cp, trial, hours=hold)
    if how == "KILLED":
        real, TR.finalize = TR.finalize, lambda state, *, project_id, **_k: TR._write_record(state, {**TR.read_record(state), "project_id": project_id})
        try:
            t = _trial(Deployment(tmp_path), lifecycle, outcome=None, use=use)
        finally:
            TR.finalize = real
    else:
        t = _trial(Deployment(tmp_path), lifecycle, outcome=how, use=use)
    assert TR.read_record(t.state)["status"] == {"AWAITING_HUMAN": TR.SUSPENDED, "STOPPED": TR.STOPPED, "KILLED": TR.RUNNING}[how]
    t.anchor = lambda: RA.log_anchor_summary(TR.log_anchor_of(t.state, RES))
    if archived:
        inv.entries.append(t.anchor())
    with closing(SqliteStateStore(t.state / "trial.db")) as s:
        t.last = TR.latest_event_time(s)                                         # the store stamps by the machine's clock here
    t.at = Clock().dt()                                                          # the day its content was written on
    t.__dict__.update(seen)
    t.day = lambda n, **k: t.run(**{"now": lambda: t.at + timedelta(days=n), "signer": lifecycle, "owner_trust_of": owner_register, **k})[t.state.name]
    return t


def _events(t):
    with closing(SqliteStateStore(t.state / "trial.db")) as s:
        return s.verify_chain().events


@pytest.fixture
def opened(lifecycle_signer):  # noqa: F811
    """The trial's plane as its resume composes it, by the trial's own clock."""
    stores = []

    def open_(t):
        s = SqliteStateStore(t.state / "trial.db")
        stores.append(s)
        clock = Clock()
        clock.at = TR.latest_event_time(s, t.trial)
        cp = ControlPlane(s, DIRECTORY, clock, log_anchor=TR.log_anchor_of(t.state, RES), protected_root=t.state / TR.PROTECTED_DIR)
        compose(cp, t.dep.config, signer=lifecycle_signer, qualified=False, checkout=None, encryption_status=t.dep.status)
        cp.start()
        return cp
    yield open_
    for s in stores:
        s.close()


# ------------------------------------------------------------------------------------------------ too early, overdue
@pytest.mark.parametrize("how", ["AWAITING_HUMAN", "STOPPED", "KILLED"])
def test_what_a_trial_that_goes_on_or_not_holds_ends_with_its_period_and_not_before(tmp_path, lifecycle_signer, inventory, opened, how):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory, how=how)
    before = _events(t), t.anchor()
    for n in (1, 28):                                                            # TOO EARLY: nothing is written to its store
        assert "data_lifecycle" not in t.day(n) and (_events(t), t.anchor()) == before
    t.day(88)                                                                    # the shortest period (30 days: stored answers) is over
    assert opened(t).data_protection.artifact_store(t.trial).get(t.shot) == TEXT.encode()
    said = t.day(100)                                                            # OVERDUE: the first run after the machine was off
    assert said["data_lifecycle"].startswith("RAN") and SM.problems({"t": said}) == [], said
    assert _counts(t)["content_expiry"] > 0
    after = _events(t), t.anchor()
    assert "data_lifecycle" not in t.day(101) and (_events(t), t.anchor()) == after        # and then it is left alone again
    cp = opened(t)
    st = cp.data_protection.artifact_store(t.trial)
    with pytest.raises(NotFound, match="end of its retention period"):
        st.get(t.shot)
    assert st.get(t.spec) == b"the specification" and cp.data_protection_problems() == []


def test_a_trial_nobody_comes_back_to_keeps_no_content_at_the_end_of_the_longest_period(tmp_path, lifecycle_signer, inventory, opened):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    t.day(100)
    assert t.day(3645).get("data_lifecycle", "RAN").startswith("RAN")            # five days too early for the specification
    dp = opened(t).data_protection
    assert dp.kms.scopes(t.trial) and dp.artifact_store(t.trial).get(t.spec) == b"the specification"
    assert t.day(3700)["data_lifecycle"].startswith("RAN")                       # and its period after the last use
    assert opened(t).data_protection.kms.scopes(t.trial) == set()


# ------------------------------------------------------------------------------------------------ the resume after it
def test_a_resume_after_a_deletion_goes_on_at_the_trials_time_and_with_the_owners_new_checkpoint(tmp_path, lifecycle_signer, inventory, opened):  # noqa: F811
    """V-SA-02 and CR-0070: the two reasons for which nothing was written to a waiting trial."""
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    signed = inventory.entries[-1]
    assert "new archive checkpoint" in t.day(100)["data_lifecycle"]
    assert t.anchor() == inventory.entries[-1] != signed and len(inventory.entries) == 2
    assert TR.anchor_rollback_problems(t.anchor(), inventory.entries[-1]) == []            # once the owner signed the new head
    assert TR.anchor_rollback_problems(t.anchor(), signed)[0].startswith("ANCHOR_UNARCHIVED")
    clock = Clock()
    clock.at = t.last - timedelta(seconds=5)
    with closing(SqliteStateStore(t.state / "trial.db")) as s:
        TR.reconcile_carry({"project": t.trial, "clock": clock}, s, t.trial)
        assert clock.at <= t.last < TR.latest_event_time(s)                        # the job's events, 100 days later, move nothing
    assert "upkeep" not in TR.read_record(t.state)
    cp = opened(t)
    cp.engine.put_record("note", new_id("art"), {"project_id": t.trial, "text": "it goes on"}, project_id=t.trial, actor=SVC, idempotency_key="n")


def test_a_generation_that_was_killed_before_its_archive_entry_does_not_become_resumable(tmp_path, lifecycle_signer, inventory):  # noqa: F811
    """Owner decision 20: the job gives a killed generation no witness it never had."""
    t = _waiting(tmp_path, lifecycle_signer, inventory, how="KILLED", archived=False)
    assert t.day(100)["data_lifecycle"] == "RAN" and inventory.entries == []
    inventory.entries.append({**t.anchor(), "generation": 1, "digest": "sha256:" + "0" * 64})     # of an earlier generation
    assert t.day(200).get("data_lifecycle", "RAN") == "RAN" and len(inventory.entries) == 1


@pytest.mark.parametrize("when", ["the entry fails", "killed before the entry"])
def test_a_job_that_stops_before_the_archive_entry_is_finished_by_the_next(tmp_path, lifecycle_signer, inventory, monkeypatch, when):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    if when == "the entry fails":
        inventory.broken = True
        said = t.day(100)
        assert "cannot be resumed yet" in said["data_lifecycle"] and SM.problems({"t": said})
        inventory.broken = False
    else:
        class Killed(BaseException):
            pass
        with monkeypatch.context() as m:
            m.setattr(TR, "end_upkeep", lambda *a, **k: (_ for _ in ()).throw(Killed()))
            with pytest.raises(Killed):
                t.day(100)
    assert "upkeep" in TR.read_record(t.state) and inventory.entries[-1] != t.anchor()
    assert t.day(101)["data_lifecycle"].startswith("RAN") and inventory.entries[-1] == t.anchor() and "upkeep" not in TR.read_record(t.state)


# ------------------------------------------------------------------------------------------------ holds, keys, clock
def test_a_signed_hold_keeps_the_content_of_a_waiting_trial(tmp_path, lifecycle_signer, inventory, opened):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory, hold=(100 * 24 - 1, 100 * 24 + 1))
    f = _box(t, t.trial, t.hold)
    said = t.day(0, now=lambda: t.last + timedelta(days=100))
    assert said["data_lifecycle"].startswith("RAN") and not f.exists() and _counts(t)["legal_hold"] == 1
    n = _events(t)
    t.day(120)
    assert _events(t) == n                                                       # what is held is no reason to write to the store
    assert opened(t).data_protection.artifact_store(t.trial).get(t.shot) == TEXT.encode()


@pytest.mark.parametrize("why", ["the clock", "no signing service", "a hold file that is not whole"])
def test_nothing_is_deleted_and_it_is_said_when_it_may_not_be(tmp_path, lifecycle_signer, inventory, opened, why):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    kw = {"the clock": {"clock_check": lambda: "the machine's clock is not synchronised"}, "no signing service": {"signer": None}}.get(why, {})
    if not kw:
        _box(t, t.dep.ops, b'{"payl')
    said = t.day(100, **kw)
    assert said["data_lifecycle"].startswith("FAILED") and "nothing was deleted" in said["data_lifecycle"] and _counts(t)["content_expiry"] == 0
    assert SM.problems({"t": said})
    assert opened(t).data_protection.artifact_store(t.trial).get(t.shot) == TEXT.encode()


# ------------------------------------------------------------------------------------------------ the backups
def test_a_backup_from_before_the_deletion_opens_the_content_no_more(tmp_path, lifecycle_signer, inventory):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    t.day(1)
    (old,) = SM.backups(t.dep.config)
    kept = tmp_path / "taken-away"                                               # as a copy of the backup volume has it
    shutil.copytree(t.dep.enc / "backups" / old["backup"], kept)
    first = SM.restore(t.dep.config, old["backup"], t.dep.enc / "first", **nothing_since(t.dep.config, old["backup"]))
    assert first["content_problems"] == [] and _opens(t, "first")
    t.day(100)
    shutil.copytree(kept, t.dep.enc / "backups" / old["backup"], dirs_exist_ok=True)
    SM.restore(t.dep.config, old["backup"], t.dep.enc / "second", **nothing_since(t.dep.config, old["backup"]))
    assert not _opens(t, "second")
    assert all(json.loads((d / "manifest.json").read_text())["stores"] for d in (t.dep.enc / "backups").glob("backup-*"))


def _opens(t, name):
    from asmh.security.api import KeyUnavailable
    from asmh.thread.api import ArtifactStore
    root = t.dep.enc / name
    cipher = ProjectCipher(Kms(root / "data" / "kms.sqlite", master=t.dep.wrapping_key.read_bytes()), trust_destroyed=True)
    try:
        return ArtifactStore(root / "trees" / "artifacts" / t.trial, project_id=t.trial, cipher=cipher).get(t.shot) == TEXT.encode()
    except (KeyUnavailable, NotFound):
        return False
