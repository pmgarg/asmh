"""Checkpoint 20 review CP20-05: the identity and recovery record of a persistent development trial's kept state
(asmh/evals/trial_resume.py, wired into tests/dev/kvm_real_model_trial.py).

Plain directories only: no Docker, no KVM, no model call. The carried state is loaded through a spy, so every refusal
also proves that nothing kept was loaded."""
from __future__ import annotations

import hashlib
import json
import os
import pickle
import subprocess
from pathlib import Path

import pytest

from asmh.evals import trial_resume as TR

RES = "rm-2026-12-17-a"
PRJ = "prj_01J0000000000000000000000A"


def env(**over) -> TR.Environment:
    base = {"harness": {"commit": "a" * 40, "tree": "b" * 40, "dirty": False}, "model_id": "claude-haiku-5-5",
            "runtime": {"pi_image": {"name": "asmh-pi-runtime:dev", "id": "sha256:" + "1" * 64},
                        "firecracker": "sha256:" + "2" * 64, "guest_kernel": "sha256:" + "3" * 64,
                        "trial_rootfs": "sha256:" + "4" * 64, "trial_rootfs_image": "sha256:" + "5" * 64,
                        "python": "3.12.8"},
            "config": {"request_variant": "full", "rounds": 1500, "conductor_opts": {"durable_limits": True}}}
    base.update(over)
    return TR.Environment(**base)


class Loader:
    """The carried-state loader: records every load (a refusal must load nothing)."""
    def __init__(self):
        self.calls = 0

    def __call__(self, data: bytes):
        self.calls += 1
        return pickle.loads(data)


def carry_bytes(project=PRJ, clock=0) -> bytes:
    return pickle.dumps({"project": project, "clock": clock, "agents": {"repos": {}, "done": set()}})


def suspended(d: Path, *, budget=5.0, charged=1.25, reservation=RES) -> dict:
    """A trial that began and ended its first process waiting for a person."""
    TR.begin(d, reservation=reservation, env=env(), budget_usd=budget, process={"github_run": "1"})
    return TR.finalize(d, reservation=reservation, outcome="AWAITING_HUMAN", charged_usd=charged, project_id=PRJ,
                       carry_bytes=carry_bytes(), carried={"source_review_dir": "/r"})


def resume(d: Path, loader=None, **kw):
    args = {"reservation": RES, "env": env(), "dispatch_budget_usd": 5.0, "process": {"github_run": "2"},
            "load_carry": loader or Loader()}
    args.update(kw)
    return TR.resume(d, **args)


def refused(d: Path, match: str, **kw) -> None:
    loader = Loader()
    before = (d / TR.IDENTITY_FILE).read_bytes() if (d / TR.IDENTITY_FILE).exists() else None
    with pytest.raises(TR.TrialStateError, match=match):
        resume(d, loader, **kw)
    assert loader.calls == 0, "carried state was loaded before the refusal"
    after = (d / TR.IDENTITY_FILE).read_bytes() if (d / TR.IDENTITY_FILE).exists() else None
    assert after == before, "a refused resume changed the identity record"


def reseal(d: Path, **change) -> None:
    rec = json.loads((d / TR.IDENTITY_FILE).read_text())
    rec.update(change)
    TR._write_record(d, rec)


# ------------------------------------------------------------------ the abbreviated state id
def _colliding_reservations() -> tuple[str, str]:
    seen: dict = {}
    for i in range(1_000_000):
        r = f"rm-collide-{i}"
        k = hashlib.sha256(r.encode()).hexdigest()[:6]
        if k in seen:
            return seen[k], r
        seen[k] = r
    raise AssertionError("no collision found")


def test_another_reservation_resolving_to_the_same_state_id_is_refused_before_anything_is_loaded(tmp_path, monkeypatch):
    from tests.dev.kvm_real_model_trial import KEPT_BEFORE_BEGIN, RESUME_SUFFIX, base_reservation, run_state
    monkeypatch.setenv("ASMH_RUN_STATE_ROOT", str(tmp_path / "rs"))
    a, b = _colliding_reservations()
    assert a != b and run_state(a) == run_state(b + RESUME_SUFFIX)   # the real state path: one directory for both
    d = run_state(a)
    suspended(d, reservation=a)
    # b's resume and b's new trial are refused by the owner check (run at module import, before any key is loaded)
    with pytest.raises(TR.TrialStateError, match="belongs to reservation"):
        TR.check_owner(d, base_reservation(b + RESUME_SUFFIX), resume=True, preexisting=KEPT_BEFORE_BEGIN)
    with pytest.raises(TR.TrialStateError, match="collides"):
        TR.check_owner(d, b, resume=False, preexisting=KEPT_BEFORE_BEGIN)
    with pytest.raises(TR.TrialStateError, match="collides"):
        TR.begin(d, reservation=b, env=env(), budget_usd=5.0, process={})
    refused(d, "collides", reservation=b)
    # a prefix or a suffix of the owner's reservation is another reservation too
    refused(d, "belongs to reservation", reservation=a[:-1])
    # the owner still resumes
    assert resume(d, reservation=a).recovery == TR.ORDERLY_SUSPENSION


def test_a_new_trial_never_reuses_unattributed_or_its_own_kept_state(tmp_path):
    d = tmp_path / "abc123"
    (d / "keys").mkdir(parents=True)                     # what the session fixtures make first: allowed
    TR.check_owner(d, RES, resume=False, preexisting=("keys",))
    legacy = tmp_path / "def456"
    legacy.mkdir()
    (legacy / "trial.db").write_bytes(b"x")
    (legacy / "meta.json").write_text(json.dumps({"ledger_run": RES}))   # pre-CP20-05 state: no identity record
    with pytest.raises(TR.TrialStateError, match="no identity record"):
        TR.check_owner(legacy, RES, resume=False)
    with pytest.raises(TR.TrialStateError, match="no identity record"):
        TR.check_owner(legacy, RES, resume=True)
    TR.begin(d, reservation=RES, env=env(), budget_usd=5.0, process={}, preexisting=("keys",))
    with pytest.raises(TR.TrialStateError, match="already has a trial"):
        TR.begin(d, reservation=RES, env=env(), budget_usd=5.0, process={}, preexisting=("keys",))


def test_project_identity_inside_the_directory_is_checked(tmp_path):
    d = tmp_path / "s"
    suspended(d)
    t = tmp_path / "t"
    suspended(t)
    resume(t)
    with pytest.raises(TR.TrialStateError, match="the trial's project is"):     # never adopts another project
        TR.finalize(t, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0, project_id="prj_other",
                    carry_bytes=carry_bytes("prj_other"))
    rec = json.loads((d / TR.IDENTITY_FILE).read_text())
    reseal(d, carry={**rec["carry"], "project_id": "prj_other"})        # record names its carry inconsistently
    refused(d, "inconsistently")
    reseal(d, carry=rec["carry"])
    # a carried file of another project (re-bound by digest) is refused after loading, before anything is written
    other = carry_bytes("prj_other")
    (d / rec["carry"]["file"]).write_bytes(other)
    reseal(d, carry={**rec["carry"], "sha256": TR.sha256_bytes(other)})
    before = (d / TR.IDENTITY_FILE).read_bytes()
    with pytest.raises(TR.TrialStateError, match="another project"):
        resume(d)
    assert (d / TR.IDENTITY_FILE).read_bytes() == before


# ------------------------------------------------------------------ model, harness, runtime
@pytest.mark.parametrize("field, changed", [
    ("model_id", "claude-opus-5-5"),
    ("harness", {"commit": "c" * 40, "tree": "b" * 40, "dirty": False}),
    ("harness", {"commit": "a" * 40, "tree": "d" * 40, "dirty": False}),
    ("config", {"request_variant": "full", "rounds": 3000, "conductor_opts": {"durable_limits": True}}),
    ("config", {"request_variant": "service-only", "rounds": 1500, "conductor_opts": {"durable_limits": True}}),
])
def test_a_changed_model_or_harness_configuration_is_refused_without_reconciliation(tmp_path, field, changed):
    d = tmp_path / "s"
    suspended(d)
    refused(d, "different environment", env=env(**{field: changed}))


def test_a_dirty_harness_never_matches_even_with_the_same_commit_and_tree(tmp_path):
    d = tmp_path / "s"
    suspended(d)
    refused(d, "different environment", env=env(harness={"commit": "a" * 40, "tree": "b" * 40, "dirty": True}))


@pytest.mark.parametrize("key, value", [
    ("pi_image", {"name": "asmh-pi-runtime:dev", "id": "sha256:" + "9" * 64}),
    ("firecracker", "sha256:" + "9" * 64), ("guest_kernel", "sha256:" + "9" * 64),
    ("trial_rootfs", "sha256:" + "9" * 64), ("trial_rootfs_image", None), ("python", "3.13.0"),
])
def test_a_changed_runtime_or_verification_environment_is_refused_without_reconciliation(tmp_path, key, value):
    d = tmp_path / "s"
    suspended(d)
    refused(d, "different environment", env=env(runtime={**env().runtime, key: value}))


def _reconciliation(rec: dict, **accept) -> dict:
    return {"format": TR.RECONCILIATION_FORMAT, "reservation": RES, "project_id": PRJ,
            "generation": rec["generation"], "reason": "harness fix merged while the trial waited", "by": "owner",
            "accept": accept}


def test_an_explicit_reconciliation_accepts_exactly_the_named_change_and_is_recorded(tmp_path):
    d = tmp_path / "s"
    rec = suspended(d)
    new_harness = {"commit": "c" * 40, "tree": "e" * 40, "dirty": False}
    new_runtime = {**env().runtime, "trial_rootfs": "sha256:" + "9" * 64}
    new = env(harness=new_harness, runtime=new_runtime)
    ok = _reconciliation(rec, harness={"from": rec["harness"], "to": new_harness},
                         runtime={"from": rec["runtime"], "to": new_runtime})
    # not enough: a change the record does not accept, a wrong from/to, another identity, a stale generation
    refused(d, "does not accept", env=new, reconciliation={**ok, "accept": {"harness": ok["accept"]["harness"]}})
    refused(d, "does not accept", env=new, reconciliation={**ok, "accept": {
        **ok["accept"], "harness": {"from": new_harness, "to": new_harness}}})
    refused(d, "identity is never reconciled", env=new, reconciliation={**ok, "reservation": RES + "x"})
    refused(d, "identity is never reconciled", env=new, reconciliation={**ok, "project_id": "prj_other"})
    refused(d, "stale or premature", env=new, reconciliation={**ok, "generation": 7})
    refused(d, "reason", env=new, reconciliation={**ok, "reason": " "})
    refused(d, "did not happen", env=new, reconciliation={**ok, "accept": {
        **ok["accept"], "model_id": {"from": "claude-haiku-5-5", "to": "claude-opus-5-5"}}})
    refused(d, "format", env=new, reconciliation={**ok, "format": "x"})
    r = resume(d, env=new, reconciliation=ok)
    assert r.reconciled == ("harness", "runtime") and r.recovery == TR.ORDERLY_SUSPENSION
    assert r.record["harness"] == new_harness and r.record["runtime"] == new_runtime
    log = r.record["reconciliations"][-1]
    assert log["by"] == "owner" and log["from"]["harness"] == rec["harness"] and log["to"]["harness"] == new_harness
    # applied once: the same record is stale for the next generation
    TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.1, project_id=PRJ,
                carry_bytes=carry_bytes())
    refused(d, "stale or premature", env=new, reconciliation=ok)
    assert resume(d, env=new).reconciled == ()


# ------------------------------------------------------------------ partial or corrupt recovery metadata
def test_missing_partial_or_corrupt_recovery_metadata_is_refused_and_nothing_is_loaded(tmp_path):
    d = tmp_path / "s"
    suspended(d)
    good = (d / TR.IDENTITY_FILE).read_bytes()
    rec = json.loads(good)
    cases = [
        (lambda: (d / TR.IDENTITY_FILE).unlink(), "no identity record"),
        (lambda: (d / TR.IDENTITY_FILE).write_bytes(good[: len(good) // 2]), "not valid JSON"),
        (lambda: (d / TR.IDENTITY_FILE).write_bytes(b""), "not valid JSON"),
        (lambda: (d / TR.IDENTITY_FILE).write_text("[]"), "not an object"),
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({k: v for k, v in rec.items() if k != "runtime"})),
         "partial"),
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({**rec, "charged_usd": 0.0})), "digest"),
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({**rec, "budget_usd": 50.0})), "digest"),
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({**rec, "generation": "1"})), "wrong type"),
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({**rec, "format": "asmh-trial-state/0"})), "format"),
        (lambda: reseal(d, status="PAUSED"), "unknown status"),
        (lambda: reseal(d, budget_usd=-1.0), "finite amount"),
        (lambda: (d / rec["carry"]["file"]).unlink(), "carried state is missing"),
        (lambda: (d / rec["carry"]["file"]).write_bytes(carry_bytes(clock=99)), "not the one the identity record"),
    ]
    keep = (d / rec["carry"]["file"]).read_bytes()
    for damage, match in cases:
        (d / TR.IDENTITY_FILE).write_bytes(good)
        (d / rec["carry"]["file"]).write_bytes(keep)
        damage()
        refused(d, match)
    (d / TR.IDENTITY_FILE).write_bytes(good)
    (d / rec["carry"]["file"]).write_bytes(keep)
    assert resume(d).recovery == TR.ORDERLY_SUSPENSION


def test_writes_are_atomic_and_durable(tmp_path, monkeypatch):
    d = tmp_path / "s"
    suspended(d)
    good = (d / TR.IDENTITY_FILE).read_bytes()
    synced: list = []
    real_fsync = os.fsync
    monkeypatch.setattr(TR.os, "fsync", lambda fd: (synced.append(os.readlink(f"/proc/self/fd/{fd}")),
                                                    real_fsync(fd))[1])
    real_replace = os.replace

    def crash(src, dst):
        raise OSError("power lost before the rename")
    monkeypatch.setattr(TR.os, "replace", crash)
    with pytest.raises(OSError):
        resume(d)
    assert (d / TR.IDENTITY_FILE).read_bytes() == good                 # the old record stands whole
    assert not [p for p in d.iterdir() if ".tmp-" in p.name]           # no temporary left behind
    monkeypatch.setattr(TR.os, "replace", real_replace)
    synced.clear()
    resume(d)
    # the temporary file's data and then the directory entry were made durable
    assert any(".trial-identity.json.tmp-" in s for s in synced) and synced[-1] == str(d)


def test_a_crash_between_the_carried_state_and_its_record_keeps_the_previous_consistent_pair(tmp_path, monkeypatch):
    d = tmp_path / "s"
    first = suspended(d)
    resume(d, dispatch_budget_usd=1.0)
    real = TR._write_record

    def crash(state_dir, record):
        raise OSError("killed between the carried state and the record")
    monkeypatch.setattr(TR, "_write_record", crash)
    with pytest.raises(OSError):
        TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.5, project_id=PRJ,
                    carry_bytes=carry_bytes(clock=7))
    monkeypatch.setattr(TR, "_write_record", real)
    assert (d / first["carry"]["file"]).is_file()                      # the previous carried state was not replaced
    r = resume(d)                                                       # record still RUNNING: abrupt loss
    assert r.recovery == TR.ABRUPT_PROCESS_LOSS and r.carry["clock"] == 0 and r.charged_usd == 2.25


# ------------------------------------------------------------------ orderly suspension vs abrupt process loss
def test_orderly_human_wait_suspension_and_abrupt_process_loss_are_told_apart(tmp_path):
    d = tmp_path / "s"
    rec = suspended(d, budget=5.0, charged=1.0)
    assert rec["status"] == TR.SUSPENDED and TR.resumable(rec)
    r1 = resume(d, dispatch_budget_usd=2.5)
    assert r1.recovery == TR.ORDERLY_SUSPENSION and r1.unaccounted_usd == 0 and r1.allowance_usd == 2.5
    assert TR.read_record(d)["status"] == TR.RUNNING                    # marked durably before the trial is driven
    # the process is killed: no finalize. The next resume knows it recovers from an abrupt loss, and charges the
    # lost process its whole allowance (its spend was never recorded)
    r2 = resume(d, dispatch_budget_usd=10.0)
    assert r2.recovery == TR.ABRUPT_PROCESS_LOSS and r2.unaccounted_usd == 2.5
    assert r2.charged_usd == 3.5 and r2.allowance_usd == 1.5 and r2.budget_usd == 5.0
    assert r2.record["history"][-1]["ended"] == "LOST" and r2.record["process"]["recovery"] == TR.ABRUPT_PROCESS_LOSS
    # an orderly stop for another reason is told apart too
    TR.finalize(d, reservation=RES, outcome="NO_PROGRESS", charged_usd=0.25, project_id=PRJ, carry_bytes=carry_bytes())
    assert TR.read_record(d)["status"] == TR.STOPPED
    assert resume(d).recovery == TR.ORDERLY_STOP


def test_abrupt_termination_before_normal_finalization(tmp_path):
    # the FIRST process is lost before it kept any project: nothing to resume, and no second trial either
    d = tmp_path / "s"
    TR.begin(d, reservation=RES, env=env(), budget_usd=5.0, process={})
    refused(d, "never kept a project")
    with pytest.raises(TR.TrialStateError, match="already has a trial"):
        TR.check_owner(d, RES, resume=False)
    # a crash INSIDE the first process (the orderly finally runs without a plane): its spend is still kept
    e = tmp_path / "e"
    TR.begin(e, reservation=RES, env=env(), budget_usd=5.0, process={})
    rec = TR.finalize(e, reservation=RES, outcome="CRASHED", charged_usd=0.75)
    assert rec["status"] == TR.STOPPED and rec["charged_usd"] == 0.75 and not TR.resumable(rec)
    refused(e, "never kept a project")
    # a resumed process lost abruptly: the owner may state its real spend (no more than its allowance)
    f = tmp_path / "f"
    rec = suspended(f, budget=5.0, charged=1.0)
    resume(f, dispatch_budget_usd=3.0)
    lost = TR.read_record(f)
    over = {**_reconciliation(lost), "lost_process_charged_usd": 3.5}
    refused(f, "exceeds that process's allowance", reconciliation=over)
    r = resume(f, reconciliation={**_reconciliation(lost), "lost_process_charged_usd": 0.4})
    assert r.recovery == TR.ABRUPT_PROCESS_LOSS and r.unaccounted_usd == 0.4 and r.charged_usd == 1.4
    # a lost-process spend is refused when the previous process ended in order
    TR.finalize(f, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.1, project_id=PRJ,
                carry_bytes=carry_bytes())
    refused(f, "ended in order", reconciliation={**_reconciliation(TR.read_record(f)), "lost_process_charged_usd": 0})


def test_a_final_outcome_is_never_resumed(tmp_path):
    d = tmp_path / "s"
    suspended(d)
    resume(d)
    rec = TR.finalize(d, reservation=RES, outcome="DONE", charged_usd=0.1, project_id=PRJ, carry_bytes=carry_bytes())
    assert rec["status"] == TR.FINISHED and not TR.resumable(rec)
    refused(d, "final outcome")
    for outcome, status in (("AWAITING_HUMAN", TR.SUSPENDED), ("WALL_LIMIT", TR.FINISHED),
                            ("ROUND_LIMIT", TR.FINISHED), ("EXIT_STATE", TR.FINISHED), ("CRASHED", TR.STOPPED),
                            ("STALLED", TR.STOPPED), (None, TR.STOPPED)):
        assert TR.status_of(outcome) == status


# ------------------------------------------------------------------ cumulative spend and committed limits
def test_cumulative_expenditure_and_the_original_budget_are_preserved_never_reset(tmp_path):
    d = tmp_path / "s"
    suspended(d, budget=5.0, charged=2.0)
    r = resume(d, dispatch_budget_usd=10.0)                 # a larger dispatch never enlarges the trial's budget
    assert (r.budget_usd, r.charged_usd, r.allowance_usd) == (5.0, 2.0, 3.0)
    rec = TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=1.5, project_id=PRJ,
                      carry_bytes=carry_bytes())
    assert rec["budget_usd"] == 5.0 and rec["charged_usd"] == 3.5
    r = resume(d, dispatch_budget_usd=0.5)                  # a smaller dispatch caps this process only
    assert (r.budget_usd, r.charged_usd, r.allowance_usd) == (5.0, 3.5, 0.5)
    TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.5, project_id=PRJ,
                carry_bytes=carry_bytes())
    r = resume(d, dispatch_budget_usd=10.0)
    assert r.allowance_usd == 1.0
    TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=1.0, project_id=PRJ,
                carry_bytes=carry_bytes())
    refused(d, "is spent", dispatch_budget_usd=10.0)        # the original budget is spent: never reset
    rec = TR.read_record(d)
    assert rec["budget_usd"] == 5.0 and rec["charged_usd"] == 5.0
    assert [h.get("charged_usd") for h in rec["history"]] == [2.0, 1.5, 0.5]
    # committed limits are part of the identity: a resume with other limits is refused (see the model test above)
    assert rec["config"]["rounds"] == 1500 and rec["config"]["conductor_opts"] == {"durable_limits": True}


def test_the_real_model_trial_sizes_limits_from_the_original_budget_and_caps_the_process(tmp_path):
    """The KVM trial file's wiring: the gateway caps this process at its allowance, the project's and tasks' committed
    limits stay sized from the original trial budget (no key is read: the credential source is lazy)."""
    from tests.dev.kvm_real_model_trial import CONDUCTOR_OPTS, TRIAL_ROUNDS, _real_model
    rm = _real_model(1.25, "rm-x-resume", tmp_path / "no-key", [], limits_budget=5.0)
    assert rm["route"].gateway.budget_usd == 1.25 and rm["budget_usd"] == 5.0
    assert _real_model(2.0, "rm-x", tmp_path / "no-key", [])["budget_usd"] == 2.0
    assert TRIAL_ROUNDS == 1500 and CONDUCTOR_OPTS == {"durable_limits": True}


def test_harness_identity_names_commit_tree_and_dirtiness(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.email=t@example.invalid", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q"], check=True)
    (repo / "a.txt").write_text("1")
    subprocess.run([*git, "add", "a.txt"], check=True)
    subprocess.run([*git, "commit", "-qm", "c1"], check=True)
    h = TR.harness_identity(repo)
    assert len(h["commit"]) == 40 and len(h["tree"]) == 40 and h["dirty"] is False
    (repo / "untracked.txt").write_text("x")                 # untracked build leftovers do not count
    assert TR.harness_identity(repo)["dirty"] is False
    (repo / "a.txt").write_text("2")
    assert TR.harness_identity(repo) == {**h, "dirty": True}
