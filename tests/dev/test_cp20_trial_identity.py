"""Checkpoint 20 review CP20-05: the identity and recovery record of a persistent development trial's kept state
(asmh/evals/trial_resume.py, wired into tests/dev/kvm_real_model_trial.py).

Plain directories only: no Docker, no KVM, no model call. The carried state is loaded through a spy, so every refusal
also proves that nothing kept was loaded. Checkpoint 21 cold review (P1-3, P2-1, P2-2, P2-3) at the end, including a
$0 scripted kill-and-resume through the real-model trial's own driver (tests/dev/cp21_trial_drive_drill.py)."""
from __future__ import annotations

import hashlib
import json
import os
import pickle
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import OWNER_APPROVER, ReviewerRegister, ReviewerTrust, load_credential, provision
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import needs_grader

ROOT = Path(__file__).resolve().parents[2]
RES = "rm-2026-12-17-a"
PRJ = "prj_01J0000000000000000000000A"


@pytest.fixture(autouse=True)
def runner_key_file(tmp_path, monkeypatch):
    """Checkpoint 21 cold review P2-1: the record's MAC key is the runner's (a file in its config directory, outside
    every state directory and the repository); here one per test, never the real runner's."""
    path = tmp_path / "runner-config" / "asmh" / "trial-state-key"
    monkeypatch.setenv(TR.KEY_ENV, str(path))
    return path


OWNER: dict = {}


@pytest.fixture(autouse=True)
def owner_key(tmp_path):
    """Checkpoint 21 cold review 2 N2-08: a reconciliation is signed by a registered owner key and verified through
    ReviewerTrust. Cold review 3 N3-04: the owner's OWNER_APPROVER key only. A synthetic owner key (HMAC, held by the
    verifier here) and its register, one per test."""
    path = tmp_path / "owner-config" / "owner.cred"
    entry = provision(path, "owner-test-verifier", OWNER_APPROVER)
    cred = load_credential(path)
    OWNER.update(cred=cred, entry=entry, trust=ReviewerTrust(ReviewerRegister([entry]), [cred]))
    yield OWNER
    OWNER.clear()


def sign_raw(body: dict, cred=None) -> dict:
    """A reconciliation body signed as given (with its confirmation), bypassing reconciliation_body's own checks, so
    the resume's checks are what is tested."""
    cred = cred or OWNER["cred"]
    return {"body": dict(body), "confirmation": {"phrase": TR.reconciliation_phrase(body), "method": "interactive"},
            "signature": cred.sign(dict(body))}


# CP21-04 (checkpoint 22): a trial begins and resumes only on a trustworthy execution identity: a clean checkout with
# no unexpected input and a bound interpreter (asmh.evals.execution_identity; measured for real in
# tests/dev/test_cp22_execution_identity.py). These synthetic environments are trustworthy ones.
EXECUTION = {"format": "asmh-execution-identity/1", "unexpected": []}
INTERPRETER = {"format": "asmh-interpreter-identity/1", "implementation": "cpython-312", "version": "3.12.8",
               "magic": "cb0d0d0a", "executable": "/usr/bin/python3.12", "executable_sha256": "sha256:" + "6" * 64,
               "prefix": "/runner/.venv", "environment_sha256": "sha256:" + "7" * 64, "base_prefix": "/usr",
               "stdlib_sha256": "sha256:" + "8" * 64, "unexpected": [],
               # CP23 F-EVALS-02: a trustworthy identity carries the reviewed interpreter pin's verdict
               "pin": {"label": "system-3.12.8", "manifest_sha256": "9" * 64}}


def harness(commit: str = "a" * 40, tree: str = "b" * 40, dirty: bool = False) -> dict:
    return {"commit": commit, "tree": tree, "dirty": dirty, "execution": dict(EXECUTION)}


def env(**over) -> TR.Environment:
    base = {"harness": harness(), "model_id": "claude-haiku-5-5",
            "runtime": {"pi_image": {"name": "asmh-pi-runtime:dev", "id": "sha256:" + "1" * 64},
                        "firecracker": "sha256:" + "2" * 64, "guest_kernel": "sha256:" + "3" * 64,
                        "trial_rootfs": "sha256:" + "4" * 64, "trial_rootfs_image": "sha256:" + "5" * 64,
                        "python": "3.12.8", "interpreter": dict(INTERPRETER)},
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


def next_id(d: Path, reservation: str = RES) -> str:
    """The continuation reservation the trial in `d` expects next (P1-3: <base>-resume-<generations so far>)."""
    try:
        gen = TR.read_record(d)["generation"]
    except TR.TrialStateError:
        gen = 0
    return f"{reservation}-resume-{gen + 1}"


def resume(d: Path, loader=None, **kw):
    args = {"reservation": RES, "reservation_id": next_id(d, kw.get("reservation", RES)), "env": env(),
            "dispatch_budget_usd": 5.0, "process": {"github_run": "2"}, "load_carry": loader or Loader(),
            "store_spent_usd": lambda project: 0.0, "trust": OWNER.get("trust")}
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
    ("harness", harness("c" * 40, "b" * 40)),
    ("harness", harness("a" * 40, "d" * 40)),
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
    refused(d, "different environment", env=env(harness=harness(dirty=True)))


@pytest.mark.parametrize("key, value", [
    ("pi_image", {"name": "asmh-pi-runtime:dev", "id": "sha256:" + "9" * 64}),
    ("firecracker", "sha256:" + "9" * 64), ("guest_kernel", "sha256:" + "9" * 64),
    ("trial_rootfs", "sha256:" + "9" * 64), ("trial_rootfs_image", None), ("python", "3.13.0"),
])
def test_a_changed_runtime_or_verification_environment_is_refused_without_reconciliation(tmp_path, key, value):
    d = tmp_path / "s"
    suspended(d)
    refused(d, "different environment", env=env(runtime={**env().runtime, key: value}))


def _reconciliation(rec: dict, lost: float | None = None, **accept) -> dict:
    """The owner's signed reconciliation of the identity record `rec` (as tools/reviewer_cli.py reconcile makes it)."""
    c = OWNER["cred"]
    body = TR.reconciliation_body(rec, accept=accept, reason="harness fix merged while the trial waited",
                                  identity=c.identity, role=c.role, key_id=c.key_id, lost_process_charged_usd=lost)
    return TR.sign_reconciliation(body, c, lambda summary: TR.reconciliation_phrase(body))


def _resigned(signed: dict, **change) -> dict:
    return sign_raw({**signed["body"], **change})


def test_an_explicit_reconciliation_accepts_exactly_the_named_change_and_is_recorded(tmp_path):
    d = tmp_path / "s"
    rec = suspended(d)
    new_harness = harness("c" * 40, "e" * 40)
    new_runtime = {**env().runtime, "trial_rootfs": "sha256:" + "9" * 64}
    new = env(harness=new_harness, runtime=new_runtime)
    ok = _reconciliation(rec, harness={"from": rec["harness"], "to": new_harness},
                         runtime={"from": rec["runtime"], "to": new_runtime})
    acc = ok["body"]["accept"]
    # not enough (each SIGNED by the owner): a change the record does not accept, a wrong from/to, another identity,
    # a stale generation, no reason, a change that did not happen, another format
    refused(d, "does not accept", env=new, reconciliation=_resigned(ok, accept={"harness": acc["harness"]}))
    refused(d, "does not accept", env=new, reconciliation=_resigned(ok, accept={
        **acc, "harness": {"from": new_harness, "to": new_harness}}))
    refused(d, "identity is never reconciled", env=new, reconciliation=_resigned(ok, reservation=RES + "x"))
    refused(d, "identity is never reconciled", env=new, reconciliation=_resigned(ok, project_id="prj_other"))
    refused(d, "stale or premature", env=new, reconciliation=_resigned(ok, generation=7))
    refused(d, "reason", env=new, reconciliation=_resigned(ok, reason=" "))
    refused(d, "did not happen", env=new, reconciliation=_resigned(ok, accept={
        **acc, "model_id": {"from": "claude-haiku-5-5", "to": "claude-opus-5-5"}}))
    refused(d, "format", env=new, reconciliation=_resigned(ok, format="x"))
    # and unsigned or edited after signing (N2-08)
    refused(d, "unsigned plain JSON", env=new, reconciliation={**ok["body"], "format": "asmh-trial-reconciliation/1"})
    refused(d, "signature invalid", env=new, reconciliation={**ok, "body": {**ok["body"], "reason": "edited"},
                                                              "confirmation": {"phrase": TR.reconciliation_phrase(
                                                                  {**ok["body"], "reason": "edited"})}})
    r = resume(d, env=new, reconciliation=ok)
    assert r.reconciled == ("harness", "runtime") and r.recovery == TR.ORDERLY_SUSPENSION
    assert r.record["harness"] == new_harness and r.record["runtime"] == new_runtime
    log = r.record["reconciliations"][-1]
    assert log["by"] == "owner-test-verifier" and log["signer"]["key_id"] == OWNER["cred"].key_id
    assert log["from"]["harness"] == rec["harness"] and log["to"]["harness"] == new_harness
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
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({**rec, "charged_usd": 0.0})), "MAC does not verify"),
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({**rec, "budget_usd": 50.0})), "MAC does not verify"),
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({**rec, "generation": "1"})), "wrong type"),
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({**rec, "format": "asmh-trial-state/0"})), "format"),
        (lambda: (d / TR.IDENTITY_FILE).write_text(json.dumps({**rec, "format": "asmh-trial-state/1"})), "unkeyed"),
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
    over = _resigned(_reconciliation(lost), lost_process_charged_usd=3.5)
    refused(f, "exceeds that process's allowance", reconciliation=over)
    r = resume(f, reconciliation=_reconciliation(lost, lost=0.4))
    assert r.recovery == TR.ABRUPT_PROCESS_LOSS and r.unaccounted_usd == 0.4 and r.charged_usd == 1.4
    # a lost-process spend is refused when the previous process ended in order
    TR.finalize(f, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.1, project_id=PRJ,
                carry_bytes=carry_bytes())
    refused(f, "ended in order", reconciliation=_resigned(_reconciliation(TR.read_record(f)),
                                                          lost_process_charged_usd=0))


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


def governance_ledger(path: Path) -> Path:
    """A governance-shaped model-spend ledger (as the workflow writes it from the protected ref to the runner's temp
    directory, ASMH_MODEL_LEDGER): the trial `rm-x` closed, its continuation `rm-x-resume` open."""
    purpose = "real-model composed development run (tests/dev/kvm_real_model_trial.py, workflow real-model-trial.yml)"
    path.write_text(json.dumps({"cap_usd": 60.0, "cap_decision": "owner card (test)", "entries": [
        {"run": "rm-x", "purpose": purpose, "workstream": "A", "reserved_usd": 5.0, "usd": 3.75},
        {"run": "rm-x-resume", "purpose": purpose, "workstream": "A", "reserved_usd": 1.25, "usd": None}]}))
    return path


def test_the_real_model_trial_sizes_limits_from_the_original_budget_and_caps_the_process(tmp_path, monkeypatch):
    """The KVM trial file's wiring: the gateway caps this process at its allowance, the project's and tasks' committed
    limits stay sized from the original trial budget (no key is read: the credential source is lazy). Cold review 2
    N2-01: the trial reads the ledger only from ASMH_MODEL_LEDGER (the governance ref's copy), so the test names one."""
    from tests.dev.kvm_real_model_trial import CONDUCTOR_OPTS, TRIAL_ROUNDS, _real_model
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(governance_ledger(tmp_path / "model-spend.json")))
    rm = _real_model(1.25, "rm-x-resume", tmp_path / "no-key", [], limits_budget=5.0)
    assert rm["route"].gateway.budget_usd == 1.25 and rm["budget_usd"] == 5.0
    assert rm["ledger_path"] == tmp_path / "model-spend.json" and rm["ledger"]["entries"][1]["run"] == "rm-x-resume"
    assert _real_model(2.0, "rm-x", tmp_path / "no-key", [])["budget_usd"] == 2.0
    assert TRIAL_ROUNDS == 1500 and CONDUCTOR_OPTS == {"durable_limits": True}


def test_the_real_model_trial_refuses_without_the_governance_ledger(tmp_path, monkeypatch):
    """N2-01: with ASMH_MODEL_LEDGER unset (or empty) the trial composes nothing: no fallback to the checkout's file."""
    from tests.dev.kvm_real_model_trial import _real_model
    for unset in (lambda: monkeypatch.delenv("ASMH_MODEL_LEDGER", raising=False),
                  lambda: monkeypatch.setenv("ASMH_MODEL_LEDGER", "")):
        unset()
        with pytest.raises(RuntimeError, match="ASMH_MODEL_LEDGER is not set"):
            _real_model(1.25, "rm-x-resume", tmp_path / "no-key", [], limits_budget=5.0)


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


# ================================================================== checkpoint 21 cold review (P1-3, P2-1, P2-2, P2-3)
# ------------------------------------------------------------------ P1-3: numbered single-use continuations
@pytest.mark.parametrize("rid, want", [
    (RES, (RES, 0)), (f"{RES}-resume", (RES, 1)), (f"{RES}-resume-1", (RES, 1)), (f"{RES}-resume-2", (RES, 2)),
    (f"{RES}-resume-17", (RES, 17)), ("rm-resumed", ("rm-resumed", 0)),
])
def test_a_continuation_reservation_maps_back_to_its_base(rid, want, tmp_path, monkeypatch):
    from tests.dev.kvm_real_model_trial import base_reservation, is_resume, run_state
    assert TR.continuation_of(rid) == want
    monkeypatch.setenv("ASMH_RUN_STATE_ROOT", str(tmp_path / "rs"))
    assert base_reservation(rid) == want[0] and is_resume(rid) == (want[1] > 0)
    assert run_state(rid) == run_state(RES if want[0] == RES else want[0])     # every generation: one directory


@pytest.mark.parametrize("rid", [f"{RES}-resume-0", f"{RES}-resume-01", f"{RES}-resume-x", f"{RES}-resume-",
                                 f"{RES}-resume-1-resume-2", f"{RES}-resume-resume", f"{RES}-resume-2-resume", ""])
def test_a_malformed_or_nested_continuation_is_refused(rid):
    with pytest.raises(TR.TrialStateError):
        TR.continuation_of(rid)


def test_two_consecutive_human_waits_continue_on_numbered_single_use_reservations(tmp_path):
    """begin -> SUSPENDED -> resume-1 -> SUSPENDED -> resume-2 -> FINISHED, through the identity record: each
    generation binds the exact reservation it consumed (process, history, consumed), a consumed or out-of-order
    reservation is refused (before anything is loaded), and the budget is cumulative and never reset."""
    d = tmp_path / "s"
    TR.begin(d, reservation=RES, env=env(), budget_usd=5.0, process={"github_run": "1"})
    with pytest.raises(TR.TrialStateError, match="continuation"):
        TR.begin(tmp_path / "t", reservation=f"{RES}-resume-1", env=env(), budget_usd=5.0, process={})
    rec = TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=1.0, project_id=PRJ,
                      carry_bytes=carry_bytes(), carried={"source_review_dir": "/r"})
    assert rec["status"] == TR.SUSPENDED and rec["consumed"] == [
        {"reservation_id": RES, "continuation": 0, "generation": 0}]
    # the base reservation, a gap and another trial's continuation are refused; nothing loaded, nothing written
    refused(d, "base reservation", reservation_id=RES)
    refused(d, "no gap, no reuse", reservation_id=f"{RES}-resume-2")
    refused(d, "not this trial", reservation_id=f"{RES}x-resume-1")
    with pytest.raises(TR.TrialStateError, match="no gap"):
        TR.check_owner(d, RES, resume=True, reservation_id=f"{RES}-resume-2")
    TR.check_owner(d, RES, resume=True, reservation_id=f"{RES}-resume-1")      # the early (import-time) check
    # first human wait answered (or not): generation 1 on resume-1
    r1 = resume(d, reservation_id=f"{RES}-resume-1", dispatch_budget_usd=2.0)
    assert (r1.continuation, r1.reservation_id, r1.charged_usd, r1.allowance_usd) == (1, f"{RES}-resume-1", 1.0, 2.0)
    assert r1.record["process"]["reservation_id"] == f"{RES}-resume-1"
    rec = TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=1.5, project_id=PRJ,
                      carry_bytes=carry_bytes(clock=1))
    assert rec["status"] == TR.SUSPENDED and rec["charged_usd"] == 2.5 and rec["generation"] == 1
    # resume-1 (and the legacy -resume, which is continuation 1) is consumed: never a second generation
    refused(d, "already consumed by generation 1", reservation_id=f"{RES}-resume-1")
    refused(d, "already consumed by generation 1", reservation_id=f"{RES}-resume")
    refused(d, "no gap, no reuse", reservation_id=f"{RES}-resume-3")
    with pytest.raises(TR.TrialStateError, match="already consumed"):
        TR.check_owner(d, RES, resume=True, reservation_id=f"{RES}-resume-1")
    # second human wait: generation 2 on resume-2 reaches the final outcome
    r2 = resume(d, reservation_id=f"{RES}-resume-2", dispatch_budget_usd=5.0)
    assert (r2.recovery, r2.continuation, r2.charged_usd, r2.allowance_usd) == (TR.ORDERLY_SUSPENSION, 2, 2.5, 2.5)
    assert r2.carry["clock"] == 1
    rec = TR.finalize(d, reservation=RES, outcome="DONE", charged_usd=2.0, project_id=PRJ, carry_bytes=carry_bytes())
    assert rec["status"] == TR.FINISHED and rec["charged_usd"] == 4.5 and rec["budget_usd"] == 5.0
    assert [h["reservation_id"] for h in rec["history"]] == [RES, f"{RES}-resume-1"]
    assert rec["process"]["reservation_id"] == f"{RES}-resume-2"
    assert [(c["reservation_id"], c["continuation"], c["generation"]) for c in rec["consumed"]] == [
        (RES, 0, 0), (f"{RES}-resume-1", 1, 1), (f"{RES}-resume-2", 2, 2)]
    assert [h.get("charged_usd") for h in rec["history"]] == [1.0, 1.5]
    refused(d, "final outcome", reservation_id=f"{RES}-resume-3")


def test_the_legacy_resume_reservation_is_continuation_one_and_an_abruptly_lost_generation_consumes_its_own(tmp_path):
    d = tmp_path / "s"
    suspended(d, budget=5.0, charged=1.0)
    r = resume(d, reservation_id=f"{RES}-resume", dispatch_budget_usd=1.5)
    assert r.continuation == 1 and r.record["consumed"][-1]["reservation_id"] == f"{RES}-resume"
    # the process is lost: its reservation stays consumed; the next generation is resume-2, charged the lost allowance
    refused(d, "already consumed", reservation_id=f"{RES}-resume-1")
    r = resume(d, reservation_id=f"{RES}-resume-2")
    assert r.recovery == TR.ABRUPT_PROCESS_LOSS and r.charged_usd == 2.5
    assert r.record["history"][-1]["reservation_id"] == f"{RES}-resume" and r.record["history"][-1]["ended"] == "LOST"


# ------------------------------------------------------------------ P2-1: a keyed record; spend authority
def test_an_edited_record_with_a_recomputed_digest_is_refused(tmp_path, runner_key_file):
    """The cold review's attack: edit the budget or the spend and recompute the record's own digest. The record is
    MAC'd with the runner-held key, so neither an unkeyed digest nor a MAC under another key is accepted."""
    d = tmp_path / "s"
    suspended(d, budget=5.0, charged=4.5)
    rec = json.loads((d / TR.IDENTITY_FILE).read_text())
    assert rec["format"] == TR.FORMAT and rec["mac"].startswith("hmac-sha256:") and "digest" not in rec
    key = runner_key_file.read_bytes()
    assert key.decode().strip() not in (d / TR.IDENTITY_FILE).read_text()          # the key is never in the record
    edited = {k: v for k, v in rec.items() if k != "mac"}
    edited.update(charged_usd=0.0, budget_usd=50.0)
    # 1. the checkpoint 20 seal: SHA-256 of the canonical body
    (d / TR.IDENTITY_FILE).write_text(json.dumps({**edited, "mac": TR.sha256_bytes(TR.canonical(edited))}))
    refused(d, "MAC does not verify")
    (d / TR.IDENTITY_FILE).write_text(json.dumps({**{k: v for k, v in edited.items() if k != "key_id"},
                                                  "format": "asmh-trial-state/1",
                                                  "digest": TR.sha256_bytes(TR.canonical(edited))}))
    refused(d, "unkeyed")
    # 2. a MAC under a key the editor made up (with or without its own key id)
    other = b"f" * 64
    (d / TR.IDENTITY_FILE).write_text(json.dumps(TR._seal(edited, other)))
    refused(d, "another trial-state key")
    (d / TR.IDENTITY_FILE).write_text(json.dumps({**edited, "mac": TR._mac(other, edited)}))
    refused(d, "MAC does not verify")
    # 3. the runner's key file replaced: every record made under the old key is refused
    (d / TR.IDENTITY_FILE).write_text(json.dumps(rec))
    assert resume(d, dispatch_budget_usd=0.25).allowance_usd == 0.25               # the genuine record still works
    runner_key_file.write_text("0" * 64)
    with pytest.raises(TR.TrialStateError, match="another trial-state key"):
        TR.read_record(d)


def test_the_runner_key_is_made_private_outside_the_state_and_refused_when_exposed(tmp_path, runner_key_file,
                                                                                    monkeypatch):
    assert not runner_key_file.exists()
    key = TR.runner_key(tmp_path / "s")
    assert len(key) == 64 and runner_key_file.stat().st_mode & 0o777 == 0o600
    assert runner_key_file.parent.stat().st_mode & 0o777 == 0o700
    assert TR.runner_key() == key                                       # made once, read after
    runner_key_file.chmod(0o640)
    with pytest.raises(TR.TrialStateError, match="mode 0600") as e:
        TR.runner_key()
    assert key.decode() not in str(e.value)
    runner_key_file.chmod(0o600)
    link = tmp_path / "link-key"
    link.symlink_to(runner_key_file)
    monkeypatch.setenv(TR.KEY_ENV, str(link))
    with pytest.raises(TR.TrialStateError, match="link is never followed"):
        TR.runner_key()
    monkeypatch.setenv(TR.KEY_ENV, str(tmp_path / "s" / "key"))
    with pytest.raises(TR.TrialStateError, match="outside the state directory"):
        TR.begin(tmp_path / "s", reservation=RES, env=env(), budget_usd=5.0, process={})
    monkeypatch.setenv(TR.KEY_ENV, str(tmp_path / "short"))
    (tmp_path / "short").write_text("abc")
    (tmp_path / "short").chmod(0o600)
    with pytest.raises(TR.TrialStateError, match="shorter than 32"):
        TR.runner_key()


def _store_with_account(spent: float, reserved: float, project=PRJ):
    from asmh.core.api import InMemoryStateStore
    from asmh.core.budget import ACCOUNT, project_account_id
    from asmh.core.store import projection
    s = InMemoryStateStore()
    with s.transaction() as u:
        u.projections.put(projection("project", project, "ACTIVE", 1, {"project_id": project}))
        u.projections.put(projection(f"record:{ACCOUNT}", project_account_id(project), "RECORDED", 1,
                                     {"kind": "project", "owner_id": project, "project_id": project,
                                      "spent": {"cost_usd": spent}, "reserved": {"cost_usd": reserved}}))
    return s


def test_the_trial_stores_budget_account_is_the_spend_authority_on_resume(tmp_path):
    """The record is not the only witness of spend: a resume counts the larger of the record's cumulative spend and
    the hash-chained trial store's project account (spent + reserved), and so does the orderly end."""
    d = tmp_path / "s"
    suspended(d, budget=5.0, charged=1.0)
    store = _store_with_account(spent=2.75, reserved=0.5)
    assert TR.store_spend_of(store)(PRJ) == 3.25
    r = resume(d, store_spent_usd=TR.store_spend_of(store))
    assert (r.charged_usd, r.store_charged_usd, r.allowance_usd) == (3.25, 3.25, 1.75)
    assert r.record["charged_usd"] == 3.25 and r.record["process"]["store_charged_usd"] == 3.25
    rec = TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.1, project_id=PRJ,
                      carry_bytes=carry_bytes(), store_spent_usd=4.0)
    assert rec["charged_usd"] == 4.0                                   # never less than the store's account
    # a store that does not hold the project, or whose chain failed verification, is never the authority
    with pytest.raises(TR.TrialStateError, match="does not hold"):
        TR.store_spend_of(_store_with_account(1.0, 0.0, project="prj_other"))(PRJ)
    bad = _store_with_account(1.0, 0.0)
    bad.enter_read_only("event chain verification failed")
    refused(d, "not trustworthy", store_spent_usd=TR.store_spend_of(bad))
    refused(d, "finite amount", store_spent_usd=lambda project: float("nan"))


# ------------------------------------------------------------------ P2-2: carried state vs committed state
class _Events:
    def __init__(self, *ts):
        self.ts = ts

    def iter_events(self):
        return iter([type("E", (), {"envelope": {"ts": t, "project_id": PRJ}})() for t in self.ts])


def test_the_carried_clock_is_moved_to_the_latest_committed_event_never_backwards(tmp_path):
    from datetime import datetime, timezone
    from tests.dev.test_integration_flow import Clock
    c = Clock()
    carry = {"project": PRJ, "clock": c}
    later = _Events("2026-12-12T09:00:00.000Z", "2026-12-12T09:42:30.250Z", "2026-12-12T09:10:00.000Z")
    out = TR.reconcile_carry(carry, later, PRJ)
    assert c.at == datetime(2026, 12, 12, 9, 42, 30, 250000, tzinfo=timezone.utc)
    assert out["clock"]["moved_forward_s"] == 2550.25
    c.advance(hours=1)
    out = TR.reconcile_carry(carry, later, PRJ)                       # never backwards
    assert c.at.hour == 10 and "moved_forward_s" not in out["clock"]
    assert TR.reconcile_carry(carry, _Events(), PRJ)["clock"]["latest_event"] is None
    with pytest.raises(TR.TrialStateError, match="project"):
        TR.reconcile_carry({**carry, "project": "prj_other"}, later, PRJ)
    with pytest.raises(TR.TrialStateError, match="clock"):
        TR.reconcile_carry({"project": PRJ, "clock": object()}, later, PRJ)


# ------------------------------------------------------------------ P2-3: one process per trial; orderly failure
_HOLDER = """
import sys, time
from asmh.evals import trial_resume as TR
TR.lock_state(sys.argv[1])
print("held", flush=True)
sys.stdin.readline()
"""


def test_two_processes_never_drive_one_trial_at_once(tmp_path):
    from tests.dev.kvm_real_model_trial import drive_trial
    d = tmp_path / "s"
    suspended(d)
    holder = subprocess.Popen([sys.executable, "-c", _HOLDER, str(d)], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True, env={**os.environ, "PYTHONPATH": str(ROOT)})
    try:
        assert holder.stdout.readline().strip() == "held"
        with pytest.raises(TR.TrialStateError, match="held by another process"):
            TR.lock_state(d)
        before = (d / TR.IDENTITY_FILE).read_bytes()
        with pytest.raises(TR.TrialStateError, match="held by another process"):        # the driver's first step
            drive_trial(ledger_run=f"{RES}-resume-1", budget=1.0, state=d, report_path=tmp_path / "r.json",
                        producer=None, verifier=None, policy_bundle=None, monkeypatch=None, environment=None,
                        plane=None, carry_of=None)
        assert (d / TR.IDENTITY_FILE).read_bytes() == before and not (tmp_path / "r.json").exists()
    finally:
        holder.stdin.write("\n")
        holder.stdin.close()
        holder.wait(timeout=30)
    with TR.lock_state(d):                       # the kernel dropped the lock with the process; re-entrant here
        with TR.lock_state(d):
            pass
        TR.check_owner(d, RES, resume=True, reservation_id=f"{RES}-resume-1")
    assert not TR._HELD
    TR.check_owner(tmp_path / "fresh", RES, resume=False)
    TR.lock_state(tmp_path / "fresh").release()
    TR.check_owner(tmp_path / "fresh", RES, resume=False)             # the lock file is never unattributed state


def test_a_failure_after_running_and_before_any_model_call_ends_in_order_with_no_spend(tmp_path, producer,  # noqa: F811
                                                                                         verifier, monkeypatch):  # noqa: F811
    """P2-3: every step after the record is RUNNING is inside the driver's finally: a failure before any model call
    (here: the source review folder cannot be made) ends the generation as an orderly STOPPED with no spend, so the
    next resume is an ORDERLY_STOP, never an ABRUPT_PROCESS_LOSS charged its whole allowance."""
    from tests.dev.kvm_real_model_trial import drive_trial

    def no_review_folder(report):
        raise OSError("review folder unavailable")
    calls = []
    d = tmp_path / "s"
    with pytest.raises(OSError, match="review folder"):
        drive_trial(ledger_run=RES, budget=2.0, state=d, report_path=tmp_path / "r.json", producer=producer,
                    verifier=verifier, policy_bundle=None, monkeypatch=monkeypatch, environment=lambda v: env(),
                    plane=lambda *a: calls.append(a) or {}, carry_of=lambda p, a: None,
                    source_review=no_review_folder)
    rec = TR.read_record(d)
    assert rec["status"] == TR.STOPPED and rec["charged_usd"] == 0.0 and rec["process"]["outcome"] == "CRASHED"
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["outcome"] == "CRASHED" and report["trial_status"] == TR.STOPPED and report["charged_upper_usd"] == 0
    assert not calls and not TR._HELD                  # no model side was composed; the lock was released
    # the first generation never kept a project: no resume, and the reservation never starts a second trial
    refused(d, "never kept a project")



# ------------------------------------------------------------------ the driver end to end, killed and resumed ($0)
DRILL_BASE = "rm-drill-cp21"


def _drill(state: Path, ledger_run: str, *, budget=5.0, spend=0.0, fail_before_model=False, kill_after=0) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("ASMH_LEDGER_RUN", "ASMH_DEV_KEY_ROOT")}
    env.update({"ASMH_DRILL_STATE": str(state), "ASMH_DEV_KEY_ROOT": str(state / "keys"), "PYTHONPATH": str(ROOT),
                "ASMH_DRILL_LEDGER_RUN": ledger_run, "ASMH_DRILL_BUDGET_USD": str(budget),
                "ASMH_DRILL_SPEND_USD": str(spend), "ASMH_DRILL_FAIL_BEFORE_MODEL": "1" if fail_before_model else "0",
                "ASMH_DRILL_KILL_AFTER_COMMITS": str(kill_after), "ASMH_RUN_ARCHIVE": str(state.parent / "archive"),
                "GITHUB_RUN_ID": ledger_run})
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "tests/dev/cp21_trial_drive_drill.py::test_generation"], cwd=ROOT, env=env,
                       capture_output=True, text=True, timeout=1500)
    if kill_after:
        assert r.returncode == 86, r.stdout[-4000:] + r.stderr[-2000:]       # died mid-generation (as SIGKILL)
        return {}
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    return json.loads((state.parent / f"result-{ledger_run}.json").read_text())


def _event_times(db: Path) -> list[str]:
    from asmh.core.api import SqliteStateStore
    s = SqliteStateStore(db)
    try:
        return [str(e.envelope["ts"]) for e in s.iter_events()]
    finally:
        s.close()


@needs_grader
def test_a_trial_waits_twice_fails_in_order_is_killed_and_resumes_to_done_through_the_real_driver(tmp_path):
    """$0, through tests/dev/kvm_real_model_trial.py drive_trial (the real-model trial's own driver) with the
    scripted double and the in-process verification executor, one process per generation:
    0 `<base>`: the trial reaches the human source review, nobody answers: SUSPENDED (stand-in spend 0.25);
    1 `<base>-resume-1`: nobody answers again: SUSPENDED (second consecutive human wait; spend 0.25);
    2 `<base>-resume-2`: the review folder fails after RUNNING, before any model call: STOPPED, no spend (P2-3);
    3 `<base>-resume-3`: the process dies after 3 commits (plane clock moving 90 s per commit): record left RUNNING;
    the person signs; 4 `<base>-resume-4`: ABRUPT_PROCESS_LOSS (charged the lost allowance), the carried clock is
    moved forward to the latest committed event (P2-2: no event is ever stamped earlier than one before it), the trial
    reaches DONE: FINISHED. Consumed, out-of-order and post-final reservations are refused throughout (P1-3)."""
    from tests.dev.test_cp19_durable_human_wait import _sign_open_packets
    from asmh.evals.reviewers import INDEPENDENT_VERIFIER, REGISTER_FORMAT, _provision_ssh, load_credential
    root = tmp_path / "runner"
    root.mkdir(mode=0o700)
    state = root / "st"
    entry = _provision_ssh(tmp_path / "reviewer.json", "owner-test-verifier", INDEPENDENT_VERIFIER, now=None,
                           passphrase="")
    cred = load_credential(tmp_path / "reviewer.json")
    (root / "reviewers.json").write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))

    g0 = _drill(state, DRILL_BASE, budget=5.0, spend=0.25)
    assert g0["report"]["outcome"] == "AWAITING_HUMAN", g0
    rec = g0["record"]
    assert rec["status"] == TR.SUSPENDED and rec["generation"] == 0 and rec["charged_usd"] == 0.25, rec
    assert rec["process"]["reservation_id"] == DRILL_BASE and TR.resumable(rec)

    g1 = _drill(state, f"{DRILL_BASE}-resume-1", budget=2.0, spend=0.25)
    assert g1["report"]["outcome"] == "AWAITING_HUMAN", g1
    assert g1["report"]["resumed_from"]["recovery"] == TR.ORDERLY_SUSPENSION
    rec = g1["record"]
    assert rec["status"] == TR.SUSPENDED and rec["generation"] == 1 and rec["charged_usd"] == 0.5, rec
    with pytest.raises(TR.TrialStateError, match="already consumed"):
        TR.check_owner(state, DRILL_BASE, resume=True, reservation_id=f"{DRILL_BASE}-resume-1")

    g2 = _drill(state, f"{DRILL_BASE}-resume-2", budget=2.0, spend=0.25, fail_before_model=True)
    assert g2["error"] and "review folder is unavailable" in g2["error"], g2
    rec = g2["record"]
    assert g2["report"]["outcome"] == "CRASHED" and g2["report"]["charged_upper_usd"] == 0, g2["report"]
    assert rec["status"] == TR.STOPPED and rec["generation"] == 2 and rec["charged_usd"] == 0.5, rec
    assert TR.resumable(rec) and rec["carry"] == g1["record"]["carry"]           # the previous carried state stays
    for consumed in ("-resume-2", "-resume-1", "-resume"):
        with pytest.raises(TR.TrialStateError, match="already consumed"):
            TR.check_owner(state, DRILL_BASE, resume=True, reservation_id=DRILL_BASE + consumed)
    with pytest.raises(TR.TrialStateError, match="no gap"):
        TR.check_owner(state, DRILL_BASE, resume=True, reservation_id=f"{DRILL_BASE}-resume-4")

    before_kill = _event_times(state / "trial.db")
    _drill(state, f"{DRILL_BASE}-resume-3", budget=1.0, kill_after=3)
    rec = TR.read_record(state)
    assert rec["status"] == TR.RUNNING and rec["generation"] == 3, rec          # never finalized: abrupt loss
    assert rec["process"]["recovery"] == TR.ORDERLY_STOP and rec["process"]["allowance_usd"] == 1.0
    after_kill = _event_times(state / "trial.db")
    assert len(after_kill) > len(before_kill) and max(after_kill) > max(before_kill)      # later commits exist
    carried_clock = pickle.loads((state / rec["carry"]["file"]).read_bytes())["clock"].at
    assert TR._parse_ts(max(after_kill)) > carried_clock          # the carried clock is behind the store

    assert _sign_open_packets(root, cred)
    g4 = _drill(state, f"{DRILL_BASE}-resume-4", budget=5.0, spend=0.25)
    r = g4["report"]
    assert r["resumed_from"]["recovery"] == TR.ABRUPT_PROCESS_LOSS and r["resumed_from"]["unaccounted_usd"] == 1.0 and "not measured" in r["resumed_from"]["unaccounted_is"]
    clock = r["carry_reconciled"]["clock"]
    assert clock["moved_forward_s"] > 0 and clock["now"] == TR._parse_ts(max(after_kill)).isoformat(), clock
    assert r["outcome"] == "DONE", r
    rec = g4["record"]
    store_usd = r["resumed_from"]["store_charged_usd"]
    assert r["resumed_from"]["charged_usd_before"] == round(max(0.5 + 1.0, store_usd), 6)
    assert rec["status"] == TR.FINISHED and rec["generation"] == 4 and not TR.resumable(rec)
    assert rec["charged_usd"] >= round(max(0.5 + 1.0, store_usd) + 0.25, 6) - 1e-9, rec["charged_usd"]
    assert [h["reservation_id"] for h in rec["history"]] == [DRILL_BASE] + [f"{DRILL_BASE}-resume-{n}" for n in (1, 2, 3)]
    assert [h["ended"] for h in rec["history"]] == [TR.SUSPENDED, TR.SUSPENDED, TR.STOPPED, "LOST"]
    assert [c["continuation"] for c in rec["consumed"]] == [0, 1, 2, 3, 4]
    # P2-2: after the reconciliation no event is stamped earlier than one committed before it
    times = _event_times(state / "trial.db")
    assert all(a <= b for a, b in zip(times, times[1:])), "the plane clock went backwards after the resume"
    with pytest.raises(TR.TrialStateError, match="final outcome"):
        TR.resume(state, reservation=DRILL_BASE, reservation_id=f"{DRILL_BASE}-resume-5", env=None,
                  dispatch_budget_usd=1.0, process={}, store_spent_usd=lambda p: 0.0)
