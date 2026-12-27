"""Round 11 of the review, data protection (V-ZB-01 to V-ZB-05; NFR-PR-02, NFR-PR-03, NFR-PR-07; CR-0086 clauses 4, 8, 10, 12).

What the checks rest on: the owner's signature and the hash-chained log for a hold, the destroyed key in the shared KMS for what another
trial's job deleted, the kernel's word for the time. Synthetic data only."""
from __future__ import annotations

import multiprocessing as mp
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

import tests.dev.test_standing_data_protection as SDP
from asmh.core.api import NotFound
from asmh.evals import standing_maintenance as SM
from asmh.security.api import Kms, ProjectCipher
from tests.dev.owner_signing import owner_register
from tests.dev.test_at_production_root import Deployment, compose, lifecycle_signer  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev.test_retention_of_waiting_trials import TEXT, _events, _waiting, inventory, opened  # noqa: F401
from tests.dev.test_vub_data_protection import _box, _counts, _hold_file

UNSYNC = "the machine's clock is not synchronised"


def _there(t, opened):  # noqa: F811
    try:
        return opened(t).data_protection.artifact_store(t.trial).get(t.shot) == TEXT.encode()
    except NotFound:
        return False


# ------------------------------------------------------------------------------------------------ V-ZB-01: holds of a waiting trial
@pytest.mark.parametrize("scope", ["project", "class:PROMPT_TRACE", "class:SPEC", "item"])
def test_a_hold_is_recorded_by_the_first_run_that_finds_it(tmp_path, lifecycle_signer, inventory, opened, scope):  # noqa: F811
    """Signed as the tool signs (24 hours at most) and put into the inbox at once, long before anything is due."""
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    signed = inventory.entries[-1]
    f = _box(t, t.trial, _hold_file(opened(t), t.trial, hours=(-1, 22.9), scope=t.shot if scope == "item" else scope))
    now = datetime.now(timezone.utc)
    said = t.day(0, now=lambda: now)
    assert said["data_lifecycle"].startswith("RAN") and not f.exists() and _counts(t)["legal_hold"] == 1
    assert SM.problems({"t": said}) == [] and t.anchor() == inventory.entries[-1] != signed          # the resume still works
    n = _events(t)
    assert "data_lifecycle" not in t.day(1) and _events(t) == n                                      # and the store is left alone again
    said = t.day(100)
    assert SM.problems({"t": said}) == []
    assert _there(t, opened) is (scope != "class:SPEC")                                              # a hold on one class keeps that class


def test_a_release_is_applied_and_what_was_held_ends(tmp_path, lifecycle_signer, inventory, opened):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    _box(t, t.trial, _hold_file(opened(t), t.trial, hours=(-1, 22)))
    t.day(0, now=lambda: datetime.now(timezone.utc))
    t.day(100)
    assert _there(t, opened)
    f = _box(t, t.trial, _hold_file(opened(t), t.trial, hours=(101 * 24 - 1, 101 * 24 + 22), operation="release"), "release.json")
    said = t.day(0, now=lambda: datetime.now(timezone.utc) + timedelta(days=101))
    assert said["data_lifecycle"].startswith("RAN") and not f.exists() and not _there(t, opened)


def test_a_hold_that_cannot_be_applied_is_said_before_anything_is_due(tmp_path, lifecycle_signer, inventory, opened):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    f, n = _box(t, t.trial, _hold_file(opened(t), t.trial, hours=(-30, -8))), _events(t)
    for _ in range(2):                                              # hourly: no write to the store, no archive entry
        said = t.day(2)
        assert "Sign it again" in said["data_lifecycle"] and SM.problems({"t": said}) and f.exists()
    assert _events(t) == n and len(inventory.entries) == 1


# ------------------------------------------------------------------------------------------------ V-ZB-02: the drill of the others
def _two(tmp_path, lifecycle, hows=("DONE", "DONE"), shared=False):
    dep, out = Deployment(tmp_path), []
    for i, how in enumerate(hows):
        def use(cp, trial, i=i):
            cp.data_protection.artifact_store(trial).put(TEXT.encode() + bytes([i]), data_class="PROMPT_TRACE")
            if shared:
                cp.data_protection.artifact_store(dep.ops).put(b"shared", data_class="PROMPT_TRACE")
        out.append(SDP._trial(dep, lifecycle, outcome=how, use=use, reservation=SDP.RES if i == 0 else f"zb-res-{i}"))
    return dep, out


def _run(dep, t, lifecycle, at, **kw):
    return SM.maintain(t.root, dep.config, **{**t.kw, "now": lambda: at, "signer": lifecycle, "owner_trust_of": owner_register, **kw})


def test_what_one_trials_job_deleted_is_not_lost_for_the_drill_of_another(tmp_path, lifecycle_signer):  # noqa: F811
    dep, ts = _two(tmp_path, lifecycle_signer, shared=True)
    base = datetime.now(timezone.utc)
    for day in (0, 30, 60, 88, 89, 90, 91, 120, 160):
        rep = _run(dep, ts[0], lifecycle_signer, base + timedelta(days=day))
        assert SM.problems(rep) == [], day
        if day == 120:
            assert all(r["restore_drill"] == "RAN" for r in rep.values())


def test_an_artifact_that_is_really_gone_is_still_found(tmp_path, lifecycle_signer):  # noqa: F811
    """The control: of either trial, with its key still there."""
    dep, ts = _two(tmp_path, lifecycle_signer)
    base = datetime.now(timezone.utc)
    assert SM.problems(_run(dep, ts[0], lifecycle_signer, base)) == []
    (gone,) = [f for f in (dep.enc / "artifacts" / ts[1].trial).rglob("*") if f.is_file() and f.suffix == ""]
    gone.unlink()
    _run(dep, ts[0], lifecycle_signer, base + timedelta(days=1, hours=1))
    bad = SM.problems(_run(dep, ts[0], lifecycle_signer, base + timedelta(days=31)))
    assert len([b for b in bad if "restore_drill" in b and gone.name in b]) == 2, bad


# ------------------------------------------------------------------------------------------------ V-ZB-03: written with a wrong clock
@pytest.mark.parametrize("off", [-100, 400])
@pytest.mark.parametrize("how", ["DONE", "AWAITING_HUMAN"])
def test_what_was_written_with_a_wrong_clock_ends_a_period_after_the_clock_is_right(tmp_path, lifecycle_signer, inventory, opened, monkeypatch, off, how):  # noqa: F811
    real, seen = datetime.now(timezone.utc), {}
    monkeypatch.setattr(SDP, "compose", lambda cp, config, **kw: compose(cp, config, **{
        **kw, "owner_clock": lambda: real + timedelta(days=off), "clock_check": lambda: UNSYNC}))

    def use(cp, trial):
        seen["shot"] = cp.data_protection.artifact_store(trial).put(TEXT.encode(), data_class="PROMPT_TRACE")
        seen["said"] = cp.data_protection_problems()
    t = SDP._trial(Deployment(tmp_path), lifecycle_signer, outcome=how, use=use, now=real)
    t.shot = seen["shot"]
    assert UNSYNC in seen["said"]                                                    # a paid generation is refused on it

    def day(n, **kw):
        return _run(t.dep, t, lifecycle_signer, real + timedelta(days=n), **kw)[t.state.name]
    said = day(0.01, clock_check=lambda: UNSYNC)
    assert UNSYNC in said["data_protection"] and _there(t, opened)                   # said on every run, though nothing is due
    said = day(1)
    assert "PROMPT_TRACE" in said["undated_content"] and SM.problems({"t": said}) == []
    for n in (30, 60, 88):
        day(n)
        assert _there(t, opened), n                                                  # too early
    assert SM.problems({"t": day(92)}) == [] and not _there(t, opened)              # and not kept for the 400 days it was ahead


def test_a_project_that_was_used_with_a_wrong_clock_was_in_use_until_the_clock_was_right(tmp_path, lifecycle_signer, inventory, opened):  # noqa: F811
    """The specification is kept for its period after the last use. That use is dated years too early here."""
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    expiry = opened(t).data_protection.expiry
    kms, right = expiry.dp.kms, t.at.timestamp() + 5000 * 86400
    assert expiry.last()[t.trial] < right - 4000 * 86400
    kms.note_undated(t.trial, f"PROMPT_TRACE/d{t.at:%Y-%m-%d}")
    kms.clock, expiry.dp.cipher.today = (lambda: right), (lambda: right)
    assert expiry.last()[t.trial] == right and (t.trial, "SPEC/state-1") not in expiry.due()


def test_the_plane_goes_by_the_later_of_its_own_date_and_the_verification_services(tmp_path, lifecycle_signer, inventory, opened):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    expiry = opened(t).data_protection.expiry
    kms, now = expiry.dp.kms, expiry.dp.cipher.today()
    a, b, c = (f"TEST_DATA/d2020-01-0{n}" for n in (1, 2, 3))
    kms.note_undated(t.trial, a), kms.note_undated(t.trial, b)
    expiry.service = SimpleNamespace(project=t.trial, holdings=lambda: {"items": [], "keys": [], "undated": {a: now + 50, b: None, c: 7.0}})
    got = expiry._undated()
    assert (got[(t.trial, a)], got[(t.trial, b)], got[(t.trial, c)]) == (now + 50, None, 7.0)


def _kms(tmp_path, name="kms.sqlite", at=1e9, check=lambda: None):
    k = Kms(tmp_path / name, clock=lambda: at)
    k.clock_check = check
    return k


def test_a_clock_that_is_put_right_under_a_running_process_undates_what_it_sealed(tmp_path, monkeypatch):
    """A computer that slept: the kernel still says "synchronised", and only the correction shows that the clock stood still."""
    from asmh.security import project_crypto as PC
    at = [100.0]
    monkeypatch.setattr(PC, "clock_offset", lambda: at[0])
    kms = _kms(tmp_path)
    c = ProjectCipher(kms)
    c.seal("prj_a", {}, b"x", scope="PROMPT_TRACE/d2001-09-06")
    at[0] += 5                                                                       # what a time service does while it runs
    c.seal("prj_a", {}, b"x", scope="PROMPT_TRACE/d2001-09-06")
    assert kms.undated() == {}
    at[0] += 3 * 86400
    c.seal("prj_a", {}, b"x", scope="PROMPT_TRACE/d2001-09-09")
    assert kms.undated() == {("prj_a", "PROMPT_TRACE/d2001-09-06"): 1e9}


def test_undated_content_stays_undated_in_a_restored_kms_and_starts_again_when_the_clock_fails_again(tmp_path):
    says = [UNSYNC]
    kms = _kms(tmp_path, check=lambda: says[0])
    ProjectCipher(kms).seal("prj_a", {}, b"x", scope="PROMPT_TRACE/d2001-09-09")
    key = ("prj_a", "PROMPT_TRACE/d2001-09-09")
    assert kms.undated() == {key: None}
    copy = _kms(tmp_path, "copy.sqlite", check=lambda: UNSYNC)
    copy.import_state(kms.export_state())
    assert copy.undated() == {key: None}
    says[0] = None
    assert kms.undated() == {key: 1e9}
    says[0] = UNSYNC
    ProjectCipher(kms).seal("prj_a", {}, b"y", scope=key[1])
    assert kms.undated() == {key: None}


def test_a_protected_record_written_with_a_wrong_clock_is_not_deleted_early(tmp_path):
    from asmh.security.api import ProtectedStore
    at, says = [1e9], [UNSYNC]
    kms = Kms(tmp_path / "kms.sqlite", clock=lambda: at[0])
    kms.clock_check = lambda: says[0]
    st = ProtectedStore(tmp_path / "p.sqlite", kms, clock=lambda: at[0])
    st.write("prj_a", "PROMPT_TRACE", b"x")
    at[0], says[0] = 1e9 + 100 * 86400, None                                         # 100 days behind, then right
    assert not st.any_due()
    at[0] += 89 * 86400
    assert not st.any_due()
    at[0] += 2 * 86400
    assert st.any_due()


# ------------------------------------------------------------------------------------------------ V-ZB-05: two jobs, one key
def _job(root, config, kw, at, q):
    kw["now"] = lambda: at
    q.put(SM.problems(SM.maintain(root, config, **kw)))


@pytest.mark.parametrize("round_", range(3))
def test_jobs_at_once_end_a_shared_key_without_a_loss(tmp_path, lifecycle_signer, round_):  # noqa: F811
    dep, ts = _two(tmp_path, lifecycle_signer, ("DONE", "DONE", "DONE"), shared=True)
    at = datetime.now(timezone.utc) + timedelta(days=100)
    ctx = mp.get_context("fork")
    q, kw = ctx.Queue(), {**ts[0].kw, "signer": lifecycle_signer, "owner_trust_of": owner_register}
    ps = [ctx.Process(target=_job, args=(ts[0].root, dep.config, dict(kw), at, q)) for _ in range(3)]
    [p.start() for p in ps]
    said = [q.get(timeout=200) for _ in ps]
    [p.join() for p in ps]
    assert said == [[], [], []]
    assert SM.problems(_run(dep, ts[0], lifecycle_signer, at + timedelta(hours=1))) == [], said
    assert Kms(dep.enc / "data" / "kms.sqlite", master=dep.wrapping_key.read_bytes()).key_losses() == []


def _makes_keys(path, day_scopes, go, q):
    kms = Kms(path, master=b"m" * 32)
    go.wait(30)
    said = []
    try:
        said = [kms.project_content_key("prj_ops", create=True)[1], *(kms.scope_key("prj_ops", s, create=True)[1] for s in day_scopes)]
    except Exception as e:                                                               # noqa: BLE001 - what the test asserts
        said = [repr(e)]
    q.put(said)


def test_processes_that_make_the_same_keys_at_once_get_the_same_keys(tmp_path):
    """The jobs of several trials write to the operations project's day at the same time: one makes the key, all use it."""
    Kms(tmp_path / "kms.sqlite", master=b"m" * 32)
    ctx = mp.get_context("fork")
    go, q = ctx.Event(), ctx.Queue()
    scopes = [f"PROMPT_TRACE/d2001-09-{d:02}" for d in range(1, 29)]
    ps = [ctx.Process(target=_makes_keys, args=(tmp_path / "kms.sqlite", scopes, go, q)) for _ in range(4)]
    [p.start() for p in ps]
    go.set()
    said = [q.get(timeout=100) for _ in ps]
    [p.join() for p in ps]
    assert len(said[0]) == 29 and said[1:] == [said[0]] * 3
    assert Kms(tmp_path / "kms.sqlite", master=b"m" * 32).key_losses() == []


def test_a_custodian_copy_rotated_away_between_two_looks_is_gone_not_a_failure(tmp_path):
    from asmh.security.api import KmsCustody
    kms = _kms(tmp_path)
    ours, other = (KmsCustody(tmp_path / "custody", b"c" * 32, clock=lambda: 1e9) for _ in range(2))
    kms.custody = ours
    kms.scope_key("prj_ops", "PROMPT_TRACE/d2001-09-09", create=True)
    old, new = ours.export(kms), ours.export(kms)
    listed = ours.backups
    ours.backups = lambda: [old, *(n for n in listed() if n != old)]                    # the list from before it was rotated away
    (tmp_path / "custody" / old).unlink()
    assert ours.unreadable() == [] and [n for n, _b in ours.bodies()] == [new] and ours.content_keys(old) == set()
    with ours._alone():                                                                 # a change of a copy waits for the other's
        done = threading.Event()
        th = threading.Thread(target=lambda: (other.purge_project("prj_ops"), done.set()))
        th.start()
        assert not done.wait(0.3)
    th.join(10)
    assert done.is_set()


def test_a_shared_scope_is_ended_by_one_job_at_a_time(tmp_path):
    from asmh.sched.content_expiry import ContentExpiry
    ends, seen = [], []
    dp = SimpleNamespace(project="prj_ops", kms=_kms(tmp_path))
    first, second = (ContentExpiry(SimpleNamespace(data_protection=dp)) for _ in range(2))

    def other():
        with second._alone("prj_ops"):
            seen.append(list(ends))
    with first._alone("prj_ops"):
        th = threading.Thread(target=other)
        th.start()
        with second._alone("prj_a"):                                                 # a trial's own project waits for nobody
            pass
        th.join(0.3)
        ends.append("first")
    th.join(10)
    assert seen == [["first"]]


def test_a_key_another_job_destroyed_while_this_one_reads_is_no_loss(tmp_path):
    kms = _kms(tmp_path)
    c = ProjectCipher(kms)
    scope = "PROMPT_TRACE/d2001-09-09"
    blob = c.seal("prj_ops", {}, b"x", scope=scope)
    kms.destroy_scope("prj_ops", scope)
    c.ended_elsewhere = lambda p, s: (p, s) == ("prj_ops", scope)
    with pytest.raises(Exception, match="by another trial's job") as e:
        c.open("prj_ops", {}, blob)
    assert e.value.key_status == "EXPIRED" and kms.key_losses() == []
    c.ended_elsewhere = lambda p, s: False
    with pytest.raises(Exception, match="is lost"):
        c.open("prj_ops", {}, blob)
    assert len(kms.key_losses()) == 1


def test_a_key_that_comes_back_from_the_custodian_brings_its_doubt(tmp_path):
    from asmh.security.api import KmsCustody
    scope = "PROMPT_TRACE/d2001-09-09"
    kms = _kms(tmp_path, check=lambda: UNSYNC)
    kms.custody = KmsCustody(tmp_path / "custody", b"c" * 32, clock=lambda: 1e9)
    blob = ProjectCipher(kms).seal("prj_a", {}, b"x", scope=scope)
    kms.custody.export(kms)
    again = _kms(tmp_path, "new.sqlite", check=lambda: UNSYNC)
    again.custody = kms.custody
    assert ProjectCipher(again).open("prj_a", {}, blob) == b"x" and again.undated() == {("prj_a", scope): None}
    with again._lock:
        again._c.execute("DELETE FROM dek")
        again._c.execute("DELETE FROM undated")
    again._scope_keys.clear()
    assert ProjectCipher(again).open("prj_a", {}, blob) == b"x" and again.undated() == {("prj_a", scope): None}
