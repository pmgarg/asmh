"""V-WB-01 to 06 (verify/r8-data.md, 27 December 2026): what the fourth verification of decisions 9, 10 and 27 found. Synthetic data only.

What the corrections trust: the machine's clock for the day a value is sealed under, the trial record signed with the runner's key for
when a trial ended, C02's start tree record in the hash-chained log for where a task began, and the log's list of what a deletion
held. Not trusted: a trial's own clock, a commit in a run's result, a scope named in a header or a note on the data volume."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from contextlib import closing
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, NotFound, SqliteStateStore, Unavailable, canonical_json, new_id
from asmh.evals import deployment as D
from asmh.evals import trial_resume as TR
from asmh.security.api import ProjectCipher, SealRefused
from tests.dev import test_integration_flow as IF
from tests.dev.owner_signing import owner_register
from tests.dev.test_at_production_root import SVC, Deployment, lifecycle_signer, lived_in  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_sec01_content_expiry import TEXT, TRACE, _put, _states, w  # noqa: F401
from tests.dev.test_standing_data_protection import RES, _trial
from tests.dev.test_vub_data_protection import _box, _counts, _signed_trial


# ------------------------------------------------------------------------------------------------ V-WB-01: periods in real time
def test_a_new_paid_trial_begins_at_the_machines_time_and_a_resumed_one_goes_on():
    from tests.dev import kvm_real_model_trial as K
    c = K.trial_clock()
    assert isinstance(c, IF.Clock) and abs((c.at - datetime.now(timezone.utc)).total_seconds()) < 60
    source = (IF.Path(K.__file__)).read_text()
    assert "clock=trial_clock()" in source and 'clock = resume["clock"] if resume else clock or Clock()' in IF.Path(IF.__file__).read_text()


@pytest.mark.parametrize("real", [True, False])
def test_what_a_trial_writes_is_sealed_under_the_day_it_was_really_written_on(lived_in, real):  # noqa: F811
    """The plane's clock stands still between two processes of a trial, the retention job counts in the machine's time."""
    w = lived_in
    w.cp.clock.at = datetime(2026, 12, 12, 9, tzinfo=timezone.utc)
    machine = datetime(2027, 3, 12, 12, tzinfo=timezone.utc)
    if real:
        w.dp.cipher.today = lambda: machine.timestamp()       # as the root composes it: the next test
    st = w.dp.artifact_store(w.trial)
    d = st.put(TEXT.encode(), data_class="PROMPT_TRACE")
    scope = w.dp.cipher.scope_of(st._path(d).read_bytes())
    assert scope == ("PROMPT_TRACE/d2027-03-12" if real else "PROMPT_TRACE/d2026-12-12")
    now = [machine + timedelta(days=1)]                                               # the job, one day after it was written
    w.cp.clock.at = now[0]
    if real:
        w.dp.cipher.today = lambda: now[0].timestamp()
    assert ((w.trial, scope) in w.dp.expiry.due()) is (not real)
    now[0] = w.cp.clock.at = machine + timedelta(days=90)
    assert (w.trial, scope) in w.dp.expiry.due()


@pytest.mark.parametrize("given", [True, False])
def test_the_production_root_seals_by_the_machines_clock_when_the_plane_keeps_its_own(tmp_path, lifecycle_signer, given):  # noqa: F811
    from tests.dev.test_at_production_root import compose
    dep, machine = Deployment(tmp_path), datetime(2027, 3, 12, 12, tzinfo=timezone.utc)
    cp = IF.ControlPlane(SqliteStateStore(tmp_path / "s.db"), IF.DIRECTORY, IF.Clock())
    st = compose(cp, dep.config, signer=lifecycle_signer, qualified=False, checkout=None, encryption_status=dep.status,
                 **({"owner_clock": lambda: machine} if given else {}))
    assert st.composed
    assert cp.data_protection.cipher.day_scope("PROMPT_TRACE", cp.data_protection.project) == ("PROMPT_TRACE/d2027-03-12" if given else "PROMPT_TRACE/d2026-12-12")
    cp.clock.at = machine + timedelta(days=3)                                         # one clock for everything about retention
    dp, now = cp.data_protection, (machine if given else cp.clock.at).timestamp()
    assert {f() for f in (dp.cipher.today, dp.kms.clock, dp.custody.clock, dp.store.clock, cp.maintenance(dp.project).clock)} == {now}


def test_the_record_of_a_trial_says_when_it_really_ended_and_its_state_is_kept_from_then(tmp_path, lifecycle_signer, monkeypatch):  # noqa: F811
    from asmh.sched.content_expiry import ContentExpiry
    ended, seen = datetime(2027, 3, 12, 12, tzinfo=timezone.utc), {}
    t = _trial(Deployment(tmp_path), lifecycle_signer, outcome="DONE", now=ended)
    real = ContentExpiry.last

    def last(self, *a):
        seen.update(real(self, *a))
        return real(self, *a)
    monkeypatch.setattr(ContentExpiry, "last", last)
    assert TR.read_record(t.state)["ended_at"] == ended.isoformat()
    t.run(now=lambda: ended + timedelta(hours=1), signer=lifecycle_signer, owner_trust_of=owner_register)
    assert seen[t.trial] == ended.timestamp()
    record = t.state / TR.IDENTITY_FILE
    os.chmod(record, 0o600)
    record.write_text(record.read_text().replace("2027-03-12T12", "2020-03-12T12"))                 # ALTERED: refused, nothing is done
    assert "refused" in t.run(now=lambda: ended + timedelta(days=99), signer=lifecycle_signer)[t.state.name]


# ------------------------------------------------------------------------------------------------ V-WB-02: no signing service
@pytest.mark.parametrize("option", ["zone", "client", "none"])
def test_the_job_backs_up_and_checks_without_its_signing_service_and_fails_at_the_end(tmp_path, lifecycle_signer, monkeypatch, capsys, option):  # noqa: F811
    from asmh.security import signer_deploy as SD
    from tools import data_protection_job as T
    t = _signed_trial(tmp_path, lifecycle_signer)
    real = T.SM.maintain
    monkeypatch.setattr(T.SM, "maintain", lambda *a, **k: real(*a, **{**k, "encryption_status": t.dep.status, "owner_trust_of": owner_register,
                                                                       "checkout": None, "now": t.later}))
    monkeypatch.setattr(T.SM, "deployment_problems", lambda *a, **k: [])
    monkeypatch.setattr("asmh.security.api.unencrypted_paths", lambda *a, **k: [])

    def broken(*_a, **_k):
        raise Unavailable("cosign is missing")
    monkeypatch.setattr(SD, "LocalZone", broken)
    args = {"zone": ["--signer-zone", str(tmp_path / "zone")], "client": ["--signer", str(tmp_path / "nothing")], "none": []}[option]
    before = len(list((t.dep.enc / "backups").glob("backup-*")))
    assert T.main(["run", "--config", str(t.dep.config), "--state-root", str(t.root), *args]) == 1       # content is due and stays
    said = capsys.readouterr()
    ran = json.loads(said.out)[t.state.name]
    assert ran["backup"] == ran["restore_drill"] == "RAN" and len(list((t.dep.enc / "backups").glob("backup-*"))) > before
    assert ran["data_lifecycle"].startswith("FAILED") and _counts(t)["content_expiry"] == 0
    assert ("the signing service does not start" in said.err) is (option != "none")
    if option == "zone":                                                                # nothing is due: still told, still exit 1
        monkeypatch.setattr(T.SM, "maintain", lambda *a, **k: {t.state.name: {"backup": "RAN"}})
        assert T.main(["run", "--config", str(t.dep.config), "--state-root", str(t.root), *args]) == 1
        assert "cosign is missing" in capsys.readouterr().err
        assert T.main(["run", "--config", str(t.dep.config), "--state-root", str(t.root)]) == 0


# ------------------------------------------------------------------------------------------------ V-WB-03: where a task began
CARD = "4539 1488 0343 6467"


def _git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *a], check=True,
                          capture_output=True, text=True).stdout.strip()


def _commit(repo, text):
    (repo / "a.py").write_text(text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "v")
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def leased(tmp_path):
    """A project in one shared clone, whose task the scheduler leased: the plane recorded where it began."""
    repo = tmp_path / "clone"
    repo.mkdir()
    _git(repo, "init", "-q")
    start = _commit(repo, f"CARD = '{CARD}'\nRATE = 1\n")
    p = IF.Platform(InMemoryStateStore(), workspace_of=lambda run: repo)
    _rid, task = IF.to_implementation(p)
    p.cp.scheduler(p.prj).tick()                                                        # C02 records the start in the lease step
    return SimpleNamespace(p=p, task=task, repo=repo, start=start)


def test_a_mark_put_in_over_two_commits_is_found_in_a_project_with_one_clone(leased):
    from asmh.core.api import TreeRefused
    from asmh.verify.build_jobs import start_commit
    from asmh.verify.redaction_marks import marks_for_values, require_no_mark_for_a_value
    _commit(leased.repo, "RATE = 1\n")
    last = _commit(leased.repo, "CARD = '[REDACTED_CARD]'\nRATE = 1\n")
    p = leased.p
    p.eng.put_record("run_result", new_id("run"), {"project_id": p.prj, "task_id": leased.task, "result": {"commit": last}, "commit": last},
                     project_id=p.prj, actor=SVC, idempotency_key="r")                  # what a run says is no start
    began = start_commit(p.eng, leased.task, p.prj, last)
    assert began == leased.start
    with pytest.raises(TreeRefused):
        require_no_mark_for_a_value(leased.repo, began, last)
    assert marks_for_values(leased.repo, None, last) == []                              # by the parent alone it passed
    kept = _commit(leased.repo, f"CARD = '{CARD}'\nRATE = 2\n")
    require_no_mark_for_a_value(leased.repo, start_commit(p.eng, leased.task, p.prj, kept), kept)


def test_a_later_task_begins_with_what_was_there_when_it_was_leased(leased):
    """Not with the first commit of the project: what an earlier task did is not this one's change."""
    from asmh.verify.build_jobs import start_commit
    assert start_commit(leased.p.eng, leased.task, leased.p.prj, leased.start) is None  # nothing was changed
    assert start_commit(leased.p.eng, new_id("tsk"), leased.p.prj, "1" * 40) is None    # ABSENT: no record of such a task


def test_a_start_that_is_written_again_later_does_not_move(leased):
    """ALTERED: by another writer, and by one that takes C02's name."""
    from asmh.verify.build_jobs import start_commit
    p = leased.p
    with p.store.read() as u:
        rec = u.projections.get("record:start_tree", leased.task)
    last = _commit(leased.repo, "CARD = '[REDACTED_CARD]'\nRATE = 1\n")
    for n, actor in enumerate((SVC, {"id": "asmh-checkpoints", "kind": "service"})):
        p.eng.put_record("start_tree", leased.task, {**IF.thaw(rec.data), "head": last}, project_id=p.prj, actor=actor,
                         idempotency_key=f"forged-{n}", expected_version=rec.version + n)
        assert start_commit(p.eng, leased.task, p.prj, "1" * 40) == leased.start


def test_a_start_recorded_after_the_run_began_is_none(tmp_path):
    from asmh.verify.build_jobs import start_commit
    p = IF.Platform(InMemoryStateStore())                                               # no work tree is composed: C02 recorded nothing
    _rid, task = IF.to_implementation(p)
    p.tick()
    IF.run_task(p, task)
    assert start_commit(p.eng, task, p.prj, "1" * 40) is None                           # ABSENT
    p.eng.put_record("start_tree", task, {"task_id": task, "head": "2" * 40}, project_id=p.prj, idempotency_key="late", expected_version=0,
                     actor={"id": "asmh-checkpoints", "kind": "service"})
    assert start_commit(p.eng, task, p.prj, "1" * 40) is None


# ------------------------------------------------------------------------------------------------ V-WB-04: a file that is being copied
@pytest.mark.parametrize("box", ["trial", "ops"])
def test_a_hold_file_that_is_still_being_copied_stops_the_deletion_until_it_is_whole(tmp_path, lifecycle_signer, box):  # noqa: F811
    t = _signed_trial(tmp_path, lifecycle_signer)
    where, whole = {"trial": t.trial, "ops": t.dep.ops}[box], json.dumps(t.env).encode()
    for n, part in enumerate((b"", whole[:1], whole[:-40], whole[:-1])):
        f = _box(t, where, part)
        said = t.run(now=lambda: t.later(96 + n), signer=lifecycle_signer)[t.state.name]
        assert said["data_lifecycle"].startswith("FAILED") and "hold.json" in said["data_lifecycle"], said
        assert f.read_bytes() == part and _counts(t) == {"legal_hold": 0, "content_expiry": 0}      # it stays where it is copied to
    _box(t, where, whole)
    assert t.run(now=t.later, signer=lifecycle_signer)[t.state.name]["data_lifecycle"] == "RAN"
    assert _counts(t)["legal_hold"] == 1
    with closing(SqliteStateStore(t.state / "trial.db")) as s, s.read() as u:
        assert {p.data["subject_project"] for p in u.projections.list("record:content_expiry")} <= {t.dep.ops}   # the trial's content is held


def test_a_broken_file_that_the_owner_takes_away_stops_nothing_more(tmp_path, lifecycle_signer):  # noqa: F811
    t = _signed_trial(tmp_path, lifecycle_signer)
    f = _box(t, t.dep.ops, b"{")
    assert "still being copied" in t.run(now=t.later, signer=lifecycle_signer)[t.state.name]["data_lifecycle"]
    f.unlink()
    assert t.run(now=lambda: t.later(101), signer=lifecycle_signer)[t.state.name]["data_lifecycle"] == "RAN"
    assert _counts(t)["content_expiry"] > 0


# ------------------------------------------------------------------------------------------------ V-WB-05: artifacts
def _relabel(blob, scope):
    h = ProjectCipher.header(blob)
    head = canonical_json({**json.loads(h["_raw"]), "scope": scope})
    return blob[:8] + len(head).to_bytes(4, "big") + head + blob[h["_end"]:]


def _rewrite(p, data):
    os.chmod(p, 0o600)
    p.write_bytes(data)


def _ended(w):
    w.cp.clock.advance(days=100)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and w.cp.data_protection_problems() == []
    return w.dp.artifact_store(w.trial)


def test_an_artifact_in_use_that_names_a_deleted_scope_is_altered_and_not_expired(w):  # noqa: F811
    st = _ended(w)
    with pytest.raises(NotFound, match="end of its retention period"):
        st.get(w.shot)                                                                  # the one that was deleted
    d = st.put(b"important design", data_class="SPEC")
    good = st._path(d).read_bytes()
    _rewrite(st._path(d), _relabel(good, TRACE))
    for read in (lambda: st.get(d), lambda: st.put(b"important design", data_class="SPEC"), lambda: st.get(w.shot)):
        with pytest.raises(SealRefused, match="altered"):
            read()
    assert any("artifacts" in x and "altered" in x for x in w.cp.data_protection_problems())
    _rewrite(st._path(d), good)
    assert st.get(d) == b"important design" and w.cp.data_protection_problems() == []


def test_a_removed_artifact_with_a_note_of_deletion_put_beside_it_is_reported(w):  # noqa: F811
    st = _ended(w)
    d = st.put(b"important design", data_class="SPEC")
    p, body = st._path(d), st._path(d).read_bytes()
    note = p.with_name(p.name + ".expired")
    p.unlink()
    note.write_text(TRACE)
    with pytest.raises(SealRefused, match="altered"):
        st.get(d)
    assert any("altered" in x for x in w.cp.data_protection_problems())
    note.unlink()
    p.write_bytes(body)
    assert w.cp.data_protection_problems() == []
    shot = st._path(w.shot)
    shot.with_name(shot.name + ".expired").unlink()                                     # the note of a real deletion taken away
    assert any("altered" in x for x in w.cp.data_protection_problems())


def test_an_artifact_that_was_deleted_and_is_written_again_is_no_alarm_and_ends_a_second_time(w):  # noqa: F811
    st = _ended(w)
    assert st.put(TEXT.encode(), data_class="PROMPT_TRACE") == w.shot and st.get(w.shot) == TEXT.encode()
    assert w.cp.data_protection_problems() == []
    w.cp.clock.advance(days=100)
    assert w.jobs.run_due()["data_lifecycle"] == "RAN" and w.cp.data_protection_problems() == []
    with pytest.raises(NotFound, match="end of its retention period"):
        st.get(w.shot)
    assert len(st._ended(st._path(w.shot))) == 2


@pytest.mark.parametrize("store", ["artifact", "evidence"])
def test_what_is_relabelled_to_a_scope_that_ends_next_is_not_deleted_with_it(w, store):  # noqa: F811
    """The list for the log is made from headers: what does not open under the key its header names is no content of that scope."""
    import sqlite3
    st = w.dp.artifact_store(w.trial)
    d = st.put(b"important design", data_class="SPEC")
    if store == "artifact":
        _rewrite(st._path(d), _relabel(st._path(d).read_bytes(), w.day))
    else:
        path = next(iter(sorted((w.dep.enc / "evidence").glob("prj_*.sqlite"))), None)
        if path is None:
            pytest.skip("the lived-in plane holds no evidence rows")
        import base64
        with closing(sqlite3.connect(path)) as c:
            c.execute("DROP TRIGGER evidence_no_update")
            rid, env = c.execute("SELECT record_id, envelope FROM evidence LIMIT 1").fetchone()
            doc = json.loads(env)
            doc["blob"] = base64.b64encode(_relabel(base64.b64decode(doc["blob"]), w.day)).decode()
            c.execute("UPDATE evidence SET envelope=? WHERE record_id=?", (json.dumps(doc), rid))
            c.commit()
    w.cp.clock.advance(days=100)
    said = w.jobs.run_due()["data_lifecycle"]
    assert said.startswith("FAILED") and "does not open under its key" in said
    if store == "artifact":
        assert st._path(d).is_file() and (w.trial, w.day) not in _states(w)


# ------------------------------------------------------------------------------------------------ V-WB-06: two trials, one operations project
def _two(tmp_path, signer, use=None):
    dep = Deployment(tmp_path)

    def write(cp, trial):
        cp.engine.put_record("run_context", new_id("art"), {"project_id": trial, "prompt": TEXT}, project_id=trial, actor=SVC, idempotency_key="t")
        cp.data_protection.artifact_store(cp.data_protection.project).put(b"of " + trial.encode(), data_class="PROMPT_TRACE")
    a = _trial(dep, signer, outcome="DONE", use=write)
    b = _trial(dep, signer, outcome="DONE", use=write, reservation=RES[:-1] + ("2" if RES[-1] != "2" else "3"))
    return a, b


DAY0 = datetime(2026, 12, 12, 9, tzinfo=timezone.utc)


def test_the_end_of_a_shared_day_key_by_one_trials_job_is_no_alarm_in_the_other(tmp_path, lifecycle_signer):  # noqa: F811
    a, b = _two(tmp_path, lifecycle_signer)
    for days in (100, 101, 102):
        out = a.run(now=lambda: DAY0 + timedelta(days=days), signer=lifecycle_signer, owner_trust_of=owner_register)
        for t in (a, b):
            assert out[t.state.name]["data_lifecycle"] == "RAN" and "data_protection" not in out[t.state.name], out[t.state.name]
    kms = next(t for t in (a, b)).dep.enc / "data" / "kms.sqlite"
    assert kms.is_file()


def test_a_shared_key_destroyed_before_its_time_is_still_an_alarm(tmp_path, lifecycle_signer):  # noqa: F811
    from asmh.security.api import Kms
    a, b = _two(tmp_path, lifecycle_signer)
    doc = json.loads(a.dep.config.read_text())
    _custodian, master = D.key_bytes(doc)
    Kms(a.dep.enc / "data" / "kms.sqlite", master=master).destroy_scope(a.dep.ops, TRACE)
    out = b.run(now=lambda: DAY0 + timedelta(days=5), signer=lifecycle_signer, owner_trust_of=owner_register)
    for t in (a, b):
        assert "forged or swapped KMS file" in out[t.state.name]["data_protection"], out[t.state.name]


def test_a_shared_key_that_is_gone_although_this_trials_owner_holds_it_is_an_alarm(w):  # noqa: F811
    from tests.dev.test_sec01_content_expiry import hold
    w.cp.clock.advance(days=100)
    w.dp.artifact_store(w.dep.ops)
    scope = "PROMPT_TRACE/d2026-01-01"
    w.dp.kms.destroy_scope(w.dep.ops, scope)
    assert w.dp.expiry.ended_by_another(w.dep.ops, scope) and not w.dp.expiry.ended_by_another(w.trial, scope)
    hold(w, "place", w.dep.ops, "project")
    assert not w.dp.expiry.ended_by_another(w.dep.ops, scope)
