"""S1.9.2 / checkpoint 12 review RC3 (A4): the tier-2 protected test store survives a restart of the composed
application with identical state, writes atomically per call, and refuses (never resets) a tampered, truncated,
foreign or exposed file."""
from __future__ import annotations

import copy
import os
import sqlite3
import subprocess
import sys
import textwrap

import pytest

from asmh.core.api import Conflict, PolicyDenied
from asmh.verify.api import persistent_protected_store
from asmh.verify.protected_persist import store_path
from asmh.verify.protected_store import CONTROLLER
from tests.dev import test_verify_protected_store as T

PROJECT = T.PROJECT
KEY = b"synthetic-test-seal-key"


def open_store(root, **kw):
    return persistent_protected_store(root, PROJECT, T.clock, human_roles=T.roles, **kw)


def populated(root, **kw):
    s = open_store(root, **kw)
    h1 = T.admit(s, critical=True)
    h2 = T.admit(s, T.ptest(criterion=T.CRIT_B, req=T.REQ2, body=b"b\n"), ob=T.obligation(criteria=(T.CRIT_B,)),
                 body=b"b\n")
    ref = s.reference(h1)
    s.record_review(CONTROLLER, h1, T.review(h1))
    s.read_body(T.ALICE, h1, purpose="TEST_REVIEW")
    with pytest.raises(PolicyDenied):
        s.read_body(T.AGENTS[0], h1, purpose="peek")                # a denied access is logged durably too
    s.requirement_changed(CONTROLLER, T.REQ2, 2)
    return s, h1, h2, ref


def snapshot(s):
    return copy.deepcopy((s._state(), [r.__dict__ for r in s.access_log()]))


def test_a_restart_restores_identical_state_and_the_log_chain_continues(tmp_path):
    s, h1, h2, ref = populated(tmp_path / "pts")
    before = snapshot(s)
    r = open_store(tmp_path / "pts")                                # the composed application restarted
    assert snapshot(r) == before and r.verify_log() == []
    assert r.status(h1) == "ACCEPTED" and r.status(h2) == "STALE" and r.handle_of(ref) == h1
    assert r.read_body(CONTROLLER, h1, purpose="run level-2 suite") == T.BODY
    assert r._entry(h1).reviewed_by == T.review(h1)["id"] and r.current_requirement_version(T.REQ2, 1) == 2
    assert [x.allowed for x in r.access_log()].count(False) == 1
    again = open_store(tmp_path / "pts")
    assert snapshot(again) == snapshot(r) and again.verify_log() == []
    m1 = r.manifest(CONTROLLER, suite_id="s1", version=1, created_at="2026-12-12T10:00:00Z", purpose="P07")
    assert m1["tests"] and open_store(tmp_path / "pts").suite_digest() == r.suite_digest()


def _child(root, body):
    code = textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {repr(os.getcwd())})
        from tests.dev import test_verify_protected_store as T
        from asmh.verify.api import persistent_protected_store
        from asmh.verify.protected_store import CONTROLLER
        from asmh.verify import protected_persist as P
        s = persistent_protected_store({repr(str(root))}, T.PROJECT, T.clock, human_roles=T.roles)
    """) + textwrap.dedent(body)
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)


def test_a_kill_between_admit_and_record_review_leaves_the_admitted_state(tmp_path):
    root = tmp_path / "pts"
    out = _child(root, """
        h = T.admit(s, critical=True)
        print(h, flush=True)
        os._exit(9)                                    # killed before record_review
    """)
    h = out.stdout.strip()
    r = open_store(root)
    assert r.status(h) == "PROPOSED" and r._entry(h).reviewed_by is None and r.verify_log() == []
    r.record_review(CONTROLLER, h, T.review(h))                    # the work resumes after the restart
    assert open_store(root).status(h) == "ACCEPTED"


def test_a_kill_inside_the_write_leaves_the_previous_state(tmp_path):
    root = tmp_path / "pts"
    out = _child(root, """
        h = T.admit(s, critical=True)
        print(h, flush=True)
        seal = P.PersistentProtectedTestStore._seal
        def die(self):                                 # computed inside the open transaction, after the inserts
            os._exit(9)
        P.PersistentProtectedTestStore._seal = die
        s.record_review(CONTROLLER, h, T.review(h))
    """)
    h = out.stdout.strip()
    r = open_store(root)
    assert r.status(h) == "PROPOSED" and r._entry(h).reviewed_by is None
    assert [x.action for x in r.access_log()] == ["admit"] and r.verify_log() == []


def test_a_failed_write_restores_memory_from_disk(tmp_path, monkeypatch):
    s, h1, _h2, _ref = populated(tmp_path / "pts")
    before = snapshot(s)
    from asmh.verify import protected_persist as P
    real = P.PersistentProtectedTestStore._flush

    def boom(self):
        raise OSError("disk full")
    monkeypatch.setattr(P.PersistentProtectedTestStore, "_flush", boom)
    with pytest.raises(OSError):
        s.requirement_changed(CONTROLLER, T.REQ, 3)
    monkeypatch.setattr(P.PersistentProtectedTestStore, "_flush", real)
    assert snapshot(s) == before and s.status(h1) == "ACCEPTED"


def _sql(root, *stmts):
    c = sqlite3.connect(store_path(root, PROJECT))
    for x in stmts:
        c.execute(x)
    c.commit()
    c.close()


@pytest.mark.parametrize("edit", [
    "UPDATE tests SET reviewed_by = 'apr_01J000000000000000000FORGE'",           # forge a review
    "UPDATE tests SET stale = 0",                                                # clear STALE
    "UPDATE tests SET body = x'00'",                                             # swap a body
    "DELETE FROM access_log WHERE seq = (SELECT MAX(seq) FROM access_log)",      # truncate the log
    "UPDATE access_log SET allowed = 1",                                         # rewrite a denial
    "DELETE FROM refs",                                                          # drop a reference
    "UPDATE req_versions SET version = 1",                                       # roll back a version
])
def test_a_tampered_file_is_refused_not_reset(tmp_path, edit):
    populated(tmp_path / "pts")
    _sql(tmp_path / "pts", edit)
    with pytest.raises(PolicyDenied, match="altered|refused"):
        open_store(tmp_path / "pts")
    assert store_path(tmp_path / "pts", PROJECT).stat().st_size > 0              # nothing was reset


def test_a_truncated_or_foreign_file_is_refused(tmp_path):
    populated(tmp_path / "pts")
    p = store_path(tmp_path / "pts", PROJECT)
    for side in ("-wal", "-shm"):
        if p.with_name(p.name + side).exists():
            p.with_name(p.name + side).unlink()
    data = p.read_bytes()
    p.write_bytes(data[:len(data) // 3])
    with pytest.raises(PolicyDenied, match="unreadable or truncated|altered"):
        open_store(tmp_path / "pts")
    s2, *_ = populated(tmp_path / "other")
    other = "prj_01J00000000000000000000002"
    os.replace(store_path(tmp_path / "other", PROJECT), store_path(tmp_path / "other", other))
    with pytest.raises(PolicyDenied, match="not this project"):
        persistent_protected_store(tmp_path / "other", other, T.clock)


def test_a_keyed_seal_refuses_a_consistently_rewritten_file(tmp_path):
    s, h1, *_ = populated(tmp_path / "pts", seal_key=KEY)
    s._tests[h1].reviewed_by = "apr_01J000000000000000000FORGE"
    forged = "sha256:" + __import__("hashlib").sha256(__import__("asmh.core.api", fromlist=["x"]).canonical_json(
        s._state())).hexdigest()                                    # an editor without the key recomputes a seal
    _sql(tmp_path / "pts", "UPDATE tests SET reviewed_by = 'apr_01J000000000000000000FORGE'",
         f"UPDATE meta SET value = '{forged}' WHERE key = 'seal'")
    with pytest.raises(PolicyDenied, match="altered"):
        open_store(tmp_path / "pts", seal_key=KEY)
    with pytest.raises(PolicyDenied):
        open_store(tmp_path / "pts", seal_key=b"another key")


def test_the_location_must_be_controller_only_and_outside_every_sandbox(tmp_path):
    root = tmp_path / "pts"
    populated(root)
    os.chmod(root, 0o750)
    with pytest.raises(PolicyDenied, match="non-controller"):
        open_store(root)
    os.chmod(root, 0o700)
    os.chmod(store_path(root, PROJECT), 0o644)
    with pytest.raises(PolicyDenied, match="non-controller"):
        open_store(root)
    os.chmod(store_path(root, PROJECT), 0o600)
    with pytest.raises(PolicyDenied, match="non-controller"):
        open_store(root, sandbox_roots=[tmp_path])                  # inside a workspace root a run mounts
    assert open_store(root).verify_log() == []


def test_a_second_writer_is_detected(tmp_path):
    a = open_store(tmp_path / "pts")
    b = open_store(tmp_path / "pts")
    T.admit(a)
    with pytest.raises(Conflict, match="another process"):
        T.admit(b, T.ptest(criterion=T.CRIT_B, req=T.REQ2, body=b"b\n"), ob=T.obligation(criteria=(T.CRIT_B,)),
                body=b"b\n")
    assert len(open_store(tmp_path / "pts")._tests) == 1


# ------------------------------------------------------------------ parity: the same behaviour suite on the persistent store
from tests.dev.test_verify_protected_store import (  # noqa: E402,F401
    test_access_without_purpose_refused_and_logged, test_agent_cannot_set_derived_status,
    test_agents_judges_and_unapproved_humans_never_read, test_append_only,
    test_approved_human_reads_but_cannot_take_in_process_copy, test_body_digest_obligation_and_requirement_binding,
    test_controller_admits_and_reads, test_critical_needs_granted_human_test_review,
    test_criterion_must_be_in_approved_requirement_version, test_empty_manifest_and_unknown_handle,
    test_every_access_logged_with_principal_purpose_digest_time, test_in_process_runner_gets_one_criterion_only,
    test_manifest_is_opaque_and_schema_valid, test_negative_obligation_needs_negative_test,
    test_new_requirement_version_makes_tests_stale_until_rereview, test_only_controller_writes,
    test_review_on_non_critical_refused, test_same_version_does_not_stale, test_schema_enforced, test_sr15_refusals,
    test_suite_digest_changes_with_content, test_test_review_must_bind_this_tests_body_and_current_requirement_version)


@pytest.fixture(autouse=True)
def _persistent_behind_store(tmp_path, monkeypatch):
    """Every behaviour test above runs on a fresh persistent store (each call one SQLite transaction)."""
    n = iter(range(10 ** 6))

    def make():
        return open_store(tmp_path / f"parity-{next(n)}")
    monkeypatch.setattr(T, "store", make)


@pytest.mark.parametrize("first", ["logged", "pure"])
def test_a_store_that_could_not_be_read_again_is_never_written_or_answered_from(tmp_path, monkeypatch, first):
    """FR-07-1: on a full disk both the write and the load after it fail. The empty memory was then sealed over all the reviewed tests."""
    root = tmp_path / "pts"
    s, h1, _h2, _ref = populated(root)
    before = snapshot(s)
    connect = type(s)._connect

    def full(self):
        raise sqlite3.OperationalError("disk I/O error")
    monkeypatch.setattr(type(s), "_connect", full)
    for _ in range(2):
        with pytest.raises((PolicyDenied, sqlite3.OperationalError)):
            s.read_body(CONTROLLER, h1, purpose="run")
        with pytest.raises(PolicyDenied):                           # not "there is no such test"
            s.status(h1)
    monkeypatch.setattr(type(s), "_connect", connect)
    if first == "logged":
        assert s.read_body(CONTROLLER, h1, purpose="run") == T.BODY
        assert len(s.access_log()) == len(before[1]) + 1
    else:
        assert s.status(h1) == "ACCEPTED" and snapshot(s) == before
    assert snapshot(open_store(root)) == snapshot(s)
