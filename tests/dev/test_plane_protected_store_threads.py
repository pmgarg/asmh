"""Checkpoint 21 regression (CP19-01 drill, pi-runtime): the plane's persistent protected store is shared by threads.

The composed plane holds ONE D persistent protected store per project and process. A Pi run's control channel calls it
from its request threads (protected_test.submit: admit, reference, review_facts) while the conductor's workers call it
on the main thread (awaiting_review, obligation_status, the qualification test review). Unserialized, a flush on one
thread counted the other thread's unwritten log entry as written ("N log entries on disk, N+1 expected"), the reload
that followed emptied the state under the other call, and a seal written over another state than the rows beside it
made the file refused for good ("state seal mismatch"): the trial ended AWAITING_HUMAN with errors. The plane now hands
out the store behind one re-entrant lock (asmh.sched.composition.SerializedStore): every call runs alone, the file
reloads with its seal and its whole log, and D's own tamper and second-writer checks are unchanged."""
from __future__ import annotations

import sys
import threading

from asmh.core.api import InMemoryStateStore
from asmh.sched.composition import SerializedStore
from asmh.verify.api import persistent_protected_store
from asmh.verify.protected_store import CONTROLLER
from tests.dev import test_verify_protected_store as T
from tests.dev.test_integration_flow import Platform

THREADS, CALLS = 6, 40


def _hammer(store) -> list[str]:
    errors: list[str] = []
    start = threading.Barrier(THREADS)

    def work(i: int) -> None:
        start.wait()
        for _ in range(CALLS):
            try:
                if i % 2:
                    store.awaiting_review(CONTROLLER, purpose="conductor worker (main thread)")
                else:
                    store.obligation_status(CONTROLLER, purpose="Pi control channel (request thread)",
                                            obligation_ids=["OB-1"])
            except Exception as e:  # noqa: BLE001 - every refusal is a failure of this test
                errors.append(f"{type(e).__name__}: {e}")
    threads = [threading.Thread(target=work, args=(i,)) for i in range(THREADS)]
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)          # switch threads often, as a busy Pi channel and conductor do
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        sys.setswitchinterval(interval)
    return errors


def test_the_plane_serializes_its_persistent_protected_store_across_threads(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    p = Platform(InMemoryStateStore(), protected_root=tmp_path / "w-protected", sandbox_roots=(work,))
    store = p.cp.protected_store_of(T.PROJECT)
    assert isinstance(store, SerializedStore) and p.cp.protected_store_of(T.PROJECT) is store   # one per project
    h = T.admit(store, critical=True)
    before = len(store.access_log())
    assert _hammer(store) == []
    # a new process loads the file: the seal and the hash chain verify, and every logged call is on disk
    again = persistent_protected_store(tmp_path / "w-protected", T.PROJECT, T.clock, human_roles=T.roles)
    assert again.verify_log() == [] and len(again.access_log()) == before + THREADS * CALLS
    assert again.status(h) == store.status(h)
    # the wrapper passes attributes through, both ways, and changes nothing of what D's store decides
    store.operator_allowed = lambda _pid: False
    assert store._store.operator_allowed("x") is False and store.project_id == T.PROJECT
