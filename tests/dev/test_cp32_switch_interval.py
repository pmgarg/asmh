"""Checkpoint 32 (NFR-PF-01, K1 s2): the B2 run endpoints bound the interpreter switch interval, so a permission
answer's lock hand-overs do not each wait up to CPython's default 5 ms behind another busy thread of the plane."""
from __future__ import annotations

import sys
import threading
import time

import pytest

from asmh.adapters.endpoints import PERMISSION_SWITCH_INTERVAL_S, bound_switch_interval


@pytest.fixture
def interval():
    before = sys.getswitchinterval()
    yield
    sys.setswitchinterval(before)


def test_a_higher_interval_is_lowered_to_the_bound(interval):
    sys.setswitchinterval(0.005)
    assert bound_switch_interval() == pytest.approx(PERMISSION_SWITCH_INTERVAL_S)


def test_a_lower_interval_is_never_raised(interval):
    sys.setswitchinterval(1e-5)
    assert bound_switch_interval() == pytest.approx(1e-5)


def _handovers_behind_a_busy_thread(n: int = 40) -> float:
    stop = threading.Event()

    def busy():
        x = 0
        while not stop.is_set():
            x += 1
    t = threading.Thread(target=busy, daemon=True)
    t.start()
    try:
        time.sleep(0.05)
        t0 = time.perf_counter()
        for _ in range(n):
            time.sleep(0)                    # gives the lock up and waits to get it back, as each store read does
        return time.perf_counter() - t0
    finally:
        stop.set()
        t.join()


def test_lock_handovers_behind_a_busy_thread_wait_far_less_under_the_bound(interval):
    """The cause on the KVM runner: 40 hand-overs behind one busy thread take about 40 x 5 ms at the default and
    well under the server's budget at the bound."""
    sys.setswitchinterval(0.005)
    slow = _handovers_behind_a_busy_thread()
    bound_switch_interval()
    fast = _handovers_behind_a_busy_thread()
    assert slow > 0.1 and fast < slow / 3, (slow, fast)


@pytest.fixture
def thresholds():
    import gc
    before = gc.get_threshold()
    yield
    gc.set_threshold(*before)


def test_full_collections_are_bounded_never_lowered_or_disabled(thresholds):
    import gc
    from asmh.adapters.endpoints import FULL_COLLECTION_EVERY, bound_full_collections
    gc.set_threshold(700, 10, 10)
    assert bound_full_collections() == (700, 10, FULL_COLLECTION_EVERY)
    gc.set_threshold(700, 10, 5000)
    assert bound_full_collections() == (700, 10, 5000)
    assert gc.isenabled()


def test_what_earlier_test_files_left_is_set_aside_and_the_collector_stays_on():
    """tests/dev/conftest.py, `_earlier_files_leave_no_long_collection`: a decision of 4 ms met a collection of about 0.6 s in a long test process."""
    import gc
    assert gc.isenabled()
    assert gc.get_freeze_count() > len(gc.get_objects()) > 0


_CHURN = """
import gc, json
from asmh.adapters.endpoints import bound_full_collections


def full_collections():
    before = gc.get_stats()[2]["collections"]
    keep = []
    for i in range(200_000):
        keep.append({"i": i, "v": [i]})
        if len(keep) > 20_000:
            keep = keep[10_000:]
    return gc.get_stats()[2]["collections"] - before


gc.set_threshold(700, 10, 10)
default = full_collections()
bound_full_collections()
print(json.dumps([default, full_collections()]))
"""


def test_full_collections_are_rarer_under_the_bound():
    """Long-lived churn (records that survive the young collections, as the conductor's rounds load) triggers far
    fewer full collections under the bound. Measured in a fresh interpreter: CPython skips a full collection while the
    objects pending since the last one are under a quarter of the long-lived heap, so in a pytest worker the earlier
    tests' heap (PR 101 CI shard 5: 1 full collection at the default) decides the count, not the bound."""
    import json
    import subprocess
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    out = subprocess.run([sys.executable, "-c", _CHURN], cwd=root, capture_output=True, text=True, check=True,
                         env={"PYTHONPATH": str(root), "PATH": "/usr/bin:/bin"}, timeout=120)
    default, bounded = json.loads(out.stdout.strip().splitlines()[-1])
    assert default >= 2 and bounded < default, (default, bounded)
