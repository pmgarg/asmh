"""Checkpoint 22 full review, second pass (report .../cp22/full-review-pass2.md).

N-01 (P3, Fcore-01 partial): a missing signed log-anchor file was read as "no checkpoints yet", so cutting the log's
tail, rebuilding the projections and deleting the anchor file let start() accept and re-anchor the shortened head.
The anchor file is now written at the first verified start, and a store that has events but no anchor file is a
restore case: start() refuses and the store goes read-only. LogAnchor.adopt is the explicit, human-run anchoring of a
store from before anchors existed.
"""
from __future__ import annotations

import sqlite3

import pytest

from asmh.core.api import LogAnchor, SqliteStateStore, Unavailable, ValidationError, rebuild
from tests.dev.test_integration_flow import Platform, to_implementation

KEY = b"k" * 32


def _anchored_store(tmp_path):
    path, apath = tmp_path / "s.db", tmp_path / "anchor" / "log-anchor.json"
    s = SqliteStateStore(path)
    p = Platform(s, log_anchor=LogAnchor(apath, KEY))
    p.cp.start()                                        # recovery runs before the plane accepts commands
    to_implementation(p)
    p.cp.maintenance(p.prj).run_due()
    with s.read() as u:
        n = u.events.last_seq()
    s.close()
    return path, apath, p.clock, n


def test_n01_the_anchor_file_exists_from_the_first_start_even_with_no_events(tmp_path):
    apath = tmp_path / "a" / "log-anchor.json"
    s = SqliteStateStore(tmp_path / "s.db")
    Platform(s, log_anchor=LogAnchor(apath, KEY)).cp.start()
    assert apath.exists() and LogAnchor(apath, KEY).checkpoints() == []
    s.close()


def test_n01_a_cut_log_with_its_anchor_file_deleted_is_refused_not_re_anchored(tmp_path):
    path, apath, clock, n = _anchored_store(tmp_path)
    c = sqlite3.connect(path)
    c.execute("DROP TRIGGER events_no_delete")
    c.execute("DELETE FROM events WHERE seq > ?", (n - 6,))
    c.commit()
    c.close()
    s = SqliteStateStore(path)
    rebuild(s)
    apath.unlink()
    with pytest.raises(Unavailable, match="anchor file is missing"):
        Platform(s, clock, log_anchor=LogAnchor(apath, KEY)).cp.start()
    assert s.read_only and not apath.exists()           # nothing re-anchored (before: started, head re-anchored)
    s.close()


def test_n01_an_intact_store_with_its_anchor_file_deleted_is_refused_too(tmp_path):
    path, apath, clock, _ = _anchored_store(tmp_path)
    apath.unlink()
    s = SqliteStateStore(path)
    with pytest.raises(Unavailable):
        Platform(s, clock, log_anchor=LogAnchor(apath, KEY)).cp.start()
    assert s.read_only
    s.close()


def test_n01_adopt_anchors_a_never_anchored_store_once_and_then_start_runs(tmp_path):
    path, apath, clock, n = _anchored_store(tmp_path)
    apath.unlink()                                      # stands in for a store from before anchors existed
    s = SqliteStateStore(path)
    new = LogAnchor(apath, KEY).adopt(s)                # the explicit human step
    assert new and max(c["seq"] for c in new) == n
    with pytest.raises(ValidationError):
        LogAnchor(apath, KEY).adopt(s)                  # never over an existing anchor file
    out = Platform(s, clock, log_anchor=LogAnchor(apath, KEY)).cp.start()
    assert not out.read_only
    s.close()
