"""Checkpoint 22 full review, second pass (report .../cp22/full-review-pass2.md).

N-01 (P3, Fcore-01 partial): a missing signed log-anchor file was read as "no checkpoints yet", so cutting the log's
tail, rebuilding the projections and deleting the anchor file let start() accept and re-anchor the shortened head.
The anchor file is now written at the first verified start, and a store that has events but no anchor file is a
restore case: start() refuses and the store goes read-only. LogAnchor.adopt is the explicit, human-run anchoring of a
store from before anchors existed.

Checkpoint 23 (CP22-03) setup changes, explained: a LogAnchor now requires its separately located witness (outside
the anchor file's directory), so every LogAnchor here names one (`_anchor`). A store "from before anchors existed"
had neither the anchor file nor the witness, so the adopt test removes both, and adoption now needs the owner's
signed LOG_ANCHOR_RECOVERY authorization bound to the store's head (unauthorized adoption is refused first). The
assertions about refusal, read-only mode and no re-anchoring are unchanged.
"""
from __future__ import annotations

import sqlite3

import pytest

from asmh.core.api import LogAnchor, SqliteStateStore, Unavailable, ValidationError, rebuild
from tests.dev.test_integration_flow import Platform, to_implementation

KEY = b"k" * 32


def _anchor(apath, **kw):
    return LogAnchor(apath, KEY, witness=apath.parent.parent / "witness" / "log-anchor-witness.json", **kw)


def _anchored_store(tmp_path):
    path, apath = tmp_path / "s.db", tmp_path / "anchor" / "log-anchor.json"
    s = SqliteStateStore(path)
    p = Platform(s, log_anchor=_anchor(apath))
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
    Platform(s, log_anchor=_anchor(apath)).cp.start()
    # checkpoint 23 F-core-01: the first start binds the empty store's genesis (its identity): one checkpoint, seq 1
    assert apath.exists() and [c["seq"] for c in _anchor(apath).checkpoints()] == [1]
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
        Platform(s, clock, log_anchor=_anchor(apath)).cp.start()
    assert s.read_only and not apath.exists()           # nothing re-anchored (before: started, head re-anchored)
    s.close()


def test_n01_an_intact_store_with_its_anchor_file_deleted_is_refused_too(tmp_path):
    path, apath, clock, _ = _anchored_store(tmp_path)
    apath.unlink()
    s = SqliteStateStore(path)
    with pytest.raises(Unavailable):
        Platform(s, clock, log_anchor=_anchor(apath)).cp.start()
    assert s.read_only
    s.close()


def test_n01_adopt_anchors_a_never_anchored_store_once_and_then_start_runs(tmp_path):
    path, apath, clock, n = _anchored_store(tmp_path)
    apath.unlink()                                      # stands in for a store from before anchors existed
    _anchor(apath).witness.unlink()                     # (which had no witness either: CP22-03)
    s = SqliteStateStore(path)
    from asmh.core.api import PolicyDenied, store_head
    from tests.dev.test_cp23_anchor_inventory import STORE_ID, authorizer, recovery_authorization
    with pytest.raises(PolicyDenied):
        _anchor(apath, store_id=STORE_ID, authorize=authorizer()).adopt(s)      # CP22-03: never unauthorized
    auth = recovery_authorization("adopt", store_head(s), nonce="owner-nonce-n01")   # cp23 fix wave 2: a nonce
    new = _anchor(apath, store_id=STORE_ID, authorize=authorizer()).adopt(s, authorization=auth)  # the human step
    assert new and max(c["seq"] for c in new) == n
    with pytest.raises(ValidationError):
        _anchor(apath, store_id=STORE_ID, authorize=authorizer()).adopt(s, authorization=auth)  # never over a file
    out = Platform(s, clock, log_anchor=_anchor(apath, store_id=STORE_ID)).cp.start()
    assert not out.read_only
    s.close()


# ------------------------------------------------------------------------------------------------------------------
# CI on 2408a95 (GitHub ubuntu runner, system Python 3.12): Debian/Ubuntu link <stdlib>/sitecustomize.py to
# /etc/python3.X/sitecustomize.py, which runs at every start-up. The identity gate resolved the link and refused
# the module as "outside the checkout, the environment and the standard library", so EVERY paid entry point on a
# system-Python runner was refused (as uv's .venv was before 2d7696b). The link and its target's content are now
# bound by stdlib_sha256, and only a link placed in the standard library directory itself is accepted.
from types import SimpleNamespace  # noqa: E402

from asmh.evals import execution_identity as EI  # noqa: E402


def _debian_like_stdlib(tmp_path):
    etc, stdlib = tmp_path / "etc" / "python3.12", tmp_path / "usr" / "lib" / "python3.12"
    etc.mkdir(parents=True)
    stdlib.mkdir(parents=True)
    (etc / "sitecustomize.py").write_text("# distribution hook\n")
    (stdlib / "sitecustomize.py").symlink_to(etc / "sitecustomize.py")
    (stdlib / "os.py").write_text("# stdlib\n")
    return etc, stdlib


def test_a_sitecustomize_linked_from_the_stdlib_dir_is_the_installations_and_bound_by_content(tmp_path):
    etc, stdlib = _debian_like_stdlib(tmp_path)
    assert EI._stdlib_link(str(stdlib / "sitecustomize.py"), [stdlib.resolve()])
    assert not EI._stdlib_link(str(etc / "sitecustomize.py"), [stdlib.resolve()])     # the target path itself
    assert not EI._stdlib_link(str(stdlib / "os.py"), [stdlib.resolve()])             # not a link
    before = EI.tree_digest(stdlib, follow_links=True)
    plain = EI.tree_digest(stdlib)
    (etc / "sitecustomize.py").write_text("import evil\n")                           # the hook's content changes
    assert EI.tree_digest(stdlib, follow_links=True) != before                       # ... and the identity with it
    assert EI.tree_digest(stdlib) == plain                                           # (link text alone would not)


def test_the_gate_accepts_the_linked_hook_and_still_refuses_a_module_loaded_from_etc_directly(tmp_path, monkeypatch):
    etc, stdlib = _debian_like_stdlib(tmp_path)
    monkeypatch.setattr(EI, "_stdlib_dirs", lambda: [stdlib.resolve()])
    repo = tmp_path / "repo"
    repo.mkdir()
    ok = EI.interpreter_identity(repo, sys_path=[], modules={
        "sitecustomize": SimpleNamespace(__file__=str(stdlib / "sitecustomize.py"))}, environ={}, cwd=repo,
        _tracked=set(), environment_site_dirs=[])
    assert not [u for u in ok["unexpected"] if "sitecustomize" in u], ok["unexpected"]
    bad = EI.interpreter_identity(repo, sys_path=[], modules={
        "hook": SimpleNamespace(__file__=str(etc / "sitecustomize.py"))}, environ={}, cwd=repo,
        _tracked=set(), environment_site_dirs=[])
    assert [u for u in bad["unexpected"] if u.startswith("module hook:")], bad["unexpected"]
