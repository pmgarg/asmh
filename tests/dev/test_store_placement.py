"""S1.1.4: the event log is stored outside sandboxes and only the control plane identity can write it
(FR-CP-03)."""
import os

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.core.storage_guard import audit_store_access, is_under_any, prepare_state_dir, require_safe_store
from asmh.core.store import SqliteStateStore


@pytest.fixture
def state_dir(tmp_path):
    return prepare_state_dir(tmp_path / "state")


def problems(path, **kw):
    return [f.problem for f in audit_store_access(path, **kw)]


def test_fresh_store_is_owner_only_and_passes_the_audit(state_dir, tmp_path):
    s = SqliteStateStore(state_dir / "asmh.db", sandbox_roots=[tmp_path / "sandboxes"])
    s.close()
    for suffix in ("", "-wal", "-shm"):
        p = str(state_dir / "asmh.db") + suffix
        if os.path.exists(p):
            assert os.stat(p).st_mode & 0o077 == 0, p
    assert os.stat(state_dir).st_mode & 0o777 == 0o700
    assert problems(state_dir / "asmh.db", sandbox_roots=[tmp_path / "sandboxes"]) == []


def test_store_inside_a_sandbox_or_workspace_root_is_refused(tmp_path):
    root = prepare_state_dir(tmp_path / "workspaces")
    with pytest.raises(PolicyDenied) as e:
        SqliteStateStore(root / "asmh.db", sandbox_roots=[root])
    assert any("sandbox or workspace root" in f for f in e.value.extensions["findings"])
    assert is_under_any(tmp_path, [root])                     # mounting a parent of the root is also a route


@pytest.mark.parametrize("attack, needle", [
    (lambda d, f: os.chmod(d, 0o777), "store directory is group or world writable"),
    (lambda d, f: os.chmod(f, 0o664), "group or world writable"),
])
def test_write_routes_through_permissions_are_reported(state_dir, attack, needle):
    f = state_dir / "asmh.db"
    SqliteStateStore(f).close()
    attack(state_dir, f)
    assert any(needle in p for p in problems(f)), problems(f)
    with pytest.raises(PolicyDenied):
        require_safe_store(f)


def test_files_and_directories_owned_by_another_identity_are_reported(state_dir):
    f = state_dir / "asmh.db"
    SqliteStateStore(f).close()
    other = os.getuid() + 4242                      # the audit is run as if the control plane were another uid
    ps = problems(f, control_plane_uid=other)
    assert any(p.startswith(f"owned by uid {os.getuid()}") for p in ps)
    assert any(p.startswith(f"store directory owned by uid {os.getuid()}") for p in ps)


def test_ancestor_owned_by_a_sandbox_uid_or_world_writable_without_sticky(tmp_path):
    outer = tmp_path / "outer"
    outer.mkdir()
    d = prepare_state_dir(outer / "state")
    SqliteStateStore(d / "asmh.db").close()
    os.chmod(outer, 0o777)
    assert any("without the sticky bit" in p for p in problems(d / "asmh.db"))
    os.chmod(outer, 0o1777)
    assert not any("sticky" in p for p in problems(d / "asmh.db"))
    os.chmod(outer, 0o755)
    assert any(f"sandbox uid {os.getuid()}" in p for p in problems(d / "asmh.db", sandbox_uids=[os.getuid()]))


def test_symlinked_store_path_is_reported(state_dir, tmp_path):
    SqliteStateStore(state_dir / "asmh.db").close()
    link = tmp_path / "link.db"
    link.symlink_to(state_dir / "asmh.db")
    assert "store path is a symlink" in problems(link)
