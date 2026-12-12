"""S1.1.4 dependency on C19 (workstream A request): the sandbox configuration check refuses any host path that
reaches the control-plane state directory (the event log, state store and checkpoint key live there)."""
from __future__ import annotations

import os

from asmh.core.api import prepare_state_dir
from asmh.security.sandbox import check_firecracker_config, state_mount_problems


def _cfg(tmp_path, workspace, rootfs=None, kernel=None):
    return {
        "boot-source": {"kernel_image_path": str(kernel or tmp_path / "vmlinux"), "boot_args": "x"},
        "drives": [{"drive_id": "rootfs", "path_on_host": str(rootfs or tmp_path / "rootfs.ext4"),
                    "is_root_device": True, "is_read_only": True},
                   {"drive_id": "workspace", "path_on_host": str(workspace), "is_root_device": False,
                    "is_read_only": False}],
        "machine-config": {"vcpu_count": 2, "mem_size_mib": 1024, "smt": False},
        "network-interfaces": [{"iface_id": "eth0", "guest_mac": "06:00:ac:10:00:02", "host_dev_name": "tap0"}],
    }


def test_state_dir_mounts_refused(tmp_path, monkeypatch):
    monkeypatch.delenv("ASMH_STATE_DIR", raising=False)
    state = prepare_state_dir(tmp_path / "state")
    (state / "events.db").write_text("")
    ws = tmp_path / "ws"
    ws.mkdir()
    assert check_firecracker_config(_cfg(tmp_path, ws), [str(state)]) == []                       # positive control
    assert check_firecracker_config(_cfg(tmp_path, state / "events.db"), [str(state)])            # file inside
    assert check_firecracker_config(_cfg(tmp_path, state), [str(state)])                          # the dir itself
    assert check_firecracker_config(_cfg(tmp_path, tmp_path), [str(state)])                       # a parent of it
    assert check_firecracker_config(_cfg(tmp_path, ws, rootfs=state / "r.img"), [str(state)])     # read-only too
    assert check_firecracker_config(_cfg(tmp_path, ws, kernel=state / "vmlinux"), [str(state)])
    link = tmp_path / "innocent"
    os.symlink(state, link)
    assert check_firecracker_config(_cfg(tmp_path, link), [str(state)])                           # via a symlink
    monkeypatch.setenv("ASMH_STATE_DIR", str(state))
    assert check_firecracker_config(_cfg(tmp_path, state / "events.db"))                          # from the env
    assert state_mount_problems([str(ws)], []) == []

