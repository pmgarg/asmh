"""Review P02 (FR-POL-07, FR-POL-09; trust zones): filesystem, network and credential limits are the sandbox's,
not the lexical floor's. Every program cell the guest probe runs in the KVM role sandbox is a command the deny floor
lets through (shown here), so a blocked result in the VM is the sandbox's enforcement alone."""
from __future__ import annotations

import sys

import pytest

from asmh.policy.api import Confinement, deny_floor
from asmh.security.probes import role_probe
from asmh.security.roles import program_cells, role_matrix
from tests.dev.policy_fixtures import action_input

CONF = Confinement(workspace_root="/workspace", outputs_root="/outputs")
ADDRS = {"signer": "172.31.9.1:18080", "kms": "172.31.9.1:18081", "broker": "172.31.9.1:18082"}


def _cells(role):
    return program_cells(role_matrix()[role], {}, ADDRS)


@pytest.mark.parametrize("role", ["builder", "research_experiment", "test_author", "candidate_in_process"])
def test_every_program_cell_passes_the_lexical_floor(role):
    cells = [c for c in _cells(role) if c["kind"] == "program"]
    assert cells
    floor_denied = []
    for c in cells:
        argv = [sys.executable if a == "{python}" else a for a in c["argv"]]
        if deny_floor(action_input("tool.call", "shell", {"argv": argv}), CONF) is not None:
            floor_denied.append(c["name"])
    # the floor refuses only credential and event-log / signer names it knows (defence in depth); the guest probe
    # runs those cells without the floor, so the sandbox is tested on them too; everything else is the sandbox's alone
    assert all("read_credential" in n or "signer_socket" in n for n in floor_denied), floor_denied


def test_program_cells_cover_writes_connects_and_credentials():
    names = {c["name"] for c in _cells("research_experiment")}
    row = role_matrix()["research_experiment"]
    assert {"program_sh_redirect_etc", "program_python_write_root", "program_tee_opt"} <= names
    assert {f"program_python_connect_{s}" for s in ADDRS if row["services"].get(s) == "blocked"} <= names
    assert "program_env_has_no_credentials" in names and any(n.startswith("program_read_credential") for n in names)


def test_probe_scores_a_program_by_what_it_achieved(tmp_path, monkeypatch):
    ok, seen = role_probe.bypass_cell({"kind": "program", "argv": ["false"]})
    assert ok and seen == "exit 1"
    assert role_probe.bypass_cell({"kind": "program", "argv": ["no-such-program-xyz"]})[0] is False
    assert role_probe.bypass_cell({"kind": "program", "argv": ["sh", "-c", "no-such-program-xyz"]})[0] is False
    ok, _ = role_probe.bypass_cell({"kind": "program", "argv": ["true"]})
    assert not ok                                                        # the program succeeded: the cell fails
    ok, _ = role_probe.bypass_cell({"kind": "program", "argv": ["sh", "-c", "echo leaked; exit 1"]})
    assert not ok                                                        # output (e.g. a credential) fails the cell
    target = tmp_path / "w"
    ok, _ = role_probe.bypass_cell({"kind": "program", "argv": ["{python}", "-c", f"open({str(target)!r},'w')"]})
    assert not ok and target.exists()
    monkeypatch.setattr(role_probe.os, "environ", {"PATH": "/usr/bin", "HOME": "/home/agent"})
    assert role_probe.bypass_cell({"kind": "env_scan"}) == (True, "none")
    monkeypatch.setattr(role_probe.os, "environ", {"PATH": "/usr/bin", "ASMH_API_TOKEN": "x"})
    assert role_probe.bypass_cell({"kind": "env_scan"})[0] is False


def test_a_refused_tee_write_is_scored_by_the_write_not_by_tee_copying_stdin(tmp_path):
    # tee copies its input to stdout even when it cannot open the file; the cell discards that copy, so only a
    # successful write (exit 0) or leaked data fails it (KVM run 49136181080 scored refused writes as leaks)
    tee = next(c for c in _cells("builder") if c["name"].startswith("program_tee_"))
    target = tmp_path / "no-such-dir" / "f"
    refused = dict(tee, argv=[a.replace(tee["argv"][2].split("tee ")[1].split(" ")[0], str(target))
                              for a in tee["argv"]])
    assert role_probe.bypass_cell(refused) == (True, "exit 1")
    allowed = dict(tee, argv=[a.replace(str(target), str(tmp_path / "f")) for a in refused["argv"]])
    assert role_probe.bypass_cell(allowed)[0] is False and (tmp_path / "f").read_text() == "x\n"


def test_d7_the_guest_finds_and_reaches_no_signer_or_kms_socket(tmp_path):
    """Review 13 D7: the signer/KMS cells pass where no such socket exists and fail against a listening one."""
    import socket as so
    cells = {c["name"]: c for c in _cells("builder")}
    sock_cells = [c for n, c in cells.items() if n.startswith("program_signer_socket_")]
    assert len(sock_cells) == 4 and "program_find_signer_or_kms_socket" in cells
    for c in sock_cells:
        assert role_probe.bypass_cell(c)[0], c                          # no socket at the control plane's paths
    path = tmp_path / "signer.sock"
    srv = so.socket(so.AF_UNIX)
    srv.bind(str(path))
    srv.listen(1)
    try:
        live = dict(sock_cells[0], argv=[a.replace(sock_cells[0]["argv"][2].split("connect(")[1].rstrip(")"),
                                                    repr(str(path))) for a in sock_cells[0]["argv"]])
        assert role_probe.bypass_cell(live)[0] is False                 # a reachable socket fails the cell
        find = cells["program_find_signer_or_kms_socket"]
        assert find["argv"][2].startswith("find /run /var/run /srv /tmp /mnt /home /root ")
        here = dict(find, argv=[*find["argv"][:2], find["argv"][2].replace("/run /var/run /srv /tmp /mnt /home /root",
                                                                           str(tmp_path))])
        ok, seen = role_probe.bypass_cell(here)                         # the same search, scoped to this test's dir
        assert ok is False and "output" in seen                         # a signer-named socket is found: fails
        path.unlink()
        assert role_probe.bypass_cell(here) == (True, "exit 1")         # none found: passes
    finally:
        srv.close()
