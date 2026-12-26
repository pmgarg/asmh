"""Internal review of 2026-12-26, area VM (and VIR-04): what a candidate does is told to its builder, what the machine does never is,
and neither exhausts the controller or reads the host's files."""
from __future__ import annotations

import socket
import subprocess
import time

import pytest

from asmh.verify import product_vm as PV
from asmh.verify.service import RUNNER_IMAGE, ExecutorUnavailable
from tests.dev.test_product_runtime import needs_grader
from tests.dev.test_product_vm import stand_in  # noqa: F401 - the fixture


# ------------------------------------------------------------------ VIR-04: a VM that cannot be reached
def _silent_vm(tmp_path, says: str) -> PV._Vm:
    (tmp_path / "console.log").write_text("x" * 5000 + says)
    return PV._Vm(tmp_path, subprocess.Popen(["sleep", "60"]))


def test_a_socket_this_user_may_not_open_ends_the_wait_and_says_so(tmp_path, monkeypatch):
    """VIR-04: on GitHub the tests run as another user than the stand-in's root; 90 s of waiting ended without a word of why."""
    vm = _silent_vm(tmp_path, "asmh: the prepare agent listens")

    def refuse(uds, port, timeout):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(PV.MV, "candidate_connect", refuse)
    t0 = time.monotonic()
    try:
        with pytest.raises(ExecutorUnavailable, match="never answered: this user may not connect.*process running.*agent listens"):
            vm.hold(time.monotonic() + 60)
    finally:
        vm.end()
    assert time.monotonic() - t0 < 5


def test_a_wait_that_ends_names_its_last_attempt_and_the_console(tmp_path):
    vm = _silent_vm(tmp_path, "kernel panic")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(tmp_path / "v.sock"))                         # nobody listens yet: this can change, so it is tried until the deadline
    try:
        with pytest.raises(ExecutorUnavailable, match="never answered in 1 s; the last attempt: ConnectionRefusedError.*kernel panic"):
            vm.hold(time.monotonic() + 1)
    finally:
        vm.end()
        s.close()


@needs_grader
def test_another_user_than_root_reaches_the_stand_in(stand_in):  # noqa: F811
    on = stand_in.open([RUNNER_IMAGE])
    try:
        assert (on._vm.dir / "v.sock").stat().st_mode & 0o222 == 0o222 and on._vm.dir.stat().st_mode & 0o077 == 0
    finally:
        on.close()
