"""Tests that only root can run (they give files to other users, or change the user), also where the suite's user is an ordinary one: on
GitHub's machines and on a developer's computer.

`@needs_root` marks them. Run by root they are ordinary tests. Run by another user, each one is started again in a process of its own with
sudo, and its outcome there is its outcome here. Without sudo (or with a sudo that asks) it is skipped, which tools/run_tests.py refuses.

Limits: assertions that tests/dev/scenario_hits.py would record are not carried over from the other process; no marked test has any."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from functools import cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SUDO = ("sudo", "-n")
LIMIT_S = 600
needs_root = pytest.mark.needs_root


@cache
def may_be_root() -> bool:
    return shutil.which("sudo") is not None and subprocess.run([*SUDO, "true"], stdin=subprocess.DEVNULL, capture_output=True).returncode == 0


def run_as_root(nodeid: str) -> tuple[str, str]:
    """("passed" | "failed", what pytest said) of one test, run by root with this process's environment. The test's folder is root's own,
    below /tmp, and is gone afterwards."""
    script = 'd=$(mktemp -d /tmp/asroot-XXXXXX) && trap \'rm -rf "$d"\' EXIT && "$@" --basetemp="$d/b"'
    env = [f"{k}={v}" for k, v in os.environ.items() if k not in ("PYTEST_CURRENT_TEST", "PYTHONPATH")]
    # git trusts a checkout of the user who called sudo (SUDO_UID); nothing is written into the checkout
    argv = [*SUDO, "env", *env, f"PYTHONPATH={ROOT}", "PYTHONDONTWRITEBYTECODE=1", "bash", "-c", script, "asroot", sys.executable, "-m", "pytest", "-q", "-rs",
            "-p", "no:cacheprovider", nodeid]
    try:
        r = subprocess.run(argv, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=LIMIT_S)
    except subprocess.TimeoutExpired:
        return "failed", f"no end within {LIMIT_S} s as root"
    # exactly one test ran and passed: a test that was skipped or not found there has shown nothing
    last = (r.stdout.strip().splitlines() or [""])[-1]
    return "passed" if r.returncode == 0 and last.startswith("1 passed") and "skipped" not in last else "failed", (r.stdout + r.stderr)[-6000:] or "it said nothing"


def protocol(item: pytest.Item, nextitem: pytest.Item | None) -> bool | None:
    """The body of conftest's pytest_runtest_protocol: True when the test was run here, None when pytest goes on as usual."""
    if item.get_closest_marker("needs_root") is None or os.geteuid() == 0:
        return None
    if not may_be_root():
        item.add_marker(pytest.mark.skip(reason="needs root, or sudo without a password"))
        return None
    outcome, said = run_as_root(item.nodeid)
    ends = ""
    try:                                                    # the fixtures that the test before this one left for its module end here, if they do
        item.session._setupstate.teardown_exact(nextitem)
    except Exception as e:  # noqa: BLE001 - whatever a fixture's end raises is this test's teardown, as pytest has it
        ends = repr(e)
    item.ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    for when, said in (("setup", ""), ("call", said if outcome != "passed" else ""), ("teardown", ends)):
        item.ihook.pytest_runtest_logreport(report=pytest.TestReport(
            item.nodeid, item.location, {k: 1 for k in item.keywords}, "failed" if said else "passed", said or None, when,
            user_properties=item.user_properties))
    item.ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True


__all__ = ["may_be_root", "needs_root", "protocol", "run_as_root"]
