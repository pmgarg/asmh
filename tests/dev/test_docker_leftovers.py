"""What a killed verification leaves in the Docker engine is removed by the next one (CR-0096 clause 2; found on 2026-12-27: networks of
killed runs used up the engine's address space, and every later black-box test ended as an outage). Trust anchor: the process table."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import textwrap
import uuid

import pytest

from asmh.core.api import workdirs
from asmh.verify import leftovers as L


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, timeout=60)


def there(tag: str) -> set[str]:
    out = docker("ps", "-a", "--filter", f"name={tag}", "--format", "{{.Names}}").stdout + \
        docker("volume", "ls", "--filter", f"name={tag}", "--format", "{{.Name}}").stdout + \
        docker("network", "ls", "--filter", f"name={tag}", "--format", "{{.Name}}").stdout
    return set(out.decode().split())


@pytest.fixture
def tag():
    from asmh.verify.service import RUNNER_IMAGE
    if docker("image", "inspect", RUNNER_IMAGE).returncode != 0:
        pytest.fail(f"the runner image {RUNNER_IMAGE} is needed")
    name = f"asmh-t-{uuid.uuid4().hex[:8]}"
    yield name
    docker("rm", "-f", f"{name}-c"), docker("volume", "rm", "-f", f"{name}-v"), docker("network", "rm", f"{name}-n")


MAKER = textwrap.dedent("""
    import subprocess, sys, time
    from asmh.verify.leftovers import labels
    from asmh.verify.service import RUNNER_IMAGE
    t = sys.argv[1]
    for c in (["network", "create", "--internal", *labels(), t + "-n"], ["volume", "create", *labels(), t + "-v"],
              ["run", "-d", "--name", t + "-c", "--network", t + "-n", "-v", t + "-v:/work", *labels(), RUNNER_IMAGE, "sleep", "600"]):
        subprocess.run(["docker", *c], check=True, stdout=subprocess.DEVNULL)
    print("made", flush=True)
    time.sleep(600)
""")


def test_what_a_killed_process_left_is_removed_and_a_running_ones_is_not(tag):
    p = subprocess.Popen([sys.executable, "-c", MAKER, tag], stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline() == "made\n"
        made = {f"{tag}-c", f"{tag}-v", f"{tag}-n"}
        assert there(tag) == made and not [g for g in L.sweep(docker) if tag in g]
        assert there(tag) == made                                          # its owner runs
        p.send_signal(signal.SIGKILL), p.wait()
        assert {g for g in L.sweep(docker) if tag in g} == {f"container {tag}-c", f"volume {tag}-v", f"network {tag}-n"}
        assert there(tag) == set()
    finally:
        p.kill(), p.wait()


@pytest.mark.parametrize("owner", ["", "p1", "not an owner@here", "{ended}@u{other}-n{ns}", "{ended}@u{uid}-n1", "{mine}@u{uid}-n{ns}"])
def test_an_owner_that_cannot_be_judged_from_here_or_that_runs_keeps_what_it_made(owner):
    value = owner.format(ended="p7fffffffs1", mine=workdirs.owner_tag(), uid=os.getuid(), other=os.getuid() + 1, ns=os.stat("/proc/self/ns/pid").st_ino)
    assert L._ended(value) is False
    assert L._ended(f"p7fffffffs1@{L._place()}") is True                          # the control


def test_the_black_box_and_product_sessions_name_the_owner_of_everything_that_outlives_its_command():
    from pathlib import Path

    from asmh.verify import product_runtime, service
    for module, made in ((service, 4), (product_runtime, 2)):
        source = Path(module.__file__).read_text(encoding="utf-8")
        assert source.count("labels()") == made
        assert source.count('"network", "create"') == 1 and source.count('"volume", "create"') == (1 if module is service else 0)


def test_an_engine_that_does_not_answer_leaves_the_failure_to_the_next_command(monkeypatch):
    calls = []

    def silent(cmd, **kw):
        calls.append(cmd)
        raise subprocess.TimeoutExpired(cmd, 60)
    monkeypatch.setattr(L, "_SWEPT", set())
    monkeypatch.setattr(L.subprocess, "run", silent)
    L.sweep_once({}), L.sweep_once({})
    assert len(calls) == 1
    assert L.sweep(lambda *a: subprocess.CompletedProcess(a, 1, b"", b"down")) == []
