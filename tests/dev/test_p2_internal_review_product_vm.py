"""Internal review of 2026-12-26, area VM (and VIR-04): what a candidate does is told to its builder, what the machine does never is,
and neither exhausts the controller or reads the host's files."""
from __future__ import annotations

import io
import json
import os
import resource
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from asmh.core.api import bounded
from asmh.verify import cli_runtime as CR
from asmh.verify import journeys as J
from asmh.verify import microvm as MV
from asmh.verify import product_runtime as PR
from asmh.verify import product_vm as PV
from asmh.verify import service as SVC
from asmh.verify.guest import product_agent as GA
from asmh.verify.service import RUNNER_IMAGE, ExecutorUnavailable, freeze
from tests.dev import test_cli_product as CLI
from tests.dev import test_product_runtime as TPR
from tests.dev import test_product_vm as TPV
from tests.dev.as_root import needs_root
from tests.dev.test_product_runtime import SERVICES, git, manifest, needs_grader

stand_in = TPV.stand_in


@pytest.fixture(params=["host", "vm"])
def engine(request):
    """The machine's own engine, and a session of a (stand-in) microVM."""
    return PV.HostEngine() if request.param == "host" else request.getfixturevalue("stand_in")


def product(tmp: Path, source: Path, **files: str):
    """The sample product at ``source`` with other files (``install_sh``: install.sh), frozen."""
    repo = tmp / "repo"
    shutil.copytree(source, repo)
    for name, text in files.items():
        (repo / name.replace("_sh", ".sh")).write_text(text)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "x")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp / "snap")


def web(tmp: Path, **files: str):
    return product(tmp, TPR.SAMPLE / "repo", **files)


def containers(name: str) -> list[str]:
    """This machine's containers of that name; others run tests here too."""
    return subprocess.run(["docker", "ps", "-aq", "--filter", f"name={name}"], capture_output=True, text=True).stdout.split()


FLOOD = "yes $(head -c 8000 /dev/zero | tr '\\0' x)"          # long lines: Docker's own log of a container is slow with short ones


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
def test_another_user_than_root_reaches_the_stand_in(stand_in):
    on = stand_in.open([RUNNER_IMAGE])
    try:
        assert (on._vm.dir / "v.sock").stat().st_mode & 0o222 == 0o222 and on._vm.dir.stat().st_mode & 0o077 == 0
    finally:
        on.close()


# ------------------------------------------------------------------ VM-01: a candidate that hangs is a failure of the candidate
@needs_grader
@pytest.mark.parametrize("how", ["exec python -I -m http.server 8080", "trap '' TERM; while :; do sleep 1; done"])
def test_an_install_script_that_does_not_end_fails_the_product(engine, tmp_path, monkeypatch, how):
    """The usual mistake: install.sh starts the server in the foreground. It was a TimeoutExpired, so an infrastructure failure."""
    monkeypatch.setattr(PR, "INSTALL_TIMEOUT_S", 4)
    m = manifest()
    with PR.ProductSandbox(web(tmp_path, install_sh=how), m, SERVICES, engine=engine) as sb:
        obs = J.validate(m, sb.act, None)
        o = next(x["observation"] for x in sb.log if x["action"]["op"] == "install")
    assert o["status"] == "FAIL" and "ended after 4 s: the install script must end" in o["tail"], o
    v = J.derive_product_verdict(obs, m)
    assert v["verdict"] == "FAIL" and "phase INSTALL: FAIL" in v["reasons"]


class _Hangs:
    """A session whose product container answers no command; ``dead``: the controller's own container does not either."""
    ends_with_it = True

    def __init__(self, dead=False):
        self.dead, self.killed = dead, []

    def docker(self, *args, timeout=0, stdin=None):
        if args[1] == "adapter" and args[2] == "true":
            return subprocess.CompletedProcess(args, int(self.dead), b"", b"")
        raise subprocess.TimeoutExpired(args, timeout)


@pytest.mark.parametrize("dead", [False, True])
def test_a_client_limit_is_judged_only_when_the_machine_still_works(dead):
    sb = PR.ProductSandbox(None, manifest(), {})
    sb._run_on, sb._product, sb._adapter = _Hangs(dead), "product", "adapter"
    for op in ({"op": "start"}, {"op": "restart"}, {"op": "file", "path": "x"}):
        if dead:
            with pytest.raises(ExecutorUnavailable, match="own container adapter"):
                sb.act(op)
        else:
            assert sb.act(op)["status"] == "FAIL"
    with pytest.raises(ExecutorUnavailable, match="did not end within"):                       # the controller's own work: never the candidate's
        sb._docker("network", "create", "x", check=True)


@needs_grader
def test_a_build_that_leaves_more_than_a_session_carries_fails_and_the_vm_stays(stand_in, tmp_path):
    """17 GB in a file of holes: it was a ValueError on the host, so a lost VM and an infrastructure failure."""
    m = manifest()
    with PR.ProductSandbox(web(tmp_path, build_sh="truncate -s 17G /out/big; echo x > /out/a"), m, {}, engine=stand_in) as sb:
        o = sb.act({"op": "build"})
        assert o["status"] == "FAIL" and "17408 MB, more than 16384" in o["error"], o
        sb._run_on.require_alive()


def test_what_cannot_be_carried_is_said_before_it_is_sent(tmp_path, monkeypatch):
    agent = GA.Agent("session")
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "f").write_text("12345")

    def get() -> dict:
        f = io.BytesIO()
        agent._tree(f, {"op": "get", "tree": "t0"}, str(tree))
        return json.loads(f.getvalue().split(b"\n")[0])
    monkeypatch.setattr(GA, "MAX_BYTES", 4)
    assert "too_large" in get()
    monkeypatch.setattr(GA, "MAX_BYTES", 5)
    monkeypatch.setattr(GA, "MAX_ENTRIES", 1)
    assert "too_large" in get()
    monkeypatch.setattr(GA, "MAX_ENTRIES", 9)
    at = os.open(tree, os.O_RDONLY)
    for _ in range(20):                                                                        # a path no system call takes whole
        os.mkdir("d" * 250, dir_fd=at)
        at, was = os.open("d" * 250, os.O_RDONLY, dir_fd=at), at
        os.close(was)
    os.close(at)
    assert "longer than" in get()["too_large"]
    shutil.rmtree(tree / ("d" * 250))
    assert get()["ok"] is True                                                                 # nothing was remembered as sent


CXX = CLI.needs_cxx


@CXX
def test_a_native_product_that_hangs_or_leaves_too_much_is_told_so(tmp_path, monkeypatch):
    monkeypatch.setattr(CR, "BUILD_TIMEOUT_S", 4)
    with CR.CliSandbox(product(tmp_path, CLI.SAMPLE, build_sh="sleep 600"), CLI.manifest()) as sb:
        o = sb.act({"op": "build"})
        assert o["status"] == "FAIL" and o["exit_code"] == 124 and "did not end within 4 s" in o["tail"], o
        assert containers(sb.session) == []                                                    # it ended with its container
        sb._image = "asmh-no-such-image:dev"                                                   # the machine runs nothing any more
        with pytest.raises(ExecutorUnavailable):
            sb._require_running()
        sb._installed = True
        for code, late in ((124, True), (122, False)):
            monkeypatch.setattr(sb, "_run", lambda *a, _c=code, **k: subprocess.CompletedProcess(a, _c, b"", b"why"))
            o = sb.act({"op": "cli", "command": "numstat"})
            assert (o["status"], o["timed_out"], o["error"]) == ("DOWN", late, "why")
            assert sb.act({"op": "start"})["status"] == "FAIL"


# ------------------------------------------------------------------ VM-03: the machine's trouble is no failure of the product
def _agent_answers(monkeypatch, code: int, out: bytes) -> dict:
    a = GA.Agent("session")
    a.up.set()
    monkeypatch.setattr(a, "_docker", lambda *x: subprocess.CompletedProcess(x, code, out, b"Cannot connect to the Docker daemon"))
    f = io.BytesIO()
    a._answer(f, {"op": "ready"})
    return json.loads(f.getvalue())


def test_a_guest_whose_engine_died_is_not_ready(monkeypatch):
    assert _agent_answers(monkeypatch, 0, b"sha256:b\nsha256:a\n") == {"ok": True, "images": ["sha256:a", "sha256:b"]}
    assert "Cannot connect" in _agent_answers(monkeypatch, 1, b"")["error"]


@needs_grader
def test_an_engine_that_died_in_its_vm_is_no_failure_of_the_product(stand_in, tmp_path):
    with PR.ProductSandbox(web(tmp_path), manifest(), SERVICES, engine=stand_in) as sb:
        assert sb.act({"op": "build"})["status"] == "PASS"
        subprocess.run(["docker", "exec", sb._run_on._vm.name, "sh", "-c", "kill -9 $(pidof dockerd)"], check=True)
        with pytest.raises(ExecutorUnavailable):
            sb.act({"op": "install"})
    on = stand_in.open([RUNNER_IMAGE])
    try:
        on.require_alive()
        on._images["another"] = ("sha256:x", "sha256:x")
        with pytest.raises(ExecutorUnavailable, match="lost the images"):
            on.require_alive()
    finally:
        on.close()


@needs_grader
def test_an_engine_of_this_machine_that_does_not_answer_is_no_failure_of_the_product(tmp_path, monkeypatch):
    on = PV.HostEngine().open()
    assert on.docker("run", "--rm", RUNNER_IMAGE, "false").returncode == 1                     # it answers: the command's own failure
    on._env = {**PV._ENV, "DOCKER_HOST": "unix:///nonexistent/d.sock"}
    monkeypatch.setattr(PV, "_ENV", on._env)
    with pytest.raises(ExecutorUnavailable, match="does not answer"):
        on.docker("run", "--rm", RUNNER_IMAGE, "false")
    with pytest.raises(ExecutorUnavailable):
        SVC.DockerExecutor._engine_answers(on._env)


class _Firecracker(MV.FirecrackerExecutor):
    """A real host side; the "firecracker" is a script that does to the job drive what a guest would."""

    def identity(self):
        return {}

    def _check_booted(self):
        pass


def _verifier(tmp_path, script: str) -> _Firecracker:
    art, work = tmp_path / "art", tmp_path / "w"
    art.mkdir()
    work.mkdir()
    (art / "firecracker").write_text("#!/bin/sh\nput() { echo \"$2\" > f; debugfs -w -R \"write f /.asmh/out/$1\" job.ext4 2>/dev/null; }\n"
                                     "PATH=$PATH:/usr/sbin:/sbin; debugfs -w -R 'mkdir /.asmh/out' job.ext4 2>/dev/null\n" + script)
    os.chmod(art / "firecracker", 0o755)
    ex = _Firecracker(art, tmp_path / "r", work=work)
    ex._rootfs = tmp_path / "r"
    return ex


def _candidate(tmp_path) -> Path:
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / "a.py").write_text("1")
    return tmp_path / "c"


@pytest.mark.parametrize("script,ready_s,judged", [
    ("echo KVM out of memory; exit 148", 30, None),                                            # it never booted
    ("sleep 60", 2, None),                                                                     # it hangs before the service was started
    ("put started 1; kill -9 $$", 30, None),                                                   # the host ended it under the service
    ("put started 1; put ready 0; put exit_code 3", 30, "SERVICE_NOT_READY"),                  # the guest says so
    ("put started 1; sleep 60", 2, "SERVICE_NOT_READY")])                                      # the service took the guest with it
def test_a_candidate_vm_that_never_started_the_service_judges_nothing(tmp_path, script, ready_s, judged):
    ex = _verifier(tmp_path, script)
    ex.ready_s = ready_s
    c = _candidate(tmp_path)

    def run():
        return ex.blackbox(c, ["python", "a.py"], 8000, c, ["/protected/t.py"], 30)
    if judged is None:
        with pytest.raises(ExecutorUnavailable, match="never started the candidate's service"):
            run()
    else:
        assert SVC._suite_outcome(run(), 1)[:2] == ("FAIL", judged)
    assert not [p for p in ex.work.glob("vm-*")]


@pytest.mark.parametrize("started", [False, True])
def test_a_time_limit_counts_only_from_a_step_that_started(tmp_path, monkeypatch, started):
    monkeypatch.setattr(MV, "BOOT_MARGIN_S", 1)
    ex = _verifier(tmp_path, ("put started 1; " if started else "") + "exec sleep 60")
    if started:
        assert ex.build(_candidate(tmp_path), ["true"], 1).timed_out
    else:
        with pytest.raises(ExecutorUnavailable, match="started nothing"):
            ex.build(_candidate(tmp_path), ["true"], 1)


@needs_root                    # as in the guest: the agent gives the candidate its output pipe
def test_the_verification_agent_marks_the_start_before_the_step(tmp_path, monkeypatch):
    from tests.dev.test_run39_microvm_launch import _agent
    a = _agent()
    monkeypatch.setattr(a, "OUT", str(tmp_path))
    assert a.timed(["sh", "-c", f"cat {tmp_path}/started"], 5, drop=False, cwd="/") == 0
    assert (tmp_path / "log").read_text() == "1\n"


# ------------------------------------------------------------------ VM-04: output is read with a bound
def test_a_command_is_read_to_its_end_or_to_the_bound():
    r = bounded.run(["sh", "-c", "cat; echo e >&2; exit 3"], timeout=20, stdin=b"x" * 300_000)
    assert (r.returncode, r.stdout, r.stderr) == (3, b"x" * 300_000, b"e\n")
    assert bounded.run(["true"], timeout=20, stdin=b"x" * 300_000).returncode == 0             # it reads nothing: no error of ours
    t0, had = time.monotonic(), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    r = bounded.run(["yes"], timeout=60)
    assert isinstance(r, bounded.Flooded) and r.returncode != 0 and len(r.stdout) < bounded.MAX_OUTPUT + (1 << 17)
    assert r.stderr.decode().endswith(bounded.FLOODED) and time.monotonic() - t0 < 30
    assert resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - had < 400 << 10                # KiB
    with pytest.raises(subprocess.TimeoutExpired):
        bounded.run(["sh", "-c", "exec >&- 2>&-; sleep 60"], timeout=1)                        # it closed its output and goes on


@needs_grader
def test_a_build_that_floods_its_output_fails_and_ends(engine, tmp_path, monkeypatch):
    names, plain = [], PV._host_docker
    monkeypatch.setattr(PV, "_host_docker", lambda *a, **k: names.append(a[2]) or plain(*a, **k) if a[:2] == ("run", "--name") else plain(*a, **k))
    t0 = time.monotonic()
    with PR.ProductSandbox(web(tmp_path, build_sh=FLOOD), manifest(), {}, engine=engine) as sb:
        o = sb.act({"op": "build"})
        assert o["status"] == "FAIL" and bounded.FLOODED in o["tail"] and time.monotonic() - t0 < 120, o
        assert len(names) == 1 and sb._docker("ps", "-aq", "--filter", f"name={names[0]}").stdout == b""        # its container ended with it


@needs_grader
def test_the_container_executor_reads_with_a_bound_and_follows_no_link(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    ws.chmod(0o755)
    r = SVC.DockerExecutor().build(ws, ["sh", "-c", FLOOD], 60)
    assert r.timed_out and SVC._suite_outcome(r, 1) == ("FAIL", "TIMEOUT", bounded.FLOODED)
    secret = tmp_path / "secret.xml"
    secret.write_text('<testsuite><testcase classname="t" name="a"/></testsuite>')
    out = tmp_path / "out"
    out.mkdir()
    out.chmod(0o777)
    mounts = ["-v", f"{ws}:/ws:ro", "-v", f"{out}:/out"]
    r = SVC.DockerExecutor()._run(mounts, ["ln", "-s", str(secret), "/out/junit.xml"], 30, out, "candidate_own_tests")
    assert r.exit_code == 0 and (out / "junit.xml").read_text() and r.junit is None            # the host sees the link and leaves it


def test_a_pipe_or_a_large_file_a_build_left_is_never_read_whole(tmp_path):
    os.mkfifo(tmp_path / "p")
    (tmp_path / "f").write_bytes(b"abc")
    assert set(SVC.build_output(tmp_path)) == {"p", "f"}                                       # it does not wait for a writer
    assert bounded.read_file(tmp_path / "p") is None and bounded.read_file(tmp_path / "f", 2) is None
    assert bounded.read_text(tmp_path / "f", 3) == "abc"


def test_what_a_guest_left_on_its_drive_is_read_with_a_bound(tmp_path):
    """A file of holes claims a size its drive cannot have; bytes that are no text are no error."""
    out = tmp_path / "seed" / ".asmh/out"
    (out / "io/build").mkdir(parents=True)
    (out / "log").write_bytes(b"\xff\xfe" + b"last words")
    (out / "io/junit.xml").touch()
    os.truncate(out / "io/junit.xml", 1 << 40)
    job = tmp_path / "job.ext4"
    MV.make_drive(job, None, 64)
    for d in (".asmh", ".asmh/out", ".asmh/out/io", ".asmh/out/io/build"):
        MV._debugfs(job, f"mkdir /{d}", write=True)
    MV._debugfs(job, f"write {out / 'log'} /.asmh/out/log", write=True)
    (tmp_path / "empty").touch()
    for p in ("io/junit.xml", "io/build/big"):
        MV._debugfs(job, f"write {tmp_path / 'empty'} /.asmh/out/{p}", write=True)
        MV._debugfs(job, f"sif /.asmh/out/{p} size {1 << 40}", write=True)
    assert MV.guest_log(job).endswith("last words")
    t0 = time.monotonic()
    assert MV.debugfs_cat(job, "/.asmh/out/io/junit.xml") is None
    assert "larger than the 64 MB" in MV.collect_build(job, tmp_path / "got", tmp_path / "scratch") and not list((tmp_path / "got").iterdir())
    assert time.monotonic() - t0 < 60


@CXX
def test_what_a_native_product_writes_is_read_with_a_bound_and_no_link_is_followed(tmp_path):
    """The product's own output files lie in a folder it can write to: it could put a link to a file of the host in their place."""
    (tmp_path / "host-secret").write_text("HOST ONLY")
    with CR.CliSandbox(product(tmp_path, CLI.SAMPLE), CLI.manifest()) as sb:
        def ran(script: str) -> dict:
            return sb._measure("/bin/sh", ["-c", script], "", 20_000)
        o = ran(f"rm /io/out-*; ln -s {tmp_path}/host-secret $(echo /io/in-* | sed s/in-/out-/); rm -f /io/err-*; mkdir $(echo /io/in-* | sed s/in-/err-/)")
        assert o["stdout"] == "" and "HOST" not in json.dumps(o), o
        o = ran("head -c 80000000 /dev/zero")
        assert o["status"] == "FAIL" and "more than 64 MB" in o["error"] and o["truncated"] and "stdout" not in o
        assert ran("echo '{\"a\": 1}'")["json"] == {"a": 1}
        assert [p.name for p in (sb._work / "io").iterdir()] == []


# ------------------------------------------------------------------ VM-05: a guest that lies about the root of a tree
def test_an_output_folder_that_became_a_link_is_no_artifact(tmp_path):
    """The second line of defence. The folder is the controller's own, no build can replace it, so it says nothing of the candidate."""
    (tmp_path / "host").mkdir()
    (tmp_path / "host" / "a").write_text("HOST ONLY")

    class On(_Hangs):
        def docker(self, *args, **k):
            return subprocess.CompletedProcess(args, 0, b"", b"")

        def mount(self, path, dest, *, ro):
            return []

        def view_problems(self, path):
            return []

        def collect(self, path):
            path.rmdir()
            path.symlink_to(tmp_path / "host")
    m = manifest(build={"command": ["true"], "artifact": "a"})
    sb = PR.ProductSandbox(web(tmp_path), m, {})
    (tmp_path / "work").mkdir()
    sb._run_on, sb._work, sb._adapter = On(), tmp_path / "work", "adapter"
    with pytest.raises(PR.ExecutorUnavailable, match="build-out is no folder"):
        sb.act({"op": "build"})
    assert sb.artifact is None and not (tmp_path / "work" / "artifact").exists()


# ------------------------------------------------------------------ VM-02: names of images are read once
@needs_grader
def test_the_machines_own_engine_keeps_the_images_it_began_with(tmp_path):
    tag = f"asmh-review-tag:{os.getpid()}"
    first = PV.host_image_id(RUNNER_IMAGE)
    subprocess.run(["docker", "tag", RUNNER_IMAGE, tag], check=True)
    try:
        e = PV.HostEngine()
        assert e.open().image(tag) == first
        subprocess.run(["docker", "build", "-q", "-t", tag, "-"], input=f"FROM {RUNNER_IMAGE}\nLABEL x=y\n".encode(), check=True, capture_output=True)
        moved = PV.host_image_id(tag)
        assert moved != first and e.open().image(tag) == first and PV.HostEngine().open().image(tag) == moved
        assert e.open().docker("run", "--rm", e.open().image(tag), "true").returncode == 0
    finally:
        subprocess.run(["docker", "rmi", tag], capture_output=True)


# ------------------------------------------------------------------ VM-08: smaller points
@needs_grader
def test_a_closed_session_leaves_no_thread_and_a_store_is_as_large_as_its_content(stand_in):
    stand_in.open([RUNNER_IMAGE]).close()
    before = threading.active_count()
    for _ in range(3):
        stand_in.open([RUNNER_IMAGE]).close()
    assert threading.active_count() <= before
    for store, _digest, _inside in stand_in._stores.values():
        assert store.stat().st_size < 2 * store.stat().st_blocks * 512 + (64 << 20)


def test_a_guest_that_answers_byte_by_byte_does_not_hold_a_session(tmp_path):
    a, b = socket.socketpair()
    vm = PV._Vm(tmp_path, subprocess.Popen(["sleep", "60"]), a.makefile("rwb"), a)

    def drip():
        try:
            while True:
                b.sendall(b" ")
                time.sleep(0.2)
        except OSError:
            pass
    threading.Thread(target=drip, daemon=True).start()
    t0 = time.monotonic()
    with pytest.raises(ExecutorUnavailable):
        vm.ask({"op": "ready"}, timeout=1)
    assert time.monotonic() - t0 < 5 and vm.proc.poll() is not None
    b.close()


def test_a_guest_nobody_connects_to_ends(monkeypatch):
    ended = []
    monkeypatch.setattr(GA.os, "_exit", ended.append)
    monkeypatch.setattr(GA, "HELD_S", 0.1)
    agent = GA.Agent("session")
    agent.end_unheld()
    assert ended == [0]
    agent.held.set()
    agent.end_unheld()
    assert ended == [0]


def test_the_verifiers_copy_of_the_root_file_system_goes_with_it(tmp_path, monkeypatch):
    monkeypatch.setattr(MV.FirecrackerExecutor, "_check_host", lambda self: None)
    monkeypatch.setattr(MV.FirecrackerExecutor, "_check_pins", lambda self: None)
    monkeypatch.setattr(MV, "make_verify_rootfs", lambda src, dest, **k: Path(shutil.copy(src, dest)))
    (tmp_path / "r").write_text("rootfs")
    ex = MV.FirecrackerExecutor(tmp_path, tmp_path / "r", work=tmp_path / "w")
    ex.identity()
    assert len(list((tmp_path / "w").glob("rootfs-*"))) == 1
    del ex
    assert list((tmp_path / "w").glob("rootfs-*")) == []


def test_bytes_a_guest_wrote_that_are_no_text_are_read_and_not_raised(tmp_path):
    """SW2-01: a build that printed one Latin-1 letter raised UnicodeDecodeError out of the trial."""
    img, said = tmp_path / "guest.ext4", tmp_path / "said"
    subprocess.run(["mkfs.ext4", "-q", str(img), "4M"], check=True)
    for n, raw in enumerate((b"caf\xe9 built", bytes(range(128, 256)) * 64)):
        said.write_bytes(raw)
        assert MV._debugfs(img, f"write {said} log{n}", write=True).returncode == 0
        assert "\ufffd" in MV._debugfs(img, f"cat log{n}").stdout
    assert "\ufffd" in MV._run(["cat", str(said)]).stdout
