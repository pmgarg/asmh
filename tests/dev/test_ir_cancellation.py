"""Owner decision 30 of 2026-12-27 (CORE-02): a cancelled trial job ends in order. USD 0.

The step script is the workflow's own (`run:` of the trial step in .github/workflows/real-model-trial.yml), only its interpreter and
launcher are replaced. The signals are those of the GitHub runner on a cancelled job, to the step's own process alone: SIGINT, after
7.5 s SIGTERM, after 2.5 s more SIGKILL for whatever is left. The trial is cancelled while a container of its verification runs.

What it trusts: the process table, Docker's list of containers, the authenticated trial record and the MACed archive inventory, all
read after the trial's processes are gone; nothing the trial says about itself. Containers, networks and volumes count when a docker
command of the trial's own processes named them: other work on the same machine is neither blamed nor an excuse."""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

from asmh.core.workdirs import remove_tree
from asmh.evals import trial_resume as TR
from tests.dev.test_ir_core_stop_resume import BASE, ROOT, drill, entry_problems, runner  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader

LAUNCHER = re.compile(r"\.venv/bin/python -I .*? tools/trusted_run\.py --wheels \S+ ")
MARK = "ASMH_CANCEL_DRILL"
SIGTERM_AFTER_S, SIGKILL_AFTER_S = 7.5, 2.5
SPENT = 0.25


def step_script() -> str:
    doc = yaml.safe_load((ROOT / ".github/workflows/real-model-trial.yml").read_text(encoding="utf-8"))
    (step,) = [s for s in doc["jobs"]["real-model-trial"]["steps"] if "$RUN_TEST" in s.get("run", "") and "pytest" in s["run"]]
    script, n = LAUNCHER.subn(f"{sys.executable} -B ", step["run"])
    assert n == 1, "the step starts the trial once, through the trusted launcher"
    return script


def processes() -> dict[tuple[int, int], tuple[int, bool]]:
    """(pid, start time) -> (its parent, whether it inherited a drill's mark), for every process that is not a zombie."""
    out = {}
    for p in Path("/proc").glob("[0-9]*"):
        try:
            stat = (p / "stat").read_text().rsplit(")", 1)[1].split()
            if stat[0] != "Z":
                out[int(p.name), int(stat[19])] = int(stat[1]), (p / "environ").read_bytes()
        except OSError:
            continue
    return out


class Family:
    """The step's processes: each one seen below the step while it ran (a server started with an empty environment and left to init is
    still one of them), and each one that carries the drill's mark."""

    def __init__(self, step: int, mark: str):
        self.pids, self.seen, self.mark, self.names = {step}, set(), f"{MARK}={mark}".encode(), set()

    def look(self) -> list[int]:
        now, size = processes(), -1
        while size != len(self.pids):
            size = len(self.pids)
            for key, (parent, env) in now.items():
                if key[0] in self.pids or parent in self.pids or self.mark in env.split(b"\0"):
                    self.pids.add(key[0])
                    self.seen.add(key)
        for pid, _ in self.seen & set(now):
            self.names |= named(pid)
        return [k[0] for k in self.seen if k in now]


def docker(*args: str) -> set[str]:
    return set(subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60, check=True).stdout.split())


def named(pid: int) -> set[str]:
    """What a docker command line of `pid` names: every container, network and volume of the harness has a name of its own."""
    try:
        words = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace").split("\0")
    except OSError:
        return set()
    return {w for w in words if re.fullmatch(r"asmh-[\w.-]+", w)} if Path(words[0]).name == "docker" else set()


def things(family: Family, *ps: str) -> dict[str, set[str]]:
    """What the engine has of what the family named; `ps`: more arguments, e.g. only running containers."""
    lists = {"containers": ("ps", *(ps or ("-a",)), "--format", "{{.Names}}"), "networks": ("network", "ls", "--format", "{{.Name}}"),
             "volumes": ("volume", "ls", "-q")}
    return {k: docker(*args) & family.names for k, args in lists.items()}


@needs_grader
@pytest.mark.parametrize("private", [False, True])
def test_a_cancelled_job_ends_its_trial_in_order_and_leaves_nothing_running(runner, private):  # noqa: F811
    state, mark = runner / "st", f"{os.getpid()}-{private}"
    script = runner / "step.sh"
    script.write_text(step_script(), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("ASMH_LEDGER_RUN", "ASMH_DEV_KEY_ROOT")}
    env.update(ASMH_DRILL_STATE=str(state), ASMH_DEV_KEY_ROOT=str(state / "keys"), PYTHONPATH=str(ROOT), ASMH_DRILL_LEDGER_RUN=BASE,
               ASMH_DRILL_BUDGET_USD="5.0", ASMH_DRILL_FAULT="cancel", ASMH_DRILL_SPEND_USD=str(SPENT), GITHUB_RUN_ID="1",
               ASMH_DRILL_PRIVATE="1" if private else "", RUN_TEST="tests/dev/kvm_real_cancel_drill.py", RUNNER_TEMP=str(runner))
    env[MARK] = mark
    with open(runner / "step.log", "wb") as log:
        step = subprocess.Popen(["bash", "-e", str(script)], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    try:
        family, until = Family(step.pid, mark), time.monotonic() + 600
        while family.look() and not things(family, "--filter", "status=running")["containers"]:       # a verification's container runs now
            assert step.poll() is None and time.monotonic() < until, (runner / "step.log").read_text()[-3000:]
            time.sleep(0.05)
        t0 = time.monotonic()
        step.send_signal(signal.SIGINT)
        with_grace(step, SIGTERM_AFTER_S, family)
        if step.poll() is None:
            step.send_signal(signal.SIGTERM)
            with_grace(step, SIGKILL_AFTER_S, family)
        took = time.monotonic() - t0
        text = (runner / "step.log").read_text()
        assert step.poll() is not None, f"still running after {took:.1f} s: the runner would kill it\n{text[-3000:]}"
        assert step.returncode != 0
        left = [(p, Path(f"/proc/{p}/cmdline").read_bytes().replace(b"\0", b" ")[:200]) for p in family.look()]
        assert not left, "a process of the trial outlived its job"
        assert family.names and not any(things(family).values()), things(family)
    finally:
        for pid in family.look():
            os.kill(pid, signal.SIGKILL)
    rec = TR.read_record(state)
    assert rec["status"] == TR.STOPPED and rec["charged_usd"] == SPENT and TR.resumable(rec), rec       # the spend is known, not lost
    assert entry_problems(state) == []
    env_spend = os.environ.copy()
    try:
        os.environ["ASMH_DRILL_SPEND_USD"] = "0"
        g1 = drill(state, f"{BASE}-resume-1", "none")
    finally:
        os.environ.clear()
        os.environ.update(env_spend)
    assert g1["error"] is None and g1["record"]["project_id"] == rec["project_id"], g1
    assert g1["report"]["budget_usd"] == 5.0 - SPENT and g1["report"]["charged_usd_cumulative"] == SPENT, g1["report"]
    print(f"cancelled job (private={private}): ended in {took:.1f} s")


def data_protection_file(at: Path) -> Path:
    """A deployment's file as the paid runner has one; its volumes are plain folders, which a free run reports and goes on."""
    from asmh.evals import deployment as D
    from tests.dev.key_recovery_fixture import new_key
    roots = [k for k in D.PATH_KEYS if k != "temp_dir"]
    for k in (*roots, "tmp"):
        (at / k).mkdir(mode=0o700, parents=True)
    doc = {"format": D.DATA_PROTECTION_FORMAT, D.OPERATIONS_PROJECT: "prj_01MB0000000000000000000001", "temp_dir": str(at / "tmp"),
           **{k: str(at / k) for k in roots}, **{k: str(new_key(at / f"{k}.key")) for k in (D.KEY_FILE, D.MASTER_KEY_FILE)}}
    (at / "dp.json").write_text(json.dumps(doc))
    return at / "dp.json"


@needs_grader
@pytest.mark.parametrize("encrypted", [False, True])
def test_the_drill_can_be_dispatched_as_the_workflow_starts_it(runner, monkeypatch, encrypted):  # noqa: F811
    """Decision 30 is closed by a real cancelled job: the workflow sets nothing of the drill's own, and the job after the cancelled one
    says what it left behind. Here without ASMH_LEDGER_RUN: with it the trial wants the runner's trusted launcher and a clean checkout."""
    from tests.dev import kvm_real_cancel_drill as C
    script, at = runner / "step.sh", C.root()
    script.write_text(step_script(), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ASMH_DRILL", "ASMH_LEDGER", "ASMH_DEV_KEY"))}
    env.update(PYTHONPATH=str(ROOT), GITHUB_RUN_ID="77", RUN_TEST="tests/dev/kvm_real_cancel_drill.py", RUNNER_TEMP=str(runner),
               **{MARK: f"{os.getpid()}-dispatched-{encrypted}"})
    if encrypted:                    # as on the paid computer: only the log anchor's entry reaches the archive (run 52465109031)
        env["ASMH_DATA_PROTECTION_CONFIG"] = str(data_protection_file(runner / "dp"))

    def job(cancel: bool) -> tuple[int, str, Family]:
        out = runner / f"job-{cancel}.log"
        with open(out, "wb") as log:
            step = subprocess.Popen(["bash", "-e", str(script)], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        family, until = Family(step.pid, env[MARK]), time.monotonic() + 500
        try:
            while step.poll() is None and C.OPENING not in out.read_text():
                assert time.monotonic() < until, out.read_text()[-3000:]
                family.look()
                time.sleep(0.05)
            if cancel:
                assert step.poll() is None, out.read_text()[-3000:]
                until = time.monotonic() + 30
                while not things(family, "--filter", "status=running")["containers"] and time.monotonic() < until:
                    family.look()
                step.send_signal(signal.SIGINT)
                with_grace(step, SIGTERM_AFTER_S, family)
                step.send_signal(signal.SIGTERM) if step.poll() is None else None
                with_grace(step, SIGKILL_AFTER_S, family)
            assert step.poll() is not None
            assert not family.look() and not any(things(family).values())
        finally:
            for pid in family.look():
                os.kill(pid, signal.SIGKILL)
        return step.returncode, out.read_text(), family
    try:
        code, text, family = job(cancel=True)
        assert code != 0 and family.names and (at / "began.json").exists(), text[-3000:]
        code, text, _ = job(cancel=False)
        assert code == 0 and "resumed; PASS" in text and '"cancelled_job": "77"' in text, text[-3000:]
        assert not at.exists(), "the next drill begins anew"
        assert not [p for p in (runner / "home").rglob("*") if C.BASE in p.name], "and no witness of this one refuses it"
    finally:
        remove_tree(at)


def with_grace(step: subprocess.Popen, seconds: float, family: Family) -> None:
    until = time.monotonic() + seconds
    while step.poll() is None and time.monotonic() < until:
        family.look()
        time.sleep(0.02)


def _stopped_while(start, began) -> None:
    """`start()` in the main thread gets a Ctrl-C as soon as `began()` holds."""
    over = threading.Event()

    def press():
        while not began():
            if over.wait(0.02):
                return
        if not over.is_set():
            os.kill(os.getpid(), signal.SIGINT)
    t = threading.Thread(target=press, daemon=True)
    old = signal.signal(signal.SIGINT, signal.default_int_handler)          # a job of a script's background ignores it from birth
    t.start()
    try:
        with pytest.raises(KeyboardInterrupt):
            start()
            time.sleep(60)
    finally:
        over.set()
        t.join()
        signal.signal(signal.SIGINT, old)


@needs_grader
@pytest.mark.parametrize("when", ["at once", "running"])
@pytest.mark.parametrize("what", ["protected tests", "maintenance", "product session", "product session, detached", "agent probe"])
def test_every_container_ends_with_the_process_that_waited_for_it(what, when, tmp_path):
    """The equivalent places: whatever waits for a container removes it when it is stopped, also while the engine still makes it."""
    from asmh.adapters.container import compat
    from asmh.verify.product_vm import HostEngine
    from asmh.verify.service import RUNNER_IMAGE, DockerExecutor
    (tmp_path / "ws").mkdir()
    sleep, x, session = ["python", "-c", "import time; time.sleep(120)"], DockerExecutor(), HostEngine().open()
    name = f"asmh-t-{os.getpid()}-{time.monotonic_ns()}"
    start = {
        "protected tests": lambda: x._run(["-v", f"{tmp_path / 'ws'}:/ws:ro", "-v", f"{tmp_path}:/out"], sleep, 120, None, "candidate_build"),
        "maintenance": lambda: x._maintain([], sleep, os.environ),
        "product session": lambda: session.docker("run", "--rm", "--name", name, "--network", "none", RUNNER_IMAGE, *sleep),
        "product session, detached": lambda: session.docker("run", "-d", "--name", name, RUNNER_IMAGE, *sleep),
        "agent probe": lambda: compat.run_once(RUNNER_IMAGE, sleep, ["--network", "none"], 120)}[what]
    family = Family(os.getpid(), "none")
    t0 = time.monotonic()

    def began() -> bool:
        family.look()
        if what == "product session, detached":                      # it comes back when the container runs: stopped before that
            return time.monotonic() - t0 > 0.05 and name in family.names
        return bool(things(family, "-a" if when == "at once" else "--filter", *(() if when == "at once" else ("status=running",)))["containers"])
    _stopped_while(start, began)
    time.sleep(1)
    assert family.names and not any(things(family).values()), things(family)


@pytest.mark.parametrize("end", ["killed", "a second signal after the end", "its starter's thread ends"])
def test_the_policy_server_ends_with_the_process_and_not_before(end, tmp_path):
    """V-UD-03: the server has an empty environment, so the runner's own clean-up does not find it."""
    code = f"""
import signal, sys, threading, time
from pathlib import Path
from asmh.policy.pdp import OpaServer
from tests.dev.kvm_real_model_trial import OrderlyStop
d = Path({str(tmp_path)!r})
(d / "policy").mkdir(); (d / "data.json").write_text("{{}}")
(d / "policy" / "x.rego").write_text("package asmh.main\\n\\nimport rego.v1\\n\\ndecision := 1\\n")
made = []
t = threading.Thread(target=lambda: made.append(OpaServer(d))); t.start(); t.join()
try:
    with OrderlyStop():
        print(made[0]._proc.pid, flush=True)
        time.sleep(60)
except KeyboardInterrupt:
    print("ended in order", flush=True)
    sys.stdin.read()
"""
    p = subprocess.Popen([sys.executable, "-c", code], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        server = Path("/proc") / p.stdout.readline().strip() / "cmdline"
        time.sleep(0.5)
        assert b"opa" in server.read_bytes()                             # also after the thread that asked for it ended
        if end == "killed":
            p.kill()
        elif end.startswith("a second"):
            p.send_signal(signal.SIGINT)
            assert p.stdout.readline() == "ended in order\n"
            p.send_signal(signal.SIGTERM)
            time.sleep(0.5)
            assert p.poll() is None, "the process still removes its working copies"
            assert "already ending" in p.communicate("", timeout=30)[0] and p.returncode == 0
        else:
            p.terminate(), p.communicate("", timeout=30)
        p.wait(timeout=30)
        time.sleep(0.5)
        assert not server.exists() or not server.read_bytes()
    finally:
        p.kill(), p.wait()


def test_a_stopped_trial_gives_no_guest_its_grace_and_ends_every_sandbox():
    """The runner leaves a cancelled job ten seconds; a guest's own exit may take twenty."""
    from types import SimpleNamespace

    from asmh.adapters.trial import PiTrial
    from asmh.security.agent_vm import FORCED_DESTROY_REASONS
    seen = []

    def destroy(rid, *, reason):
        seen.append((rid, reason in FORCED_DESTROY_REASONS))
        if rid == "a":
            raise RuntimeError("its VMM is still there")
    trial = SimpleNamespace(adapter=SimpleNamespace(_runs={"a": 1, "b": 2}, destroy=destroy))
    with pytest.raises(RuntimeError, match="still there"):
        PiTrial.close(trial, stopped=True)
    assert seen == [("a", True), ("b", True)]
    trial.adapter._runs.pop("a")
    PiTrial.close(trial)
    assert seen[2:] == [("b", False)]


def test_the_step_starts_the_trial_as_its_own_process():
    """`exec`: without it the shell gets the runner's signal and the trial never hears of it."""
    assert re.search(r"^\s*exec \S+python", step_script(), re.M) and shutil.which("bash")
