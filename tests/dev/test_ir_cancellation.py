"""Owner decision 30 of 2026-12-27 (CORE-02): a cancelled trial job ends in order. USD 0.

The step script is the workflow's own (`run:` of the trial step in .github/workflows/real-model-trial.yml), only its interpreter and
launcher are replaced. The signals are those of the GitHub runner on a cancelled job, to the step's own process alone: SIGINT, after
7.5 s SIGTERM, after 2.5 s more SIGKILL for whatever is left. The trial is cancelled while a container of its verification runs.

What it trusts: the process table, Docker's list of containers, the authenticated trial record and the MACed archive inventory, all
read after the trial's processes are gone; nothing the trial says about itself."""
from __future__ import annotations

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
        self.pids, self.seen, self.mark = {step}, set(), f"{MARK}={mark}".encode()

    def look(self) -> list[int]:
        now, size = processes(), -1
        while size != len(self.pids):
            size = len(self.pids)
            for key, (parent, env) in now.items():
                if key[0] in self.pids or parent in self.pids or self.mark in env.split(b"\0"):
                    self.pids.add(key[0])
                    self.seen.add(key)
        return [k[0] for k in self.seen if k in now]


def docker(*args: str) -> set[str]:
    return set(subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60, check=True).stdout.split())


def things() -> dict[str, set[str]]:
    return {"containers": docker("ps", "-aq"), "networks": docker("network", "ls", "-q"), "volumes": docker("volume", "ls", "-q")}


@needs_grader
@pytest.mark.parametrize("private", [False, True])
def test_a_cancelled_job_ends_its_trial_in_order_and_leaves_nothing_running(runner, private):  # noqa: F811
    state, mark, before = runner / "st", f"{os.getpid()}-{private}", things()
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
        while not docker("ps", "-q") - before["containers"]:                       # a verification's container runs now
            assert step.poll() is None and time.monotonic() < until, (runner / "step.log").read_text()[-3000:]
            family.look()
            time.sleep(0.05)
        family.look()
        t0 = time.monotonic()
        step.send_signal(signal.SIGINT)
        with_grace(step, SIGTERM_AFTER_S)
        if step.poll() is None:
            step.send_signal(signal.SIGTERM)
            with_grace(step, SIGKILL_AFTER_S)
        took = time.monotonic() - t0
        text = (runner / "step.log").read_text()
        assert step.poll() is not None, f"still running after {took:.1f} s: the runner would kill it\n{text[-3000:]}"
        assert step.returncode != 0
        left = [(p, Path(f"/proc/{p}/cmdline").read_bytes().replace(b"\0", b" ")[:200]) for p in family.look()]
        assert not left, "a process of the trial outlived its job"
        left = {k: things()[k] - before[k] for k in before}
        assert not any(left.values()), left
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


def with_grace(step: subprocess.Popen, seconds: float) -> None:
    try:
        step.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        pass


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
    start = {
        "protected tests": lambda: x._run(["-v", f"{tmp_path / 'ws'}:/ws:ro", "-v", f"{tmp_path}:/out"], sleep, 120, None, "candidate_build"),
        "maintenance": lambda: x._maintain([], sleep, os.environ),
        "product session": lambda: session.docker("run", "--rm", "--network", "none", RUNNER_IMAGE, *sleep),
        "product session, detached": lambda: session.docker("run", "-d", "--name", f"asmh-t-{os.getpid()}", RUNNER_IMAGE, *sleep),
        "agent probe": lambda: compat.run_once(RUNNER_IMAGE, sleep, ["--network", "none"], 120)}[what]
    before = things()
    t0 = time.monotonic()
    state = "-aq" if when == "at once" else "-q"
    if what == "product session, detached":                          # it comes back when the container runs: stopped before that
        _stopped_while(start, lambda: time.monotonic() - t0 > 0.05)
    else:
        _stopped_while(start, lambda: docker("ps", state) - before["containers"])
    time.sleep(1)
    assert things() == before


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
