"""The paid run ends in order by itself before the workflow's hard limit (reviewer, 31 Dec 2026: "Initiate an orderly stop before the 180-minute
workflow timeout ... Do not rely on a hard timeout to guarantee safe resumption"). Until now a person had to remember to cancel it."""
from __future__ import annotations

import os
import subprocess
import sys

import pytest
import yaml

from tests.dev import kvm_real_model_trial as K


def _proc(root, chain, up=20000.0):
    """A /proc in which this process hangs below `chain` [(pid, name, started s after boot)], the last one's parent unreadable."""
    tick = os.sysconf("SC_CLK_TCK")
    (root / "uptime").write_text(f"{up} 0\n")
    for (pid, name, started), parent in zip(chain, [c[0] for c in chain[1:]] + [77777]):
        (root / str(pid)).mkdir()
        (root / str(pid) / "stat").write_text(f"{pid} ({name}) S {parent} " + "0 " * 17 + f"{int(started * tick)} 0 0\n")
    return root


@pytest.mark.parametrize("above", ["Runner.Worker", "Runner.Worker) S ("])
def test_the_age_of_the_job_is_the_age_of_its_worker_not_of_the_trial(tmp_path, monkeypatch, above):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    p = _proc(tmp_path, [(os.getpid(), "python", 19000), (41, "bash", 18900), (40, above, 14000), (39, "Runner.Listener", 100)])
    assert K.job_age_s(p) == pytest.approx(6000)
    monkeypatch.setattr(K.job_clock, "__defaults__", (p,))
    assert K.require_job_clock() == {"job_age_s": 6000, "read_from": "Runner.Worker", "stops_itself_at_s": 9900.0}


def test_a_job_whose_worker_cannot_be_seen_is_taken_for_older_never_for_endless(tmp_path, monkeypatch):
    p = _proc(tmp_path, [(os.getpid(), "python", 19000), (41, "sudo", 18900)])
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert K.job_clock(p) == (pytest.approx(900 + 1000), "assumed")
    monkeypatch.setattr(K.job_clock, "__defaults__", (p,))
    with pytest.raises(RuntimeError, match="cannot be read here"):                 # the start checks say so before anything is paid
        K.require_job_clock()
    monkeypatch.delenv("GITHUB_ACTIONS")
    assert K.job_age_s(p) is None                           # no job at all: a developer's drill has no such limit


@pytest.mark.parametrize("paid_body", [False, True])
def test_the_run_itself_refuses_a_guessed_job_start_before_it_opens_or_spends_anything(tmp_path, monkeypatch, paid_body):
    """Reviewer, 1 January 2027: "ensure that the actual paid driver checks the real job start time before spending, rather than relying solely on
    the separate free start check"."""
    from tests.dev import acceptance_run as A
    monkeypatch.setenv(A.PRIVATE_ENV, "1")
    from tests.dev import kvm_real_e07_body as B
    monkeypatch.setattr(K, "job_clock", lambda *a: (1900.0, "assumed"))
    opened = []
    monkeypatch.setattr(K, "_open_generation", lambda *a, **k: opened.append(1))
    monkeypatch.setattr(K, "_drive", lambda *a, **k: opened.append(2))
    with pytest.raises(RuntimeError, match="cannot be read here"):
        if paid_body:
            monkeypatch.setenv("ASMH_LEDGER_RUN", "reservation:exit-cp31-e07-2")
            monkeypatch.setattr(B, "acceptance_for", lambda run: {})
            B.test_one_protected_real_model_trial(*[None] * 6, monkeypatch)
        else:
            monkeypatch.setattr(K.TR, "key_file", lambda: tmp_path / "key")
            K.drive_trial(ledger_run="reservation:x", budget=1.0, state=tmp_path / "s", report_path=tmp_path / "r.json", producer=None, verifier=None,
                          policy_bundle=None, monkeypatch=monkeypatch, environment=None, plane=None, carry_of=None)
    assert not opened


def test_the_programs_limit_leaves_the_end_a_quarter_of_an_hour_before_every_jobs_own():
    jobs = yaml.safe_load((K.ROOT / ".github/workflows/real-model-trial.yml").read_text())["jobs"]
    assert min(float(j["timeout-minutes"]) for j in jobs.values()) * 60 - K.STOP_AFTER_JOB_START_S >= 900


CODE = """
import threading, time
from tests.dev.kvm_real_model_trial import OrderlyStop
t0 = time.monotonic()
try:
    with OrderlyStop({within}) as stop:
        threading.Thread(target=time.sleep, args=(3,)).start()
        time.sleep({work})
    print("went on", round(time.monotonic() - t0), stop.signals)
except KeyboardInterrupt as e:
    print("stopped", round(time.monotonic() - t0), stop.signals, stop.ending, e)
time.sleep(1.5)
print("the process lives on")
"""


@pytest.mark.parametrize("within, work, says", [
    (1.0, 30, "stopped 1 ['SIGTERM'] True stopped by its own time limit, 165 minutes after the job began"),
    (-60.0, 30, "stopped 1 ['SIGTERM'] True stopped by its own time limit, 165 minutes after the job began"),      # already past it
    (1.0, 0.2, "went on 0 []"),                                                                                  # it ended before: no late signal
    (None, 0.2, "went on 0 []")])
def test_the_trial_is_stopped_as_by_a_cancelled_job(within, work, says):
    r = subprocess.run([sys.executable, "-c", CODE.format(within=within, work=work)], cwd=K.ROOT, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and r.stdout.splitlines() == [says, "the process lives on"], (r.stdout, r.stderr[-800:])
