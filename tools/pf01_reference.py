#!/usr/bin/env python3
"""NFR-PF-01 reference-host measurement (CR-0034, owner-approved 2026-12-22 01:25:29 UTC, "Your runner pmgarg").

  pf01_reference.py run --out DIR

The SRS NFR-PF-01 "reference host" is the owner's self-hosted runner `pmgarg` (labels self-hosted, linux, kvm,
asmh-free), and the measurement is exactly one pytest node, AT-NFR-PF-01's load test (TEST_NODE: 4 concurrent callers,
600 decisions of the phase 1 bundle through the engine and its durable SQLite decision log, wall time per decide(), no
warm-up discarded), run there by .github/workflows/kvm-pf01-reference.yml under a controlled-load precondition.
GitHub-hosted CI results of the same test are regression signals only, never NFR-PF-01 evidence.

What it does, in order (every step's result goes into DIR/pf01-reference.json, also when it refuses):

1. host facts: CPU model (/proc/cpuinfo `model name`), nproc (CPUs this process may run on, what `nproc` prints),
   total memory (/proc/meminfo MemTotal), OS release (/etc/os-release PRETTY_NAME, ID, VERSION_ID), kernel (uname -r),
   python version, runner name ($RUNNER_NAME), commit (git rev-parse HEAD); /proc/loadavg before the test.
2. controlled-load precondition (CR-0034), fail closed: REFUSED, exit 3, "host not under controlled load", the test is
   not run, when any of these holds:
   * a host fact is missing or unreadable, or $RUNNER_NAME is not REFERENCE_RUNNER;
   * the 1-minute load average at start exceeds LOAD_FACTOR x nproc (0.5 x nproc);
   * the process table is not fully visible (/proc/1 unreadable: hidepid or another PID namespace), so the next two
     checks could not see other jobs;
   * another GitHub Actions job runs on this host: a `Runner.Worker` process that is not an ancestor of this process
     (one runner instance runs one job at a time; another worker is another runner's job, e.g. the asmh-paid runner's);
   * a `firecracker` or `jailer` process runs on this host (another KVM job's microVMs).
   Not checked (residuals named in CR-0034): load from other VMs on a hypervisor (steal), processes in other PID
   namespaces when /proc/1 is visible, CPU frequency / thermal state. A workflow concurrency group alone is not relied
   on: it serialises this workflow only, never the other KVM workflows or the paid runner on the same machine.
3. runs `python -m pytest -q -s -p no:cacheprovider --junitxml DIR/pf01-reference.xml TEST_NODE` (stdout kept in
   DIR/pf01-reference.log) and parses the test's printed line
   `concurrent policy decisions: N, p50 X ms, p95 Y ms, p99 Z ms` (exactly once, else the measurement is unreadable);
4. /proc/loadavg after; what the CPUs did before, during and after, and the time of a fixed piece of computing before and
   after (recorded only); verdict PASS only when pytest exited 0, the JUnit report shows TEST_NODE passed, the line was
   read once, N == 600, p95 < 50 ms and p99 < 250 ms (the test's own bounds, BOUNDS_MS); otherwise FAIL.

Exit status: 0 PASS, 1 FAIL (measured, a bound or the test failed), 2 FAIL (latency line absent / malformed /
repeated: fail closed), 3 REFUSED (precondition). tools/requirement_execution.py ingest-kvm re-derives the verdict from
the receipt and the JUnit report and binds it to GitHub's runner name for the job. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
FORMAT = "asmh-pf01-reference/1"
CR = "CR-0034"
TEST_NODE = ("tests/dev/test_at_policy_runtime.py::"
             "test_at_nfr_pf_01_concurrent_load_on_the_phase1_bundle_meets_p95_and_p99")
REFERENCE_RUNNER = "pmgarg"
LOAD_FACTOR = 0.5
BOUNDS_MS = {"p95": 50.0, "p99": 250.0}
EXPECTED_N = 600
RECEIPT = "pf01-reference.json"
JUNIT = "pf01-reference.xml"
LOG = "pf01-reference.log"
EXIT_PASS, EXIT_FAIL, EXIT_UNREADABLE, EXIT_REFUSED = 0, 1, 2, 3
PYTEST_TIMEOUT_S = 900
LATENCY_LINE = re.compile(r"(?m)^concurrent policy decisions: (\d+), p50 (\d+(?:\.\d+)?) ms, "
                          r"p95 (\d+(?:\.\d+)?) ms, p99 (\d+(?:\.\d+)?) ms\s*$")
CONTENDERS = {"firecracker": "a Firecracker microVM (another KVM job)", "jailer": "a Firecracker jailer (another KVM "
              "job)", "Runner.Worker": "another GitHub Actions job on this host"}
REFUSED_MSG = "host not under controlled load"
CPU_KINDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
FIXED_WORK = 300_000


class HostFactError(ValueError):
    """A host fact is absent or unreadable (the precondition then refuses)."""


class LatencyLineError(ValueError):
    """The test's latency line is absent, malformed or printed more than once."""


# ------------------------------------------------------------------------------------------------------ host facts
def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError as ex:
        raise HostFactError(f"{p} unreadable ({ex.__class__.__name__})") from None


def read_loadavg(proc: Path = Path("/proc")) -> dict:
    """/proc/loadavg as {load1, load5, load15, runnable, entities}; HostFactError when absent or malformed."""
    text = _read(proc / "loadavg").strip()
    m = re.fullmatch(r"(\d+\.\d+) (\d+\.\d+) (\d+\.\d+) (\d+)/(\d+) \d+", text)
    if not m:
        raise HostFactError(f"{proc / 'loadavg'} is not a load average line ({text[:60]!r})")
    return {"load1": float(m.group(1)), "load5": float(m.group(2)), "load15": float(m.group(3)),
            "runnable": int(m.group(4)), "entities": int(m.group(5)), "raw": text}


def cpu_ticks(proc: Path = Path("/proc")) -> dict | None:
    """The machine's CPU time since boot by kind (the `cpu` line of /proc/stat), or None when it cannot be read."""
    try:
        words = (proc / "stat").read_text(encoding="utf-8").split("\n", 1)[0].split()
        return dict(zip(CPU_KINDS, map(int, words[1:9]), strict=True)) if words[0] == "cpu" else None
    except (OSError, ValueError, IndexError):
        return None


def cpu_shares(before: dict | None, after: dict | None) -> dict | None:
    """What the CPUs did between two readings, in percent by kind."""
    if not before or not after or (total := sum(after.values()) - sum(before.values())) <= 0:
        return None
    return {k: round(100 * (after[k] - before[k]) / total, 1) for k in CPU_KINDS}


def machine_now(proc: Path = Path("/proc")) -> dict:
    """RECORDED ONLY, never a reason to refuse or to pass (CR-0034 lists the reasons): what the CPUs do in one second
    without this tool's work, and how long a fixed piece of computing takes, five times."""
    first = cpu_ticks(proc)
    if first:
        time.sleep(1.0)
    shares, took = cpu_shares(first, cpu_ticks(proc)), []
    for _ in range(5):
        t0 = time.perf_counter()
        sum(i * i for i in range(FIXED_WORK))
        took.append(round((time.perf_counter() - t0) * 1000, 1))
    return {"cpu_percent": shares, "fixed_work_ms": took}


def cpu_model(proc: Path = Path("/proc")) -> str:
    for line in _read(proc / "cpuinfo").splitlines():
        k, sep, v = line.partition(":")
        if sep and k.strip() == "model name" and v.strip():
            return v.strip()
    raise HostFactError(f"{proc / 'cpuinfo'} names no CPU model")


def mem_total_kb(proc: Path = Path("/proc")) -> int:
    m = re.search(r"(?m)^MemTotal:\s+(\d+) kB\s*$", _read(proc / "meminfo"))
    if not m:
        raise HostFactError(f"{proc / 'meminfo'} has no MemTotal")
    return int(m.group(1))


def os_release(etc: Path = Path("/etc")) -> dict:
    out = {}
    for line in _read(etc / "os-release").splitlines():
        k, sep, v = line.partition("=")
        if sep and k in ("PRETTY_NAME", "ID", "VERSION_ID"):
            out[k] = v.strip().strip('"').strip("'")
    if not out.get("PRETTY_NAME"):
        raise HostFactError(f"{etc / 'os-release'} has no PRETTY_NAME")
    return out


def host_facts(proc: Path = Path("/proc"), etc: Path = Path("/etc"), env: dict | None = None,
               nproc: int | None = None, kernel: str | None = None, python: str | None = None) -> tuple[dict, list]:
    """(facts, problems): every fact CR-0034 records; a fact that cannot be read is None and named in problems."""
    env = os.environ if env is None else env
    facts: dict = {}
    problems: list[str] = []
    for key, fn in (("cpu_model", lambda: cpu_model(proc)), ("mem_total_kb", lambda: mem_total_kb(proc)),
                    ("os_release", lambda: os_release(etc))):
        try:
            facts[key] = fn()
        except HostFactError as ex:
            facts[key] = None
            problems.append(str(ex))
    n = nproc if nproc is not None else len(os.sched_getaffinity(0))
    facts["nproc"] = n if isinstance(n, int) and n > 0 else None
    if facts["nproc"] is None:
        problems.append(f"nproc {n!r} is not a positive CPU count")
    facts["kernel"] = kernel if kernel is not None else platform.release()
    facts["python"] = python if python is not None else platform.python_version()
    for k in ("kernel", "python"):
        if not facts[k]:
            problems.append(f"no {k} version")
    facts["runner_name"] = env.get("RUNNER_NAME") or None
    if facts["runner_name"] != REFERENCE_RUNNER:
        problems.append(f"runner {facts['runner_name']!r} is not the CR-0034 reference host {REFERENCE_RUNNER!r}")
    return facts, problems


# ------------------------------------------------------------------------------------------------------ contention
def _ppid(proc: Path, pid: int) -> int | None:
    try:
        stat = (proc / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
        return int(stat.rsplit(")", 1)[1].split()[1])
    except (OSError, IndexError, ValueError):
        return None


def ancestors(proc: Path, pid: int) -> set[int]:
    """pid and every ancestor up to init (the job's own Runner.Worker is one)."""
    out, cur = set(), pid
    while cur and cur not in out:
        out.add(cur)
        cur = _ppid(proc, cur)
    return out


def contention(proc: Path = Path("/proc"), self_pid: int | None = None) -> tuple[list[str], list[str]]:
    """(checked, found): what the scan looked at, and every other job's process it found (each a refusal reason)."""
    self_pid = os.getpid() if self_pid is None else self_pid
    checked = ["process table visible (/proc/1/stat readable)", "no Runner.Worker outside this job's ancestry",
               "no firecracker / jailer process"]
    try:
        (proc / "1" / "stat").read_bytes()
    except OSError:
        return checked, ["the process table is not visible (/proc/1 unreadable: hidepid or another PID namespace): "
                         "other jobs cannot be ruled out"]
    mine = ancestors(proc, self_pid)
    found = []
    try:
        pids = sorted(int(p.name) for p in proc.iterdir() if p.name.isdigit())
    except OSError:
        return checked, [f"{proc} cannot be listed"]
    for pid in pids:
        if pid in mine:
            continue
        try:
            comm = (proc / str(pid) / "comm").read_text(encoding="utf-8", errors="replace").strip()
            argv = (proc / str(pid) / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue                                        # exited during the scan
        names = {comm} | {os.path.basename(a.decode("utf-8", "replace")) for a in argv[:2] if a}
        for name, what in CONTENDERS.items():
            if name in names:
                found.append(f"pid {pid} ({name}): {what}")
                break
    return checked, found


def precondition(facts: dict, fact_problems: list, load: dict | None, load_problem: str | None,
                 found: list) -> tuple[float | None, list[str]]:
    """(the load threshold, refusal reasons); no reasons: the host is under controlled load (CR-0034)."""
    reasons = list(fact_problems)
    limit = round(LOAD_FACTOR * facts["nproc"], 3) if facts.get("nproc") else None
    if load is None:
        reasons.append(f"no load average ({load_problem})")
    elif limit is None:
        reasons.append("no CPU count to compare the load average with")
    elif load["load1"] > limit:
        reasons.append(f"1-minute load average {load['load1']} exceeds {LOAD_FACTOR} x nproc = {limit}")
    reasons.extend(found)
    return limit, reasons


# ------------------------------------------------------------------------------------------------ the measurement
def parse_latency(text: str) -> dict:
    """{n, p50, p95, p99} from the test's one printed line; LatencyLineError when absent, malformed or repeated."""
    hits = LATENCY_LINE.findall(text or "")
    if len(hits) != 1:
        raise LatencyLineError(f"the latency line appears {len(hits)} times (want exactly once)" if hits else
                               "no well-formed latency line `concurrent policy decisions: N, p50 X ms, p95 Y ms, "
                               "p99 Z ms` in the test output")
    n, p50, p95, p99 = hits[0]
    return {"n": int(n), "p50": float(p50), "p95": float(p95), "p99": float(p99)}


def junit_outcome(path: Path, node: str = TEST_NODE) -> str:
    """passed / failed / error / skipped of `node` in a pytest JUnit report; absent / unreadable / ambiguous else."""
    mod, _, name = node.partition("::")
    cls = mod[:-3].replace("/", ".") if mod.endswith(".py") else mod
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return "unreadable"
    cases = [tc for tc in root.iter("testcase") if tc.get("classname") == cls and tc.get("name") == name]
    if len(cases) != 1:
        return "absent" if not cases else "ambiguous"
    tc = cases[0]
    for tag, out in (("failure", "failed"), ("error", "error"), ("skipped", "skipped")):
        if tc.find(tag) is not None:
            return out
    return "passed"


def judge(rc: int | None, outcome: str, text: str) -> tuple[str, int, dict | None, list[str]]:
    """(verdict PASS|FAIL, exit status, latency or None, reasons) of one measurement."""
    reasons = []
    try:
        lat = parse_latency(text)
    except LatencyLineError as ex:
        return "FAIL", EXIT_UNREADABLE, None, [f"measurement unreadable (fail closed): {ex}"]
    if rc != 0:
        reasons.append(f"pytest exited {rc}")
    if outcome != "passed":
        reasons.append(f"the JUnit report shows {TEST_NODE} {outcome}")
    if lat["n"] != EXPECTED_N:
        reasons.append(f"{lat['n']} decisions measured, not {EXPECTED_N}")
    if not lat["p95"] < BOUNDS_MS["p95"]:
        reasons.append(f"p95 {lat['p95']} ms is not under {BOUNDS_MS['p95']} ms")
    if not lat["p99"] < BOUNDS_MS["p99"]:
        reasons.append(f"p99 {lat['p99']} ms is not under {BOUNDS_MS['p99']} ms")
    return ("FAIL", EXIT_FAIL, lat, reasons) if reasons else ("PASS", EXIT_PASS, lat, [])


def _commit(root: Path) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True,
                             timeout=30, check=False).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return out if re.fullmatch(r"[0-9a-f]{40}", out) else None


def _pytest(out: Path, root: Path) -> tuple[int | None, str]:
    base = Path(tempfile.mkdtemp(prefix="pf01-"))
    env = dict(os.environ, PYTHONPATH=str(root))
    cmd = [sys.executable, "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider", f"--junitxml={out / JUNIT}",
           f"--basetemp={base / 't'}", TEST_NODE]
    try:
        r = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, timeout=PYTEST_TIMEOUT_S,
                           check=False)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired as ex:
        text = ex.stdout.decode("utf-8", "replace") if isinstance(ex.stdout, bytes) else (ex.stdout or "")
        return None, text + f"\n[pf01_reference] pytest timed out after {PYTEST_TIMEOUT_S} s\n"
    finally:
        shutil.rmtree(base, ignore_errors=True)


def run(out: Path, root: Path = ROOT, proc: Path = Path("/proc"), etc: Path = Path("/etc"), env: dict | None = None,
        nproc: int | None = None, kernel: str | None = None, python: str | None = None, self_pid: int | None = None,
        measure: Callable[[Path, Path], tuple[int | None, str]] = _pytest,
        commit: Callable[[Path], str | None] = _commit) -> int:
    """Measure once and write DIR/pf01-reference.json; the exit status (see the module docstring)."""
    out.mkdir(parents=True, exist_ok=True)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    facts, fact_problems = host_facts(proc, etc, env, nproc, kernel, python)
    try:
        load, load_problem = read_loadavg(proc), None
    except HostFactError as ex:
        load, load_problem = None, str(ex)
    checked, found = contention(proc, self_pid)
    limit, refusals = precondition(facts, fact_problems, load, load_problem, found)
    rec = {"format": FORMAT, "cr": CR, "commit": commit(root), "test_node": TEST_NODE, "host": facts,
           "reference_runner": REFERENCE_RUNNER,
           "controlled_load": {"load_factor": LOAD_FACTOR, "max_load1": limit, "checked": checked,
                               "contention_found": found, "refusals": refusals},
           "load_before": load, "load_after": None,
           "machine_before": None, "machine_during": None, "machine_after": None, "bounds_ms": dict(BOUNDS_MS), "expected_n": EXPECTED_N,
           "n": None, "p50": None, "p95": None, "p99": None, "pytest_rc": None, "junit": None,
           "junit_outcome": None, "started_at": started}
    if rec["commit"] is None:
        refusals.append("the checkout's commit cannot be read")
    if refusals:
        rec.update(verdict="REFUSED", reasons=[REFUSED_MSG] + refusals,
                   finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        _write(out, rec)
        print(f"refused: {REFUSED_MSG} (fail closed; the test was not run): " + "; ".join(refusals), file=sys.stderr)
        return EXIT_REFUSED
    rec["machine_before"], ticks = machine_now(proc), cpu_ticks(proc)
    rc, text = measure(out, root)
    rec["machine_during"] = {"cpu_percent": cpu_shares(ticks, cpu_ticks(proc))}
    (out / LOG).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    outcome = junit_outcome(out / JUNIT)
    verdict, status, lat, reasons = judge(rc, outcome, text)
    try:
        rec["load_after"] = read_loadavg(proc)
    except HostFactError as ex:
        rec["load_after"] = {"problem": str(ex)}
    rec["machine_after"] = machine_now(proc)                     # after load_after: its own work must not count there
    rec.update(lat or {}, pytest_rc=rc, junit=JUNIT if (out / JUNIT).is_file() else None, junit_outcome=outcome,
               verdict=verdict, reasons=reasons, finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    _write(out, rec)
    print(f"NFR-PF-01 reference host {facts['runner_name']}: {verdict}"
          + (f" (n {lat['n']}, p50 {lat['p50']} ms, p95 {lat['p95']} ms, p99 {lat['p99']} ms)" if lat else "")
          + ("" if not reasons else ": " + "; ".join(reasons)))
    return status


def _write(out: Path, rec: dict) -> None:
    (out / RECEIPT).write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="check the controlled-load precondition, measure once, write the receipt")
    r.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    return run(a.out)


if __name__ == "__main__":
    sys.exit(main())
