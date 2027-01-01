"""CR-0034 (owner decision 2026-12-22 01:25:29 UTC, "Your runner pmgarg"): the NFR-PF-01 "reference host" is the
owner's self-hosted runner pmgarg (labels self-hosted, linux, kvm, asmh-free); the measurement is the AT-NFR-PF-01 test
node run there by tools/pf01_reference.py (workflow .github/workflows/kvm-pf01-reference.yml) under a controlled-load
precondition, and tools/requirement_execution.py ingest-kvm binds such a run as a KVM record whose cell
kvm:kvm-pf01-reference:AT-NFR-PF-01 it re-derives from the receipt and the JUnit report (checkpoint 27 review,
CP27-03 / NFR-PF-01: an owner-named reference host with controlled contention; GitHub shared runners once gave p95
52.85 ms).

Synthetic /proc and /etc trees (tmp dirs) stand in for the host; a stub stands in for the pytest run; GitHub is
tests/dev/cp26_kvm_fake.FakeKVMGitHub. No network, no model provider."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import pf01_reference as PF  # noqa: E402
import requirement_execution as RE  # noqa: E402
from tests.dev.cp26_kvm_fake import FakeKVMGitHub, provenance  # noqa: E402
from tests.dev.test_cp24_requirement_map import Repo, _git  # noqa: E402

WF = "kvm-pf01-reference"
WF_FILE = ROOT / ".github/workflows/kvm-pf01-reference.yml"
CELL = f"kvm:{WF}:AT-NFR-PF-01"
SHA = "a" * 40
MOD, FN = PF.TEST_NODE.split("::")
CPUINFO = ("processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) E-2236 CPU @ 3.40GHz\n\n"
           "processor\t: 1\nmodel name\t: Intel(R) Xeon(R) E-2236 CPU @ 3.40GHz\n")
MEMINFO = "MemTotal:       32768000 kB\nMemFree:        20000000 kB\n"
OS_RELEASE = 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n'
ENV = {"RUNNER_NAME": "pmgarg"}
LINE = "concurrent policy decisions: 600, p50 {p50} ms, p95 {p95} ms, p99 {p99} ms"


# ----------------------------------------------------------------------------------------------------- fixtures
def fake_host(tmp: Path, load: str | None = "0.40 0.30 0.20 1/300 4242", procs: dict | None = None,
              visible: bool = True, cpuinfo: str | None = CPUINFO, meminfo: str | None = MEMINFO,
              os_release: str | None = OS_RELEASE) -> tuple[Path, Path]:
    """(proc, etc) of a synthetic host. procs: pid -> (comm, argv, ppid). The default process tree is this job's own:
    100 (the tool) <- 60 (bash) <- 50 (Runner.Worker) <- 40 (Runner.Listener) <- 1 (systemd)."""
    proc, etc = tmp / "proc", tmp / "etc"
    proc.mkdir(parents=True)
    etc.mkdir(parents=True)
    for name, text in (("loadavg", load), ("cpuinfo", cpuinfo), ("meminfo", meminfo)):
        if text is not None:
            (proc / name).write_text(text + ("\n" if name == "loadavg" else ""))
    if os_release is not None:
        (etc / "os-release").write_text(os_release)
    tree = {1: ("systemd", ["/sbin/init"], 0), 40: ("Runner.Listener", ["/home/r/bin/Runner.Listener", "run"], 1),
            50: ("Runner.Worker", ["/home/r/bin/Runner.Worker", "spawnclient", "3", "4"], 40),
            60: ("bash", ["/usr/bin/bash", "-e", "/home/r/_temp/x.sh"], 50),
            100: ("python", ["/w/.venv/bin/python", "-I", "-B", "tools/pf01_reference.py", "run"], 60)}
    tree.update(procs or {})
    for pid, (comm, argv, ppid) in tree.items():
        if pid == 1 and not visible:
            continue
        d = proc / str(pid)
        d.mkdir()
        (d / "comm").write_text(comm + "\n")
        (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
        (d / "stat").write_text(f"{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 4194560 0 0\n")
    return proc, etc


def junit_xml(outcomes: dict[str, str] | None = None) -> bytes:
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", name="pytest")
    for node, out in (outcomes if outcomes is not None else {PF.TEST_NODE: "passed"}).items():
        mod, fn = node.split("::")
        tc = ET.SubElement(suite, "testcase", classname=mod[:-3].replace("/", "."), name=fn, time="7.1")
        if out != "passed":
            ET.SubElement(tc, {"failed": "failure", "error": "error", "skipped": "skipped"}[out], message="x")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


class Measure:
    """Stands in for the pytest run: writes the JUnit report and returns (rc, stdout)."""

    def __init__(self, rc=0, text=LINE.format(p50="14.44", p95="26.78", p99="37.35"), outcomes=None):
        self.rc, self.text, self.outcomes, self.calls = rc, text, outcomes, 0

    def __call__(self, out: Path, root: Path):
        self.calls += 1
        (out / PF.JUNIT).write_bytes(junit_xml(self.outcomes))
        return self.rc, ".\n" + self.text + "\n1 passed in 6.27s\n"


def run(tmp: Path, measure=None, env=ENV, nproc=4, **host) -> tuple[int, dict, Measure]:
    proc, etc = fake_host(tmp, **host)
    m = measure or Measure()
    rc = PF.run(tmp / "out", root=ROOT, proc=proc, etc=etc, env=env, nproc=nproc, kernel="6.8.0-49-generic",
                python="3.12.13", self_pid=100, measure=m, commit=lambda r: SHA)
    return rc, json.loads((tmp / "out" / PF.RECEIPT).read_text()), m


# ------------------------------------------------------------------------------------------------- host facts
def test_host_facts_are_read_from_synthetic_proc_and_etc(tmp_path):
    proc, etc = fake_host(tmp_path)
    facts, problems = PF.host_facts(proc, etc, ENV, nproc=4, kernel="6.8.0-49-generic", python="3.12.13")
    assert problems == []
    assert facts == {"cpu_model": "Intel(R) Xeon(R) E-2236 CPU @ 3.40GHz", "mem_total_kb": 32768000,
                     "os_release": {"PRETTY_NAME": "Ubuntu 24.04.1 LTS", "VERSION_ID": "24.04", "ID": "ubuntu"},
                     "nproc": 4, "kernel": "6.8.0-49-generic", "python": "3.12.13", "runner_name": "pmgarg"}
    assert PF.read_loadavg(proc) == {"load1": 0.4, "load5": 0.3, "load15": 0.2, "runnable": 1, "entities": 300,
                                     "raw": "0.40 0.30 0.20 1/300 4242"}


@pytest.mark.parametrize("host,env,want", [
    ({"cpuinfo": None}, ENV, "cpuinfo unreadable"),
    ({"cpuinfo": "processor\t: 0\nvendor_id\t: x\n"}, ENV, "names no CPU model"),
    ({"meminfo": "MemFree: 1 kB\n"}, ENV, "has no MemTotal"),
    ({"os_release": "NAME=x\n"}, ENV, "has no PRETTY_NAME"),
    ({}, {"RUNNER_NAME": "pmgarg-paid"}, "is not the CR-0034 reference host 'pmgarg'"),
    ({}, {}, "runner None is not the CR-0034 reference host"),
])
def test_a_missing_host_fact_or_another_runner_is_refused_with_exit_3(tmp_path, host, env, want):
    rc, rec, m = run(tmp_path, env=env, **host)
    assert rc == PF.EXIT_REFUSED == 3 and m.calls == 0                   # the test was not run
    assert rec["verdict"] == "REFUSED" and rec["reasons"][0] == "host not under controlled load"
    assert any(want in r for r in rec["reasons"]), rec["reasons"]


@pytest.mark.parametrize("load", [None, "", "0.40 0.30", "high 0.30 0.20 1/300 4242"])
def test_an_absent_or_malformed_load_average_is_refused(tmp_path, load):
    rc, rec, m = run(tmp_path, load=load)
    assert rc == 3 and m.calls == 0 and rec["verdict"] == "REFUSED" and rec["load_before"] is None
    assert any("no load average" in r for r in rec["reasons"]), rec["reasons"]


# ---------------------------------------------------------------------------------------- the load precondition
def test_a_loaded_host_is_refused_with_exit_3_and_the_test_is_not_run(tmp_path):
    """1-minute load 2.01 on 4 CPUs exceeds 0.5 x nproc = 2.0: REFUSED, exit 3, fail closed, no measurement."""
    rc, rec, m = run(tmp_path, load="2.01 0.30 0.20 3/300 4242")
    assert rc == 3 and m.calls == 0
    assert rec["verdict"] == "REFUSED" and rec["p95"] is None and rec["n"] is None
    assert rec["controlled_load"]["max_load1"] == 2.0 and rec["load_before"]["load1"] == 2.01
    assert rec["reasons"] == ["host not under controlled load",
                              "1-minute load average 2.01 exceeds 0.5 x nproc = 2.0"]
    assert not (tmp_path / "out" / PF.JUNIT).exists()


def test_a_load_at_the_threshold_is_measured(tmp_path):
    rc, rec, m = run(tmp_path, load="2.00 0.30 0.20 1/300 4242")
    assert rc == 0 and m.calls == 1 and rec["verdict"] == "PASS"


@pytest.mark.parametrize("procs,visible,want", [
    ({200: ("firecracker", ["/usr/local/bin/firecracker", "--api-sock", "/tmp/a"], 1)}, True, "pid 200 (firecracker)"),
    ({201: ("jailer", ["/usr/local/bin/jailer", "--id", "x"], 1)}, True, "pid 201 (jailer)"),
    ({300: ("Runner.Worker", ["/home/p/bin/Runner.Worker", "spawnclient", "5", "6"], 41)}, True,
     "pid 300 (Runner.Worker): another GitHub Actions job on this host"),
    ({}, False, "the process table is not visible"),
])
def test_another_kvm_job_on_the_host_is_refused(tmp_path, procs, visible, want):
    rc, rec, m = run(tmp_path, procs=procs, visible=visible)
    assert rc == 3 and m.calls == 0 and rec["verdict"] == "REFUSED"
    assert any(r.startswith(want) for r in rec["controlled_load"]["contention_found"]), rec["controlled_load"]


def test_the_jobs_own_runner_worker_is_not_contention(tmp_path):
    proc, _ = fake_host(tmp_path)
    assert PF.ancestors(proc, 100) == {100, 60, 50, 40, 1}
    checked, found = PF.contention(proc, 100)
    assert found == [] and len(checked) == 3


# ---------------------------------------------------------------------------------------------------- verdicts
def test_pass_verdict_from_synthetic_pytest_output(tmp_path):
    rc, rec, m = run(tmp_path)
    assert rc == 0 and m.calls == 1
    assert rec["verdict"] == "PASS" and rec["reasons"] == []
    assert (rec["n"], rec["p50"], rec["p95"], rec["p99"]) == (600, 14.44, 26.78, 37.35)
    assert rec["bounds_ms"] == {"p95": 50.0, "p99": 250.0} and rec["test_node"] == PF.TEST_NODE
    assert rec["commit"] == SHA and rec["junit_outcome"] == "passed" and rec["pytest_rc"] == 0
    assert rec["load_before"]["load1"] == 0.4 and rec["load_after"]["load1"] == 0.4
    assert rec["host"]["runner_name"] == "pmgarg" and rec["controlled_load"]["refusals"] == []
    assert "concurrent policy decisions: 600" in (tmp_path / "out" / PF.LOG).read_text()


def test_what_the_cpus_did_is_recorded_and_decides_nothing(tmp_path):
    """A machine without any idle time is measured like every other: CR-0034 lists the reasons to refuse."""
    status, rec, _ = run(tmp_path / "unreadable")
    assert status == 0 and rec["machine_before"]["cpu_percent"] is None and len(rec["machine_after"]["fixed_work_ms"]) == 5
    a, b = (dict(zip(PF.CPU_KINDS, v, strict=True)) for v in ((10, 0, 10, 80, 0, 0, 0, 0), (110, 0, 10, 80, 0, 0, 0, 100)))
    assert PF.cpu_shares(a, b) == dict.fromkeys(PF.CPU_KINDS, 0.0) | {"user": 50.0, "steal": 50.0}
    assert PF.cpu_shares(a, a) is None and PF.cpu_shares(None, b) is None
    ticks = PF.cpu_ticks()
    assert set(ticks) == set(PF.CPU_KINDS) and ticks["idle"] > 0


@pytest.mark.parametrize("measure,why", [
    (Measure(text=LINE.format(p50="20.00", p95="52.85", p99="80.00")), "p95 52.85 ms is not under 50.0 ms"),
    (Measure(text=LINE.format(p50="20.00", p95="49.99", p99="250.00")), "p99 250.0 ms is not under 250.0 ms"),
    (Measure(text=LINE.format(p50="20.00", p95="50.00", p99="60.00")), "p95 50.0 ms is not under 50.0 ms"),
    (Measure(text=LINE.replace("600", "599").format(p50="1", p95="2", p99="3")), "599 decisions measured, not 600"),
    (Measure(rc=1), "pytest exited 1"),
    (Measure(outcomes={PF.TEST_NODE: "failed"}), "shows " + PF.TEST_NODE + " failed"),
    (Measure(outcomes={}), "shows " + PF.TEST_NODE + " absent"),
])
def test_fail_verdict_from_synthetic_pytest_output(tmp_path, measure, why):
    rc, rec, _ = run(tmp_path, measure=measure)
    assert rc == PF.EXIT_FAIL == 1 and rec["verdict"] == "FAIL"
    assert any(why in r for r in rec["reasons"]), rec["reasons"]


@pytest.mark.parametrize("text", [
    "",
    "1 passed in 6.27s",
    "concurrent policy decisions: 600, p50 14.44 ms, p95 abc ms, p99 37.35 ms",
    "concurrent policy decisions: 600, p50 14.44 ms, p95 26.78 ms",
    "concurrent policy decisions: 600, p50 1 ms, p95 2 ms, p99 3 ms\n"
    "concurrent policy decisions: 600, p50 1 ms, p95 2 ms, p99 3 ms",
    "xconcurrent policy decisions: 600, p50 1 ms, p95 2 ms, p99 3 ms",
])
def test_an_absent_malformed_or_repeated_latency_line_fails_closed(tmp_path, text):
    with pytest.raises(PF.LatencyLineError):
        PF.parse_latency(text)
    rc, rec, _ = run(tmp_path, measure=Measure(text=text))
    assert rc == PF.EXIT_UNREADABLE == 2 and rec["verdict"] == "FAIL"
    assert rec["p95"] is None and rec["n"] is None
    assert rec["reasons"][0].startswith("measurement unreadable (fail closed)")


def test_the_test_node_prints_the_line_the_tool_parses():
    """The tool parses the line the AT-NFR-PF-01 test prints (its f-string), and names that test node."""
    src = (ROOT / MOD).read_text()
    assert re.search(rf"^def {FN}\(", src, re.M)
    assert 'print(f"concurrent policy decisions: {len(lat)}, p50 {statistics.median(lat):.2f} ms, p95 {p95:.2f} ms, "' \
        in src and '"p99 {p99:.2f} ms")' in src
    assert PF.parse_latency(LINE.format(p50="14.44", p95="26.78", p99="37.35"))["p99"] == 37.35


# ------------------------------------------------------------------------------- the workflow and the ingestion
def _step_names(text: str) -> list[str]:
    return re.findall(r"(?m)^      - name: (.+?)\s*$", text)


def test_the_kvm_workflows_entry_names_steps_of_the_workflow_file():
    spec = RE.KVM_WORKFLOWS[WF]
    assert spec["job"] == "pf01-reference" and spec["junit"] == PF.JUNIT and spec["runner_name"] == "pmgarg"
    assert spec["receipt"] == (PF.RECEIPT, "PASS")
    text = WF_FILE.read_text()
    names = _step_names(text)
    for n in (spec["first_test_step"], *spec["report_steps"]):
        assert names.count(n) == 1, n
    first = names.index(spec["first_test_step"])
    assert names[:first] == ["Free runner cannot reach the paid runner's state (separation canary; no content read)",
                             "PF-01 reference tool present on this commit",
                             "KVM evidence provenance (CP25-06; the checkout's commit, tree and run, taken before any "
                             "test runs)"]
    assert names[first + 1:] == list(spec["report_steps"])
    body = text.split(f"- name: {spec['first_test_step']}", 1)[1].split("      - name:", 1)[0]
    assert "tools/pf01_reference.py run --out \"$RUNNER_TEMP/kvm-results\"" in body
    for n in spec["report_steps"]:
        assert "if: always() && steps.tool.outputs.present == 'true'" in text.split(f"- name: {n}", 1)[1][:80]
    assert re.search(r"(?m)^name: kvm-pf01-reference$", text)             # provenance asmh.github_workflow == WF
    assert f"\n  {spec['job']}:\n" in text and "name: kvm-results-kvm-pf01-reference" in text
    assert "runs-on: [self-hosted, linux, kvm, asmh-free, pf01-ref]" in text and "if: github.repository == 'pmgarg/asmh'" in text
    on = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    assert set(re.findall(r"(?m)^  ([a-z_]+):", on)) == {"push", "workflow_dispatch"}   # never pull_request
    assert "permissions:\n  contents: read\n" in text
    assert 'branches: ["phase1/ws-exit-*"]' in text and "workflow_dispatch:" in text
    role = (ROOT / ".github/workflows/kvm-role-sandbox.yml").read_text()
    pins = set(re.findall(r"uses: (\S+@[0-9a-f]{40})", text))
    assert pins and pins <= set(re.findall(r"uses: (\S+@[0-9a-f]{40})", role))
    assert "${{ secrets." not in text


def test_the_tool_and_the_ingestion_use_the_same_cr0034_values():
    assert (RE.PF01_NODE, RE.PF01_BOUNDS_MS, RE.PF01_N, RE.PF01_LOAD_FACTOR, RE.PF01_FORMAT, RE.PF01_CR) == \
        (PF.TEST_NODE, PF.BOUNDS_MS, PF.EXPECTED_N, PF.LOAD_FACTOR, PF.FORMAT, PF.CR)
    assert RE.KVM_WORKFLOWS[WF]["runner_name"] == PF.REFERENCE_RUNNER == "pmgarg"


def test_cr0031_allow_list_still_holds_and_never_excludes_a_pf01_failure():
    """Adding the workflow does not void CR-0031's allow-list (it names exactly its three workflows), and a failed
    kvm-pf01-reference execution, even one that failed in the separation canary, always counts against its cells."""
    allow, why = RE.kvm_precondition_allow_list()
    assert why is None and WF not in allow["workflows"]
    spec = RE.KVM_WORKFLOWS[WF]
    names = _step_names(WF_FILE.read_text())
    steps = [{"number": i + 1, "name": n, "status": "completed",
              "conclusion": "failure" if i == 0 else "success" if n in spec["report_steps"] else "skipped",
              "started_at": "t", "completed_at": "t"} for i, n in enumerate(names)]
    j = {"conclusion": "failure", "steps": steps}
    assert RE.kvm_stage(WF, j)[0] == "PRECONDITION_FAILED"
    assert RE.kvm_precondition_exclusion(WF, {"attempt": 1}, j) is None


def _receipt(**over) -> dict:
    rec = {"format": PF.FORMAT, "cr": PF.CR, "commit": SHA, "test_node": PF.TEST_NODE, "reference_runner": "pmgarg",
           "host": {"cpu_model": "Intel(R) Xeon(R) E-2236", "nproc": 4, "mem_total_kb": 32768000,
                    "os_release": {"PRETTY_NAME": "Ubuntu 24.04.1 LTS"}, "kernel": "6.8.0", "python": "3.12.13",
                    "runner_name": "pmgarg"},
           "controlled_load": {"load_factor": 0.5, "max_load1": 2.0, "checked": [], "contention_found": [],
                               "refusals": []},
           "load_before": {"load1": 0.4}, "load_after": {"load1": 1.1}, "bounds_ms": {"p95": 50.0, "p99": 250.0},
           "expected_n": 600, "n": 600, "p50": 14.4, "p95": 26.8, "p99": 37.4, "pytest_rc": 0,
           "junit": PF.JUNIT, "junit_outcome": "passed", "verdict": "PASS", "reasons": []}
    for k, v in over.items():
        if "." in k:
            a, b = k.split(".")
            rec[a] = dict(rec[a], **{b: v})
        else:
            rec[k] = v
    return rec


def _members(rec: dict | None = None, junit: bytes | None = None, commit: str = SHA, tree: str = "t" * 40,
             run_id: int = 51000000001) -> dict[str, bytes]:
    return {"provenance.json": provenance(commit, tree, run_id, workflow=WF),
            PF.RECEIPT: json.dumps(rec or _receipt(commit=commit)).encode(),
            PF.JUNIT: junit_xml() if junit is None else junit, PF.LOG: b"concurrent policy decisions: 600\n"}


def test_kvm_cells_of_a_genuine_reference_run():
    cells, receipts = RE.kvm_cells(WF, _members(), SHA, ROOT)
    assert cells == {CELL: "passed", f"kvm:{WF}:verdict": "passed"}
    assert receipts[PF.RECEIPT]["verdict"] == "PASS"


@pytest.mark.parametrize("over,want", [
    ({"verdict": "FAIL"}, "verdict 'FAIL' is not 'PASS'"),
    ({"p95": 52.85}, "do not meet the bounds"),                           # a PASS verdict that is not its own
    ({"p99": 250.0}, "do not meet the bounds"),
    ({"n": 599}, "600 decisions"),
    ({"pytest_rc": 1}, "do not meet the bounds"),
    ({"load_before": {"load1": 2.5}}, "not under controlled load"),
    ({"controlled_load.contention_found": ["pid 9 (firecracker)"]}, "not under controlled load"),
    ({"controlled_load.refusals": ["x"]}, "not under controlled load"),
    ({"controlled_load.load_factor": 2.0}, "not under controlled load"),
    ({"host.runner_name": "ubuntu-24.04"}, "not the reference host 'pmgarg'"),
    ({"host.cpu_model": None}, "every host fact"),
    ({"host.os_release": {}}, "every host fact"),
    ({"test_node": "tests/dev/test_policy_engine.py::test_nfr_pf_01_latency_p95_under_50ms"}, "measures"),
    ({"commit": "b" * 40}, "names commit bbbbbbbbbbbb"),                  # OLDER COPY: another commit's receipt
    ({"format": "asmh-pf01-reference/0"}, "is not a asmh-pf01-reference/1 receipt"),
])
def test_a_receipt_that_does_not_show_the_cr0034_measurement_is_refused(over, want):
    with pytest.raises(RE.KVMRefused, match=re.escape(want)):
        RE.kvm_cells(WF, _members(_receipt(**over)), SHA, ROOT)


@pytest.mark.parametrize("members,want", [
    ({PF.JUNIT: junit_xml({PF.TEST_NODE: "failed"})}, "not exactly"),
    ({PF.JUNIT: junit_xml({PF.TEST_NODE: "skipped"})}, "not exactly"),
    ({PF.JUNIT: junit_xml({PF.TEST_NODE: "passed", "tests/dev/test_at_policy_runtime.py::"
                           "test_at_fr_rt_05_resume_impossible_and_lease_expiry_restart_from_the_checkpointed_workspace":
                           "passed"})}, "not exactly"),
    ({PF.JUNIT: b""}, "is not a JUnit report"),                              # EMPTY
    ({PF.JUNIT: None}, "missing member pf01-reference.xml"),                 # ABSENT
    ({PF.RECEIPT: None}, "missing member pf01-reference.json"),              # ABSENT
    ({PF.RECEIPT: b""}, "is not a JSON report"),                             # EMPTY
])
def test_a_missing_empty_or_foreign_report_is_refused(members, want):
    m = _members()
    for k, v in members.items():
        if v is None:
            del m[k]
        else:
            m[k] = v
    with pytest.raises(RE.KVMRefused, match=re.escape(want)):
        RE.kvm_cells(WF, m, SHA, ROOT)


def test_a_receipt_under_another_path_is_not_read():
    """ALTERNATE PATH: the receipt in a sub-directory (or the role sandbox's receipt path) is not the receipt."""
    m = _members()
    m["sub/" + PF.RECEIPT] = m.pop(PF.RECEIPT)
    with pytest.raises(RE.KVMRefused, match="missing member pf01-reference.json"):
        RE.kvm_cells(WF, m, SHA, ROOT)


# ------------------------------------------------------------------------------------- ingest-kvm end to end
RUN = 51000000001


@pytest.fixture
def repo(tmp_path, monkeypatch):
    r = Repo(tmp_path / "r", monkeypatch)
    (r.root / MOD).write_text(f"def {FN}():\n    assert True\n", encoding="utf-8")
    r.commit("the AT-NFR-PF-01 node")
    return r


def _gh(repo, runner_name="pmgarg", members=None, zip_bytes=None) -> tuple[FakeKVMGitHub, str]:
    c = _git(repo.root, "rev-parse", "HEAD")
    tree = _git(repo.root, "rev-parse", c + "^{tree}")
    gh = FakeKVMGitHub()
    gh.add_kvm_run(RUN, c, workflow=WF, job_name="pf01-reference", runner_name=runner_name)
    gh.add_kvm_artifact(RUN, members or _members(_receipt(commit=c), commit=c, tree=tree), zip_bytes=zip_bytes)
    return gh, c


def _ingest(repo, gh, c) -> str | None:
    try:
        RE.ingest_kvm(RUN, root=repo.root, record_path=repo.root / "exec.json", fetch=gh, candidate=c)
        return None
    except RE.CIRefused as ex:
        return str(ex)


def test_ingest_kvm_binds_a_reference_run_on_pmgarg(repo):
    gh, c = _gh(repo)
    assert _ingest(repo, gh, c) is None
    [rec] = json.loads((repo.root / "exec.json").read_text())["records"]
    k = rec["kvm"]
    assert rec["source"] == "KVM" and rec["commit"] == c and k["workflow"] == ".github/workflows/kvm-pf01-reference.yml"
    assert k["runner_name"] == "pmgarg" and k["job_name"] == "pf01-reference"
    assert k["artifact_name"] == "kvm-results-kvm-pf01-reference"
    assert rec["nodes"] == {CELL: "passed", f"kvm:{WF}:verdict": "passed"}
    out = RE.verify_ci(root=repo.root, record_path=repo.root / "exec.json", fetch=gh, download=True)
    assert [p for p in out["problems"] if "kvm-" in p] == [] and out["checked_kvm"] == 1, out


def test_ingest_kvm_refuses_a_reference_run_on_another_runner(repo):
    """ALTERNATE ROOT: the same receipt from another KVM runner (GitHub's job listing names it) is no NFR-PF-01
    evidence, even with the receipt's own runner name edited to pmgarg."""
    gh, c = _gh(repo, runner_name="pmgarg-2")
    why = _ingest(repo, gh, c)
    assert why and "not the kvm-pf01-reference reference host 'pmgarg'" in why, why
    assert not json.loads((repo.root / "exec.json").read_text()).get("records") \
        if (repo.root / "exec.json").exists() else True


def test_ingest_kvm_refuses_a_receipt_altered_inside_the_artifact(repo):
    """ALTERED WITH ITS OWN METADATA: a receipt edited to PASS and re-zipped no longer hashes to GitHub's digest."""
    from tests.dev.cp26_kvm_fake import zip_members
    c = _git(repo.root, "rev-parse", "HEAD")
    tree = _git(repo.root, "rev-parse", c + "^{tree}")
    real = _members(_receipt(commit=c, p95=52.85, verdict="FAIL"), commit=c, tree=tree)
    gh, _ = _gh(repo, members=real)
    forged = dict(real, **{PF.RECEIPT: json.dumps(_receipt(commit=c)).encode()})
    aid = next(iter(gh.artifacts))
    gh.zips[aid] = zip_members(forged)                                   # GitHub's digest stays the real zip's
    assert gh.artifacts[aid]["digest"] != "sha256:" + hashlib.sha256(gh.zips[aid]).hexdigest()
    why = _ingest(repo, gh, c)
    assert why and "differs from the digest GitHub reports" in why, why


def test_the_requirement_map_row_names_the_reference_cell_and_stays_partial():
    m = json.loads((ROOT / "candidates/integration/phase1-requirement-map.json").read_text())
    [at] = [a for r in m["rows"] if r["requirement"] == "NFR-PF-01" for a in r["acceptance_tests"]]
    node = next(n for n in at["nodes"] if n["id"] == CELL)
    assert node["basis"] == "KVM_CELL" and node["level"] == "REAL" and "CR-0034" in node["reason"]
    assert at["builder_verdict"] == "PARTIAL" and at["independent_verdict"] is None
    assert "CR-0034" in at["verdict_reason"] and "kvm-pf01-reference" in at["verdict_reason"]
