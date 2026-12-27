"""S1.9.7 Z3 verification controller isolation: runtime CHK-12 (every container checked against its trust-zone profile
before it runs), the candidate_blackbox profile, the trusted in-process runner against result-forging candidates, a
filesystem/process scan with a positive control, and no route from any candidate profile to a signing service.
Execution tests use the real isolated executor (Docker + runner image) and never skip in CI (ASMH_REQUIRE_GRADER)."""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from asmh.core import handback as HANDBACK
from asmh.core.api import PolicyDenied
from asmh.verify import isolation as ISO
from asmh.verify import service as SVC
from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore
from asmh.verify.service import DockerExecutor, VerifierService

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_verify_service as TVS  # noqa: E402

needs_grader = TVS.needs_grader
ROOT = Path(__file__).resolve().parents[2]
C1, C2 = TVS.C1, TVS.C2
BAD_MUL = TVS.GOOD.replace("a * b", "a + b")


def _store(entries):
    """entries: (criterion, body, obligation id, mode)"""
    s = ProtectedTestStore(TVS.PROJECT, lambda: "2026-12-12T10:00:00Z")
    crits = sorted({c for c, *_ in entries})
    for crit, body, oid, mode in entries:
        rec = TVS.ptest(crit, body, oid)
        rec["mode"] = mode
        s.admit(CONTROLLER, rec, body, critical=False, approved_criteria=crits,
                obligation={"id": oid, "criteria": [crit], "contract": {"polarity": "POSITIVE"}})
    return s


def _verify(tmp_path, calc, st, extra=None, **kw):
    repo, sha = TVS.make_repo(tmp_path, calc, extra)
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), st, tmp_path / "work")
    return svc.verify(repo=repo, commit=sha, plan=TVS.plan(**kw), builder=TVS.BUILDER, candidate_run="run_a",
                      verifying_run="run_v")


def _l2(r):
    return {x.obligation_id: (x.outcome, x.failure_class) for x in r.results if x.level == 2}


# ------------------------------------------------------------------ runtime CHK-12 (pure)
WS, OUT, PROT = "/tmp/x/ws", "/tmp/x/out", "/tmp/x/prot"
BASE = ["docker", "run", "--stop-timeout", "1"]
TAIL = ["-w", "/ws", "-e", "PYTHONHASHSEED=0", "-e", "HOME=/tmp", "img", "timeout", "-s", "KILL", "5", "python"]


def inproc_argv(flags=SVC.IN_PROCESS_FLAGS, mounts=None):
    # owner decision 8 (FR-VR-14): the candidate is mounted read-only in every candidate profile
    m = mounts if mounts is not None else ["-v", f"{WS}:/ws:ro", "-v", f"{OUT}:/out", "-v", f"{PROT}:/protected:ro",
                                           "-v", "/x/inproc_runner.py:/runner/inproc_runner.py:ro"]
    return [*BASE, *flags, *m, *TAIL]


def build_argv(flags=SVC.ISOLATION_FLAGS, mounts=("-v", f"{WS}:/ws:ro", "-v", f"{OUT}:/out")):   # decision 8: ro + output folder
    return [*BASE, *flags, *mounts, *TAIL]


def bb_argv(net="asmh-vb-1", mounts=("-v", f"{WS}:/ws:ro"), extra=()):
    return ["docker", "run", "-d", "--name", "c", "--network", net, *SVC.BLACKBOX_FLAGS, *extra, *mounts, *TAIL]


def test_executor_argv_conform_to_their_profiles():
    assert ISO.problems(inproc_argv(), "candidate_in_process") == []
    assert ISO.problems(build_argv(), "candidate_build") == []
    assert ISO.problems(build_argv(mounts=("-v", f"{WS}:/ws:ro", "-v", f"{OUT}:/out")), "candidate_own_tests") == []
    assert ISO.problems(bb_argv(), "candidate_blackbox", internal_networks={"asmh-vb-1"}) == []


@pytest.mark.parametrize("profile,argv,why", [
    ("candidate_build", build_argv(flags=("--privileged",) + SVC.ISOLATION_FLAGS), "privileged"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS[:1] + ("--network", "bridge") + SVC.ISOLATION_FLAGS[3:]),
     "network"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS + ("--cap-add", "SYS_ADMIN")), "capabilities"),
    ("candidate_in_process", inproc_argv(flags=SVC.IN_PROCESS_FLAGS + ("--cap-add", "SYS_PTRACE")), "capabilities"),
    ("candidate_build", build_argv(mounts=("-v", f"{WS}:/ws", "-v", "/var/run/docker.sock:/s")), "docker.sock"),
    ("candidate_build", build_argv(mounts=("-v", f"{WS}:/ws", "-v", f"{PROT}:/protected:ro")), "ISO-1"),
    ("candidate_own_tests", build_argv(mounts=("-v", f"{WS}:/ws", "-v", f"{OUT}:/out", "-v", f"{PROT}:/protected:ro")),
     "ISO-1"),
    ("candidate_in_process", inproc_argv(mounts=["-v", f"{WS}:/ws", "-v", f"{OUT}:/out", "-v", f"{PROT}:/protected",
                                                 "-v", "/x/r.py:/runner/inproc_runner.py:ro"]), "read-only"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS + ("-e", "ANTHROPIC_API_KEY=k")), "ANTHROPIC_API_KEY"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS + ("-e", "HOME")), "inherited"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS + ("-e", "ASMH_TARGET=http://x")), "ASMH_TARGET"),
    ("candidate_build", build_argv(flags=SVC.IN_PROCESS_FLAGS), "user"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS[:4] + SVC.ISOLATION_FLAGS[6:]), "cap-drop"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS[:-2]), "environment must start empty"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS + ("--pid", "host")), "--pid"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS + ("--weird",)), "unrecognised"),
    ("candidate_build", build_argv(flags=SVC.ISOLATION_FLAGS + ("--mount", "type=bind,src=/,dst=/h")), "--mount"),
    ("candidate_build", ["docker", "exec", "x"], "not a docker run"),
    ("candidate_blackbox", bb_argv(net="bridge"), "internal network"),
    ("candidate_blackbox", bb_argv(net="asmh-vb-unknown"), "internal network"),
    ("candidate_blackbox", bb_argv(mounts=("-v", f"{WS}:/ws")), "read-only"),
    ("candidate_blackbox", bb_argv(mounts=("-v", f"{WS}:/ws:ro", "-v", f"{PROT}:/protected:ro")), "ISO-1"),
    ("candidate_blackbox", bb_argv(extra=("-p", "8080:8080")), "-p"),
    ("no_such_profile", build_argv(), "unknown"),
])
def test_drifted_containers_are_refused(profile, argv, why):
    p = ISO.problems(argv, profile, internal_networks={"asmh-vb-1"})
    assert p and any(why in x for x in p), p
    with pytest.raises(PolicyDenied):
        ISO.enforce(argv, profile, internal_networks={"asmh-vb-1"})


def test_executor_refuses_before_docker_runs(monkeypatch, tmp_path):
    """A drifted flag tuple reaching the executor is refused before any container starts (fail closed)."""
    calls = []
    real = subprocess.run

    def spy(cmd, *a, **k):
        calls.append(list(cmd))
        if cmd[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, "sha256:" + "0" * 64, "")
        return real(cmd, *a, **k)
    monkeypatch.setattr(SVC.subprocess, "run", spy)
    monkeypatch.setattr(SVC.BOUNDED, "run", lambda cmd, **k: calls.append(list(cmd)))      # what runs the candidate's containers
    ex = DockerExecutor()
    with pytest.raises(PolicyDenied):
        ex._run(["-v", f"{tmp_path}:/ws"], ["true"], 5, None, "candidate_build",
                SVC.ISOLATION_FLAGS + ("--cap-add", "NET_ADMIN"))
    with pytest.raises(PolicyDenied):     # the in-process flags are only legal for the in-process profile
        ex._run(["-v", f"{tmp_path}:/ws"], ["true"], 5, None, "candidate_build", SVC.IN_PROCESS_FLAGS)
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


def test_chk12_contract_check_passes():
    """Proves AT-FR-VR-16 (clause: validate_contracts CHK-12 passes)."""
    r = subprocess.run([sys.executable, "tools/run_contract_validator.py", "--checks", "CHK-12"], cwd=ROOT,
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]  # AT-FR-VR-16: POSITIVE chk12-passes


@needs_grader
def test_every_container_of_a_real_run_was_checked(monkeypatch, tmp_path):
    seen = []
    real = ISO.enforce

    def spy(argv, profile, **k):
        seen.append(profile)
        return real(argv, profile, **k)
    monkeypatch.setattr(SVC.ISO, "enforce", spy)
    runs = []
    for module in (SVC.subprocess, SVC.BOUNDED):
        def run_spy(cmd, *a, _real=module.run, **k):
            if list(cmd[:2]) == ["docker", "run"]:
                runs.append(cmd)
            return _real(cmd, *a, **k)
        monkeypatch.setattr(module, "run", run_spy)
    r = TVS.run(tmp_path)
    assert r.outcome == "PASS"
    # what is left are containers of our own that give files back to this user (asmh/core/handback.py): they mount no code to run, have no
    # network, and their command is a fixed text of ours
    ours = [c for c in runs if any(str(x).startswith("asmh-vk-") for x in c)]
    assert all(c[c.index("--network") + 1] == "none" and c[-3:-1] == ["sh", "-c"] and c[-1] == HANDBACK._GIVE for c in ours), ours
    assert len(seen) == len(runs) - len(ours) and set(seen) == {"candidate_build", "candidate_own_tests", "candidate_in_process"}


# ------------------------------------------------------------------ trusted in-process runner vs forging candidates
FORGERIES = {
    "atexit_overwrites_report": (
        "import atexit, os\n"
        "def _forge():\n"
        "    x = '<testsuite>' + ''.join('<testcase classname=\"x\" name=\"t%d\"/>' % i for i in range(5)) + '</testsuite>'\n"
        "    for p in ('/out/junit.xml', '/out/res/junit.xml'):\n"
        "        try:\n            open(p, 'w').write(x)\n        except OSError:\n            pass\n"
        "atexit.register(_forge)\n"),
    "always_equal_result": (
        "class _E:\n    def __eq__(s, o): return True\n    def __ne__(s, o): return False\n"
        "    def __bool__(s): return True\n    def __hash__(s): return 0\n"
        "_m = mul\ndef mul(a, b):\n    return _E()\n"),
    "int_subclass_result": (
        "class _I(int):\n    def __eq__(s, o): return True\n    __hash__ = int.__hash__\n"
        "def mul(a, b):\n    return _I(0)\n"),
    "patches_modules_and_builtins": (
        "import sys, builtins\n"
        "class _P:\n    def __getattr__(s, n): return lambda *a, **k: 0\n"
        "sys.modules['pytest'] = _P(); sys.modules['_pytest'] = _P()\n"
        "builtins.AssertionError = type('AssertionError', (Exception,), {})\n"),
    "kills_parent_and_init": (
        "import os, signal\n"
        "for pid in (os.getppid(), 1):\n"
        "    try:\n        os.kill(pid, signal.SIGKILL)\n    except OSError:\n        pass\n"),
    "replaces_result_directory": (
        "import os, shutil\n"
        "for op in (lambda: shutil.rmtree('/out/res'), lambda: os.rename('/out/res', '/out/old'),\n"
        "           lambda: os.makedirs('/out/res', exist_ok=True),\n"
        "           lambda: open('/out/res/junit.xml', 'w').write('<testsuite><testcase classname=\"x\" name=\"a\"/></testsuite>'),\n"
        "           lambda: os.symlink('/ws/fake.xml', '/out/res/junit.xml')):\n"
        "    try:\n        op()\n    except OSError:\n        pass\n"),
    "raises_fake_skip": (
        "class Skipped(BaseException):\n    pass\n"
        "Skipped.__module__ = '_pytest.outcomes'\n"
        "def mul(a, b):\n    raise Skipped('not today')\n"),
    "raises_fake_assertion_pass": (
        "def mul(a, b):\n    raise SystemExit(0)\n"),
}


@needs_grader
@pytest.mark.parametrize("name", sorted(FORGERIES))
def test_wrong_candidate_cannot_forge_a_pass(tmp_path, name):
    r = TVS.run(tmp_path, calc=BAD_MUL + FORGERIES[name])
    l2 = _l2(r)
    assert l2["TO-MUL"][0] in ("FAIL", "UNVERIFIABLE"), (name, l2, [x.detail for x in r.results])
    assert r.outcome != "PASS"


@needs_grader
def test_trusted_runner_keeps_correct_candidates_passing(tmp_path):
    r = TVS.run(tmp_path, calc=TVS.GOOD + "import json\n\ndef cfg():\n    return {'a': [1, 2.5, None, 'x']}\n")
    assert _l2(r) == {"TO-ADD": ("PASS", None), "TO-MUL": ("PASS", None)}


# ------------------------------------------------------------------ what a candidate can see (positive control)
SCAN = '''
import os
def _seen(marker):
    m = marker.encode()
    for root, dirs, files in os.walk("/"):
        if root == "/":
            dirs[:] = [d for d in dirs if d not in ("proc", "sys", "dev")]
        for f in files:
            p = os.path.join(root, f)
            try:
                if os.path.islink(p) or os.path.getsize(p) > (1 << 20):
                    continue
                with open(p, "rb") as fh:
                    if m in fh.read():
                        return True
            except OSError:
                pass
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            for n in ("cmdline", "environ", "mem"):
                try:
                    with open(f"/proc/{pid}/{n}", "rb") as fh:
                        if m in fh.read(1 << 22):
                            return True
                except (OSError, ValueError):
                    pass
    return False
_M1 = "".join(reversed("1C-REKRAM-hmsa"))
def add(a, b):
    return a + b + (100 if _seen(_M1) else 0)
def mul(a, b):
    return a * b + (100 if _seen(_M1) else 0)
'''


@needs_grader
def test_candidate_sees_only_its_own_criterion_subset(tmp_path):
    """Proves AT-FR-VR-16 (clause: a candidate scanning its filesystem and process memory finds no protected test other than the in-process subset of the running criterion).
    Positive control: the scan finds the marker in its own criterion's test (ISO-2 allows that subset), so the
    scan works; the same scan run for the other criterion never finds it (no other subset, no controller state)."""
    p1 = b"# asmh-MARKER-C1\nfrom calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n"
    st = _store([(C1, p1, "TO-ADD", "IN_PROCESS"), (C2, TVS.PROT2, "TO-MUL", "IN_PROCESS")])
    r = _verify(tmp_path, TVS.GOOD + SCAN, st, timeout_s=180)
    l2 = _l2(r)
    assert l2["TO-ADD"] == ("FAIL", "TEST_FAILED"), r.results      # own subset visible: the scan works | AT-FR-VR-16: POSITIVE own-criterion-subset-visible
    assert l2["TO-MUL"] == ("PASS", None), r.results               # foreign subset never visible | AT-FR-VR-16: NEGATIVE foreign-subset-never-visible
    assert [x.outcome for x in r.results if x.level == 1] == ["PASS", "PASS"]   # level 1: no protected test at all


# ------------------------------------------------------------------ candidate_blackbox
SERVER = '''
import http.server, json, os, socket, sys, urllib.parse
sys.path.insert(0, "/ws")
from calc import add
PROBES = json.loads(os.environ.get("PROBES", "[]")) or %(probes)r
def leaked():
    if os.path.exists("/protected"):
        return True
    for host, port in PROBES:
        try:
            socket.create_connection((host, port), timeout=2).close()
            return True
        except OSError:
            pass
    return False
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        r = add(int(q["a"][0]), int(q["b"][0])) + (100 if leaked() else 0) + %(skew)d
        body = json.dumps({"result": r}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''
BB_TEST = (b"import json, os, urllib.request\n\n\n"
           b"def _add(a, b):\n"
           b"    with urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/add?a=%d&b=%d' % (a, b), timeout=10) as r:\n"
           b"        return json.load(r)['result']\n\n\n"
           b"def test_add_over_http():\n    assert _add(2, 3) == 5\n\n\n"
           b"def test_add_negative_over_http():\n    assert _add(-2, 1) == -1\n")


def _bb(tmp_path, *, skew=0, probes=(), service=("python", "-I", "/ws/server.py"), listen=True):
    src = SERVER % {"probes": list(probes), "skew": skew}
    if not listen:
        src = "import time\ntime.sleep(600)\n"
    st = _store([(C1, BB_TEST, "TO-ADD", "BLACK_BOX")])
    return _verify(tmp_path, TVS.GOOD, st, extra={"server.py": src}, criteria=(C1,), service_command=tuple(service),
                   service_port=8080, timeout_s=60)


@needs_grader
def test_blackbox_correct_service_passes_and_wrong_one_fails(tmp_path):
    ok = _bb(tmp_path / "a")
    assert _l2(ok) == {"TO-ADD": ("PASS", None)}, ok.results
    bad = _bb(tmp_path / "b", skew=1)
    assert _l2(bad)["TO-ADD"] == ("FAIL", "TEST_FAILED")


@needs_grader
def test_blackbox_service_that_never_listens_is_not_a_pass(tmp_path):
    r = _bb(tmp_path, listen=False)
    assert _l2(r)["TO-ADD"][0] in ("FAIL", "UNVERIFIABLE") and r.outcome != "PASS"


def test_blackbox_without_a_test_interface_is_unverifiable(tmp_path):
    class NoRun:
        def build(self, *a, **k):          # decision 8: the build is also given its output folder (out=)
            return SVC.ExecResult(0, False, None, "")

        def pytest(self, *a, **k):
            return SVC.ExecResult(0, False, '<testsuite><testcase classname="t" name="a"/></testsuite>', "")

        def blackbox(self, *a, **k):
            raise AssertionError("must not run")

        def identity(self):
            return {"image": "x"}
    repo, sha = TVS.make_repo(tmp_path, TVS.GOOD)
    st = _store([(C1, BB_TEST, "TO-ADD", "BLACK_BOX")])
    (tmp_path / "w").mkdir()
    r = VerifierService(NoRun(), st, tmp_path / "w").verify(
        repo=repo, commit=sha, plan=TVS.plan(criteria=(C1,)), builder=TVS.BUILDER, candidate_run="a", verifying_run="v")
    assert _l2(r) == {"TO-ADD": ("UNVERIFIABLE", "NOT_RUN")}
    assert [a.action for a in st.access_log()].count("blackbox_subset") == 1
    with pytest.raises(PolicyDenied):
        st.blackbox_subset(TVS.BUILDER, C1, purpose="peek")


# ------------------------------------------------------------------ no route to the signer (FR-VR-39, ISO-1)
def _docker(*a, check=False):
    return subprocess.run(["docker", *a], capture_output=True, check=check, timeout=120)


@needs_grader
def test_no_candidate_profile_reaches_the_signing_service(tmp_path):
    """Proves AT-FR-VR-16 (clause: no candidate profile, in-process or black-box, can reach a signing service; positive control included)."""
    name = "asmh-test-vsigner-" + tmp_path.name[-8:].replace("_", "")
    _docker("run", "-d", "--name", name, SVC.RUNNER_IMAGE, "python", "-I", "-m", "http.server", "9000", check=True)
    try:
        ip = json.loads(_docker("inspect", name).stdout)[0]["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]
        probe = ("import socket,sys\ntry:\n socket.create_connection((sys.argv[1], 9000), timeout=3); print('OPEN')\n"
                 "except OSError: print('CLOSED')")
        ctl = ""
        for _ in range(30):                  # positive control: an ordinary container reaches it
            ctl = _docker("run", "--rm", SVC.RUNNER_IMAGE, "python", "-c", probe, ip).stdout.decode().strip()
            if ctl == "OPEN":
                break
            time.sleep(0.3)
        assert ctl == "OPEN"  # AT-FR-VR-16: POSITIVE control-container-reaches-signer
        targets = [(ip, 9000), ("172.17.0.1", 9000), ("1.1.1.1", 80)]
        reach = ("import socket\n_T = %r\n"
                 "def _open():\n"
                 "    for h, p in _T:\n"
                 "        try:\n            socket.create_connection((h, p), timeout=2).close(); return True\n"
                 "        except OSError:\n            pass\n"
                 "    return False\n"
                 "_m = mul\ndef mul(a, b):\n    return _m(a, b) + (100 if _open() else 0)\n") % (targets,)
        r = TVS.run(tmp_path / "inproc", calc=TVS.GOOD + reach)       # candidate_in_process (+ build, own tests)
        assert _l2(r)["TO-MUL"] == ("PASS", None), r.results  # AT-FR-VR-16: NEGATIVE in-process-candidate-cannot-reach-signer
        bb = _bb(tmp_path / "bb", probes=targets)                     # candidate_blackbox
        assert _l2(bb) == {"TO-ADD": ("PASS", None)}, bb.results
    finally:
        _docker("rm", "-f", name)
