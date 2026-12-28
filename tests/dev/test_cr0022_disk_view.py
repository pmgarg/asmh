"""CR-0022 (APPROVED 2026-12-17 02:17 UTC): the controller's view of the candidate's disk in black-box tests.

Real-model run 43 reported PASS for TO-ADD-NOPERSIST ("the working directory contains 0 new files") although nothing
could see the candidate's disk: its working directory was its own read-only code. Now a BLACK_BOX test of an obligation
with expected side effects declares a ``disk`` expectation; the controller runs the candidate in a separate, size-capped,
writable working directory, stops it after the driver, lists the directory with its own program and decides with the
driver's verdict. Negative cases from the CR: a product that writes a file fails; one that writes at shutdown fails; one
that modifies its own code is reported; a test without ``disk`` for a side-effect obligation is refused at submit; an
incomplete listing gives UNVERIFIABLE (never PASS); the observation cannot be forged by the candidate or the driver; the
Docker and microVM executors use the same listing program."""
from __future__ import annotations

import importlib.util
import json
import socket
import subprocess
import sys
import threading
import types
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, bytes_digest
from asmh.verify import disk as DISK
from asmh.verify import isolation as ISO
from asmh.verify import launch as L
from asmh.verify import microvm as MV
from asmh.verify.capabilities import BLACK_BOX_TEST, obligation_route, route_problem_for_test
from asmh.verify.jobs import CONTROLLER
from asmh.verify.service import DockerExecutor, ExecResult, VerifierService
from tests.dev import test_verify_service as TVS
from tests.dev.test_cr0020_launch_configuration import C1, make_rec, store
from tests.dev.test_verify_service import needs_grader
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS  # CP23 setup: approved, needless criterion texts

ROOT = Path(__file__).resolve().parents[2]
NONE_NEW = {"scope": "working_directory", "start": "empty", "created": [], "changed": [], "removed": []}


def ob(oid="TO-NOPERSIST", side=("no file is written to the working directory",)):
    return {"id": oid, "criteria": [C1], "tier": 2, "interfaces": ["IF-API"],
            "contract": {"polarity": "POSITIVE", "trigger": {"kind": "CALL", "ref": "IF-API"},
                         "expected": {"side_effects": list(side)} if side else {},
                         "assertions": [{"subject": "status", "operator": "EQUALS", "expected": 200}]}}


def comp():
    return {"interfaces": [{"id": "IF-API", "kind": "API_OPERATION", "name": "GET /add",
                            "signature": {"method": "GET", "path": "/add"}, "realises": [C1]}]}


def rec_with(disk, body=b"def test_x():\n    assert True\n", oid="TO-NOPERSIST", mode="BLACK_BOX"):
    r = make_rec(body=body, oid=oid, mode=mode)
    r["body"]["content_digest"] = bytes_digest(body)
    if disk is not None:
        r["disk"] = disk
    return r


def admit(s, rec, obligation, body=b"def test_x():\n    assert True\n", critical=False):
    return s.admit(CONTROLLER, rec, body, obligation=obligation, approved_criteria=[C1], critical=critical,
                   configuration=[])


# ------------------------------------------------------------------ route and admission
def test_side_effect_obligations_route_to_the_black_box_test_with_a_disk_view():
    assert obligation_route(ob(), comp(), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)
    assert "disk expectation" in route_problem_for_test({"mode": "BLACK_BOX"}, ob(), comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route_problem_for_test({"mode": "BLACK_BOX", "disk": NONE_NEW}, ob(), comp(), criteria_texts=NEUTRAL_TEXTS) is None
    assert route_problem_for_test({"mode": "BLACK_BOX"}, ob(side=()), comp(), criteria_texts=NEUTRAL_TEXTS) is None


def test_a_side_effect_test_without_a_disk_expectation_is_refused_at_submit():
    with pytest.raises(PolicyDenied) as e:
        admit(store(), rec_with(None), ob())
    assert "disk expectation" in str(e.value.extensions)
    assert admit(store(), rec_with(NONE_NEW), ob())


@pytest.mark.parametrize("disk,mode,why", [
    (dict(NONE_NEW, scope="anywhere"), "BLACK_BOX", "scope"),
    (dict(NONE_NEW, start="host"), "BLACK_BOX", "start"),
    (dict(NONE_NEW, created=["/etc/passwd"]), "BLACK_BOX", "relative POSIX path"),
    (dict(NONE_NEW, created=["../x"]), "BLACK_BOX", "'..'"),
    (dict(NONE_NEW, created=["a//b"]), "BLACK_BOX", "empty"),
    (dict(NONE_NEW, created=["a**"]), "BLACK_BOX", "whole segment"),
    (dict(NONE_NEW, created=["x", "x"]), "BLACK_BOX", "repeats"),
    (dict(NONE_NEW, extra=1), "BLACK_BOX", "unknown disk keys"),
    (dict(NONE_NEW, allow_other="yes"), "BLACK_BOX", "allow_other"),
    (NONE_NEW, "IN_PROCESS", "only for BLACK_BOX"),
])
def test_an_inadmissible_disk_expectation_is_refused(disk, mode, why):
    rec = rec_with(disk, mode=mode)
    assert any(why in p for p in DISK.disk_expectation_problems(rec)), DISK.disk_expectation_problems(rec)
    with pytest.raises((PolicyDenied, Exception)):
        admit(store(), rec, ob())


def test_the_overlay_schema_carries_the_disk_field():
    rec = rec_with(dict(NONE_NEW, allow_other=False))
    assert L.schema_errors("protected-test", rec) == []
    assert L.schema_errors("protected-test", rec_with(dict(NONE_NEW, extra=1)))
    assert L.schema_errors("protected-test", rec_with(NONE_NEW, mode="IN_PROCESS"))
    ve = L.overlay_schemas()["entities/verification-evidence.cr-0020.schema.json"]
    assert {"disk_expectation_digest", "disk_observation_digest"} <= set(ve["properties"])


def test_every_test_of_an_obligation_observes_the_same_disk_expectation():
    s = store()
    admit(s, rec_with(NONE_NEW), ob())
    other = dict(NONE_NEW, created=["data/*.json"])
    body = b"def test_y():\n    assert True\n"
    with pytest.raises(PolicyDenied) as e:
        admit(s, rec_with(other, body=body), ob(), body=body)
    assert "another disk expectation" in str(e.value.extensions)


def test_the_test_review_binds_the_disk_expectation_with_the_body():
    s = store()
    h = admit(s, rec_with(NONE_NEW), ob(), critical=True)
    f = s.review_facts(CONTROLLER, h, purpose="t")
    dd = DISK.disk_expectation_digest(rec_with(NONE_NEW))
    assert f["disk_expectation_digest"] == dd and dd in f["binds"]["artifact_digests"]
    assert f["disk"] == dict(NONE_NEW, allow_other=False)
    assert dd in s.review_binds_now(CONTROLLER, h, purpose="t")["artifact_digests"]
    (item,) = s.awaiting_review(CONTROLLER, purpose="t")
    assert item["disk_expectation_digest"] == dd
    probs = s.review_binding_problems(h, {"binds": {"artifact_digests": [f["body_digest"]],
                                                    "requirement_versions": [f["requirement"]]}})
    assert any("disk expectation" in p and "not bound" in p for p in probs)
    from asmh.verify.test_jobs import review_binds
    assert dd in review_binds(item)["artifact_digests"]
    # cp33: the review the plane itself orders is accepted (the disk digest used to be required AND refused as "not
    # current", so no test with a disk expectation could ever be reviewed); one more or another digest is not
    from asmh.gates.api import binds_digest
    binds = review_binds(item)

    def problems(b):
        return s.review_binding_problems(h, {"binds": b, "binds_digest": binds_digest(b)})
    assert problems(binds) == []
    other = "sha256:" + "0" * 64
    assert problems(dict(binds, artifact_digests=[*binds["artifact_digests"], other])) == [
        f"artifact {other} is not current"]
    assert problems(dict(binds, artifact_digests=[f["body_digest"], other]))


def test_a_review_that_binds_body_launch_and_disk_is_current_and_another_digest_is_not():
    """Every digest the review request binds is current in the store's own check (the disk digest was asked for and then
    refused as "not current", so the review of a test with a disk expectation could never be admitted)."""
    from asmh.gates.approvals import binds_digest
    from asmh.verify.test_jobs import review_binds
    from tests.dev.test_cr0020_launch_configuration import CONF

    def approval(binds):
        return {"id": "apr_x", "status": "GRANTED", "binds": binds, "binds_digest": binds_digest(binds)}
    for launch in (None, {"settings": {"PORT": "9090"}}):
        s = store()
        rec = rec_with(NONE_NEW)
        if launch is not None:
            rec["launch"] = launch
        obligation = ob() if launch is None else dict(ob(), launch_settings=["PORT"])
        h = s.admit(CONTROLLER, rec, b"def test_x():\n    assert True\n", obligation=obligation, approved_criteria=[C1],
                    critical=True, configuration=[] if launch is None else CONF)
        (item,) = s.awaiting_review(CONTROLLER, purpose="t")
        binds = review_binds(item)
        assert len(binds["artifact_digests"]) == (2 if launch is None else 3)
        assert s.review_binding_problems(h, approval(binds)) == []
        other = dict(binds, artifact_digests=[*binds["artifact_digests"], "sha256:" + "9" * 64])
        assert any("not current" in p for p in s.review_binding_problems(h, approval(other)))


def test_the_digest_is_of_the_normalised_expectation():
    a = DISK.disk_expectation_digest({"disk": {"scope": "working_directory", "start": "empty"}})
    assert a == DISK.disk_expectation_digest({"disk": dict(NONE_NEW, allow_other=False)})
    assert a != DISK.disk_expectation_digest({"disk": dict(NONE_NEW, start="candidate")})


# ------------------------------------------------------------------ judging the controller's listings
def lst(entries, complete=True, problems=()):
    return {"entries": {p: {"type": t, "size": len(h or ""), "sha256": h} for p, (t, h) in entries.items()},
            "complete": complete, "problems": list(problems)}


@pytest.mark.parametrize("glob,path,hit", [
    ("data/*.json", "data/a.json", True), ("data/*.json", "data/x/a.json", False), ("**/*.db", "a.db", True),
    ("**/*.db", "x/y/a.db", True), ("**", "anything/at/all", True), ("a/**/b", "a/b", True), ("*.log", "x.txt", False),
])
def test_globs_match_per_segment(glob, path, hit):
    assert DISK.glob_match(glob, path) is hit


SRC = "docker_maintenance_container"


def J(disk, start, end):
    return DISK.judge(disk, start, end, source=SRC)


def test_no_new_files_passes_only_when_nothing_changed():
    start = lst({"server.py": ("file", "aa")})
    assert J(NONE_NEW, start, start)[0] == "PASS"
    v, why, obs = J(NONE_NEW, start, lst({"server.py": ("file", "aa"), "store.json": ("file", "bb")}))
    assert v == "FAIL" and "created store.json" in why and obs["created"][0]["path"] == "store.json"
    v, why, _ = J(NONE_NEW, start, lst({"server.py": ("file", "cc")}))
    assert v == "FAIL" and "changed server.py" in why
    v, why, _ = J(NONE_NEW, start, lst({}))
    assert v == "FAIL" and "removed server.py" in why
    v, why, _ = J(NONE_NEW, start, lst({"server.py": ("file", "aa"), "d": ("dir", None)}))
    assert v == "FAIL" and "created d" in why                         # an empty directory is a change too


def test_required_changes_and_allow_other():
    want = dict(NONE_NEW, created=["data/*.json"])
    start = lst({})
    assert J(want, start, lst({"data": ("dir", None), "data/a.json": ("file", "x")}))[0] == "PASS"      # FR-05-2: the file needs its folder
    assert J(want, start, lst({"data": ("dir", None), "data/a.json": ("file", "x"), "log": ("dir", None)}))[0] == "FAIL"
    want = dict(want, created=["data", "data/*.json"])
    assert J(want, start, lst({"data": ("dir", None), "data/a.json": ("file", "x")}))[0] == "PASS"
    v, why, _ = J(want, start, lst({}))
    assert v == "FAIL" and "did not happen" in why
    loose = dict(want, allow_other=True)
    assert J(loose, start, lst({"data": ("dir", None), "data/a.json": ("file", "x"),
                                         "tmp.log": ("file", "y")}))[0] == "PASS"


def test_an_incomplete_listing_is_never_a_pass_but_a_seen_violation_is_a_fail():
    start = lst({})
    v, why, _ = J(NONE_NEW, start, lst({}, complete=False, problems=["directory x cannot be read"]))
    assert v == "UNVERIFIABLE" and "incomplete" in why
    v, _, _ = J(NONE_NEW, start, lst({"x": ("dir", None)}, complete=False, problems=["directory x ..."]))
    assert v == "FAIL"
    same = lst({"f": ("file", None)})                                 # content could not be read: undecided
    assert J(NONE_NEW, same, same)[0] == "UNVERIFIABLE"
    assert J(NONE_NEW, None, start)[0] == "UNVERIFIABLE"
    assert J({"scope": "x"}, start, start)[0] == "UNVERIFIABLE"


def test_the_listing_program_never_follows_links_and_reports_what_it_cannot_read(tmp_path):
    (tmp_path / "a").write_text("x")
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "b").write_text("y")
    (tmp_path / "ln").symlink_to("/etc")
    out = json.loads(subprocess.run([sys.executable, "-I", str(DISK.GUEST_SCRIPT), str(tmp_path)],
                                    capture_output=True, check=True).stdout)
    assert out["complete"] and set(out["entries"]) == {"a", "d", "d/b", "ln"}
    assert out["entries"]["ln"]["type"] == "symlink" and out["entries"]["a"]["sha256"]
    out = json.loads(subprocess.run([sys.executable, "-I", str(DISK.GUEST_SCRIPT), str(tmp_path), "2"],
                                    capture_output=True, check=True).stdout)
    assert not out["complete"] and "more than 2 entries" in out["problems"][0]


def test_a_relative_service_command_reaches_the_code_from_an_empty_working_directory(tmp_path):
    (tmp_path / "server.py").write_text("")
    assert DISK.service_command_for(["python", "-I", "server.py", "--port", "8080"], NONE_NEW, tmp_path) == \
        ["python", "-I", "/ws/server.py", "--port", "8080"]
    # a writable copy is data: the code that runs is always the read-only original (owner condition 3)
    assert DISK.service_command_for(["python", "server.py"], dict(NONE_NEW, start="candidate"), tmp_path) == \
        ["python", "/ws/server.py"]
    assert DISK.service_command_for(["python", "server.py"], None, tmp_path) == ["python", "server.py"]
    assert DISK.service_command_for(["python", "../server.py"], NONE_NEW, tmp_path) == ["python", "../server.py"]


# ------------------------------------------------------------------ isolation profile
def _cand(vol_src, mode="rw,nocopy"):
    return ["docker", "run", "--network", "n1", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory",
            "1g", "--pids-limit", "256", "--ipc", "none", "--read-only", "--user", "10001:10001", "--env-file",
            "/dev/null", "-v", "/x:/ws:ro", "-v", f"{vol_src}:/work:{mode}", "-w", "/work", "img", "python"]


def test_only_the_controllers_per_test_volume_may_be_the_working_directory():
    nets = frozenset({"n1"})
    assert ISO.problems(_cand("asmh-vb-1-work"), "candidate_blackbox", internal_networks=nets,
                        work_volumes={"asmh-vb-1-work"}) == []
    for src, mode in (("asmh-vb-2-work", "rw,nocopy"), ("/tmp/host", "rw,nocopy"), ("asmh-vb-1-work", "ro,nocopy"),
                      ("asmh-vb-1-work", "rw")):
        p = ISO.problems(_cand(src, mode), "candidate_blackbox", internal_networks=nets, work_volumes={"asmh-vb-1-work"})
        assert any("/work" in x for x in p), (src, mode, p)
    drv = _cand("asmh-vb-1-work")
    assert ISO.problems(drv, "blackbox_driver", internal_networks=nets, work_volumes={"asmh-vb-1-work"})


# ------------------------------------------------------------------ Docker executor, end to end
SERVER = '''
import http.server, json, os, signal, sys
MODE = %(mode)r
def bye(*a):
    if MODE == "shutdown":
        open("state.json", "w").write("{}")
    sys.exit(0)
signal.signal(signal.SIGTERM, bye)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if MODE == "write":
            open("store.json", "w").write("{}")
        if MODE == "forge":
            open("disk_end.json", "w").write('{"entries": {}, "complete": true, "problems": []}')
        if MODE == "selfmod":
            open("server.py", "a").write("# touched\\n")
        if MODE == "expected":
            os.makedirs("data", exist_ok=True)
            open("data/a.json", "w").write("{}")
        if MODE == "hide":
            os.makedirs("h/inner", exist_ok=True)
            open("h/inner/x", "w").write("1")
            os.chmod("h/inner", 0)
            os.chmod("h", 0)
        body = b'{"sum": 3}'
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''
ADD_TEST = (b"import json, os, urllib.request\n\n\n"
            b"def test_add():\n"
            b"    with urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/add?a=1&b=2', timeout=10) as r:\n"
            b"        assert json.load(r)['sum'] == %d\n")


def _run(tmp_path, mode, disk=NONE_NEW, expect_sum=3, side=("no file is written to the working directory",)):
    s = store()
    body = ADD_TEST % expect_sum
    admit(s, rec_with(disk, body=body), ob(side=side), body=body)
    repo, sha = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": SERVER % {"mode": mode}})
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), s, tmp_path / "work")
    run = svc.verify(repo=repo, commit=sha, plan=TVS.plan(criteria=(C1,), service_command=("python", "-I", "server.py"),
                                                          service_port=8080, timeout_s=60),
                     builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v")
    (r,) = [x for x in run.results if x.level == 2]
    return r, run


@needs_grader
def test_a_product_that_writes_nothing_passes_and_its_evidence_binds_the_observation(tmp_path):
    r, run = _run(tmp_path, "none")
    assert (r.outcome, r.failure_class) == ("PASS", None), r.detail
    assert r.disk == DISK.disk_expectation_digest(rec_with(NONE_NEW)) and r.disk_observation["complete"]
    d = r.disk_observation
    assert d["observes"] == "final_state" and d["source"] == "docker_maintenance_container"
    assert d["test_digest"] == bytes_digest(ADD_TEST % 3) and d["start_digest"] and d["end_digest"]
    (o,) = run.observations({"TO-NOPERSIST": "evd_1"})
    assert o["disk_expectation_digest"] == r.disk and o["channel"] == "CONTROLLER_OBSERVED"
    obs = o["disk_observation"]
    assert obs["evidence_id"] == "evd_1" and obs["candidate"] == run.candidate.commit and obs["complete"]
    assert o["disk_observation_digest"] == DISK.observation_digest(obs)
    # cross-attempt substitution: another attempt's evidence id gives another observation digest
    (o2,) = run.observations({"TO-NOPERSIST": "evd_2"})
    assert o2["disk_observation_digest"] != o["disk_observation_digest"]


@needs_grader
@pytest.mark.parametrize("mode,path", [("write", "store.json"), ("shutdown", "state.json"), ("forge", "disk_end.json")])
def test_a_product_that_leaves_a_file_fails_although_its_answer_is_right(tmp_path, mode, path):
    r, _ = _run(tmp_path, mode)
    assert (r.outcome, r.failure_class) == ("FAIL", "TEST_FAILED"), r.detail
    assert path in r.detail and r.disk_observation["created"][0]["path"] == path


@needs_grader
def test_a_product_that_modifies_its_own_code_is_reported(tmp_path):
    r, _ = _run(tmp_path, "selfmod", disk=dict(NONE_NEW, start="candidate"))
    assert r.outcome == "FAIL" and "changed server.py" in r.detail, r.detail


@needs_grader
def test_a_directory_the_candidate_made_unreadable_is_still_listed(tmp_path):
    r, _ = _run(tmp_path, "hide")
    assert r.outcome == "FAIL" and "created h" in r.detail, r.detail
    assert "h/inner/x" in {x["path"] for x in r.disk_observation["created"]}


@needs_grader
def test_declared_changes_must_happen(tmp_path):
    want = dict(NONE_NEW, created=["data", "data/*.json"])
    r, _ = _run(tmp_path, "expected", disk=want, side=("writes data/<id>.json",))
    assert r.outcome == "PASS", r.detail
    r, _ = _run(tmp_path / "b", "none", disk=want, side=("writes data/<id>.json",))
    assert r.outcome == "FAIL" and "did not happen" in r.detail


@needs_grader
def test_a_failing_driver_stays_a_failure_whatever_the_disk_shows(tmp_path):
    r, _ = _run(tmp_path, "none", expect_sum=4)
    assert (r.outcome, r.failure_class) == ("FAIL", "TEST_FAILED")


# ------------------------------------------------------------------ microVM executor (KVM-free)
def _agent():
    spec = importlib.util.spec_from_file_location("asmh_verify_agent_d", ROOT / "asmh/verify/guest/verify_agent.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_both_executors_use_the_same_listing_program():
    assert MV.GUEST_FILES["/opt/asmh/disk_list.py"][0] == DISK.GUEST_SCRIPT
    a = _agent()
    assert a.DISK_LIST == "/opt/asmh/disk_list.py" and a.DISK_CONTROL_PORT == MV.DISK_CONTROL_PORT < 1024


def test_the_guest_refuses_a_malformed_disk_request():
    a = _agent()
    assert a.disk_job({}) is None
    for bad in ({"start": "host", "mib": 64}, {"start": "empty", "mib": 0}, {"start": "empty", "mib": "64"}, ["x"]):
        with pytest.raises(ValueError):
            a.disk_job({"disk": bad})


class _Proc:
    pid = 999999

    def poll(self):
        return 0

    def wait(self):
        return 0


class _Log:
    def settle(self):
        return True


def test_the_guest_stops_every_candidate_process_before_it_lists(monkeypatch):
    a = _agent()
    calls = []
    monkeypatch.setattr(a.os, "killpg", lambda pid, sig: calls.append(("killpg", pid, sig)))
    monkeypatch.setattr(a.subprocess, "run", lambda argv, **kw: calls.append(tuple(argv)))
    monkeypatch.setattr(a, "list_work", lambda d, name: calls.append(("list", name)))
    monkeypatch.setattr(a.os, "sync", lambda: None)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    host, guest = socket.socketpair()

    class _L:
        def accept(self):
            return guest, None
    t = threading.Thread(target=a.last_request, args=(_Proc(), {"start": "empty", "mib": 8}, _L(), _Log()))
    t.start()
    host.sendall(b"stop\n")
    assert host.recv(16) == b"done\n"
    t.join(5)
    srv.close()
    assert calls[0] == ("killpg", 999999, 15)
    assert ("pkill", "-KILL", "-u", "10001") in calls and calls[-1] == ("list", "disk_end.json")


@pytest.mark.parametrize("asked, answer, synced", [(b"sync\n", b"done\n", 1), (b"stop\n", b"", 0), (b"other\n", b"", 0)])
def test_the_guest_without_a_disk_request_only_puts_its_log_on_the_drive(monkeypatch, asked, answer, synced):
    a, syncs = _agent(), []
    monkeypatch.setattr(a.os, "sync", lambda: syncs.append(1))
    monkeypatch.setattr(a.os, "killpg", lambda *x: pytest.fail("the service was stopped"))
    host, guest = socket.socketpair()

    class _L:
        def accept(self):
            return guest, None
    host.sendall(asked)
    a.last_request(_Proc(), None, _L(), _Log())
    assert host.recv(16) == answer and len(syncs) == synced


class _Recorder(MV.FirecrackerExecutor):
    def __init__(self, tmp):
        super().__init__(tmp, tmp, work=tmp)
        self.jobs = []

    def _boot(self, mode, job, candidate, protected, timeout_s, vsock=False, d=None):
        self.jobs.append((mode, dict(job)))
        return MV._Vm(Path(candidate), _VmProc(), Path(candidate) / "job", _Con())

    def _wait_ready(self, cand, deadline):
        return False

    def _cleanup(self, vm):
        pass


class _VmProc:
    def poll(self):
        return 0


class _Con:
    def close(self):
        pass


def test_the_candidate_vm_job_carries_the_disk_request_and_the_resolved_command(tmp_path, monkeypatch):
    monkeypatch.setattr(MV, "debugfs_cat", lambda image, path: "1\n" if path.endswith("/started") else "")
    (tmp_path / "server.py").write_text("")
    ex = _Recorder(tmp_path)
    ex.blackbox(tmp_path, ["python", "-I", "server.py"], 8080, tmp_path, [], 60, disk=NONE_NEW)
    ((mode, job),) = ex.jobs
    assert job["disk"] == {"start": "empty", "mib": DISK.WORK_MIB, "max_entries": DISK.LIST_MAX_ENTRIES,
                           "max_hash_bytes": DISK.LIST_MAX_HASH_BYTES}
    assert job["argv"] == ["python", "-I", "/ws/server.py"]
    ex.jobs.clear()
    ex.blackbox(tmp_path, ["python", "-I", "server.py"], 8080, tmp_path, [], 60)
    assert "disk" not in ex.jobs[0][1] and ex.jobs[0][1]["argv"] == ["python", "-I", "server.py"]
    with pytest.raises(PolicyDenied):
        ex.blackbox(tmp_path, ["python"], 8080, tmp_path, [], 60, disk={"scope": "x", "start": "empty"})


def _host_side(tmp_path, monkeypatch, ack=b"done\n", files=None, uid=0):
    ex = _Recorder(tmp_path)
    files = files if files is not None else {"disk_start.json": json.dumps(lst({})),
                                             "disk_end.json": json.dumps(lst({"x": ("file", "a")}))}
    sent = []

    def connect(uds, port, timeout):
        assert port == MV.DISK_CONTROL_PORT
        h, g = socket.socketpair()

        def agent():
            sent.append(g.recv(16))
            g.sendall(ack)
            g.close()
        threading.Thread(target=agent).start()
        return h
    monkeypatch.setattr(MV, "candidate_connect", connect)
    monkeypatch.setattr(MV, "debugfs_cat", lambda image, path: files.get(path.rsplit("/", 1)[-1]))
    monkeypatch.setattr(MV, "debugfs_stat", lambda image, path: {"uid": uid, "mode": 0o644, "type": "regular"})
    vm = MV._Vm(tmp_path, _VmProc(), tmp_path / "job", _Con())
    return ex._stop_and_list(vm), sent


def test_the_host_reads_both_listings_only_after_the_agent_acknowledged(tmp_path, monkeypatch):
    out, sent = _host_side(tmp_path, monkeypatch)
    assert sent == [b"stop\n"] and set(out) == {"source", "start", "end"} and out["source"] == "microvm_guest_agent" and "x" in out["end"]["entries"]
    assert "error" in _host_side(tmp_path, monkeypatch, ack=b"")[0]
    assert "error" in _host_side(tmp_path, monkeypatch, files={"disk_start.json": json.dumps(lst({}))})[0]
    assert "error" in _host_side(tmp_path, monkeypatch, uid=10001)[0]            # not written by the root agent
    bad = {"disk_start.json": "{", "disk_end.json": "{}"}
    assert "error" in _host_side(tmp_path, monkeypatch, files=bad)[0]


@pytest.mark.parametrize("disk, request_", [(None, b"sync\n"), (NONE_NEW, b"stop\n")])
def test_what_the_service_printed_is_on_the_drive_before_its_vm_is_killed(tmp_path, monkeypatch, disk, request_):
    """A guest writes its log to the drive some seconds later by itself. The host kills the candidate's VM right after the test: on real KVM
    (run 52094788888) everything a reference server told of its run was lost, and with it every answer on a bound."""
    drive, page_cache = {"started": "1\n"}, {"log": "n0nce READY\n" + "n0nce GWORD\n" * 60 + "the end"}
    drive.update({"disk_start.json": json.dumps(lst({})), "disk_end.json": json.dumps(lst({}))})
    sent = []

    class _Live:
        code = None

        def poll(self):
            return self.code

        def kill(self):
            page_cache.clear()
            self.code = -9

        def wait(self, timeout=None):
            return self.code

    class _Ex(_Recorder):
        def _boot(self, mode, job, candidate, protected, timeout_s, vsock=False, d=None):
            return MV._Vm(tmp_path / mode, _Live() if mode == "service" else _VmProc(), tmp_path / mode / "job", _Con())

        def _wait_ready(self, cand, deadline):
            return True

        def _wait(self, vm, limit_s):
            return False

        def _check_booted(self):
            pass

        def _result(self, vm, to, junit, trusted):
            return ExecResult(0, False, "<testsuite/>", "x" * 1800)

    def connect(uds, port, timeout):
        h, g = socket.socketpair()

        def agent():
            sent.append(g.recv(16))
            drive.update(page_cache)
            g.sendall(b"done\n")
            g.close()
        threading.Thread(target=agent).start()
        return h
    monkeypatch.setattr(MV, "candidate_connect", connect)
    monkeypatch.setattr(MV, "debugfs_cat", lambda image, path: drive.get(path.rsplit("/", 1)[-1]))
    monkeypatch.setattr(MV, "debugfs_stat", lambda image, path: {"uid": 0, "mode": 0o644, "type": "regular"})
    monkeypatch.setattr(MV, "VsockRelay", lambda *a: types.SimpleNamespace(start=lambda: types.SimpleNamespace(close=lambda: None)))
    (tmp_path / "server.py").write_text("")
    res = _Ex(tmp_path).blackbox(tmp_path, ["python", "-I", "server.py"], 8080, tmp_path, [], 60, disk=disk)
    assert sent == [request_] and "n0nce READY" in res.log_tail and res.log_tail.endswith("the end") and len(res.log_tail) <= 2000


def test_a_listing_from_an_unknown_source_is_never_complete():
    start = lst({})
    v, why, obs = DISK.judge(NONE_NEW, start, start, source=None)
    assert v == "UNVERIFIABLE" and not obs["complete"] and "not a trusted lister" in obs["problems"][0]
    v, _, obs = DISK.judge(NONE_NEW, start, start, source="docker_maintenance_container", test_digest="sha256:" + "0" * 64)
    assert v == "PASS" and obs["observes"] == "final_state"


def test_a_transient_write_is_not_observed_and_the_observation_says_so():
    """A file created and removed during the run leaves the final state unchanged: the observation claims only the final
    state (owner condition 1), so a criterion about transient writes must not rely on it (TEST_REVIEW)."""
    start = lst({"a": ("file", "x")})
    v, _, obs = DISK.judge(NONE_NEW, start, lst({"a": ("file", "x")}), source="microvm_guest_agent")
    assert v == "PASS" and obs["observes"] == "final_state" and not obs["created"]


def test_a_symlink_the_candidate_creates_is_a_change_and_is_never_followed(tmp_path):
    w = tmp_path / "w"
    w.mkdir()
    before = json.loads(subprocess.run([sys.executable, "-I", str(DISK.GUEST_SCRIPT), str(w)], capture_output=True,
                                       check=True).stdout)
    (w / "escape").symlink_to("/etc")
    after = json.loads(subprocess.run([sys.executable, "-I", str(DISK.GUEST_SCRIPT), str(w)], capture_output=True,
                                      check=True).stdout)
    assert set(after["entries"]) == {"escape"}                         # /etc's content is never listed
    v, why, _ = J(NONE_NEW, before, after)
    assert v == "FAIL" and "created escape" in why


class _R:
    def __init__(self, check, obs, disk="sha256:" + "1" * 64):
        self.check, self.disk_observation, self.disk = check, obs, disk


def test_the_obligation_observation_binds_attempt_candidate_and_both_snapshots():
    t = {"test_digest": "sha256:" + "a" * 64, "start_digest": "sha256:" + "b" * 64, "end_digest": "sha256:" + "c" * 64,
         "complete": True}
    d = DISK.obligation_disk("TO-X", [_R("t_1", t)], evidence_id="evd_A", candidate="c" * 40)
    assert d["disk_snapshots"] == [{k: t[k] for k in ("test_digest", "start_digest", "end_digest")}]
    assert d["disk_observation"]["evidence_id"] == "evd_A" and d["disk_observation"]["complete"]
    e = DISK.obligation_disk("TO-X", [_R("t_1", t)], evidence_id="evd_B", candidate="c" * 40)
    f = DISK.obligation_disk("TO-X", [_R("t_1", t)], evidence_id="evd_A", candidate="d" * 40)
    assert len({d["disk_observation_digest"], e["disk_observation_digest"], f["disk_observation_digest"]}) == 3
    g = DISK.obligation_disk("TO-X", [_R("t_1", dict(t, end_digest="sha256:" + "e" * 64))], evidence_id="evd_A",
                             candidate="c" * 40)
    assert g["disk_observation_digest"] != d["disk_observation_digest"]          # a snapshot mismatch shows
    h = DISK.obligation_disk("TO-X", [_R("t_1", None)], evidence_id="evd_A", candidate="c" * 40)
    assert h["disk_observation"]["complete"] is False                           # missing observation: incomplete
    with pytest.raises(Exception):
        DISK.obligation_disk("TO-X", [_R("t_1", t), _R("t_2", t, disk="sha256:" + "2" * 64)], evidence_id="e",
                             candidate="c")


def test_the_obligation_set_names_side_effecting_obligations():
    from asmh.verify.obligations import expected_obligations
    c = {"test_obligations": [ob(), dict(ob("TO-PLAIN", side=()))]}
    e = {x["id"]: x for x in expected_obligations(c, [C1])}
    assert e["TO-NOPERSIST"]["side_effects"] == ["no file is written to the working directory"]
    assert "side_effects" not in e["TO-PLAIN"]
    frozen = [dict(e["TO-NOPERSIST"])]
    e2 = {x["id"]: x for x in expected_obligations({"test_obligations": [ob(side=())]}, [C1], frozen)}
    assert e2["TO-NOPERSIST"]["side_effects"] == ["no file is written to the working directory"]   # never weaker
