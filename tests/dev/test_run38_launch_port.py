"""Run 38 repro (A's bundle 285d884): a protected test launched with PORT=9090 (CR-0020) addressed ASMH_TARGET, which
still named the default service port 8080, so a correct service FAILED and the builder looped to ROUND_LIMIT. The driver
now points ASMH_TARGET / ASMH_TARGET_PORT at the port the instance was told to use when the launch sets the design's port
setting (the controller's product configuration ``port_setting``, else the one declared ENV integer setting whose default
is the service port). A service that ignores the setting is not ready on that port: FAIL (SERVICE_NOT_READY), and the
builder's report names the declared setting names it was started with (never their values)."""
from __future__ import annotations

from asmh.core.api import bytes_digest
from asmh.verify import launch as L
from asmh.verify.failure_route import not_ready_observation
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_verify_service as TVS
from tests.dev.test_cr0020_launch_configuration import C1, CONF, MODE, PORT, SERVER, admit, make_rec, ob, store
from tests.dev.test_verify_service import needs_grader

LIMIT = {"name": "LIMIT", "channel": "ENV", "type": "integer", "range": {"min": 1, "max": 65535}, "default": "50",
         "criteria": [C1], "sensitive": False}


def test_the_port_setting_is_the_declared_integer_whose_default_is_the_service_port():
    assert L.port_setting(CONF, 8080) == "PORT"
    assert L.port_setting(CONF, 9000) is None                          # no declared default names that port
    assert L.port_setting([MODE, LIMIT], 8080) is None                 # no port-shaped declaration: never moves
    assert L.port_setting([PORT, dict(PORT, name="HTTP_PORT")], 8080) is None     # ambiguous: never guessed
    assert L.port_setting([PORT, LIMIT], 50, explicit="LIMIT") == "LIMIT"          # trusted product configuration
    assert L.port_setting(CONF, 8080, explicit="MODE") is None         # explicit must be a declared integer setting
    assert L.port_setting(CONF, 8080, explicit="NOPE") is None


def test_the_launch_port_is_the_applied_value_of_the_port_setting_only():
    assert L.launch_port({"PORT": "9090"}, CONF, 8080) == 9090
    assert L.launch_port({}, CONF, 8080) == 8080                       # default launch
    assert L.launch_port({"MODE": "b"}, CONF, 8080) == 8080
    assert L.launch_port({"LIMIT": "9090"}, [PORT, LIMIT], 8080) == 8080           # another integer never moves it
    assert L.launch_port({"PORT": "9090"}, [dict(PORT, default="7000")], 8080) == 8080


def test_the_not_ready_report_names_the_setting_names_never_their_values():
    ref = {"id": C1.rsplit(".", 1)[0], "version": 1}
    o = not_ready_observation(ref, C1, "LOCAL_DEFECT", {"service_command": ["python", "server.py"], "port": 9090,
                                                         "ready_s": 30, "candidate_log": "", "launch_settings": ["PORT"]})
    assert "declared startup settings ['PORT'] set" in o.exception_message and "candidate:9090" in o.interface
    d = not_ready_observation(ref, C1, "LOCAL_DEFECT", {"service_command": ["x"], "port": 8080, "ready_s": 30})
    assert "no startup setting set" in d.exception_message


TARGET_TEST = (b"import json, os, urllib.request\n\n\n"
               b"def test_answers_on_the_launched_port():\n"
               b"    assert os.environ['ASMH_TARGET_PORT'] == '9090'\n"
               b"    with urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/health', timeout=10) as r:\n"
               b"        assert json.load(r)['port'] == 9090\n")


def _run(tmp_path, honours, **plan):
    s = store()
    rec = make_rec(body=TARGET_TEST, settings={"PORT": "9090"})
    rec["body"]["content_digest"] = bytes_digest(TARGET_TEST)
    admit(s, rec, ob(), body=TARGET_TEST)
    repo, sha = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": SERVER % {"honours": honours}})
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), s, tmp_path / "work")
    run = svc.verify(repo=repo, commit=sha, plan=TVS.plan(criteria=(C1,), service_command=(
        "python", "-I", "/ws/server.py"), service_port=8080, timeout_s=60, configuration=tuple(CONF), **plan),
        builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v")
    (r,) = [x for x in run.results if x.level == 2]
    return r


@needs_grader
def test_a_test_on_asmh_target_reaches_the_port_the_launch_set(tmp_path):
    r = _run(tmp_path, True)
    assert (r.outcome, r.failure_class) == ("PASS", None), r.detail
    assert r.settings == {"PORT": "9090"}


@needs_grader
def test_a_service_that_ignores_the_port_setting_fails_not_ready_on_that_port(tmp_path):
    r = _run(tmp_path, False)
    assert (r.outcome, r.failure_class) == ("FAIL", "SERVICE_NOT_READY"), r.detail
    assert r.facts["port"] == 9090 and r.facts["launch_settings"] == ["PORT"]


@needs_grader
def test_an_explicit_port_setting_that_is_not_declared_never_moves_the_target(tmp_path):
    r = _run(tmp_path, True, service_port_setting="MODE")
    assert r.outcome == "FAIL"                                        # ASMH_TARGET stays on 8080: the test's own assert
