"""Real-model run 39 (49871140087): the agent's PORT test (CR-0020, launch PORT=8081) crashed level 2 on the KVM runner:
``FirecrackerExecutor.blackbox() got an unexpected keyword argument 'launch_env'``. Only the Docker executor took the
launch settings. Now:

* every class in asmh that implements an Executor-protocol method accepts exactly the protocol's parameters (or forwards
  ``*args, **kwargs``), checked structurally, so a parameter added for one executor cannot be missing on another;
* the microVM executor re-checks the settings on the host (no reserved, sandbox- or guest-owned name, single-line string
  values) and passes them in the candidate VM's job only (never the driver's); the guest agent adds them to the service
  environment and refuses any that would replace its own variables. KVM-free: the VM boot is replaced by a recorder."""
from __future__ import annotations

import ast
import importlib.util
import inspect
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.verify import microvm as MV
from asmh.verify.service import Executor

ROOT = Path(__file__).resolve().parents[2]
PROTOCOL = {n: [p for p in inspect.signature(f).parameters] for n, f in vars(Executor).items()
            if callable(f) and not n.startswith("_")}


def _implementers():
    for path in sorted((ROOT / "asmh").rglob("*.py")):
        tree = ast.parse(path.read_text())
        for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
            # an executor: a class that implements the black-box run (every one the verifier can be given), or is named one
            if not (cls.name.endswith("Executor") or any(isinstance(f, ast.FunctionDef) and f.name == "blackbox"
                                                         for f in cls.body)):
                continue
            for fn in cls.body:
                if isinstance(fn, ast.FunctionDef) and fn.name in PROTOCOL and fn.name != "identity":
                    yield f"{path.relative_to(ROOT)}:{cls.name}.{fn.name}", fn


def test_the_protocol_is_what_the_verifier_calls():
    assert "launch_env" in PROTOCOL["blackbox"] and "protected" in PROTOCOL["pytest"]


def test_every_executor_method_accepts_the_protocols_parameters():
    seen, bad = [], []
    for site, fn in _implementers():
        seen.append(site)
        a = fn.args
        names = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]
        if a.vararg is not None and a.kwarg is not None:
            continue                                    # a forwarding wrapper (_StoppableExecutor)
        if names != PROTOCOL[fn.name]:
            bad.append(f"{site}: {names} != {PROTOCOL[fn.name]}")
    assert any("microvm.py:FirecrackerExecutor.blackbox" in s for s in seen)
    assert any("service.py:DockerExecutor.blackbox" in s for s in seen)
    assert not bad, bad


def test_the_guest_env_names_are_the_guest_agents_own():
    tree = ast.parse((ROOT / "asmh/verify/guest/verify_agent.py").read_text())
    env = next(n.value for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "ENV")
    assert {k.value for k in env.keys} == set(MV.GUEST_ENV_NAMES)


@pytest.mark.parametrize("env", [{"LD_PRELOAD": "/x.so"}, {"PATH": "/tmp"}, {"HOME": "/x"}, {"ASMH_TARGET": "x"},
                                 {"API_TOKEN": "x"}, {"PYTHONPATH": "/x"}, {"PORT": "1\nX=2"}, {"PORT": 8081},
                                 {"port": "1"}])
def test_the_host_refuses_a_setting_the_profile_never_allows(env):
    with pytest.raises(PolicyDenied):
        MV.guest_launch_env(env)


class _Recorder(MV.FirecrackerExecutor):
    def __init__(self, tmp):
        super().__init__(tmp, tmp, work=tmp)
        self.jobs = []

    def _boot(self, mode, job, candidate, protected, timeout_s, vsock=False, d=None):
        self.jobs.append((mode, dict(job)))
        return MV._Vm(Path(candidate), _Proc(), Path(candidate) / "job", _Con())

    def _wait_ready(self, cand, deadline):
        return False                                    # stop after the candidate VM: no KVM needed

    def _cleanup(self, vm):
        pass


class _Proc:
    def poll(self):
        return 0


class _Con:
    def close(self):
        pass


def test_the_candidate_vm_gets_the_validated_settings_and_the_driver_none(tmp_path, monkeypatch):
    monkeypatch.setattr(MV, "debugfs_cat", lambda image, path: "1\n" if path.endswith("/started") else "")
    ex = _Recorder(tmp_path)
    res = ex.blackbox(tmp_path, ["python", "server.py"], 8081, tmp_path, ["/protected/test_x.py"], 60,
                      launch_env={"PORT": "8081"})
    assert res.service_not_ready                                 # the recorder never reports ready
    ((mode, job),) = ex.jobs
    assert mode == "service" and job["env"] == {"PORT": "8081"} and job["port"] == 8081
    ex.jobs.clear()
    ex.blackbox(tmp_path, ["python", "server.py"], 8080, tmp_path, ["/protected/test_x.py"], 60)
    assert "env" not in ex.jobs[0][1]                    # default launch: nothing added
    with pytest.raises(PolicyDenied):
        ex.blackbox(tmp_path, ["python", "server.py"], 8080, tmp_path, [], 60, launch_env={"LD_PRELOAD": "/x"})


def _agent():
    spec = importlib.util.spec_from_file_location("asmh_verify_agent", ROOT / "asmh/verify/guest/verify_agent.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_the_guest_service_environment_adds_the_settings_and_never_replaces_its_own():
    a = _agent()
    assert a.service_env({}) == a.ENV
    env = a.service_env({"env": {"PORT": "8081"}})
    assert env["PORT"] == "8081" and {k: env[k] for k in a.ENV} == a.ENV
    for bad in ({"PATH": "/tmp"}, {"PORT": "1\n2"}, {"PORT": 1}, {"1X": "a"}, {"A-B": "x"}):
        with pytest.raises(ValueError):
            a.service_env({"env": bad})
    with pytest.raises(ValueError):
        a.service_env({"env": ["PORT=1"]})
