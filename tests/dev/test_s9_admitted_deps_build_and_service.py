"""B's section 9 scenario (KVM dependency product), D part: an admitted dependency reaches the REBUILD and the
BLACK-BOX SERVICE, not only the candidate's own tests and the in-process protected tests, on every executor.

Before: VerifierService placed B's admitted install under ``.asmh-deps/<n>`` of every step's workspace but put it only
on the test pythonpath. The rebuild ran ``plan.build_command`` and the black-box service ran ``plan.service_command``
unchanged, with no path to the install (and products run ``python -I``, which ignores PYTHONPATH anyway), so a web
service importing an admitted package failed level 2 on Docker and on the microVM alike.

Now: ``product_deps.with_dependencies`` rewrites both commands executor-independently (the workspace is /ws in the
container and in the guest): a Python command keeps its interpreter options (``-I`` included) and runs its script or
module through a fixed bootstrap that only puts the admitted directories first on ``sys.path``, keeping the
interpreter's own rule for the script directory; any other command gets PYTHONPATH through ``env``. Without an
admission nothing changes, and a declaration with no admitted install still fails the build before any step runs.
The same three cells run on the KVM runner in ``asmh.verify.microvm_selftest`` (deps_build,
deps_build_needs_the_install, deps_blackbox_service) under the Firecracker executor."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.verify import microvm_selftest as MS
from asmh.verify import product_deps as PD
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_verify_product_deps import AID, Installer
from tests.dev.test_verify_service import needs_grader

DECL = json.dumps({"format": "asmh-deps/1", "dependencies": [
    {"name": "admitted-pkg", "version": "1.0.0", "sha256": "sha256:" + "a" * 64, "admission_id": AID}]}) + "\n"
BUILD = "import admitted_pkg\nassert admitted_pkg.plus(1, 1) == 2\n"
SERVER = TVI.SERVER.replace("from calc import add", "from calc import add\nimport admitted_pkg")
DEPS = PD.InstalledDependencies(Path("/x"), ("dad_a", "dad_b"), ())


# ------------------------------------------------------------------ the rewrite (pure)
def test_without_an_admission_every_command_is_unchanged():
    for argv in (["python", "-I", "/ws/server.py"], ["sh", "build.sh"]):
        assert PD.with_dependencies(argv, None) == argv
        assert PD.with_dependencies(argv, PD.NONE) == argv


def test_python_keeps_its_options_and_target_and_other_commands_get_pythonpath():
    w = PD.with_dependencies(["python", "-I", "-X", "dev", "/ws/server.py", "8080"], DEPS)
    assert w[:4] == ["python", "-I", "-X", "dev"] and w[4] == "-c" and w[5] == PD.DEPS_BOOT and w[-1] == "8080"
    assert json.loads(w[6]) == {"kind": "script", "target": "/ws/server.py", "safe_path": True,
                                "paths": ["/ws/.asmh-deps/0", "/ws/.asmh-deps/1"]}
    m = PD.with_dependencies(["python3.12", "-m", "app.server", "--port", "1"], DEPS)
    assert json.loads(m[3]) == {"kind": "module", "target": "app.server", "safe_path": False,
                                "paths": ["/ws/.asmh-deps/0", "/ws/.asmh-deps/1"]} and m[-2:] == ["--port", "1"]
    assert PD.with_dependencies(["sh", "build.sh"], DEPS) == [
        "env", "PYTHONPATH=/ws/.asmh-deps/0:/ws/.asmh-deps/1", "sh", "build.sh"]
    assert PD.with_dependencies(["python", "-c", "x"], DEPS)[0] == "env"


@pytest.mark.parametrize("argv,expect", [
    (["-I", "{root}/s.py", "x"], "42 ['x'] __main__"),           # -I: PYTHONPATH ignored, the bootstrap still works
    (["s.py", "y"], "42 ['y'] __main__"),
    (["-m", "app.m"], "mod 41"),
    (["-I", "-m", "app.m"], None),                                # -I -m: cwd is not on sys.path, as without deps
])
def test_the_bootstrap_runs_the_product_exactly_as_the_interpreter_would_plus_the_install(tmp_path, monkeypatch,
                                                                                         argv, expect):
    (tmp_path / ".asmh-deps" / "0" / "demo").mkdir(parents=True)
    (tmp_path / ".asmh-deps" / "0" / "demo" / "__init__.py").write_text("X = 41\n")
    (tmp_path / "s.py").write_text("import sys, demo\nprint(demo.X + 1, sys.argv[1:], __name__)\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "m.py").write_text("import demo\nprint('mod', demo.X)\n")
    monkeypatch.setattr(PD, "GUEST_ROOT", str(tmp_path))
    deps = PD.InstalledDependencies(Path("/x"), ("dad_a",), ())
    cmd = [sys.executable, *[a.format(root=tmp_path) for a in argv]]
    plain = subprocess.run(cmd, capture_output=True, text=True, cwd=tmp_path)
    got = subprocess.run(PD.with_dependencies(cmd, deps), capture_output=True, text=True, cwd=tmp_path)
    assert plain.returncode != 0                                    # the product needs the admitted install
    if expect is None:
        assert got.returncode != 0 and "No module named 'app'" in got.stderr
    else:
        assert got.returncode == 0 and got.stdout.strip() == expect, got.stderr


# ------------------------------------------------------------------ the verifier on Docker
def _verify(tmp_path, installer):
    st = TVI._store([(TVS.C1, TVI.BB_TEST, "TO-ADD", "BLACK_BOX")])
    repo, sha = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": SERVER % {"probes": [], "skew": 0},
                                                   "build.py": BUILD, PD.DEPS_FILE: DECL})
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), st, tmp_path / "work", dependencies=installer)
    return svc.verify(repo=repo, commit=sha, builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v",
                      plan=TVS.plan(criteria=(TVS.C1,), build_command=("python", "-I", "build.py"),
                                    service_command=("python", "-I", "/ws/server.py"), service_port=8080,
                                    timeout_s=60))


@needs_grader
def test_the_rebuild_and_the_black_box_service_import_the_admitted_package(tmp_path):
    r = _verify(tmp_path, Installer())
    res = {(x.level, x.check if x.level == 1 else x.obligation_id): (x.outcome, x.failure_class) for x in r.results}
    assert res[(1, "build")] == ("PASS", None), r.results
    assert res[(2, "TO-ADD")] == ("PASS", None), r.results
    assert r.outcome == "PASS"


@needs_grader
def test_without_an_admitted_install_the_build_fails_before_any_step(tmp_path):
    r = _verify(tmp_path, Installer(refuse="admission revoked"))
    assert [(x.check, x.outcome, x.failure_class) for x in r.results if x.level == 1][0] == \
        ("build", "FAIL", PD.FAILURE)
    assert all(x.outcome != "PASS" for x in r.results if x.level == 2) and r.outcome != "PASS"


@needs_grader
def test_the_microvm_selftest_dependency_cells_hold_on_the_container_executor_too(tmp_path):
    """The same cells the KVM job runs under FirecrackerExecutor (parity of the transport: placed install + rewrite).
    The container executor runs the service on 0.0.0.0-reachable ports, so its server binds all interfaces here."""
    ex = DockerExecutor()
    ws, deps = MS._with_deps(tmp_path)
    (ws / "server.py").write_text(MS.DEP_SERVER.replace("'127.0.0.1', 8000", "'0.0.0.0', 8000"))
    bb = MS._tree(tmp_path / "bb", {"test_dep.py": MS.DEP_BLACKBOX})
    assert ex.build(ws, PD.with_dependencies(["python", "-I", "build.py"], deps), 120).exit_code == 0
    assert ex.build(ws, ["python", "-I", "build.py"], 120).exit_code not in (0, None)
    r = ex.blackbox(ws, PD.with_dependencies(["python", "-I", "/ws/server.py"], deps), 8000, bb,
                    ["/protected/test_dep.py"], 120)
    assert MS._outcomes(r.junit) == {"test_dependency_served": "PASS"}, r.log_tail
