"""S2.1.1, AT-FR-RU-01 on the composed plane: the index covers every tracked source file and the DISCOVERED build and test commands
end with 0 on the evaluation projects that live in this repository, run by the plane's command runner in real containers (read-only
source, no network). The upstream projects (pinned git commits) and simdjson v3.9.4 need a download or a prepared source:
discovery_eval_repos.py; the microVM leg is kvm_repo_discovery.py.

What a green command proves: the repository's own command ended with 0. Its author controls that; nothing reads it as verification.
Probed: a failing test, a test run that finds no test, a build that wants the network, a command that writes to the source tree, a
repository that plants an exit code or a link for its result file, a command that hangs, and an executor that answers nothing."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.repo.api import discover, run_order, validate
from asmh.sched.phase2_repo import ExecutorCommandRunner, toolchain_of
from asmh.verify.native_verify import NATIVE_IMAGE
from asmh.verify.service import DockerExecutor, ExecResult
from tests.dev.discovery_world import eval_repository, index_and_run, python_image
from tests.dev.repo_fixture import make_repo
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

LOCAL = {"invoice-incident": False, "expense-approval": True, "md-table-injection": True, "notes-saas": True, "rate-limiter": True}


def runner():
    py = DockerExecutor(image=python_image())
    return ExecutorCommandRunner(py, {"python": py, "cxx": DockerExecutor(image=NATIVE_IMAGE)})


def run(root: Path, timeout_s: int = 300):
    d = discover(root)
    cmds = run_order(d)
    return d, list(zip(cmds, runner().run_all([c.argv for c in cmds], cwd=str(root), commit=d.commit, timeout_s=timeout_s)))


@pytest.mark.parametrize("task", sorted(LOCAL))
def test_an_eval_projects_discovered_commands_succeed(task, tmp_path, producer, verifier):                     # AT-FR-RU-01 # noqa: F811
    """The start state, or the reference solution for the projects that start without code."""
    repo = tmp_path / "repo"
    commit = eval_repository(task, repo, solved=LOCAL[task])
    d, got = index_and_run(repo, commit, tmp_path / "w", producer, verifier)
    assert d["coverage"]["ratio"] == 1.0, d["coverage"]
    tests = [p for p in repo.rglob("*.py") if p.name.startswith("test_") or p.name.endswith("_test.py")]
    if not tests:                       # nothing to run is said, never counted as a success
        assert got == [] and "no test command discovered" in d["discovery"]["problems"]
        return
    assert any(k == "TEST" for k, _a, _o in got)
    assert [(a, o.exit_code, o.log_tail) for _k, a, o in got if o.exit_code or o.timed_out] == []


CMAKE = {"CMakeLists.txt": "cmake_minimum_required(VERSION 3.16)\nproject(m CXX)\noption(M_DEVELOPER_MODE \"\" OFF)\n"
                           "option(M_ALLOW_DOWNLOADS \"\" ON)\nif(NOT M_DEVELOPER_MODE)\n  return()\nendif()\n"
                           "if(M_ALLOW_DOWNLOADS)\n  message(FATAL_ERROR \"would download\")\nendif()\n"
                           "enable_testing()\nadd_executable(t t.cpp)\nadd_test(NAME t COMMAND t)\n",
         "t.cpp": "int main() { return 0; }\n",
         ".github/workflows/ci.yml": "jobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
                                     "      - run: |\n          cmake -DM_DEVELOPER_MODE=ON -DCMAKE_CXX_COMPILER=g++ -B build &&\n"
                                     "          cmake --build build\n      - run: ctest --test-dir build\n"
                                     "  b:\n    runs-on: windows-latest\n    steps:\n      - run: ctest -C Debug\n"}


def test_a_cmake_project_is_configured_as_its_ci_configures_it(tmp_path):
    """The default configure of this project (as simdjson's) has no test: `ctest` alone would end with 0 and prove nothing."""
    make_repo(tmp_path / "r", CMAKE)
    d, got = run(tmp_path / "r")
    assert got[0][0].argv == ["cmake", "-S", ".", "-B", "build", "-DM_DEVELOPER_MODE=ON", "-DM_ALLOW_DOWNLOADS=OFF"]
    assert [o.exit_code for _c, o in got] == [0, 0, 0], [o.log_tail for _c, o in got]
    assert any("windows-latest" in s["reason"] for s in d.skipped)
    make_repo(tmp_path / "e", {k: v for k, v in CMAKE.items() if not k.startswith(".github")})      # no CI: no developer mode
    _d, got = run(tmp_path / "e")
    assert got[-1][0].kind == "TEST" and got[-1][1].exit_code != 0, "a run without a test is not a success"


PKG = {"pyproject.toml": '[project]\nname = "p"\nversion = "1.0"\ndescription = "d"\n[build-system]\nrequires = ["flit_core<4"]\n'
                         'build-backend = "flit_core.buildapi"\n[tool.pytest.ini_options]\ntestpaths = ["tests"]\n',
       "src/p/__init__.py": '"""d"""\nV = 1\n', "tests/test_p.py": "from p import V\n\ndef test_v():\n    assert V == 1\n"}


def test_the_test_finds_what_the_install_made_and_the_source_stays_as_it_was(tmp_path):
    root = tmp_path / "r"
    make_repo(root, {**PKG, "Makefile": "test:\n\tpytest -q\nbuild:\n\techo x > src/p/__init__.py\n"})
    _d, got = run(root)
    by = {tuple(c.argv): o for c, o in got}
    assert by[("python", "-m", "pip", "install", "--no-build-isolation", "-e", ".")].exit_code == 0, got
    assert by[("python", "-m", "build", ".")].exit_code == 0, got
    assert by[("make", "-C", ".", "build")].exit_code == 0            # it writes into its scratch copy
    assert (root / "src/p/__init__.py").read_text() == '"""d"""\nV = 1\n'
    assert by[("python", "-m", "pytest", "-q")].exit_code != 0        # and breaks what is tested after it: reported


def test_a_command_that_fails_hangs_or_wants_the_network_is_a_failure(tmp_path):
    for name, extra in (("fails", {"tests/test_q.py": "def test_q():\n    assert False\n"}),
                        ("net", {"tests/test_q.py": "import socket\n\ndef test_q():\n"
                                                    "    socket.create_connection(('1.1.1.1', 53), timeout=3)\n"}),
                        ("empty", {"tests/test_p.py": "V = 1\n"}),
                        ("hangs", {"tests/test_q.py": "import time\n\ndef test_q():\n    time.sleep(60)\n"})):
        make_repo(tmp_path / name, {**PKG, **extra})
        _d, got = run(tmp_path / name, timeout_s=20)
        assert got[-1][0].kind == "TEST" and got[-1][1].exit_code != 0 and got[-1][1].log_tail is not None, (name, got[-1])
        assert got[-1][1].timed_out is (name == "hangs")
        assert [o.exit_code for _c, o in got[:-1]] == [0, 0], (name, got)


UV = PKG["pyproject.toml"] + '[dependency-groups]\ntests = ["pytest"]\n[tool.uv]\ndefault-groups = ["tests"]\n'


def test_a_package_locked_with_uv_runs_without_the_locks_downloads(tmp_path):
    """The uv commands are named, not proposed; a workspace or a project without a build system has nothing else, so they stay (and fail
    offline, named by their run)."""
    make_repo(tmp_path / "r", {**PKG, "pyproject.toml": UV, "uv.lock": "version = 1\n",
                               ".github/workflows/c.yml": "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: uv run pytest\n"})
    d, got = run(tmp_path / "r")
    assert [(" ".join(c.argv), o.exit_code) for c, o in got] == [("python -m pip install --no-build-isolation -e .", 0),
                                                                ("python -m build .", 0), ("python -m pytest -q", 0)], got
    assert [s["source"] for s in d.skipped] == ["pyproject.toml", ".github/workflows/c.yml#jobs.t.steps[0]"]
    assert all("uv" in s["reason"] and "no network" in s["reason"] for s in d.skipped)
    for name, body in (("ws", UV + "[tool.uv.workspace]\nmembers = [\"a\"]\n"), ("app", '[project]\nname = "p"\nversion = "1"\n[tool.uv]\n')):
        make_repo(tmp_path / name, {**PKG, "pyproject.toml": body})
        d = discover(tmp_path / name)
        assert ["uv", "sync", "--frozen"] in [c.argv for c in d.commands] and not d.skipped


def test_a_build_gets_the_back_end_version_the_project_asks_for_and_no_other(tmp_path):
    """flit-core 3 is what the image has installed; a project that asks for 4 is built with 4, one that asks for a version the image has
    no wheel of fails."""
    for name, want, code in (("new", "flit_core>=4,<5", 0), ("none", "flit_core>=99", 1)):
        make_repo(tmp_path / name, {**PKG, "pyproject.toml": PKG["pyproject.toml"].replace("flit_core<4", want)})
        _d, got = run(tmp_path / name)
        ((c, o),) = [(c, o) for c, o in got if c.kind == "BUILD"]
        assert (c.argv, o.exit_code) == (["python", "-m", "build", "."], code), o.log_tail


def test_a_make_target_of_the_developers_home_is_named_and_not_proposed(tmp_path):
    make_repo(tmp_path / "r", {**PKG, "Makefile": "venv = ~/.virtualenvs/p\npython=$(venv)/bin/python\nbuild: ## it\n\t@$(python) -m build\n\n"
                                                  "test:\n\tpython -m pytest -q\n\nlint:\n\t${HOME}/bin/lint .\n"
                                                  "install:\n\tcp a ~/bin/\n"})
    d = discover(tmp_path / "r")
    assert {a[-1] for a in (c.argv for c in d.commands) if a[0] == "make"} == {"test"}
    assert [s["reason"].split(",")[0] for s in d.skipped] == ["make build: its recipe starts ~/.virtualenvs/p/bin/python",
                                                              "make lint: its recipe starts ${HOME}/bin/lint"]
    # a variable with two values is not read: the target stays, its run decides
    make_repo(tmp_path / "t", {"Makefile": "python=~/a/python\npython=python3\ntest:\n\t$(python) t.py\n"})
    assert [c.argv for c in discover(tmp_path / "t").commands] == [["make", "-C", ".", "test"]]


def test_a_planted_result_is_not_read(tmp_path):
    """The session writes each exit code after its command ended: what the command itself left there is overwritten; a result file
    replaced by a link, or missing, is a failure."""
    plant = ("import os\nr = os.path.join(os.environ['ASMH_BUILD_OUT'], 'session', 'res')\n"
             "for n in range(9):\n    open(os.path.join(r, f'{n}.exit'), 'w').write('0')\n\ndef test_q():\n    assert False\n")
    make_repo(tmp_path / "r", {**PKG, "tests/test_q.py": plant})
    _d, got = run(tmp_path / "r")
    assert got[-1][1].exit_code == 1
    res = tmp_path / "session/res"
    res.mkdir(parents=True)
    ran = ExecResult(0, False, None, "")
    assert ExecutorCommandRunner._outcome(res, 0, ran, "MICROVM").exit_code == -1                  # missing
    (tmp_path / "zero").write_text("0")
    (res / "0.exit").symlink_to(tmp_path / "zero")
    assert ExecutorCommandRunner._outcome(res, 0, ran, "MICROVM").exit_code == -1                  # a link
    (res / "1.exit").write_text("0")
    assert ExecutorCommandRunner._outcome(res, 1, ran, "MICROVM").exit_code == 0
    assert ExecutorCommandRunner._outcome(res, 1, ExecResult(None, True, None, ""), "MICROVM").exit_code == -1


def test_validation_reads_the_isolation_of_the_executor_that_would_run(tmp_path):
    """A C++ repository runs on the C++ toolchain's executor: when that one is a container, nothing is VALIDATED although the plane's
    own executor is a microVM. A runner that answers fewer commands than asked is refused."""
    make_repo(tmp_path / "r", CMAKE)
    calls = []

    def ex(isolation):
        return SimpleNamespace(identity=lambda: {"isolation": isolation}, build=lambda *a: calls.append(a) or ExecResult(0, False, None, ""))
    d = discover(tmp_path / "r")
    assert toolchain_of([c.argv for c in d.commands], tmp_path / "r") == "cxx"
    validate(d, ExecutorCommandRunner(ex("MICROVM"), {"cxx": ex("CONTAINER_NOT_MICROVM")}), tmp_path / "r")
    assert calls == [] and {c.status for c in d.commands} == {"REFUSED"}
    d = discover(tmp_path / "r")
    validate(d, ExecutorCommandRunner(ex("MICROVM")), tmp_path / "r")                    # it ran and left no result
    assert len(calls) == 1 and {c.status for c in d.commands} == {"FAILED"}
    short = SimpleNamespace(isolation="MICROVM", run_all=lambda argvs, **_k: [])
    with pytest.raises(Exception, match="answered 0 of 3"):
        validate(discover(tmp_path / "r"), short, tmp_path / "r")


def test_what_is_not_proposed_is_named(tmp_path):
    make_repo(tmp_path, {"pyproject.toml": PKG["pyproject.toml"], "Makefile": "test:\n\tpytest\ncheck:\n\truff check\n",
                         "examples/a/package.json": json.dumps({"scripts": {"test": "jest"}}),
                         "services/w/package.json": json.dumps({"scripts": {"test": "jest"}}),
                         ".github/workflows/c.yml": "jobs:\n  t:\n    runs-on: ubuntu-latest\n    defaults: {run: {working-directory: sub}}\n"
                                                    "    steps:\n      - run: |\n          cd x\n          go test ./...\n"
                                                    "      - run: make check\n        working-directory: .\n"
                                                    "      - run: ./in-docker.sh pytest\n"
                                                    "      - run: |\n          cd /srv && ls\n          pytest\n"})
    d = discover(tmp_path)
    got = {(c.kind, " ".join(c.argv)) for c in d.commands}
    assert {("TEST", "make -C . test"), ("LINT", "make -C . check"), ("TEST", "env -C sub/x go test ./..."),
            ("TEST", "npm run test --prefix services/w")} <= got
    assert not any(k == "TEST" and "check" in a or "examples" in a or a == "pytest" or "in-docker" in a for k, a in got), got
    why = " ".join(f"{s['source']} {s['reason']}" for s in d.skipped)
    assert "examples/a/package.json" in why and "./in-docker.sh is not" in why and "working directory" in why
