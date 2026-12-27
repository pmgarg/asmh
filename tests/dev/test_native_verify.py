"""S2.7.4: the native (C++) path of the verifier service (asmh.verify.native_verify), on real builds in the pinned C++ verifier image.

TRUST: ``plan.native`` is the trusted product configuration; protected bodies come from the protected store. The candidate writes its
tree, its build output and its own JUnit report (level 1, candidate-reported). Probes for that report: ABSENT, EMPTY, SKIPPED, OLDER
(written by the build), INCONSISTENT with the command's exit code; for the protected body: absent, altered, a pytest body on a
library, a test host body on a Python product."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.core.api import ValidationError
from asmh.verify import testhost_tests
from asmh.verify.api import TESTHOST_LANGUAGE
from asmh.verify.native_verify import NATIVE_IMAGE, NativeToolchain, native_plan
from asmh.verify.protected_store import ProtectedTestStore
from asmh.verify.service import CONTROLLER, DockerExecutor, VerifierService, freeze
from asmh.verify.testhost_tests import null_library_runs
from tests.dev import test_testhost_product as TTH
from tests.dev import test_verify_service as TVS
from tests.dev.test_verify_service import git

NATIVE = {"artifact": "dist/numlib.tar.gz", "install_script": "install.sh", "test_command": ["sh", "run-tests.sh"]}
PRODUCT = {"build_command": ("sh", "build.sh"), "timeout_s": 300, "native": NATIVE}
CMAKE = """cmake_minimum_required(VERSION 3.20)
project(numlib CXX)
set(CMAKE_CXX_STANDARD 17)
enable_testing()
add_library(numlib SHARED src/numlib.cpp)
target_include_directories(numlib PUBLIC include)
add_executable(unit_tests tests/unit_tests.cpp)
target_link_libraries(unit_tests numlib)
add_test(NAME unit_tests COMMAND unit_tests)
"""
RUN_TESTS = """#!/bin/sh
set -eu
cmake -S . -B "$ASMH_BUILD_OUT/t"
cmake --build "$ASMH_BUILD_OUT/t" -j2
ctest --test-dir "$ASMH_BUILD_OUT/t" --output-junit "$ASMH_BUILD_OUT/junit.xml"
"""


def _image_ready() -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", NATIVE_IMAGE], capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


needs_native = pytest.mark.skipif(not _image_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                                  reason="needs Docker and the C++ verifier image (required in CI)")

# ------------------------------------------------------------------ level 1: the repository's own suite, candidate-reported
JUNIT = '<testsuite name="s">{}</testsuite>'
CASE = '<testcase classname="s" name="{}">{}</testcase>'


def _runner(report: str | None, code: int = 0) -> str:
    body = "" if report is None else f"cat > \"$ASMH_BUILD_OUT/junit.xml\" <<'X'\n{report}\nX\n"
    return f"#!/bin/sh\n{body}exit {code}\n"


def _commit(tmp: Path, files: dict[str, str]) -> tuple[Path, str]:
    repo = tmp / "repo"
    shutil.copytree(TTH.SAMPLE, repo)
    for k, v in files.items():
        (repo / k).write_text(v)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "c")
    return repo, git(repo, "rev-parse", "HEAD")


def _own(tmp: Path, files: dict[str, str], native: dict | None = None):
    repo, sha = _commit(tmp, files)
    with NativeToolchain().open(freeze(repo, sha, tmp / "snap"), native_plan(dict(PRODUCT, native=native or NATIVE), 2)) as s:
        ok, why, _ = s.build()
        assert ok, why
        return s.own_tests()


@needs_native
@pytest.mark.parametrize("report, code, want", [
    (JUNIT.format(CASE.format("a", "")), 0, ("PASS", None)),
    (JUNIT.format(CASE.format("a", "") + CASE.format("b", '<failure message="x"/>')), 1, ("FAIL", "TEST_FAILED")),
    (JUNIT.format(CASE.format("a", "") + CASE.format("b", '<failure message="x"/>')), 0, ("FAIL", "TEST_FAILED")),
    (None, 0, ("UNVERIFIABLE", "UNPARSEABLE_OUTPUT")),                                        # absent
    ("not xml", 0, ("UNVERIFIABLE", "UNPARSEABLE_OUTPUT")),
    (JUNIT.format(""), 0, ("UNVERIFIABLE", "NOT_RUN")),                                       # empty
    (JUNIT.format(CASE.format("a", "") + CASE.format("b", "<skipped/>")), 0, ("UNVERIFIABLE", "NOT_RUN")),
    (JUNIT.format(CASE.format("a", "")), 3, ("UNVERIFIABLE", "RESULT_MISMATCH")),             # passing report, failing command
], ids=["pass", "fail", "fail-exit-0", "absent", "unreadable", "empty", "skipped", "mismatch"])
def test_only_a_complete_passing_report_of_this_run_passes(tmp_path, report, code, want):
    got = _own(tmp_path, {"run-tests.sh": _runner(report, code)})
    assert got[:2] == want, got


@needs_native
def test_the_report_of_a_suite_that_closes_what_it_writes_is_read(tmp_path):
    """V-YDD-01, as an ordinary user: `umask 077` in the suite made its report the product user's alone; that was "no readable report"."""
    script = _runner(JUNIT.format(CASE.format("a", ""))).replace("#!/bin/sh\n", "#!/bin/sh\numask 077\n")
    assert _own(tmp_path, {"run-tests.sh": script})[:2] == ("PASS", None)


@needs_native
def test_a_report_the_build_left_is_not_a_report_of_the_test_run(tmp_path):
    build = (TTH.SAMPLE / "build.sh").read_text() + "cat > \"$out/junit.xml\" <<'X'\n" + JUNIT.format(CASE.format("a", "")) + "\nX\n"
    got = _own(tmp_path, {"build.sh": build, "run-tests.sh": _runner(None)})
    assert got[:2] == ("UNVERIFIABLE", "UNPARSEABLE_OUTPUT"), got


@needs_native
def test_no_test_command_is_not_run_and_a_test_writing_into_the_source_fails(tmp_path):
    got = _own(tmp_path / "a", {}, native={k: v for k, v in NATIVE.items() if k != "test_command"})
    assert got[:2] == ("UNVERIFIABLE", "NOT_RUN"), got
    got = _own(tmp_path / "b", {"run-tests.sh": "#!/bin/sh\nset -e\necho x > written-by-test\n" + _runner(JUNIT.format(CASE.format("a", "")))[10:]})
    assert got[0] != "PASS" and "ead-only" in got[2], got


# ------------------------------------------------------------------ the verifier service: levels 1 to 3 of a library
def _body(fn: str, args: list, oracle: dict, *more: dict) -> bytes:
    return json.dumps({"format": "asmh-testhost-checks/1", "library": dict(TTH.LIBRARY, functions=[
        f for f in TTH.LIBRARY["functions"] if f["name"] == fn]), "checks": [
        {"id": "criterion", "actions": [{"op": "call", "fn": fn, "args": [a]} for a in args], "oracle": oracle}, *more]}).encode()


def _also(fn: str, arg: list, value: float) -> dict:
    """A second input with another answer: a library that always gives the first one must not pass."""
    return {"id": "another", "actions": [{"op": "call", "fn": fn, "args": [arg]}],
            "oracle": {"type": "NUMERICAL", "field": "result", "reference": value, "abs_tol": 1e-12}}


MEDIAN = _body("median", [[4, 1, 3, 2]], {"type": "NUMERICAL", "field": "result", "reference": 2.5, "abs_tol": 1e-12},
               _also("median", [1, 2, 9], 2.0))
MEAN = _body("mean", [[]], {"type": "EXPECTED_OUTPUT", "field": "exception", "expected": "std::invalid_argument"},
             _also("mean", [1, 3], 2.0))
CONTRACT = {"polarity": "POSITIVE"}


def _record(crit: str, body: bytes, oid: str, *, language=TESTHOST_LANGUAGE) -> dict:
    t = TVS.ptest(crit, body, oid)
    t["mode"] = "BLACK_BOX"
    t["body"]["language"] = language
    return t


def _store(bodies=((TVS.C1, MEDIAN, "TO-ADD"), (TVS.C2, MEAN, "TO-MUL")), **kw) -> ProtectedTestStore:
    s = ProtectedTestStore(TVS.PROJECT, lambda: "2026-12-12T10:00:00Z")
    for crit, body, oid in bodies:
        s.admit(CONTROLLER, _record(crit, body, oid, **kw), body, critical=False, approved_criteria=[TVS.C1, TVS.C2],
                obligation={"id": oid, "criteria": [crit], "contract": CONTRACT})
    return s


def _verify(tmp: Path, files: dict[str, str], store=None, native: object = "plan", **kw):
    repo, sha = _commit(tmp, files)
    (tmp / "work").mkdir()
    plan = TVS.plan(build_command=("sh", "build.sh"), timeout_s=300,
                    native=native_plan(PRODUCT, 2) if native == "plan" else native, **kw)
    return VerifierService(DockerExecutor(), store or _store(), tmp / "work", native=NativeToolchain()).verify(
        repo=repo, commit=sha, plan=plan, builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v")


GOOD = {"CMakeLists.txt": CMAKE, "run-tests.sh": RUN_TESTS}


def _l2(r) -> dict:
    return {x.obligation_id: (x.outcome, x.failure_class) for x in r.results if x.level == 2}


@needs_native
def test_a_correct_library_passes_levels_1_and_2_and_binds_the_toolchain(tmp_path):
    r = _verify(tmp_path, GOOD)
    assert r.levels == (1, 2) and r.outcome == "PASS", r.results
    assert [x.outcome for x in r.results if x.level == 1] == ["PASS", "PASS"]                     # clean rebuild, own CMake suite
    assert _l2(r) == {"TO-ADD": ("PASS", None), "TO-MUL": ("PASS", None)}
    assert r.executor["native_image_id"].startswith("sha256:")
    ids = {"TO-ADD": "evd_01J00000000000000000000001", "TO-MUL": "evd_01J00000000000000000000002"}
    assert {o["channel"] for o in r.observations(ids)} == {"CONTROLLER_OBSERVED"}


@needs_native
@pytest.mark.parametrize("variant, want", [("wrong_result", ("FAIL", "PASS")), ("crash_on_empty_input", ("PASS", "FAIL")),
                                           ("packaging_differs", ("FAIL", "FAIL"))])
def test_a_library_defect_its_own_tests_miss_fails_its_criterion(tmp_path, variant, want):
    f, old, new = TTH.SEEDED[variant]
    r = _verify(tmp_path, {**GOOD, f: (TTH.SAMPLE / f).read_text().replace(old, new)})
    assert all(x.outcome == "PASS" for x in r.results if x.level == 1), r.results                 # the repository's own suite misses it
    got = _l2(r)
    assert (got["TO-ADD"][0], got["TO-MUL"][0]) == want and r.outcome == "FAIL", r.results


@needs_native
def test_a_build_that_writes_into_the_source_fails_the_clean_rebuild(tmp_path):
    r = _verify(tmp_path, {**GOOD, "build.sh": "#!/bin/sh\nset -eu\necho x > generated.hpp\n" + (TTH.SAMPLE / "build.sh").read_text()})
    b = next(x for x in r.results if x.level == 1)
    assert b.outcome == "FAIL" and "ead-only" in b.detail and r.outcome == "FAIL", r.results


@needs_native
def test_a_body_of_the_other_kind_is_not_run(tmp_path):
    # a Python test filed for a library
    r = _verify(tmp_path / "a", GOOD, _store(((TVS.C1, TVS.PROT1, "TO-ADD"), (TVS.C2, TVS.PROT2, "TO-MUL")), language="python"))
    assert set(_l2(r).values()) == {("UNVERIFIABLE", "NOT_RUN")} and r.outcome != "PASS", r.results
    # a test host test when the trusted configuration names no native build
    r = _verify(tmp_path / "b", GOOD, native=None)
    assert all(v[0] != "PASS" for v in _l2(r).values()) and r.outcome != "PASS", r.results
    # no protected test at all
    r = _verify(tmp_path / "c", GOOD, _store(()))
    assert r.outcome != "PASS" and not any(x.level == 2 and x.outcome == "PASS" for x in r.results), r.results


@needs_native
def test_level_3_rebuilds_cpp_mutants_and_a_weak_suite_fails(tmp_path):
    r = _verify(tmp_path, GOOD, risk_class="HIGH", max_mutants=6)
    l3 = [x for x in r.results if x.level == 3]
    assert len(l3) == 1 and "built C++ mutants" in l3[0].detail, r.results
    assert l3[0].outcome == "FAIL" and "survived" in l3[0].detail, l3        # two calls do not cover the whole library
    # FR-07-2: a test of the same criterion that belongs to a later task is not this task's: the first candidate cannot pass it yet
    later = _body("median", [[1.0, 2.0, 9.0]], {"type": "NUMERICAL", "field": "result", "reference": 77.0, "abs_tol": 1e-9})
    store = _store(((TVS.C1, MEDIAN, "TO-ADD"), (TVS.C2, MEAN, "TO-MUL"), (TVS.C1, later, "TO-LATER")))
    (tmp_path / "b").mkdir()
    r = _verify(tmp_path / "b", GOOD, store, risk_class="HIGH", max_mutants=6, obligations=("TO-ADD", "TO-MUL"))
    (l3,) = [x for x in r.results if x.level == 3]
    assert "2 test host tests" in l3.detail and l3.failure_class != "NOT_RUN", l3


# ------------------------------------------------------------------ submission: what the controller's analysis refuses
def test_a_test_that_passes_against_a_library_that_does_nothing_is_vacuous():
    assert null_library_runs(MEDIAN)["status"] == null_library_runs(MEAN)["status"] == "OK"
    zero = _body("mean", [[0.0, 0.0]], {"type": "NUMERICAL", "field": "result", "reference": 0.0, "abs_tol": 1e-9})
    got = null_library_runs(zero)
    assert got["status"] == "VACUOUS" and "returns_0.0" in got["passed_on"]
    assert null_library_runs(b"{}")["status"] == "UNAVAILABLE"
    # review 4, CV3: a library that knows one answer of the test and nothing else
    for one in (_body("mean", [[1, 3]], {"type": "NUMERICAL", "field": "result", "reference": 2.0, "abs_tol": 1e-9}),
                _body("mean", [[1, 3]], {"type": "NUMERICAL", "field": "result", "reference": 2.0, "abs_tol": 0.5}, _also("mean", [2, 2.0], 2.0)),
                _body("mean", [[]], {"type": "EXPECTED_OUTPUT", "field": "exception", "expected": "std::invalid_argument"})):
        assert null_library_runs(one)["passed_on"] == ["always_one_answer"], one


@pytest.mark.parametrize("change", [
    lambda d: d.update(format="other"), lambda d: d.update(checks=[]), lambda d: d["checks"][0].update(actions=[]),
    lambda d: d["checks"][0].pop("oracle"), lambda d: d["checks"][0]["actions"][0].update(fn="undeclared"),
    lambda d: d["library"].update(headers=["../../etc/passwd"]), lambda d: d.update(code="system()")])
def test_a_malformed_body_is_refused(change):
    d = json.loads(MEDIAN)
    assert testhost_tests.parse(json.dumps(d).encode())[0] is not None
    change(d)
    spec, probs = testhost_tests.parse(json.dumps(d).encode())
    assert spec is None and probs


# ------------------------------------------------------------------ phase 1 is unchanged
def test_phase_1_has_no_native_product_and_no_test_host_route():
    assert native_plan(PRODUCT, 1) is None and native_plan(PRODUCT, 2)["artifact"] == NATIVE["artifact"]
    assert native_plan({"build_command": ["x"]}, 2) is None
    for bad in ({}, dict(NATIVE, artifact="/abs"), dict(NATIVE, install_script="../x"), dict(NATIVE, test_command="sh x"), "x"):
        with pytest.raises(ValidationError):
            native_plan(dict(PRODUCT, native=bad), 2)
