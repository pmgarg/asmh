"""Own-test coverage of C and C++ products (S2.5.1), measured by the pinned image's gcov in real containers.

TRUST: what is read is the output of the controller's script beside the candidate's own code, which could write false counts. So
nothing here gives a verdict; the tests show that the level 1 outcome never depends on it, that what cannot be measured leaves
no record and says why, and that a malformed record is no record."""
from __future__ import annotations

import json

import pytest

from asmh.repo.api import CoverageMap, build_index
from asmh.verify.native_coverage import read_rows
from tests.dev import test_native_verify as NV
from tests.dev import test_testhost_product as TTH
from tests.dev.test_native_verify import needs_native

LIB = "src/numlib.cpp::numlib."
TWO = """cmake_minimum_required(VERSION 3.20)
project(numlib CXX)
set(CMAKE_CXX_STANDARD 17)
enable_testing()
add_library(numlib SHARED src/numlib.cpp)
target_include_directories(numlib PUBLIC include)
foreach(t a b)
  add_executable(${t} tests/${t}.cpp)
  target_link_libraries(${t} numlib)
endforeach()
add_test(NAME a_mean COMMAND a mean)
add_test(NAME b COMMAND b)
add_test(NAME a_count COMMAND a count)
"""
A = """#include <string>
#include "numlib/numlib.hpp"
namespace {
bool mean_ok() { return numlib::mean({1, 3}) == 2; }
bool never() { return numlib::median({1, 3}) == 2; }
}
int main(int argc, char** argv) {
  if (argc > 9) return never();
  return std::string(argv[1]) == "mean" ? !mean_ok() : numlib::count_above({1, 3}, 2) != 1;
}
"""
# a class, a template and a file-scope object; the last function of the file never runs
B = """#include "numlib/numlib.hpp"
template <class T> T twice(T x) { return x + x; }
struct Box { Box() : n(twice(1)) {} int get() const { return n; } int unused() const { return 0; } int n; };
static Box box;
int main() { return numlib::format_fixed(1.0, box.get()) != "1.00"; }
int last() { return 1; }"""
PRODUCT = {**NV.GOOD, "CMakeLists.txt": TWO, "tests/a.cpp": A, "tests/b.cpp": B}


def _own(tmp, files, before=lambda s: None):
    repo, sha = NV._commit(tmp, files)
    with NV.NativeToolchain().open(NV.freeze(repo, sha, tmp / "snap"), NV.native_plan(NV.PRODUCT, 2)) as s:
        assert s.build()[0]
        got = s.own_tests()
        assert got[0] == "PASS", got
        art = s._sb.artifact, sorted(p.name for p in s._sb.output("").iterdir())
        ran = s.own_coverage()
        assert art == (s._sb.artifact, sorted(p.name for p in s._sb.output("").iterdir()))       # the build is as it was
        return repo, ran


@needs_native
def test_each_test_program_is_recorded_with_exactly_what_it_ran(tmp_path):
    repo, (ran, why) = _own(tmp_path, PRODUCT)
    assert why == ""
    assert ran == {
        "tests/a.cpp::main": sorted(["tests/a.cpp::mean_ok", LIB + "mean", LIB + "count_above"]),
        "tests/b.cpp::main": sorted(["tests/b.cpp::twice", "tests/b.cpp::Box.Box", "tests/b.cpp::Box.get", LIB + "format_fixed"])}
    # the impact analysis does not take it for a complete map: a C++ test is never deselected on it
    cov = CoverageMap.from_executed(ran, build_index(repo, NV.git(repo, "rev-parse", "HEAD")))
    assert cov is None or not cov.complete_run


@needs_native
@pytest.mark.parametrize("change, reason", [
    ({"run-tests.sh": NV._runner(NV.JUNIT.format(NV.CASE.format("a", "")))}, "not CTest"),
    ({"CMakeLists.txt": TWO.replace("enable_testing()", 'enable_testing()\nset(CMAKE_CXX_FLAGS "-O1")')}, "coverage flags"),
    ({"run-tests.sh": NV.RUN_TESTS.replace("set -eu", 'set -eu\n[ -z "${CXXFLAGS:-}" ]')}, "instrumented build"),
    ({"tests/b.cpp": "#include <unistd.h>\nint main() { _exit(0); }\n"}, "1 of 3"),       # its counts are never written
], ids=["no-ctest", "flags-replaced", "refuses-the-flags", "no-exit"])
def test_what_cannot_be_measured_leaves_no_record_and_says_why(tmp_path, change, reason):
    _, (ran, why) = _own(tmp_path, {**PRODUCT, **change})
    assert reason in why and "tests/b.cpp::main" not in ran, (ran, why)
    assert set(ran) == ({"tests/a.cpp::main"} if reason == "1 of 3" else set())


@needs_native
def test_the_verifier_records_it_and_the_verdict_does_not_depend_on_it(tmp_path):
    r = NV._verify(tmp_path / "a", PRODUCT)
    own = next(x for x in r.results if x.check == "own-tests")
    assert r.outcome == "PASS" and LIB + "mean" in own.executed["tests/a.cpp::main"] and "coverage_note" not in own.facts
    r = NV._verify(tmp_path / "b", {**PRODUCT, "CMakeLists.txt": TWO.replace("enable_testing()", 'enable_testing()\nset(CMAKE_CXX_FLAGS "-O1")')})
    own = next(x for x in r.results if x.check == "own-tests")
    assert r.outcome == "PASS" and own.executed is None and "coverage flags" in own.facts["coverage_note"]


def test_a_malformed_record_is_no_record():
    files = {"tests/a.cpp": A, "src/numlib.cpp": (TTH.SAMPLE / "src/numlib.cpp").read_text()}
    main = ["tests/a.cpp", 7, "main", "main"]
    good = {"tests": [[main, ["src/numlib.cpp", 11, "_ZN", "numlib::mean(int)"]]]}
    assert read_rows(json.dumps(good), files) == ({"tests/a.cpp::main": [LIB + "mean"]}, "")
    for bad in ("", "x", "[]", "{}", '{"tests": 1}', '{"tests": [1]}', '{"tests": [[["a", "1", "b", "c"]]]}', '{"tests": []}',
                json.dumps({"tests": [[["../tests/a.cpp", 7, "main", "main"]]]}),                      # no file of the tree
                json.dumps({"tests": [[["src/numlib.cpp", 11, "main", "main"]]]}),                     # a name its source does not have
                json.dumps({"tests": [[["src/numlib.cpp", 11, "_ZN", "numlib::mean(int)"]]]})):                     # no test
        ran, why = read_rows(bad, files)
        assert ran == {} and why, bad
    ran, why = read_rows(json.dumps({"tests": [*good["tests"], [["src/numlib.cpp", 11, "_ZN", "numlib::mean(int)"]]]}), files)
    assert ran and why.startswith("1 of 2")
