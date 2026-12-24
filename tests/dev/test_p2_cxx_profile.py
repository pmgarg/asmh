"""Owner decision 7 (S2.7.4, FR-VR-29, AT-FR-VR-29 second profile): the C++ domain profile's mandatory checks, on real builds in the
pinned C++ verifier image. test_p2_cxx_profile_composed.py runs them on the control plane.

TRUST: the compiler switches come from the controller's read-only specs file, the proof that they applied from the debug information in
the candidate's own build output (the candidate writes it; see asmh.verify.cxx_profile), protected tests from the protected store.
Probes: a defect per check, switches the build tries to turn off, ABSENT (no result, no image, no profile bundle, no debug
information), EMPTY (no unit, a suite without cases) and the ALTERNATE PATH (a phase 1 plane, a product that is not native).

The profile definition is the packaged one (asmh/gates/profiles/cpp-native, CR-0056)."""
from __future__ import annotations

import shutil
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.gates import api as gates
from asmh.verify import cxx_profile as C
from asmh.verify import cxx_switches as SW
from asmh.verify import test_plan as TP
from asmh.verify.native_verify import NativeToolchain, native_plan
from asmh.verify.service import ExecutorUnavailable, freeze
from tests.dev import test_native_verify as NV
from tests.dev import test_testhost_product as TTH
from tests.dev.test_native_verify import needs_native

PACKAGED = gates.builtin_bundle_path(C.PROFILE)
ENV = {C.ENVIRONMENT: True}
PASSED = {c: "PASS" for c in C.CHECKS}


def _outcome(env, results):
    plan = TP.derive_test_plan("prj_x", [], [], TP.profile_definition_of((C.PROFILE,), 2))
    return TP.plan_problems(TP.ProjectPlan(plan, None, C.PROFILE), env, results)


def test_a_missing_or_empty_result_fails_and_undefined_parts_have_no_outcome():
    worst, _p, _f, rec = _outcome(ENV, PASSED)
    assert worst == "PASS" and set(rec["checks"]) == set(C.CHECKS)
    assert set(rec["not_defined"]) == {"cross-build", "timing"} and not set(rec["not_defined"]) & set(rec["checks"])
    assert all(v.startswith("NOT_DEFINED") for v in rec["not_defined"].values())
    # a result for an undefined part changes nothing: it is not a check
    assert _outcome(ENV, {**PASSED, "timing": "PASS"})[3]["not_defined"] == rec["not_defined"]
    assert _outcome(ENV, {})[0] == "FAIL" and _outcome({}, PASSED)[0] == "FAIL"
    for c in C.CHECKS:
        for bad in ({k: v for k, v in PASSED.items() if k != c}, {**PASSED, c: ""}, {**PASSED, c: None}, {**PASSED, c: "SKIPPED"}):
            worst, _p, fails, _r = _outcome(ENV, bad)
            assert worst == "FAIL" and fails == [{"obligation_id": f"TP-P-{c}", "failure_class": "NO_RESULT"}]


def test_an_absent_or_altered_definition_is_refused_and_phase_1_has_no_such_profile(monkeypatch, tmp_path):
    assert TP.profile_definition_of((C.PROFILE,), 2)["profile_id"] == C.PROFILE
    assert TP.profile_definition_of((C.PROFILE,)) is None and set(TP.CHECK_ENV) == {"web-saas"}
    monkeypatch.setattr(gates, "builtin_bundle_path", lambda n: tmp_path / n)
    with pytest.raises(ValidationError):                                                    # absent
        TP.profile_definition_of((C.PROFILE,), 2)
    shutil.copytree(PACKAGED, tmp_path / C.PROFILE)
    p = tmp_path / C.PROFILE / "profile.json"
    p.write_text(p.read_text().replace('"thread-sanitizer"', '"thread-sanitizer-later"'))
    with pytest.raises(PolicyDenied, match="digest mismatch"):                              # a check renamed
        TP.profile_definition_of((C.PROFILE,), 2)


def test_the_profile_bundle_is_additive_and_names_every_check():
    d = TP.profile_definition_of((C.PROFILE,), 2)
    gates.apply_profiles(gates_config(), [gates.read_bundle(PACKAGED)])
    assert set(d["extra_checks"]) == set(C.CHECKS) and {a["item"] for a in d["gate_additions"]} == set(C.CHECK_ITEMS.values())
    assert all(a["mandatory"] for a in d["gate_additions"])


def gates_config():
    from tests.dev.test_profiles import BASE
    return BASE


# ------------------------------------------------------------------ real builds
BUILD = (TTH.SAMPLE / "build.sh").read_text()
SRC = (TTH.SAMPLE / "src" / "numlib.cpp").read_text()
FILES = {"CMakeLists.txt": NV.CMAKE, "run-tests.sh": NV.RUN_TESTS}
UNIT = (TTH.SAMPLE / "tests" / "unit_tests.cpp").read_text()


def _defect(body: str) -> dict:
    """The library with one more function, called by a second program of the repository's own suite."""
    return {**FILES, "src/numlib.cpp": SRC + "\n#include <cstdlib>\n#include <thread>\nint extra(int n) {" + body + "}\n",
            "tests/extra.cpp": "int extra(int);\nint main() { return extra(1) == 12345; }\n",
            "CMakeLists.txt": NV.CMAKE + "add_executable(extra tests/extra.cpp)\ntarget_link_libraries(extra numlib)\n"
                                         "add_test(NAME extra COMMAND extra)\n"}


DEFECTS = {
    C.STATIC: "int *p = static_cast<int *>(std::malloc(sizeof(int))); if (!p) return 0; *p = n; std::free(p); return n > 5 ? *p : 0;",
    C.ASAN: "int *p = new int[4]; for (int i = 0; i < 4; i++) p[i] = i; int r = p[n + 3]; delete[] p; return r;",
    C.UBSAN: "int m = 2147483647; m += n; return m;",
    C.TSAN: "int g = 0; std::thread a([&] { g++; }), b([&] { g++; }); a.join(); b.join(); return g;",
}


def _run(tmp, files, check, plan=None):
    repo, sha = NV._commit(tmp, files)
    plan = plan or SimpleNamespace(native=native_plan(NV.PRODUCT, 2), timeout_s=300)
    return C.run_check(check, NativeToolchain(), freeze(repo, sha, tmp / "snap"), plan, {})


@needs_native
@pytest.mark.parametrize("check", C.CHECKS)
def test_each_check_passes_the_good_library_and_finds_its_defect(tmp_path, check):
    (tmp_path / "good").mkdir(), (tmp_path / "bad").mkdir()
    good = _run(tmp_path / "good", FILES, check)
    assert good["outcome"] == "PASS" and good["facts"]["compiled"] >= 2, good
    bad = _run(tmp_path / "bad", _defect(DEFECTS[check]), check)
    assert (bad["outcome"], bad["failure_class"]) == ("FAIL", "CHECK_FAILED"), bad


@needs_native
def test_a_suite_that_hides_the_failure_still_fails_on_the_sanitizer_report(tmp_path):
    files = _defect(DEFECTS[C.ASAN])
    files["tests/extra.cpp"] = ('#include <cstdlib>\nint extra(int);\nint main(int c, char **v) { if (c > 1) return extra(1) == 12345; '
                                'std::system((std::string(v[0]) + " x 2>/dev/null").c_str()); return 0; }\n').replace(
                                    "#include <cstdlib>", "#include <cstdlib>\n#include <string>")
    bad = _run(tmp_path, files, C.ASAN)
    assert bad["outcome"] == "FAIL" and bad["facts"]["reports"] >= 1 and bad["facts"]["own_tests"]["failed"] == [], bad


@needs_native
@pytest.mark.parametrize("old, new", [("-std=c++17 -Wall", "-std=c++17 -w -fno-analyzer -Wno-error -fno-sanitize=all -g0")])
def test_switches_of_the_build_do_not_turn_a_check_off(tmp_path, old, new):
    files = {**_defect(DEFECTS[C.STATIC]), "build.sh": BUILD.replace(old, new)}
    assert files["build.sh"] != BUILD
    assert _run(tmp_path, files, C.STATIC)["failure_class"] == "CHECK_FAILED"


@needs_native
@pytest.mark.parametrize("files, why", [
    ({"build.sh": BUILD.replace("tar -czf", 'strip "$out"/build/pkg/lib/libnumlib.so.1\ntar -czf')}, "libnumlib.so.1"),   # no proof left
    ({"build.sh": BUILD.replace("tar -czf", 'strip "$out"/build/unit_tests "$out"/build/lib* "$out"/build/pkg/lib/*.1\ntar -czf')},
     "no compiled source file"),
    ({"run-tests.sh": NV._runner(NV.JUNIT.format(""))}, "own suite UNVERIFIABLE"),                                     # empty suite
    ({"run-tests.sh": NV._runner(None)}, "own suite UNVERIFIABLE")], ids=["stripped-package", "stripped", "empty-suite", "no-report"])
def test_no_evidence_that_the_check_ran_is_a_failed_check(tmp_path, files, why):
    base = {"run-tests.sh": NV._runner(NV.JUNIT.format(NV.CASE.format("a", "")))}
    got = _run(tmp_path, {**base, **files}, C.UBSAN)
    assert (got["outcome"], got["failure_class"]) == ("FAIL", "NO_RESULT") and why in got["detail"], got


OFF = {  # review 4, CV2: the module's own defects with one more line of source, which the compiler's command line does not show
    "asan-attribute": (C.ASAN, 'int extra', '__attribute__((no_sanitize("address"))) int extra'),
    "asan-only-uninstrumented": (C.ASAN, "int extra(int n) {", "int extra(int n) {\n#ifdef __SANITIZE_ADDRESS__\nreturn n;\n#endif\n"),
    "ubsan-cxx-attribute": (C.UBSAN, "int extra", "[[gnu::no_sanitize_undefined]] int extra"),
    "ubsan-macro": (C.UBSAN, "int extra", "#define A(x) __attribute__((no_##x))\n#define FAST A(sanitize_undefined)\nFAST int extra"),
    "tsan-attribute": (C.TSAN, "int extra", "__attribute__((__no_sanitize_thread__)) int extra"),
    "static-pragma": (C.STATIC, "int extra", '#pragma GCC diagnostic ignored "-Wuse-after-free"\nint extra'),
    "static-operator": (C.STATIC, "int extra", '_Pragma("GCC diagnostic warning \\"-Wuse-after-free\\"") int extra'),
    "static-system-header": (C.STATIC, "int extra", "#pragma GCC system_header\nint extra"),
}


@pytest.mark.parametrize("case", OFF)
def test_a_switch_in_the_source_text_is_a_failed_check(tmp_path, case):
    check, old, new = OFF[case]
    files = _defect(DEFECTS[check])
    files["src/numlib.cpp"] = files["src/numlib.cpp"].replace(old, new)
    got = _run(tmp_path, files, check)
    assert (got["outcome"], got["failure_class"]) == ("FAIL", "NO_RESULT") and "src/numlib.cpp" in got["facts"]["switches"][0], got


def test_only_what_the_owner_accepted_may_keep_a_switch(tmp_path):
    macro = '#define NO_UB __attribute__((no_sanitize("undefined")))\n#define QUIET(w) _Pragma("GCC diagnostic ignored " #w)\n'
    had = {"a.hpp": macro + "NO_UB int f();\n// no_sanitize in a comment\n", "README.md": "we use no_sanitize\n",
           "b.cpp": '#pragma GCC diagnostic ignored "-Wunused-function"\nint g();\n'}
    found = lambda files, static: set(SW.switches(files, static=static, defects=C.DEFECTS))                       # noqa: E731
    assert {p for p, _ in found(had, False)} == {"a.hpp"} and len(found(had, False)) == 2 == len(found(had, True)) + 1
    for more, static in (("NO_UB int h();\n", False), ("QUIET(\"-Wuninitialized\")\n", True), ('#include "README.md"\n', False)):
        now = {**had, "b.cpp": had["b.cpp"] + more}
        assert found(now, static) - found(had, static), more
        assert not found(now, not static) - found(had, not static) or "include" in more, more
    assert not found({**had, "b.cpp": had["b.cpp"] + 'QUIET("-Wunused-function")\n'}, True) - found(had, True)
    # in the check: the same text at the same place is kept, one more use of it is not
    (tmp_path / "x").mkdir()
    seen = []

    class Native:
        def open(self, *_a, **_k):
            seen.append(1)
            raise ExecutorUnavailable("reached the build")
    plan = SimpleNamespace(native={}, timeout_s=1)

    def frozen(name, files):
        for p, t in files.items():
            (tmp_path / name).mkdir(exist_ok=True)
            (tmp_path / name / p).write_text(t)
        return SimpleNamespace(root=tmp_path / name, files=files)
    was = frozen("was", had)
    with pytest.raises(ExecutorUnavailable):
        C.run_check(C.UBSAN, Native(), was, plan, {}, was)
    for accepted, now in ((None, had), (was, {**had, "a.hpp": had["a.hpp"] + "NO_UB int f();\n"}), (was, {**had, "c.hpp": "NO_UB int f();\n"})):
        assert C.run_check(C.UBSAN, Native(), frozen(f"n{len(now)}{len(now['a.hpp'])}", now), plan, {}, accepted)["failure_class"] == "NO_RESULT"
    assert len(seen) == 1


def test_a_missing_image_and_a_product_that_is_not_native_have_no_pass():
    gone = replace(NativeToolchain(), image="asmh-no-such-image:dev")
    assert C.environments(gone) == {C.ENVIRONMENT: False} == C.environments(None)
    assert C.profile_checks(SimpleNamespace(native=gone), Path("."), "x", SimpleNamespace(native=None)) == {}
