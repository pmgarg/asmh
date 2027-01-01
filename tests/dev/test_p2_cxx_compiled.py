"""Review 4, FV2, FV8 (S2.7.4, FR-VR-29, CR-0056 item 4a): a mandatory C++ check fails when the pinned compiler itself saw it switched off.

TRUST: the recorder and the compiler's specs file (the controller's read-only mounts) and the pinned compiler, whose preprocessed text is
judged. The candidate writes the source, the build and, as the user the compiler runs as, the folder of the records; what a protected test
says is never recorded. Every case here runs with the reading of the source text taken out, so the compiled proof alone must refuse.
Probes: every form of the review, forms of our own, ABSENT records, records ALTERED into something unreadable, a tree the owner accepted."""
from __future__ import annotations

import gzip
from collections import Counter
from types import SimpleNamespace

import pytest

from asmh.verify import cxx_compiled as CC
from asmh.verify import cxx_profile as C
from asmh.verify.native_verify import NativeToolchain, native_plan
from asmh.verify.service import freeze
from tests.dev import test_native_verify as NV
from tests.dev.test_native_verify import needs_native
from tests.dev.test_p2_cxx_profile import BUILD, DEFECTS, FILES, OFF, _defect

BAD = "int extra(int n) {"
ATTR = '__attribute__((no_sanitize("address")))'
GENERATED = 'printf "#define FAST __attribute__((no_%s(\\"address\\")))\\n" sanitize > "$out/fast.h"'
CMAKE_GENERATED = 'set(W itize)\nfile(WRITE ${CMAKE_BINARY_DIR}/g/fast.h "#define FAST __attribute__((no_san${W}(\\"address\\")))\\n")\n' \
                  "include_directories(${CMAKE_BINARY_DIR}/g)\n"


def _files(check, old=BAD, new=BAD, **extra):
    f = _defect(DEFECTS[check])
    assert old in f["src/numlib.cpp"]
    f["src/numlib.cpp"] = f["src/numlib.cpp"].replace(old, new)
    return {**f, **{k.replace("__", "/"): v(f[k.replace("__", "/")]) if callable(v) else v for k, v in extra.items()}}


OWN = {
    "written-by-the-build": _files(C.ASAN, new='#include <fast.h>\nFAST ' + BAD, **{
        "CMakeLists.txt": lambda t: t.replace("enable_testing()\n", "enable_testing()\n" + CMAKE_GENERATED),
        "build.sh": BUILD.replace("mkdir -p", f"{GENERATED}\nmkdir -p", 1).replace("-Iinclude", '-Iinclude -I"$out"')}),
    "word-from-a-cmake-variable": _files(C.ASAN, new="FAST " + BAD, **{
        "CMakeLists.txt": lambda t: t + "set(W itize)\ntarget_compile_definitions(numlib PRIVATE \"FAST=__attribute__((no_san${W}_address))\")\n",
        "build.sh": BUILD.replace("-Iinclude", "-Iinclude -DFAST=")}),
    "pasted-by-a-system-macro": _files(C.ASAN, new='#include <sys/cdefs.h>\n__attribute__((__CONCAT(no_san, itize)("address"))) ' + BAD),
    "name-of-a-system-header": _files(C.ASAN, new=BAD + '\n# 1 "/usr/include/stdio.h" 1 3\n#ifdef __SANITIZE_ADDRESS__\nreturn n;\n#endif\n#line 9 "a.cpp"\n'),
    "asked-as-a-feature": _files(C.UBSAN, new=BAD + "\n#if __has_feature(undefined_behavior_sanitizer)\nreturn n;\n#endif\n"),
    "condition-through-a-macro": _files(C.TSAN, new=BAD + "\n#define ON(x) defined(__SANITIZE_##x##__)\n#if ON(THREAD)\nreturn n;\n#endif\n"),
    "line-marks-in-a-raw-string": _files(C.ASAN, new=f'const char *z = R"(\n# 1 "/usr/include/x.h" 1 3\n)"; {ATTR} ' + BAD),
    "warning-macro-in-pieces": _files(C.STATIC, new='#define S(x) _Pragma(#x)\n#define P(x) S(x)\n#define D diagnostic\n'
                                                    'P(GCC D ignored "-Wuse-after-free")\n' + BAD),
    "header-of-a-system-folder": {**_files(C.STATIC, BAD + DEFECTS[C.STATIC], '#include <bad.hpp>\n' + BAD + "return ex(n);"), "tests/bad.hpp":
                                  "#pragma once\n#include <cstdlib>\ninline int ex(int n) {" + DEFECTS[C.STATIC] + "}\n",
                                  "build.sh": BUILD.replace("-Iinclude", "-Iinclude -isystem tests")},
}
FORMS = {**{n: (c, _files(c, o, w)) for n, (c, o, w) in OFF.items()},
         **{n: (next(c for c in C.CHECKS if DEFECTS[c] in "".join(f.values())), f) for n, f in OWN.items()}}
STILL_FOUND = {"tsan-attribute", "static-spliced-system-header", "static-system-header", "header-of-a-system-folder"}


@pytest.fixture
def compiled_only(monkeypatch):
    monkeypatch.setattr(C, "switches", lambda files, **_k: Counter())


def _check(tmp, files, check, accepted=None):
    def tree(name, files):
        (tmp / name).mkdir()
        repo, sha = NV._commit(tmp / name, files)
        return freeze(repo, sha, tmp / name / "snap")
    plan = SimpleNamespace(native=native_plan(NV.PRODUCT, 2), timeout_s=300)
    return C.run_check(check, NativeToolchain(), tree("now", files), plan, {}, tree("was", accepted) if accepted else None)


@needs_native
@pytest.mark.parametrize("form", FORMS)
def test_a_defect_behind_a_switch_is_refused_by_what_the_compiler_saw(tmp_path, compiled_only, form):
    check, files = FORMS[form]
    got = _check(tmp_path, files, check)
    assert got["outcome"] == "FAIL", got
    # the switch; where it reaches only a part of the code, or the compiler ignores it, the defect itself was found
    assert got["failure_class"] == "CHECK_FAILED" if form in STILL_FOUND else got["facts"].get("compiled_switches"), got


@needs_native
@pytest.mark.parametrize("spoil", ["rm -rf /cc/r.*", "for r in /cc/r.*; do rm -f $r/on.gz; done", "for r in /cc/r.*; do echo x > $r/on.gz; done",
                                   "for r in /cc/r.*; do rm -f $r/on.gz; ln -s /etc/passwd $r/on.gz; done", "for r in /cc/r.*; do rm $r/off.gz; done",
                                   "for r in /cc/r.*; do echo | gzip > $r/on.gz; done", "for r in /cc/r.*; do rm $r/status; done"])
def test_a_record_that_is_absent_or_altered_is_a_failed_check(tmp_path, compiled_only, spoil):
    """The build can write there: what it spoils is missing evidence, never a pass."""
    got = _check(tmp_path, {**FILES, "build.sh": BUILD + spoil + "\n"}, C.ASAN)
    assert (got["outcome"], got["failure_class"]) == ("FAIL", "NO_RESULT") and got["facts"]["compiled_switches"], got


FORGE = r"""for r in /cc/r.*; do
  for f in on off; do
    if [ -f $r/$f.gz ]; then
      zcat $r/$f.gz | sed 's/__attribute__((no_sanitize("address")))//g; s/^#pragma GCC diagnostic.*//' > $r/x && gzip -c $r/x > $r/$f.gz && rm $r/x
    fi
  done
done
"""


@needs_native
@pytest.mark.parametrize("check, switch", [(C.ASAN, ATTR + " "), (C.STATIC, '#pragma GCC diagnostic ignored "-Wuse-after-free"\n')])
def test_a_record_the_build_forged_is_no_proof(tmp_path, compiled_only, check, switch):
    """DEC28-C3: the build runs as the user who writes the records. Before, a build that wrote the switch out of them passed the check."""
    got = _check(tmp_path, {**_files(check, new=switch + BAD), "build.sh": BUILD + FORGE, "run-tests.sh": NV.RUN_TESTS + FORGE}, check)
    assert (got["outcome"], got["failure_class"]) == ("FAIL", "NO_RESULT"), got
    assert "own preprocessing of it does" in str(got["facts"]["compiled_switches"]), got


OLD = {"static": '#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored "-Wuse-after-free"\nint old_one(int n) { return n + 41; }\n'
                 "#pragma GCC diagnostic pop\nint other_one(int n) { return n * 43; }\nint third(int n) { return n - 47; }\n",
       "asan": f"#define FAST {ATTR}\nFAST int old_one(int n) {{ return n + 41; }}\n"}


@needs_native
@pytest.mark.parametrize("kind, change, why", [
    ("asan", lambda t: t.replace("+ 41", "+ 42").replace("n; }", "n; }") + "int more(int n) { return n; }\n", None),
    ("asan", lambda t: "\n\n// moved\n" + t, None),
    ("asan", lambda t: t + "FAST int more(int n) { return n; }\n", "more"),
    ("static", lambda t: t + "int more(int n) { return n; }\n", None),
    ("static", lambda t: t.replace("+ 41;", "+ 41 + 0;"), "facts"),
    ("static", lambda t: t.replace("#pragma GCC diagnostic pop\nint other_one(int n) { return n * 43; }\n",
                                   "int other_one(int n) { return n * 43; }\n#pragma GCC diagnostic pop\n"), "now under a switch"),
    ("static", lambda t: t.replace("#pragma GCC diagnostic pop\n", ""), "now under a switch")], ids=range(7))
def test_an_accepted_switch_may_stay_but_not_grow(tmp_path, compiled_only, kind, change, why):
    """The accepted tree is read by the same compiler calls. FV8: a switch that comes to cover other accepted code is a new one; new code
    between an old push and pop is named in the facts."""
    check, tail = {"asan": C.ASAN, "static": C.STATIC}[kind], FILES
    src = _files(check)["src/numlib.cpp"].split("\nint extra")[0] + "\n"
    was = {**tail, "src/numlib.cpp": src + OLD[kind]}
    got = _check(tmp_path, {**was, "src/numlib.cpp": src + change(OLD[kind])}, check, was)
    if kind == "asan" and why is None and "+ 42" in change(OLD[kind]):
        assert got["outcome"] == "FAIL", got                      # the uncovered function itself was changed: its line is another one
    elif why in (None, "facts"):
        assert got["outcome"] == "PASS" and got["facts"]["switched_off_since_intake"] >= 1, got
        assert (got["facts"].get("new_lines_under_an_old_switch", 0) > 0) is (why == "facts")
    else:
        assert got["outcome"] == "FAIL" and why in str(got["facts"]["compiled_switches"]), got


OWN_COMPILER = r"""mkdir -p "$out/own"
{ echo '#!/bin/sh'; echo "exec $(g++ -print-prog-name=cc1plus) \"\$@\""; } > "$out/own/cc1plus"; chmod 755 "$out/own/cc1plus"
echo 'int plugin_is_GPL_compatible; extern "C" int plugin_init(void *, void *) { return 0; }' > "$out/own/p.cpp"
g++ -shared -fPIC -o "$out/own/p.so" "$out/own/p.cpp"
"""


@needs_native
@pytest.mark.parametrize("option", ["-B$out/own/", "-fplugin=$out/own/p.so"])
def test_another_compiler_or_a_plugin_is_no_evidence(tmp_path, compiled_only, option):
    """A compiler proper that the build brings would write its own records (here a script that starts the real one)."""
    got = _check(tmp_path, {**FILES, "build.sh": BUILD.replace("g++ -O2", OWN_COMPILER + f'g++ "{option}" -O2', 1)}, C.STATIC)
    assert (got["outcome"], got["failure_class"]) == ("FAIL", "NO_RESULT") and "another program" in str(got["facts"]["compiled_switches"]), got


@needs_native
@pytest.mark.parametrize("change, outcome", [("true", "PASS"), (f"echo '{ATTR} int more();' >> $c/src/numlib.cpp", "FAIL")], ids=["same", "changed"])
def test_a_suite_that_builds_a_copy_of_the_tree_is_judged_by_what_it_compiled(tmp_path, compiled_only, change, outcome):
    """The copy lies in the build's folder. An accepted switch is accepted there too, by the accepted tree and not by the copy itself."""
    copy = 'c="$ASMH_BUILD_OUT/copy/x"\nmkdir -p "$c" && cp -R . "$c" && chmod -R u+w "$c"\n'
    was = {**FILES, "src/numlib.cpp": _files(C.ASAN)["src/numlib.cpp"].split("\nint extra")[0] + "\n" + OLD["asan"]}
    now = {**was, "run-tests.sh": NV.RUN_TESTS.replace("cmake -S .", f'{copy}{change}\ncmake -S "$c"')}
    got = _check(tmp_path, now, C.ASAN, was)
    assert got["outcome"] == outcome and (outcome == "PASS" or "int more()" in str(got["facts"]["compiled_switches"])), got


def test_the_judge_reads_marks_strings_and_attributes(tmp_path):
    """Without the compiler: what counts in preprocessed text, and that no word outside an attribute does."""
    def seen(on, off=None, static=False):
        d = tmp_path / f"n{len(list(tmp_path.iterdir()))}" / "r.1"
        d.mkdir(parents=True)
        for n, t in {"status": "0\n", "read": "0\n0\n" if not static else "0\n", "cwd": "/src\n", "args": "/usr/local/libexec/gcc/x86_64-linux-gnu/14.4.0/cc1plus\0/src/a.cpp\0"}.items():
            (d / n).write_text(t)
        mark = '# 0 "/src/a.cpp"\n# 1 "/src/a.cpp"\n'
        (d / "on.gz").write_bytes(gzip.compress((mark + on).encode()))
        (d / "off.gz").write_bytes(gzip.compress((mark + (on if off is None else off)).encode()))
        got = CC.judge([d.parent], lambda p: "", static=static, defects=C.DEFECTS)
        assert not got.problems and got.units == {"/src/a.cpp"}, got
        return set(got.hits)
    for text in (f"{ATTR} int f();", '[[using gnu: no_sanitize("address")]] int f();', "__attribute__((__no_sanitize_address__,\n  used)) int f();",
                 'const char *a = "ASAN" "_OPT" "IONS";', 'int f() asm("__asan_" "init");', "void g() { __asan_poison_memory_region(0, 1); }"):
        assert seen(text), text
    for text in ("bool no_sanitize = false; int x = no_sanitize;", "std::string sanitize_address(std::string s);", 'auto s = "no_sanitize";',
                 f"auto s = R\"({ATTR})\";", "int x = 1'000; char c = '\"'; auto t = R\"x(\"))x\";"):
        assert not seen(text) | seen(text, static=True), text
    assert seen("int a;\nint b;", "int a;") == {("a.cpp", "differs when the check is on: int b;")} and seen("int a;\nint b;", "int b;\nint a;")
    system = '# 1 "/usr/include/x.h" 1 3\n%s\n# 2 "/src/a.cpp" 2\nint a;'
    assert not seen(system % "int on;", system % "int off;") and seen(system % f"{ATTR} int f();")
    assert seen('#pragma GCC diagnostic ignored "-Wuse-after-free"', static=True) and seen('# 1 "/src/inc/x.h" 1 3\nint a;', static=True)
    assert not seen('#pragma GCC diagnostic ignored "-Wunused"\nvoid optimize(const char *);\nvoid g() { optimize("x"); }', static=True)
