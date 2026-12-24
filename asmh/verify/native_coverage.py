"""Which code each own test of a C or C++ product executed (S2.5.1; LLD C08.2, C18.3), from the toolchain's own gcov.

After a level 1 PASS the product's ``test_command`` runs once more, in a fresh output folder and on the same read-only source,
with ``CFLAGS`` and ``CXXFLAGS`` set to ``--coverage -O0``; then each test CTest knows runs alone, and gcov tells which functions
it entered. A function counts as the definition of the tree around its line; the test is the ``main`` of the test file it
entered, so CTest entries of one test program are one test.

It decides nothing: the level 1 outcome is already final, and a run that cannot be measured leaves no record, with the reason
beside the result. Not measurable: a product that does not test with CTest, one whose build replaces the compiler flags, a
test that does not pass alone in the instrumented build, a test program whose ``main`` is not in the tree (a test framework's own
main), and one that ends without the C runtime's exit (its counts are never written).

Trust: as for the Python recorder (:mod:`asmh.verify.own_coverage`) the candidate's code runs beside the counters and could write
a false one, so the record gives ``tests`` links and the list of untested functions, never a verdict or an assurance. The
impact analysis reads no C or C++ test as mapped (its scope stays EXPANDED), and the native level 1 always runs the whole suite.
"""
from __future__ import annotations

import json
import posixpath
import re
from typing import Any, Mapping

from asmh.core.api import record_digest
from asmh.verify.own_coverage import MAX_RECORD, merged

FLAGS = "--coverage -O0"
MAX_TESTS = 500

# runs in the toolchain image, without network, on the read-only source; what it prints is the record
SCRIPT = r'''
import json, os, subprocess, sys, time
end = time.monotonic() + float(sys.argv[1])
def stop(why):
    print(json.dumps({"why": why})); sys.exit(0)
def run(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, timeout=max(1, end - time.monotonic()), **kw)
    except subprocess.TimeoutExpired:
        stop("the time limit was reached")
tops = []
for d, subs, files in os.walk("/out"):
    if "CTestTestfile.cmake" in files and not any(d.startswith(t + "/") for t in tops):
        tops.append(d)
if not tops: stop("the product's tests are not CTest tests")
def generated(name):                 # set-up of file-scope objects: gcov files it under the last line of the source
    return name.startswith("_GLOBAL__") or "__static_initialization_and_destruction" in name
def counters():
    return [os.path.join(d, f) for d, _, files in os.walk("/out") for f in files if f.endswith(".gcda")]
rows = []
for top in sorted(tops):
    r = run(["ctest", "--show-only=json-v1"], cwd=top)
    try: tests = json.loads(r.stdout)["tests"]
    except (ValueError, KeyError): stop("CTest does not list its tests")
    if len(rows) + len(tests) > int(sys.argv[2]): stop("more tests than are recorded")
    for i in range(1, len(tests) + 1):
        for f in counters(): os.unlink(f)
        r = run(["ctest", "-I", "%d,%d" % (i, i), "--no-tests=error"], cwd=top)
        if r.returncode: stop("a test does not pass alone in the instrumented build")
        seen = set()
        for f in counters():
            for line in run(["gcov", "--json-format", "--stdout", f], cwd="/tmp").stdout.splitlines():
                try: doc = json.loads(line)
                except ValueError: stop("gcov gave no readable counts")
                for src in doc["files"]:
                    path = os.path.normpath(os.path.join(doc["current_working_directory"], src["file"]))
                    if path.startswith("/src/"):
                        seen |= {(path[5:], fn["start_line"], fn["name"], fn["demangled_name"]) for fn in src["functions"] 
                                 if fn["execution_count"] > 0 and not generated(fn["name"])}
        rows.append(sorted(seen))
if not any(rows): stop("the build did not take the coverage flags: no test left counts")
print(json.dumps({"tests": rows}))
'''
SCRIPT_DIGEST = record_digest({"script": SCRIPT, "flags": FLAGS})


def read_rows(text: str, files: Mapping[str, str]) -> tuple[dict[str, list[str]], str]:
    """({test id: [symbol ids it executed]}, why there is none) of the script's output against the frozen tree's ``files``."""
    from asmh.repo.api import TEST_FILE, language_symbols
    try:
        d = json.loads(text) if text and len(text) <= MAX_RECORD else None
    except ValueError:
        d = None
    if not isinstance(d, dict):
        return {}, "the measuring run left no readable record"
    rows = d.get("tests")
    if not isinstance(rows, list):
        return {}, str(d.get("why") or "the measuring run left no readable record")[:200]
    defs: dict[str, list[dict]] = {}
    for s in language_symbols(files):
        defs.setdefault(s["file"], []).append(s)
    maps, unnamed = [], 0
    for row in rows:
        ids, mains = set(), set()
        for x in row if isinstance(row, list) else [None]:
            if not (isinstance(x, list) and len(x) == 4 and type(x[1]) is int
                    and all(isinstance(x[i], str) for i in (0, 2, 3))):
                return {}, "the measuring run left no readable record"
            around = [s for s in defs.get(posixpath.normpath(x[0]), ()) if s["line"] <= x[1] <= s["end_line"]]
            if around:
                least = min(s["end_line"] - s["line"] for s in around)
                at = [s["id"] for s in around if s["end_line"] - s["line"] == least]
                # several definitions on one line: the one gcov names, (a constructor before its class), else the outermost
                named = [i for i in at if re.search(rf"(?<!\w){re.escape(re.split(r'::|[.]', i)[-1])}(<.*>)?\(", x[3])]
                hit = max(named, key=len) if named else min(at, key=len)
                ids.add(hit)
                if x[2] == "main" and hit.endswith("::main") and TEST_FILE.search(x[0]):
                    mains.add(hit)
        if len(mains) == 1:
            maps.append({(t := next(iter(mains))): ids - {t}})
        else:
            unnamed += 1
    out = merged(maps)
    if out:
        return out, f"{unnamed} of {len(rows)} CTest tests have no main of their own in a test file of the tree" if unnamed else ""
    return {}, "no CTest test has one main of its own in a test file of the tree, or the map is larger than an attempt records"


def collect(sandbox: Any, test_command: list[str], files: Mapping[str, str], timeout_s: int,
            data: str | None = None) -> tuple[dict[str, list[str]], str]:
    """({test id: [symbol ids]}, why there is none, or what it leaves out). ``sandbox``: the session's
    :class:`asmh.verify.cli_runtime.CliSandbox`; its build and installation are not touched.
    ``data``: the session's folder of admitted source archives, as the suite's own run had it."""
    r = sandbox.run_on_source(list(test_command), timeout=timeout_s, out="coverage", env={"CFLAGS": FLAGS, "CXXFLAGS": FLAGS}, data=data)
    if r.returncode != 0:
        return {}, "the product's tests do not pass in the instrumented build"
    r = sandbox.run_on_source(["python3", "-I", "-c", SCRIPT, str(timeout_s), str(MAX_TESTS)], timeout=timeout_s + 30, out="coverage",
                              data=data)
    if r.returncode != 0:
        return {}, "the measuring run did not end"
    return read_rows(r.stdout.decode(errors="replace"), files)


__all__ = ["FLAGS", "SCRIPT_DIGEST", "collect", "read_rows"]
