"""K06 ABI_API analyzer (libabigail abidiff + source-API check through the generated test host), qualified on seeded breaking and
compatible changes of a real C++ shared library (C13.13: a domain analyzer is registered only after this qualification).

Needs Docker, the pinned gcc image (``asmh/verify/images/cxx/pull.sh``) and the analyzer image (``asmh/verify/images/abi/build.sh``).
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.verify.abi_analyzer import (ABIDIFF_CHANGE, ABIDIFF_ERROR, ABIDIFF_INCOMPATIBLE, ABI_IMAGE, AbiAnalyzer,
                                      analyze_library_change, classify_abidiff, install_package, qualification_record)
from asmh.verify.cli_runtime import CXX_IMAGE
from asmh.verify.service import freeze

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_testhost_product import manifest, snapshot  # noqa: E402

AT = "2026-12-15T20:00:00Z"
HPP, CPP, BUILD, INSTALL = "include/numlib/numlib.hpp", "src/numlib.cpp", "build.sh", "install.sh"
CUMULATIVE_DECL = "std::vector<double> cumulative(const std::vector<double>& xs);  // running sums\n"
CUMULATIVE_DEF = ("std::vector<double> cumulative(const std::vector<double>& xs) {\n  std::vector<double> out;\n  double s = 0;\n"
                  "  for (double x : xs) out.push_back(s += x);\n  return out;\n}\n")
COUNT_DECL = "std::int64_t count_above(const std::vector<double>& xs, double threshold);"
COUNT_DEF = "std::int64_t count_above(const std::vector<double>& xs, double threshold) {\n  return static_cast<std::int64_t>("

# case -> (kind, expected verdict, [(file, old, new), ...]); every edit must match exactly once
CASES = {
    "function_removed": ("BREAKING", "BREAKING", [(HPP, CUMULATIVE_DECL, ""), (CPP, CUMULATIVE_DEF, "")]),
    "parameter_type_changed": ("BREAKING", "BREAKING", [
        (HPP, COUNT_DECL, COUNT_DECL.replace("double threshold", "float threshold")),
        (CPP, COUNT_DEF, COUNT_DEF.replace("double threshold", "float threshold"))]),
    "return_type_narrowed": ("BREAKING", "BREAKING", [
        (HPP, COUNT_DECL, COUNT_DECL.replace("std::int64_t count_above", "std::int32_t count_above")),
        (CPP, COUNT_DEF, COUNT_DEF.replace("std::int64_t", "std::int32_t"))]),
    "struct_layout_changed": ("BREAKING", "BREAKING", [
        (HPP, "struct Summary { std::size_t count; double mean;", "struct Summary { std::size_t count; double variance; double mean;"),
        (CPP, "Summary s{xs.size(), mean(xs), xs[0], xs[0]};", "Summary s{xs.size(), 0.0, mean(xs), xs[0], xs[0]};")]),
    "header_moved": ("BREAKING", "BREAKING", [
        (BUILD, 'mkdir -p "$out"/build/pkg/lib "$out"/build/pkg/include/numlib',
         'mkdir -p "$out"/build/pkg/lib "$out"/build/pkg/include/numlib_v2'),
        (BUILD, 'cp include/numlib/numlib.hpp "$out"/build/pkg/include/numlib/',
         'cp include/numlib/numlib.hpp "$out"/build/pkg/include/numlib_v2/')]),
    "soname_bumped": ("BREAKING", "BREAKING", [
        (BUILD, '-Wl,-soname,libnumlib.so.1 -o "$out"/build/libnumlib.so.1', '-Wl,-soname,libnumlib.so.2 -o "$out"/build/libnumlib.so.2'),
        (BUILD, 'cp "$out"/build/libnumlib.so.1 "$out"/build/pkg/lib/ && ln -sf libnumlib.so.1 "$out"/build/pkg/lib/libnumlib.so',
         'cp "$out"/build/libnumlib.so.2 "$out"/build/pkg/lib/ && ln -sf libnumlib.so.2 "$out"/build/pkg/lib/libnumlib.so')]),
    "function_added": ("COMPATIBLE", "COMPATIBLE", [
        (HPP, CUMULATIVE_DECL, CUMULATIVE_DECL + "double variance(const std::vector<double>& xs);\n"),
        (CPP, CUMULATIVE_DEF, CUMULATIVE_DEF + "\ndouble variance(const std::vector<double>& xs) {\n  double m = mean(xs), s = 0;\n"
                                               "  for (double x : xs) s += (x - m) * (x - m);\n  return s / xs.size();\n}\n")]),
    "implementation_changed": ("COMPATIBLE", "COMPATIBLE", [
        (CPP, "  double s = xs[0];\n  for (std::size_t i = 1; i < xs.size(); ++i) s += xs[i];\n",
         "  double s = 0;\n  for (double x : xs) s += x;\n")]),
    "documentation_changed": ("COMPATIBLE", "COMPATIBLE", [
        (HPP, "// running sums", "// running (inclusive prefix) sums of xs")]),
}

# the reason each verdict must rest on (a right verdict for a wrong reason does not qualify the tool)
WHY = {"function_removed": "incompatible ABI change", "parameter_type_changed": "incompatible ABI change",
       "return_type_narrowed": "type size changed", "struct_layout_changed": "type size changed", "header_moved": "source API",
       "soname_bumped": "SONAME changed", "function_added": "additions only", "implementation_changed": "no ABI change",
       "documentation_changed": "no ABI change"}


def _ready(image) -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


needs_images = pytest.mark.skipif(not (_ready(CXX_IMAGE) and _ready(ABI_IMAGE)) and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                                  reason="needs Docker, the pinned gcc image and the ABI analyzer image (required in CI)")


def edited(tmp: Path, edits):
    snapshot(tmp)                                           # correct revision, then the case's edits as a second commit
    repo = tmp / "repo"
    for f, old, new in edits:
        text = (repo / f).read_text()
        assert text.count(old) == 1, (f, old)
        (repo / f).write_text(text.replace(old, new))
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "--allow-empty", "-am",
                    "change"], check=True)
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    return freeze(repo, head, tmp / "snap2")


# ---------------------------------------------------------------------------------------------------- classification (no Docker)
def test_classification_is_conservative():
    removed = "Functions changes summary: 2 Removed, 0 Changed, 0 Added functions\n"
    added = "Functions changes summary: 0 Removed, 0 Changed, 1 Added function\nVariables changes summary: 0 Removed, 0 Changed, 0 Added variable\n"
    changed = "Functions changes summary: 0 Removed, 1 Changed, 0 Added function\n"
    assert classify_abidiff(ABIDIFF_INCOMPATIBLE | ABIDIFF_CHANGE, removed, True)[0] == "BREAKING"
    assert classify_abidiff(ABIDIFF_CHANGE, removed, True)[0] == "BREAKING"
    assert classify_abidiff(ABIDIFF_CHANGE, added, True) == ("COMPATIBLE", "additions only")
    assert classify_abidiff(ABIDIFF_CHANGE, changed + "  type size changed from 64 to 32 (in bits)\n", True)[0] == "BREAKING"
    assert classify_abidiff(ABIDIFF_CHANGE, changed + "  parameter 2 of type 'int' was added\n", True)[0] == "BREAKING"
    assert classify_abidiff(ABIDIFF_CHANGE, changed + "  typedef name changed from a to b\n", True)[0] == "UNKNOWN"
    assert classify_abidiff(ABIDIFF_CHANGE, "unparseable", True)[0] == "UNKNOWN"
    assert classify_abidiff(ABIDIFF_ERROR, "", True)[0] == "UNKNOWN" and classify_abidiff(-1, "", True)[0] == "UNKNOWN"
    assert classify_abidiff(0, "", True)[0] == "COMPATIBLE"
    assert classify_abidiff(0, "", False)[0] == "UNKNOWN"              # symbols only: no type information, never COMPATIBLE


def test_qualification_record_needs_every_case_and_both_kinds():
    ok = [{"case": "a", "kind": "BREAKING", "expected": "BREAKING", "verdict": "BREAKING"},
          {"case": "b", "kind": "COMPATIBLE", "expected": "COMPATIBLE", "verdict": "COMPATIBLE"}]
    assert qualification_record(ok, tool_version="t", at=AT)["qualified"]
    assert not qualification_record(ok[:1], tool_version="t", at=AT)["qualified"]
    fn = qualification_record([dict(ok[0], verdict="COMPATIBLE"), ok[1]], tool_version="t", at=AT)
    assert not fn["qualified"] and fn["false_negatives"] == ["a"]
    unk = qualification_record([ok[0], dict(ok[1], verdict="UNKNOWN")], tool_version="t", at=AT)
    assert not unk["qualified"] and unk["mismatches"] == ["b"] and unk["false_negatives"] == []
    assert not qualification_record([], tool_version="t", at=AT)["qualified"]


# ---------------------------------------------------------------------------------------------------- real library (Docker)
@pytest.fixture(scope="module")
def baseline(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("abi-old")
    old = snapshot(tmp)
    pkg = install_package(old, manifest())
    assert pkg.prefix is not None, pkg.phases
    yield old, pkg
    pkg.close()


@pytest.fixture(scope="module")
def analyzer():
    return AbiAnalyzer()


def run_case(tmp_path, baseline, analyzer, edits):
    old, pkg = baseline
    new = edited(tmp_path, edits)
    return analyze_library_change(old, new, manifest(), manifest(), interface_id="IF-NUMLIB", old_digest="sha256:" + "a" * 64,
                                  new_digest="sha256:" + "b" * 64, at=AT, analyzer=analyzer, old_package=pkg)


@needs_images
def test_unchanged_library_is_compatible_and_record_binds_digests(tmp_path, baseline, analyzer):
    rec = run_case(tmp_path, baseline, analyzer, [])
    assert rec["verdict"] == "COMPATIBLE", rec["report"]["reasons"]
    assert rec["analyzer_class"] == "ABI_API" and rec["tool"] == "libabigail-abidiff" and "abidiff" in rec["tool_version"]
    assert rec["old_digest"] == "sha256:" + "a" * 64 and rec["new_digest"] == "sha256:" + "b" * 64
    assert rec["report_ref"].startswith("sha256:") and rec["report"]["source_api"]["status"] == "PASS"
    assert [x["soname"] for x in rec["report"]["libraries"]] == ["libnumlib.so.1"]
    assert rec["report"]["libraries"][0]["debug_info"] == [True, True]


@needs_images
def test_stripped_library_without_type_information_is_never_compatible(tmp_path, baseline, analyzer):
    rec = run_case(tmp_path, baseline, analyzer, [(BUILD, "g++ -O2 -g -std=c++17", "g++ -O2 -std=c++17")])
    assert rec["verdict"] == "UNKNOWN", rec["report"]["reasons"]


@needs_images
def test_no_declared_api_means_source_side_unchecked(tmp_path, baseline, analyzer):
    old, pkg = baseline
    m = manifest()
    del m["interfaces"]["library"]
    rec = analyze_library_change(old, edited(tmp_path, []), m, m, interface_id="IF-NUMLIB", old_digest="x", new_digest="y", at=AT,
                                 analyzer=analyzer, old_package=pkg)
    assert rec["verdict"] == "UNKNOWN" and any("source compatibility unchecked" in r for r in rec["report"]["reasons"])


@needs_images
def test_seeded_qualification(tmp_path, baseline, analyzer):
    results = []
    for case, (kind, expected, edits) in CASES.items():
        rec = run_case(tmp_path / case, baseline, analyzer, edits)
        results.append({"case": case, "kind": kind, "expected": expected, "verdict": rec["verdict"], "report_ref": rec["report_ref"],
                        "reasons": rec["report"]["reasons"]})
    q = qualification_record(results, tool_version=analyzer.tool_version, at=AT)
    assert q["qualified"], [(r["case"], r["verdict"], r["reasons"]) for r in q["cases"] if not r["ok"]]
    assert q["false_negatives"] == [] and q["covers"] == ["BREAKING", "COMPATIBLE"]
    for r in results:
        assert any(WHY[r["case"]] in x for x in r["reasons"]), (r["case"], r["reasons"])


@needs_images
def test_a_library_partly_or_wholly_without_type_information_is_never_compatible(tmp_path, analyzer):
    """P2C-01, on real builds: the harness's own seeded suite holds both a library with -g and one without; and one object built without -g beside
    one built with it has a .debug_info section and hides the same layout change."""
    from asmh.verify import abi_qualification as Q
    q = Q.run_qualification(analyzer, AT)
    got = {c["case"]: c["verdict"] for c in q["cases"]}
    assert q["qualified"], [(c["case"], c["verdict"], c["reasons"]) for c in q["cases"] if not c["ok"]]
    assert got["no_debug_layout_changed_and_function_added"] == "UNKNOWN" and got["function_added"] == "COMPATIBLE"
    line = next(x for x in Q.FILES["build.sh"].splitlines() if x.startswith("g++ "))
    two = line.replace("-g ", "").replace(" -shared", " -c").replace(" -Wl,-soname,libseed.so.1", "").replace("build/pkg/lib/libseed.so.1", "seed.o") + (
        "\necho 'int seed_extra(int x) { return x; }' > extra.cpp\ng++ -O2 -g -fPIC -c -o extra.o extra.cpp\n"
        "g++ -shared -Wl,-soname,libseed.so.1 -o build/pkg/lib/libseed.so.1 seed.o extra.o")
    old = Q._revision(tmp_path / "old", [("build.sh", line, two)])
    new = Q._revision(tmp_path / "new", [("build.sh", line, two.replace("(int x) { return x; }", "(int x) { return x; } int seed_more() { return 1; }")),
                                         *Q.CASES["struct_layout_changed"][2]])
    r = analyze_library_change(old, new, Q.MANIFEST, Q.MANIFEST, interface_id="IF-SEED", old_digest="a", new_digest="b", at=AT, analyzer=analyzer)
    lib = r["report"]["libraries"][0]
    assert lib["debug_info"] == [True, True] and r["verdict"] == "UNKNOWN" and "without type information" in lib["reason"], r["report"]["reasons"]
