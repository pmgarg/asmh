"""Seeded qualification of the ABI_API analyzer (K06; C13.13: phase 2 qualifies a domain analyzer on seeded breaking and compatible
changes BEFORE its verdicts are used).

:func:`run_qualification` builds a small shared C++ library in the pinned toolchain image, applies each seeded change
(:data:`CASES`), runs the real :func:`asmh.verify.abi_analyzer.analyze_library_change` and returns ``qualification_record``. A case
counts only when the verdict is the expected one AND rests on the expected reason: a right verdict for a wrong reason is a
mismatch. The library and the cases are this file's own text; the product under validation has no part in it."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

from asmh.core.api import workdirs
from asmh.verify.abi_analyzer import AbiAnalyzer, analyze_library_change, install_package, qualification_record
from asmh.verify.cli_runtime import CXX_IMAGE
from asmh.verify.service import FrozenCandidate, freeze

FILES = {
    "include/seed/seed.hpp": """#pragma once
#include <cstdint>
#include <vector>
namespace seed {
struct Pair { double low; double high; };
double total(const std::vector<double>& xs);
std::int64_t above(const std::vector<double>& xs, double limit);
std::vector<double> running(const std::vector<double>& xs);  // running sums
Pair bounds(const std::vector<double>& xs);
}
""",
    "src/seed.cpp": """#include "seed/seed.hpp"
#include <algorithm>
namespace seed {
double total(const std::vector<double>& xs) {
  double s = 0;
  for (double x : xs) s += x;
  return s;
}
std::int64_t above(const std::vector<double>& xs, double limit) {
  return static_cast<std::int64_t>(std::count_if(xs.begin(), xs.end(), [&](double x) { return x > limit; }));
}
std::vector<double> running(const std::vector<double>& xs) {
  std::vector<double> out;
  double s = 0;
  for (double x : xs) out.push_back(s += x);
  return out;
}
Pair bounds(const std::vector<double>& xs) {
  Pair p{xs.at(0), xs.at(0)};
  for (double x : xs) { p.low = std::min(p.low, x); p.high = std::max(p.high, x); }
  return p;
}
}
""",
    "build.sh": """#!/bin/sh
set -eu
src="$PWD"
cd "$ASMH_BUILD_OUT"
mkdir -p build/pkg/lib build/pkg/include/seed dist
g++ -O2 -g -std=c++17 -fPIC -shared -I"$src"/include -Wl,-soname,libseed.so.1 -o build/pkg/lib/libseed.so.1 "$src"/src/seed.cpp
ln -sf libseed.so.1 build/pkg/lib/libseed.so
cp "$src"/include/seed/seed.hpp build/pkg/include/seed/
tar -czf dist/seed.tar.gz -C build/pkg lib include
""",
    "install.sh": """#!/bin/sh
set -eu
if [ -n "${ARTIFACT:-}" ]; then tar -xzf "$ARTIFACT" -C "$PREFIX"; else cp -R "$DEV_BUILD/build/pkg/." "$PREFIX/"; fi
""",
}
_HPP, _CPP, _BUILD = "include/seed/seed.hpp", "src/seed.cpp", "build.sh"
_RUN_DECL = "std::vector<double> running(const std::vector<double>& xs);  // running sums\n"
_G = "g++ -O2 -g "
_RUN_DEF = FILES[_CPP][FILES[_CPP].index("std::vector<double> running("):FILES[_CPP].index("Pair bounds(")]
# case -> (kind = expected verdict, the reason the verdict must rest on, [(file, old, new), ...])
CASES: dict[str, tuple[str, str, list[tuple[str, str, str]]]] = {
    "function_removed": ("BREAKING", "incompatible ABI change", [(_HPP, _RUN_DECL, ""), (_CPP, _RUN_DEF, "")]),
    "parameter_type_changed": ("BREAKING", "incompatible ABI change", [
        (f, "above(const std::vector<double>& xs, double limit)", "above(const std::vector<double>& xs, float limit)")
        for f in (_HPP, _CPP)]),
    "return_type_narrowed": ("BREAKING", "type size changed", [(_HPP, "std::int64_t above", "std::int32_t above"),
                                                                (_CPP, "std::int64_t above", "std::int32_t above")]),
    "struct_layout_changed": ("BREAKING", "type size changed", [
        (_HPP, "struct Pair { double low;", "struct Pair { double step; double low;"),
        (_CPP, "Pair p{xs.at(0),", "Pair p{0.0, xs.at(0),")]),
    "header_moved": ("BREAKING", "source API", [
        (_BUILD, "build/pkg/include/seed dist", "build/pkg/include/seed2 dist"),
        (_BUILD, "seed.hpp build/pkg/include/seed/", "seed.hpp build/pkg/include/seed2/")]),
    "soname_changed": ("BREAKING", "SONAME changed", [
        (_BUILD, "-soname,libseed.so.1 -o build/pkg/lib/libseed.so.1", "-soname,libseed.so.2 -o build/pkg/lib/libseed.so.2"),
        (_BUILD, "ln -sf libseed.so.1", "ln -sf libseed.so.2")]),
    "function_added": ("COMPATIBLE", "additions only", [
        (_HPP, _RUN_DECL, _RUN_DECL + "double twice(double x);\n"), (_CPP, _RUN_DEF, _RUN_DEF + "double twice(double x) { return 2 * x; }\n")]),
    "implementation_changed": ("COMPATIBLE", "no ABI change", [
        (_CPP, "  double s = 0;\n  for (double x : xs) s += x;\n",
         "  double s = 0;\n  for (std::size_t i = 0; i < xs.size(); ++i) s += xs[i];\n")]),
    "documentation_changed": ("COMPATIBLE", "no ABI change", [(_HPP, "// running sums", "// inclusive prefix sums")]),
}
_ADDED = CASES["function_added"][2]
# P2C-01: the same library built without type information (NO_DEBUG on both sides), as a release build is. abidiff then sees symbols only: a layout
# change beside an added function reads "additions only", and no such change may be judged compatible. A symbol that is gone is still seen.
NO_DEBUG = [(_BUILD, _G, "g++ -O2 ")]
CASES_NO_DEBUG: dict[str, tuple[str, str, list[tuple[str, str, str]]]] = {
    "no_debug_layout_changed_and_function_added": ("UNKNOWN", "no DWARF type information", [*CASES["struct_layout_changed"][2], *_ADDED]),
    "no_debug_function_added": ("UNKNOWN", "no DWARF type information", _ADDED),
    "no_debug_function_removed": ("BREAKING", "incompatible ABI change", CASES["function_removed"][2]),
}
MANIFEST = {
    "profile": {"category": "LIBRARY", "adapters": ["TEST_HOST"], "oracles": ["NUMERICAL"]},
    "build": {"command": ["sh", "build.sh"], "artifact": "dist/seed.tar.gz"}, "install": {"script": "install.sh"},
    "startup": {"fn": "total", "args": [[1]]}, "readiness": {}, "dependencies": [], "journeys": [], "checks": [],
    "resource_budgets": {"call_timeout_ms": 5000}, "environment": {"network": "DENY_EXCEPT_DECLARED"},
    "interfaces": {"library": {"headers": ["seed/seed.hpp"], "link": ["seed"], "std": "c++17", "functions": [
        {"name": "total", "symbol": "seed::total", "params": ["vector<double>"]},
        {"name": "above", "symbol": "seed::above", "params": ["vector<double>", "double"]},
        {"name": "running", "symbol": "seed::running", "params": ["vector<double>"]}]}},
}


def suite_digest() -> str:
    """Identity of the seeded suite and the toolchain it runs in: a changed suite or image needs a new qualification."""
    return "sha256:" + hashlib.sha256(json.dumps([FILES, CASES, NO_DEBUG, CASES_NO_DEBUG, MANIFEST, CXX_IMAGE], sort_keys=True).encode()).hexdigest()


def tool_identity(analyzer: AbiAnalyzer) -> str:
    """The tool version exactly as :func:`asmh.verify.abi_analyzer.compare` records it (version and image content id)."""
    return f"{analyzer.tool_version} ({analyzer.image_id})"


def _revision(root: Path, edits) -> FrozenCandidate:
    repo = root / "repo"
    for f, text in FILES.items():
        for g, old, new in edits:
            if g == f:
                if text.count(old) != 1:
                    raise ValueError(f"seeded edit does not apply exactly once: {f}: {old!r}")
                text = text.replace(old, new)
        (repo / f).parent.mkdir(parents=True, exist_ok=True)
        (repo / f).write_text(text)
    git = ["git", "-C", str(repo), "-c", "user.name=asmh", "-c", "user.email=asmh@localhost", "-c", "commit.gpgsign=false"]
    for cmd in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "seed"]):
        subprocess.run(git + cmd, check=True, capture_output=True)
    head = subprocess.run(git + ["rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    return freeze(repo, head, root / "snap")


def run_qualification(analyzer: AbiAnalyzer, at: str, cases=None) -> dict:
    """Every seeded case, those of CASES on a library with type information and those of CASES_NO_DEBUG on one without."""
    results = []
    with workdirs.held("abi-qual") as d:
        for folder, common, group in (("debug", [], CASES if cases is None else cases), ("plain", NO_DEBUG, CASES_NO_DEBUG if cases is None else {})):
            if not group:
                continue
            old = _revision(Path(d) / folder / "old", common)
            pkg = install_package(old, MANIFEST, engine=analyzer.engine)
            try:
                for name, (kind, why, edits) in group.items():
                    r = analyze_library_change(old, _revision(Path(d) / folder / name, [*common, *edits]), MANIFEST, MANIFEST, interface_id="IF-SEED",
                                               old_digest="seed", new_digest=name, at=at, analyzer=analyzer, old_package=pkg)
                    reasons = r["report"]["reasons"]
                    sound = any(x.startswith(f"{kind}: ") and why in x for x in reasons)
                    results.append({"case": name, "kind": kind, "expected": kind, "report_ref": r["report_ref"],
                                    "verdict": r["verdict"] if sound or r["verdict"] != kind else "WRONG_REASON", "reasons": reasons})
            finally:
                pkg.close()
    return {**qualification_record(results, tool_version=tool_identity(analyzer), at=at), "suite": suite_digest()}


__all__ = ["CASES", "CASES_NO_DEBUG", "FILES", "MANIFEST", "run_qualification", "suite_digest", "tool_identity"]
