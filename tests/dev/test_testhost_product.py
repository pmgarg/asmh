"""S2.7.4 groundwork: product validation of a C++ LIBRARY product (profile LIBRARY, adapter TEST_HOST, public operation ``call``)
through the unchanged session path (ProductValidationService with ``runner=testhost_runner()``), on a real g++ build of a shared
library in the digest-pinned toolchain image. Vertical slice 2 (simdjson) is a C++ library; this is the adapter it needs.

Seeded defects of the slice-2 kind, each invisible to the library's own unit tests (its build runs them and still passes): a wrong
result, a crash on empty input, a broken exception contract, a behaviour change outside scope, a performance regression and a
package without its header. Each is caught by a QA-attested obligation with the matching oracle and failure class; the correct
library passes INCREMENT and RELEASE_CANDIDATE. Needs Docker and the pinned gcc image (``asmh/verify/images/cxx/pull.sh``)."""
from __future__ import annotations

import copy
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.verify.cli_runtime import CXX_IMAGE, cli_isolated
from asmh.verify.manifest import RuntimeManifestRegistry
from asmh.verify.product_runtime import run_lifecycle
from asmh.verify.product_store import ProductEvidenceStore
from asmh.verify.product_validation import ProductValidationService
from asmh.verify.service import CONTROLLER, freeze
from asmh.verify.testhost_runtime import (TestHostSandbox, call_problems, host_source, library_problems,
                                          testhost_runner as library_runner)

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_product_validation import AGENT, C1, CLOCK, PROJECT, QA, REQV, ROLES  # noqa: E402

SAMPLE = Path(__file__).resolve().parent / "product_sample_cpplib" / "repo"
ENV = {"image": CXX_IMAGE, "services": []}
_rng = random.Random(7)
BIG = [round(_rng.uniform(-1000, 1000), 3) for _ in range(15000)]


def _percentile(xs, p):                        # independent reference: linear interpolation between order statistics
    v = sorted(xs)
    pos = p * (len(v) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (pos - lo)


P99 = _percentile(BIG, 0.99)


def _image_ready() -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", CXX_IMAGE], capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


needs_cxx = pytest.mark.skipif(not _image_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                               reason="needs Docker and the pinned C++ toolchain image (required in CI)")


def call(fn, *args):
    return {"op": "call", "fn": fn, "args": list(args)}


LIBRARY = {
    "headers": ["numlib/numlib.hpp"], "link": ["numlib"], "std": "c++17",
    "functions": [
        {"name": "version", "symbol": "numlib::version", "params": []},
        {"name": "mean", "symbol": "numlib::mean", "params": ["vector<double>"]},
        {"name": "median", "symbol": "numlib::median", "params": ["vector<double>"]},
        {"name": "percentile", "symbol": "numlib::percentile", "params": ["vector<double>", "double"]},
        {"name": "count_above", "symbol": "numlib::count_above", "params": ["vector<double>", "double"]},
        {"name": "format_fixed", "symbol": "numlib::format_fixed", "params": ["double", "int64"]},
        {"name": "cumulative", "symbol": "numlib::cumulative", "params": ["vector<double>"]},
    ]}


def manifest():
    return {
        "profile": {"category": "LIBRARY", "adapters": ["TEST_HOST"],
                    "oracles": ["EXPECTED_OUTPUT", "NUMERICAL", "PROPERTY", "DIFFERENTIAL", "PERFORMANCE"]},
        "build": {"command": ["sh", "build.sh"], "artifact": "dist/numlib.tar.gz"}, "install": {"script": "install.sh"},
        "startup": {"fn": "version", "args": []}, "readiness": {}, "dependencies": [],
        "interfaces": {"library": copy.deepcopy(LIBRARY), "cli": [], "pages": {}, "api": [], "page_views": {}, "devices": []},
        "journeys": [], "resource_budgets": {"call_timeout_ms": 5000}, "monitoring": {}, "cleanup": {},
        "environment": {"network": "DENY_EXCEPT_DECLARED"},
        "checks": [
            {"id": "mean", "criteria": [C1], "channel": "TEST_HOST", "actions": [call("mean", [5, 1, 2])],
             "oracle": {"type": "NUMERICAL", "field": "result", "reference": 2.6666666666666665, "abs_tol": 1e-12}},
            {"id": "median-even", "criteria": [C1], "channel": "TEST_HOST", "actions": [call("median", [4, 1, 3, 2])],
             "oracle": {"type": "NUMERICAL", "field": "result", "reference": 2.5, "abs_tol": 1e-12}},
            {"id": "mean-empty-throws", "criteria": [C1], "channel": "TEST_HOST", "actions": [call("mean", [])],
             "oracle": {"type": "EXPECTED_OUTPUT", "field": "exception", "expected": "std::invalid_argument"}},
            {"id": "percentile-rank-contract", "criteria": [C1], "channel": "TEST_HOST", "actions": [call("percentile", [1, 2], 1.5)],
             "oracle": {"type": "EXPECTED_OUTPUT", "field": "exception", "expected": "std::invalid_argument"}},
            {"id": "percentile-monotone", "criteria": [C1], "channel": "TEST_HOST",
             "actions": [call("percentile", [9, 1, 5, 3, 7], p) for p in (0.1, 0.5, 0.9)],
             "oracle": {"type": "PROPERTY", "property": "non_decreasing", "field": "result", "observations": [0, 1, 2]}},
            {"id": "unchanged-results", "criteria": [C1], "channel": "TEST_HOST",
             "actions": [call("count_above", [1, 2, 2, 3], 2), call("format_fixed", 2.0 / 3.0, 4), call("cumulative", [1, 2, 3.5])],
             "oracle": {"type": "DIFFERENTIAL", "field": "result", "recording": [1, "0.6667", [1.0, 3.0, 6.5]],
                        "documented_changes": {}}},
            {"id": "large-percentile-time", "criteria": [C1], "channel": "TEST_HOST", "actions": [call("percentile", BIG, 0.99)],
             "limits": {"time_ms": 25, "memory_mb": 256},
             "oracle": {"type": "NUMERICAL", "field": "result", "reference": P99, "abs_tol": 1e-9}},
            {"id": "latency", "criteria": [C1], "channel": "TEST_HOST", "actions": [call("percentile", BIG, 0.5)] * 20,
             "oracle": {"type": "PERFORMANCE", "quantile": 0.95, "max_ms": 25, "min_samples": 20}},
        ]}


SEEDED = {
    "wrong_result": ("src/numlib.cpp", "return n % 2 ? xs[n / 2] : (xs[n / 2 - 1] + xs[n / 2]) / 2.0;", "return xs[n / 2];"),
    "crash_on_empty_input": ("src/numlib.cpp", '  if (xs.empty()) throw std::invalid_argument("mean of an empty sequence");\n', ""),
    "broken_exception_contract": ("src/numlib.cpp",
                                  'if (!(p >= 0.0 && p <= 1.0)) throw std::invalid_argument("percentile rank outside [0, 1]");',
                                  "p = std::min(1.0, std::max(0.0, p));"),
    "behaviour_change_outside_scope": ("src/numlib.cpp", "return x > threshold;", "return x >= threshold;"),
    "performance_regression": ("src/numlib.cpp", "  std::sort(v.begin(), v.end());\n",
                               "  for (std::size_t i = 1; i < v.size(); ++i)\n"
                               "    for (std::size_t j = i; j > 0 && v[j - 1] > v[j]; --j) std::swap(v[j - 1], v[j]);\n"),
    "packaging_differs": ("build.sh", "cp include/numlib/numlib.hpp build/pkg/include/numlib/\n", ""),
}
EXPECT = {  # variant -> (stage, failing check ids, failure classes)
    "wrong_result": ("INCREMENT", {"median-even"}, {"WRONG_ANSWER"}),
    "crash_on_empty_input": ("INCREMENT", {"mean-empty-throws"}, {"RUNTIME_ERROR"}),
    "broken_exception_contract": ("INCREMENT", {"percentile-rank-contract"}, {"WRONG_ANSWER"}),
    "behaviour_change_outside_scope": ("INCREMENT", {"unchanged-results"}, {"WRONG_ANSWER"}),
    "performance_regression": ("INCREMENT", {"large-percentile-time", "latency"}, {"TIME_LIMIT", "WRONG_ANSWER"}),
    "packaging_differs": ("RELEASE_CANDIDATE", set(), set()),
}


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()


def snapshot(tmp: Path, variant: str | None = None):
    repo = tmp / "repo"
    shutil.copytree(SAMPLE, repo)
    if variant:
        f, old, new = SEEDED[variant]
        text = (repo / f).read_text()
        assert text.count(old) == 1, (variant, old)
        (repo / f).write_text(text.replace(old, new))
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", variant or "correct")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp / "snap")


def service():
    m = manifest()
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    reg.attest_obligations(m["checks"], QA)
    reg.register(m, REQV, produced_by=AGENT)
    store = ProductEvidenceStore(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    return ProductValidationService(PROJECT, CLOCK, reg, store, {}, human_roles=lambda i: ROLES.get(i, ()), browser_image=None,
                                    runner=library_runner())


# ---------------------------------------------------------------------------------------------------- contract (no Docker)
def test_library_manifest_registers_with_attested_checks():
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    m = manifest()
    assert any("QA-attested" in p for p in reg.problems(m, REQV)[0])
    reg.attest_obligations(m["checks"], QA)
    assert reg.problems(m, REQV)[0] == [] and library_problems(m) == []


@pytest.mark.parametrize("field,value", [
    ("symbol", "numlib::mean); system(\"id\"); (void(0"), ("symbol", "numlib::mean // x"), ("name", "a b"),
    ("params", ["vector<double>", "char*"]), ("params", "double"),
])
def test_declared_api_cannot_inject_code_into_the_host(field, value):
    m = manifest()
    m["interfaces"]["library"]["functions"][1][field] = value
    assert library_problems(m)
    with pytest.raises(ValueError):
        host_source(m)


@pytest.mark.parametrize("key,value", [("headers", ['numlib.hpp"\n#include "/etc/passwd']), ("headers", ["../x.hpp"]),
                                       ("headers", ["/abs.hpp"]), ("headers", []), ("link", ["numlib -o /tmp/x"]),
                                       ("std", "gnu++2c; rm"), ("functions", [])])
def test_library_declaration_problems(key, value):
    m = manifest()
    m["interfaces"]["library"][key] = value
    assert library_problems(m)


def test_missing_library_declaration_and_duplicate_names():
    m = manifest()
    del m["interfaces"]["library"]
    assert library_problems(m) == ["interfaces.library is not declared"]
    m = manifest()
    m["interfaces"]["library"]["functions"].append(dict(LIBRARY["functions"][1]))
    assert any("declared twice" in p for p in library_problems(m))


def test_host_is_generated_from_the_declaration_only():
    m = manifest()
    src = host_source(m)
    assert src == host_source(copy.deepcopy(m))                       # deterministic
    assert '#include "numlib/numlib.hpp"' in src and "numlib::percentile(a0, a1)" in src
    assert "rd<std::vector<double>>" in src and "rd<std::int64_t>" in src and "case 6:" in src and "case 7:" not in src


@pytest.mark.parametrize("action,problem", [
    (call("nope", 1), "not declared"), (call("mean"), "takes 1"), (call("mean", [1, "x"]), "argument 0"),
    (call("format_fixed", 1.0, 2.5), "argument 1"), (call("format_fixed", 1.0, True), "argument 1"),
    (call("format_fixed", 1.0, 2 ** 63), "argument 1"), (call("percentile", [1.0], "0.5"), "argument 1"),
    ({"op": "call", "fn": "mean", "args": "1 2"}, "takes 1"),
])
def test_call_arguments_are_checked_against_declared_types(action, problem):
    idx, tokens, why = call_problems(manifest(), action)
    assert idx is None and problem in why


def test_call_arguments_encode_to_tokens():
    assert call_problems(manifest(), call("percentile", [3, 1.5], 0.5)) == (3, ["2", "3.0", "1.5", "0.5"], None)
    assert call_problems(manifest(), call("format_fixed", float("nan"), -2)) == (5, ["nan", "-2"], None)


# ---------------------------------------------------------------------------------------------------- real product (Docker)
@needs_cxx
@pytest.mark.parametrize("variant", [None, *SEEDED])
def test_unit_tests_pass_on_every_variant(tmp_path, variant):
    fc = snapshot(tmp_path, variant)
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{fc.root}:/r:ro", CXX_IMAGE, "sh", "-c",
                        "cp -r /r /w && cd /w && sh build.sh"], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0 and "4 passed" in r.stdout, r.stderr


@needs_cxx
def test_test_host_observations_and_fail_closed_paths(tmp_path):
    m = manifest()
    with TestHostSandbox(snapshot(tmp_path), m, packaged=True) as sb:
        assert run_lifecycle(sb.act, m) == {p: "PASS" for p in ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES")}
        assert sb.host.startswith("sha256:") and sb.artifact.startswith("sha256:")
        o = sb.act(call("mean", [5, 1, 2]))
        assert o["status"] == "PASS" and o["outcome"] == "RETURNED" and o["exception"] is None
        assert o["result"] == 2.6666666666666665 and 0 <= o["latency_ms"] < 50 and o["mem_mb"] > 0 and o["process_ms"] >= o["latency_ms"]
        assert sb.act(call("median", [2, 8]))["result"] == 5.0 and isinstance(sb.act(call("median", [2, 8]))["result"], float)
        assert sb.act(call("count_above", [1, 5, 9], 4))["result"] == 2
        assert sb.act(call("format_fixed", 1.0 / 3.0, 3))["result"] == "0.333"
        assert sb.act(call("cumulative", [1, 2]))["result"] == [1.0, 3.0]
        assert sb.act(call("version"))["result"] == "numlib 1.2.0"
        e = sb.act(call("format_fixed", 1.0, 40))
        assert e["status"] == "PASS" and e["outcome"] == "EXCEPTION" and e["exception"] == "std::out_of_range" and "digits" in e["what"]
        assert e["result"] is None
        assert sb.act(call("mean", [float("nan")]))["result"] != sb.act(call("mean", [float("nan")]))["result"]   # NaN round-trips
        refused = sb.act(call("mean", "rm -rf /"))
        assert refused["status"] == "FAIL" and refused["outcome"] == "REFUSED"
        assert sb.act({"op": "cli", "command": "sh"})["status"] == "UNKNOWN"
        assert sb.act({"op": "probe", "what": "dependency", "name": "db"})["status"] == "UNKNOWN"
        sep = sb.separation()
        assert sep["runtime"] == "TEST_HOST_SANDBOX" and sep["host_generated_by"] == "controller" and cli_isolated(sep) == []


@needs_cxx
def test_host_that_does_not_build_fails_start_and_every_call(tmp_path):
    m = manifest()
    m["interfaces"]["library"]["functions"][1]["symbol"] = "numlib::no_such_function"
    with TestHostSandbox(snapshot(tmp_path), m, packaged=True) as sb:
        ph = run_lifecycle(sb.act, m)
        assert ph["INSTALL"] == "PASS" and ph["START"] == "FAIL" and sb.host is None
        o = sb.act(call("mean", [1.0]))
        assert o["status"] == "DOWN" and o["outcome"] == "NOT_RUN"


@needs_cxx
@pytest.mark.parametrize("stage", ["INCREMENT", "RELEASE_CANDIDATE"])
def test_correct_library_passes(tmp_path, stage):
    s = service()
    r = s.validate(snapshot(tmp_path), stage, REQV, environment=ENV).record
    assert r["verdict"] == "PASS", r["reasons"]
    assert all(c["verdict"] == "PASS" for c in r["checks"]) and len(r["checks"]) == 8
    bundle = s.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    assert bundle["separation"]["runtime"] == "TEST_HOST_SANDBOX" and {o["action"]["op"] for o in bundle["observations"]} >= {"build", "install", "call"}


@needs_cxx
@pytest.mark.parametrize("variant", list(SEEDED))
def test_seeded_library_defect_is_caught(tmp_path, variant):
    stage, failing, classes = EXPECT[variant]
    s = service()
    r = s.validate(snapshot(tmp_path, variant), stage, REQV, environment=ENV).record
    tickets = [s.tickets[t].record for t in r["defect_tickets"]]
    assert r["verdict"] == "FAIL", r["reasons"]
    if variant == "packaging_differs":
        assert r["comparisons"]["development_build"]["verdict"] == "PASS"
        assert "PACKAGING_DIFFERENCE" in {t["class"] for t in tickets}
        return
    bad = {c["id"] for c in r["checks"] if c["verdict"] == "FAIL"}
    assert failing == bad, (bad, r["reasons"])                       # exactly the obligations the defect breaks
    assert {c["failure_class"] for c in r["checks"] if c["id"] in failing} <= classes
    assert classes & {c["failure_class"] for c in r["checks"] if c["id"] in failing}
    assert {t["where"] for t in tickets if t["class"] == "CHECK_FAILED"} >= failing
