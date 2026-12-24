"""Exploration of CLI and library products (S2.8.1 for non-web profiles): generic oracles CRASH, HANG, EXITED, NONDETERMINISTIC on
the declared native surfaces only, confirmed on the recorded trajectory. Contract tests on scripted adapters, then the real numstat
CLI and numlib library: the correct products give no finding and a seeded crash is found WITHOUT any check or expected value."""
from __future__ import annotations

import itertools
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import ValidationError
from asmh.verify.cli_runtime import CXX_IMAGE, CliSandbox
from asmh.verify.native_explorer import (CLI_ARGS, CLI_STDIN, NativeExploration, confirm_native, decode, encode, generate,
                                         native_input_problems, native_inputs)
from asmh.verify.product_runtime import run_lifecycle
from asmh.verify.testhost_runtime import TestHostSandbox

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cli_product as CLI  # noqa: E402
import test_testhost_product as LIB  # noqa: E402

CLI_IN = {"cli": [{"name": "tool"}], "library": [], "channels": ["CLI"]}
LIB_IN = {"cli": [], "library": [{"name": "f", "params": ["vector<double>", "double"]}], "channels": ["TEST_HOST"]}


def ok_cli(a):
    return {"status": "PASS", "exit_code": 0, "signal": 0, "timed_out": False, "crash": False, "stdout_digest": "sha256:1"}


# ---------------------------------------------------------------------------------------------------- contract (no Docker)
def test_inputs_are_declared_surfaces_only():
    m = LIB.manifest()
    inp = native_inputs(m)
    assert inp["channels"] == ["TEST_HOST"] and [f["name"] for f in inp["library"]][:2] == ["version", "mean"]
    assert native_input_problems(inp) == [] and "checks" not in str(inp) and "expected" not in str(inp)
    assert native_input_problems(dict(inp, checks=[]))
    assert native_input_problems(dict(inp, library=[{"name": "f", "params": ["double"], "expected": 1}]))
    assert native_input_problems(dict(inp, library=[{"name": "f", "params": ["char*"]}]))
    with pytest.raises(ValidationError):
        NativeExploration(ok_cli, dict(CLI_IN, seeded=["x"]))


def test_generation_is_deterministic_and_one_parameter_at_a_time():
    acts = generate(CLI_IN)
    assert acts == generate(CLI_IN) and len(acts) == len(CLI_ARGS) + len(CLI_STDIN)
    lib = generate(LIB_IN)
    assert len(lib) == 6 + 8 and all(len(a["args"]) == 2 for a in lib)
    assert all(a["args"][1] == 1.0 for a in lib[:6]) and all(a["args"][0] == [1.0, 2.0] for a in lib[6:])
    assert generate(dict(LIB_IN, channels=["CLI"])) == []                     # only the profile's adapters are driven


def test_non_finite_values_are_recorded_and_restored():
    v = {"args": [[float("nan"), float("inf")], float("-inf"), 1.5]}
    e = encode(v)
    assert e == {"args": [[{"$float": "nan"}, {"$float": "inf"}], {"$float": "-inf"}, 1.5]}
    d = decode(e)
    assert d["args"][0][1] == float("inf") and d["args"][1] == float("-inf") and d["args"][0][0] != d["args"][0][0]
    assert encode([2 ** 63 - 1, -(2 ** 63), 5, True]) == [{"$int": str(2 ** 63 - 1)}, {"$int": str(-(2 ** 63))}, 5, True]
    assert decode(encode([2 ** 63 - 1, -(2 ** 63)])) == [2 ** 63 - 1, -(2 ** 63)]
    seen = []
    job = NativeExploration(lambda a: seen.append(a) or {"status": "PASS", "outcome": "RETURNED", "result": float("nan"),
                                                         "exception": None}, LIB_IN)
    rec = job.run()
    assert rec["findings"] == [] and job.recorder.chain_problems() == []
    assert any(isinstance(x, float) and x != x for a in seen for x in a["args"][1:])   # the adapter got a real NaN


def test_crash_hang_exit_and_nondeterminism_are_found_rejections_are_not():
    flip = itertools.count()

    def product(a):
        if a["stdin"] == "":
            return dict(ok_cli(a), status="DOWN", crash=True, signal=11, exit_code=-1) if a["args"] == [] else \
                dict(ok_cli(a), exit_code=2, status="FAIL")                    # a rejected argument is not a finding
        if a["stdin"] == "nan":
            return dict(ok_cli(a), status="DOWN", timed_out=True, signal=9)
        if a["stdin"] == "abc":
            return dict(ok_cli(a), stdout_digest=f"sha256:{next(flip)}")
        return ok_cli(a)
    rec = NativeExploration(product, CLI_IN).run()
    got = {(f["class"], f["reproduction"][0]["action"]["stdin"]) for f in rec["findings"]}
    assert got == {("CRASH", ""), ("HANG", "nan"), ("NONDETERMINISTIC", "abc")}, got
    assert rec["complete"] and not rec["incomplete"] and all(f["route"] == "IMPLEMENTATION_REPAIR" for f in rec["findings"])
    assert all(len(f["evidence"]) == 2 for f in rec["findings"])

    def lib(a):
        if a["args"][0] == []:
            return {"status": "PASS", "outcome": "EXCEPTION", "exception": "std::invalid_argument", "result": None}
        if a["args"][1] == 0.0:
            return {"status": "DOWN", "outcome": "EXITED", "result": None, "exception": None}
        return {"status": "PASS", "outcome": "RETURNED", "result": 1.0, "exception": None}
    rec = NativeExploration(lib, LIB_IN).run()
    assert [f["class"] for f in rec["findings"]] == ["EXITED"]                # the thrown exception is not a finding


def test_confirmation_uses_the_recording_only():
    job = NativeExploration(ok_cli, CLI_IN)
    job.run()
    found, unconf = confirm_native([{"class": "CRASH", "at": [0, 1]}, {"class": "NONDETERMINISTIC", "at": [0, 1]},
                                    {"class": "CRASH", "at": [10_000]}], job.recorder)
    assert found == [] and len(unconf) == 3
    job.recorder.entries[0]["observation"]["crash"] = True                  # tampering breaks the chain: nothing is confirmed
    assert confirm_native([{"class": "CRASH", "at": [0]}], job.recorder)[0] == []


def test_exhausted_budget_is_incomplete():
    rec = NativeExploration(ok_cli, CLI_IN, budget=6).run()
    assert rec["incomplete"] and not rec["complete"] and rec["actions"] == 6


# ---------------------------------------------------------------------------------------------------- real products (Docker)
def _image_ready() -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", CXX_IMAGE], capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


needs_cxx = pytest.mark.skipif(not _image_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                               reason="needs Docker and the pinned C++ toolchain image (required in CI)")


def explore(sandbox_cls, module, tmp_path, variant):
    m = module.manifest()
    with sandbox_cls(module.snapshot(tmp_path, variant), m, packaged=True) as sb:
        assert run_lifecycle(sb.act, m)["START"] == "PASS"
        return NativeExploration(sb.act, native_inputs(m)).run()


@needs_cxx
@pytest.mark.parametrize("variant", [None, "crash_on_empty_input"])
def test_real_cli_product(tmp_path, variant):
    rec = explore(CliSandbox, CLI, tmp_path, variant)
    assert rec["complete"] and rec["actions"] == rec["planned_actions"]
    got = {(f["class"], f["reproduction"][0]["action"]["stdin"]) for f in rec["findings"]}
    if variant is None:
        assert got == set(), rec["findings"]
    else:
        assert ("CRASH", "") in got and {c for c, _ in got} == {"CRASH"}, got


@needs_cxx
@pytest.mark.parametrize("variant", [None, "crash_on_empty_input"])
def test_real_library_product(tmp_path, variant):
    rec = explore(TestHostSandbox, LIB, tmp_path, variant)
    assert rec["complete"] and rec["actions"] == rec["planned_actions"]
    got = {(f["class"], f["where"], repr(f["reproduction"][0]["action"]["args"])) for f in rec["findings"]}
    if variant is None:
        assert got == set(), rec["findings"]
    else:
        assert got == {("CRASH", "call:mean", "[[]]")}, got
