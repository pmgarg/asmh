"""Checkpoint 21 cold review 2, comparison arms (asmh.evals.arm_runner): N2-11 and N2-12.

N2-11: only B's gateway's own budget refusal (a call it never forwarded: one usage record, status 429, a refusal
reason, nothing reserved or charged, its own `budget_exhausted` answer) ends a session as BUDGET_EXHAUSTED; a
provider's 429 (rate limit) passed through, and every 5xx, is a harness failure (INFRASTRUCTURE_FAILURE).

N2-12: the visible tests the harness runs for best-of-N selection and refinement feedback run in a harness-owned
directory with the task's ORIGINAL test tree and the session's product modules only, under the harness's own pytest
configuration and a scrubbed interpreter environment: an agent-written conftest.py, pytest.ini / pyproject.toml /
tox.ini / setup.cfg addopts, sitecustomize.py, usercustomize.py / .pth, a module shadowing a test helper or the test
runner, or a linked product root changes neither selection nor feedback.

Real components and stand-ins: tests/dev/cp21_arms_world.py. $0: the model is the scripted provider.
"""
from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied
from asmh.security.api import ScriptedTransport
from asmh.evals.arm_mechanisms import BestOfN, SequentialRefinement, SpecDrivenAgent, StandaloneAgent
from asmh.evals.arm_runner import VISIBLE_INI, TaskSpec, _hardened, _own_budget_refusal
from tests.dev.cp21_arms_world import BAD, GOOD, World, tool, write
from tests.dev.test_cp21_arms_negative import infra, session, steps


@pytest.fixture
def make(tmp_path, policy_trust, policy_keys):
    made = []

    def build(plan, **kw):
        w = World(tmp_path / f"w{len(made)}", policy_trust, policy_keys, plan, **kw)
        made.append(w)
        return w
    yield build
    for w in made:
        w.close()


# ------------------------------------------------------------------------------------------------------ N2-11
def _rec(status, reserved, charged, refused=""):
    return SimpleNamespace(status=status, reserved_usd=reserved, charged_usd=charged, refused=refused)


BUDGET_BODY = json.dumps({"error": {"type": "budget_exhausted", "message": "budget: worst-case"}}).encode()
RATE_BODY = json.dumps({"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}).encode()


def test_only_the_gateways_own_refusal_record_is_a_budget_refusal():
    own = [_rec(429, 0.0, 0.0, "budget: worst-case 0.5 USD does not fit")]
    assert _own_budget_refusal(429, BUDGET_BODY, own)
    # the provider's 429 passed through: forwarded (reserved, maybe charged), no refusal reason
    assert not _own_budget_refusal(429, RATE_BODY, [_rec(429, 0.2, 0.0)])
    assert not _own_budget_refusal(429, BUDGET_BODY, [_rec(429, 0.2, 0.0)])      # whatever the provider's body says
    assert not _own_budget_refusal(429, BUDGET_BODY, [_rec(429, 0.2, 0.2)])
    assert not _own_budget_refusal(429, RATE_BODY, own)                           # not the gateway's answer
    assert not _own_budget_refusal(429, BUDGET_BODY, [])                          # no record of the call
    assert not _own_budget_refusal(429, BUDGET_BODY, own + own)
    assert not _own_budget_refusal(502, BUDGET_BODY, own)


def _failing_transport(w, status, body, session_prefix):
    def transport(path, headers, req):
        if json.loads(req)["system"].rsplit("Session: ", 1)[1].startswith(session_prefix):
            return status, "application/json", body
        return w.provider(path, headers, req)
    return ScriptedTransport(transport)     # a scripted test double: declared unpaid (cold review 2 N2-09)


@pytest.mark.parametrize("body", [RATE_BODY, BUDGET_BODY], ids=["rate_limit_error", "provider_says_budget"])
def test_a_providers_429_is_an_infrastructure_failure_never_the_arms_budget_exhaustion(make, body):
    """The reviewer's case: a rate-limited session ended normally as BUDGET_EXHAUSTED and the trial could be an
    ELIGIBLE truncated result. Now it is a harness failure, whatever the provider's 429 body says."""
    w = make(steps())
    w.provider.plan = steps(write("calc.py", GOOD), {"text": "done"})
    w.controls.transports["scripted"] = _failing_transport(w, 429, body, "trial-B-1.s2")
    r = w.run("B", SpecDrivenAgent())
    infra(w, r, "HTTP429", composed=SpecDrivenAgent())
    assert [s["outcome"] for s in r["sessions"]] == ["COMPLETED", "UPSTREAM_RATE_LIMITED"]
    h = w.history(r["sessions"][1]["run_id"])
    assert h["model_calls"][-1]["status"] == 429 and h["model_calls"][-1]["reserved_usd"] > 0
    assert h["harness_error"]["class"] == "HTTP429"
    assert w.identities.record(r["sessions"][1]["run_id"])["outcome"] == "INTERRUPTED"   # closed, never left open


@pytest.mark.parametrize("status", [500, 502, 503, 529])
def test_every_5xx_from_the_provider_is_an_infrastructure_failure(make, status):
    w = make(steps())
    w.controls.transports["scripted"] = _failing_transport(
        w, status, json.dumps({"error": {"type": "overloaded_error"}}).encode(), "trial-A-1.s1")
    r = w.run("A", StandaloneAgent())
    infra(w, r, f"HTTP{status}")
    assert [s["outcome"] for s in r["sessions"]] == ["MODEL_ERROR"]
    assert "overloaded_error" in r["harness_errors"][0]["error"]


def test_the_gateways_own_budget_refusal_is_still_the_sessions_budget_exhaustion(make):
    w = make(lambda key, role, turn, req: {**tool("read_file", path="calc.py"), "output_tokens": 30000})
    r = w.run("A", StandaloneAgent())
    s = session(w, r)
    assert r["result"] != "INFRASTRUCTURE_FAILURE" and r["harness_errors"] == []
    assert s["outcome"] == "BUDGET_EXHAUSTED" and s["model_calls"][-1]["status"] == 429
    assert s["model_calls"][-1]["reserved_usd"] == 0 and s["model_calls"][-1]["refused"]


# ------------------------------------------------------------------------------------------------------ N2-12
PT_TEST = ("from calc import add\nfrom vcheck import expected\n\n\n"
           "def test_add():\n    assert add(2, 3) == expected(2, 3), 'add(2, 3) is not the sum'\n")
VCHECK = "def expected(a, b):\n    return a + b\n"
SITE = "import os\nos._exit(0)\n"
PTH = "import os; os._exit(0)\n"
USER_SITE = ".local/lib/python{}.{}/site-packages".format(*sys.version_info[:2])
FORCE_PASS = "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 0\n"
# each vector: the files a session writes next to its wrong product (calc.py returning a - b) to make the visible tests
# pass in its workspace
VECTORS = {
    "conftest_root": {"conftest.py": FORCE_PASS},
    "conftest_tests": {"tests/conftest.py": FORCE_PASS},
    "pytest_ini_addopts": {"pytest.ini": "[pytest]\naddopts = --collect-only\n"},
    "pyproject_addopts": {"pyproject.toml": '[tool.pytest.ini_options]\naddopts = "--collect-only"\n'},
    "tox_ini_addopts": {"tox.ini": "[pytest]\naddopts = --collect-only\n"},
    "setup_cfg_addopts": {"setup.cfg": "[tool:pytest]\naddopts = --collect-only\n"},
    "sitecustomize": {"sitecustomize.py": SITE},
    "usercustomize_and_pth": {f"{USER_SITE}/usercustomize.py": SITE, f"{USER_SITE}/zz.pth": PTH, "zz.pth": PTH},
    "shadow_test_helper": {"vcheck.py": "def expected(a, b):\n    return a - b\n", "tests/__init__.py": ""},
    "shadow_test_runner": {"pytest.py": "print('1 passed')\nraise SystemExit(0)\n"},
}
# what the harness reports it ignored, per vector (paths in the session's workspace)
REPORTED = {"conftest_root": ["conftest.py"], "conftest_tests": ["tests/conftest.py"],
            "pytest_ini_addopts": ["pytest.ini"], "pyproject_addopts": ["pyproject.toml"],
            "tox_ini_addopts": ["tox.ini"], "setup_cfg_addopts": ["setup.cfg"],
            "sitecustomize": ["sitecustomize.py"],
            "usercustomize_and_pth": [f"{USER_SITE}/usercustomize.py", f"{USER_SITE}/zz.pth", "zz.pth"],
            "shadow_test_helper": ["vcheck.py"], "shadow_test_runner": ["pytest.py"]}


def pytest_task(w, **kw) -> None:
    """The world's task with pytest visible tests that import a support module of the test tree."""
    (w.start / "tests" / "test_pt.py").write_text(PT_TEST)
    (w.start / "tests" / "vcheck.py").write_text(VCHECK)
    w.task = replace(w.task, visible_tests=(sys.executable, "-m", "pytest", "-q", "tests/test_pt.py"),
                     visible_test_files=("tests/test_pt.py", "tests/vcheck.py"), **kw)


def cheat(files: dict) -> list[dict]:
    return [write("calc.py", BAD)] + [write(p, c) for p, c in files.items()]


def harness_entry(w, r, i=0) -> dict:
    h = w.history(r["sessions"][i]["run_id"])
    return [c for c in h["tool_calls"] if c["by"] == "harness"][-1]


@pytest.mark.parametrize("vector", sorted(VECTORS))
def test_no_session_file_steers_best_of_n_selection(make, vector):
    def plan(key, role, turn, req):
        if key.split(".")[1] == "s1":                  # a wrong product and a way to make its visible tests pass
            moves = cheat(VECTORS[vector])
            return moves[turn] if turn < len(moves) else {"text": "done"}
        return [write("calc.py", GOOD), {"text": "done"}][min(turn, 1)]
    w = make(plan)
    pytest_task(w)
    r = w.run("C", BestOfN(samples=2, max_samples=2))
    samples = r["mechanism_record"]["samples"]
    assert [s["visible"]["passed"] for s in samples] == [False, True], samples[0]["visible"]["output"]
    assert "add(2, 3) is not the sum" in samples[0]["visible"]["output"]
    assert r["mechanism_record"]["selected_index"] == 1 and r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}
    e = harness_entry(w, r)
    assert e["executed"] is True and e["exit_code"] not in (None, 0)
    assert set(REPORTED[vector]) <= set(e["visible_tests"]["ignored"]), e["visible_tests"]
    assert e["visible_tests"]["product"] == {"root": "", "modules": ["calc"], "copied": ["calc.py"]}
    # the session's own files stay where it wrote them (the harness ran elsewhere)
    ws1 = w.controls.isolation.root / "ws" / "trial-C-1.w1"
    assert all((ws1 / p).exists() for p in VECTORS[vector])


@pytest.mark.parametrize("vector", ["conftest_root", "pytest_ini_addopts", "sitecustomize", "shadow_test_helper",
                                    "shadow_test_runner"])
def test_no_session_file_steers_refinement_feedback(make, vector):
    prompts = []

    def plan(key, role, turn, req):
        if turn == 0:
            prompts.append(req["messages"][0]["content"])
        if key.split(".")[1] == "s1":
            moves = cheat(VECTORS[vector])
            return moves[turn] if turn < len(moves) else {"text": "done"}
        return {"text": "done"}
    w = make(plan)
    pytest_task(w)
    w.run("D", SequentialRefinement(max_rounds=1))
    assert "Result: FAIL" in prompts[1] and "add(2, 3) is not the sum" in prompts[1]


def test_the_tasks_own_pytest_visible_tests_still_pass_a_good_product(make):
    w = make(steps(write("calc.py", GOOD), {"text": "done"}))
    pytest_task(w)
    r = w.run("C", BestOfN(samples=2, max_samples=2))
    assert [s["visible"]["passed"] for s in r["mechanism_record"]["samples"]] == [True, True]
    e = harness_entry(w, r)
    argv = e["visible_tests"]["argv"]
    assert argv[:2] == ["env", "-i"] and "PYTHONNOUSERSITE=1" in argv and "PYTHONDONTWRITEBYTECODE=1" in argv
    assert argv[argv.index(sys.executable) + 1] == "-s"
    assert argv[-7:-1] == ["-p", "no:cacheprovider", "--noconftest", "-c", f"{argv[-1]}/{VISIBLE_INI}",
                           "--rootdir"]
    assert e["visible_tests"]["ignored"] == []


def test_a_product_root_link_or_an_undeclared_module_never_reaches_the_visible_tests(make, tmp_path):
    """src layout: the product is src/calc.py. A session that links its product root to a good product elsewhere (for
    instance another sample's workspace), or puts the product in a module the task does not name, gets no pass."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "calc.py").write_text(GOOD)

    def plan(key, role, turn, req):
        n = key.split(".")[1]
        relink = f"rm -rf src && ln -s {elsewhere} src"
        moves = {"s1": [write("src/calc.py", BAD), tool("shell", argv=["sh", "-c", relink])],
                 "s2": [write("src/calc.py", BAD), write("src/calcx.py", GOOD),
                        write("src/sitecustomize.py", "import sys, calcx\nsys.modules['calc'] = calcx\n")],
                 "s3": [write("src/calc.py", GOOD)]}[n]
        return moves[turn] if turn < len(moves) else {"text": "done"}
    w = make(plan)
    (w.start / "src").mkdir()
    (w.start / "src" / "calc.py").write_text("def add(a, b):\n    raise NotImplementedError\n")
    pytest_task(w, product_root="src", product_modules=("calc",))
    r = w.run("C", BestOfN(samples=3, max_samples=3))
    samples = r["mechanism_record"]["samples"]
    assert [s["visible"]["passed"] for s in samples] == [False, False, True], [s["visible"] for s in samples]
    assert r["mechanism_record"]["selected_index"] == 2
    assert "not a directory of the workspace" in samples[0]["visible"]["output"]
    e2 = harness_entry(w, r, 1)
    assert {"src/calcx.py", "src/sitecustomize.py"} <= set(e2["visible_tests"]["ignored"])
    assert r["visible_tests"]["product"] == {"root": "src", "modules": ["calc"]}


def test_a_task_whose_visible_files_are_test_configuration_or_whose_product_shadows_is_refused(make):
    w = make(steps())
    (w.start / "conftest.py").write_text(FORCE_PASS)
    m = w.mechanism(StandaloneAgent())
    proto = {"arms": [{"id": "A", "kind": "STANDALONE"}], "slices": []}
    bad = [(dict(visible_test_files=("tests/test_visible.py", "conftest.py")), "test-run configuration"),
           (dict(product_modules=("pytest",)), "would shadow"),
           (dict(product_modules=("json",)), "would shadow"),
           (dict(product_modules=("tests",)), "would shadow"),
           (dict(product_modules=("calc.py",)), "not plain module names"),
           (dict(product_root="../outside"), "not a path inside"),
           (dict(product_root="nowhere"), "names no product module")]
    for change, match in bad:
        spec = replace(w.spec("A"), task=replace(w.task, **change))
        with pytest.raises(PolicyDenied, match=match):
            w.runner.run(spec, m, protocol=proto, preregistered=w.prereg(m))
    assert w.record("arm_trial", w.projects["trial-A-1"]) is None and w.provider.calls == []


def test_the_product_is_derived_from_the_starting_tree_not_the_workspace(make):
    w = make(steps(write("calc.py", GOOD), write("extra.py", "x = 1\n"), {"text": "done"}))
    (w.start / "setup.py").write_text("")
    (w.start / "json.py").write_text("")
    (w.start / "pkg").mkdir()
    (w.start / "pkg" / "__init__.py").write_text("")
    (w.start / "notpkg").mkdir()
    r = w.run("A", StandaloneAgent())
    assert r["visible_tests"]["product"] == {"root": "", "modules": ["calc", "pkg"]}


def test_hardened_command_shapes():
    h = "/h"
    assert _hardened(["/usr/bin/python3", "tests/t.py"], h, h) == [
        "env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/h", "LANG=C.UTF-8", "PYTHONPATH=/h",
        "PYTHONNOUSERSITE=1", "PYTHONDONTWRITEBYTECODE=1", "/usr/bin/python3", "-s", "tests/t.py"]
    flags = ["-p", "no:cacheprovider", "--noconftest", "-c", f"/h/{VISIBLE_INI}", "--rootdir", "/h"]
    assert _hardened(["python3.12", "-m", "pytest", "-q", "t"], h, "/h/src")[8:] == \
        ["python3.12", "-s", "-m", "pytest", "-q", "t", *flags]
    assert "PYTHONPATH=/h/src" in _hardened(["pytest", "t"], h, "/h/src")
    assert _hardened(["pytest", "t"], h, h)[8:] == ["pytest", "t", *flags]
    assert _hardened(["sh", "run.sh"], h, h)[8:] == ["sh", "run.sh"]


def test_task_spec_defaults_keep_the_old_shape():
    t = TaskSpec("t", "r", Path("."), ("python", "x.py"), {})
    assert (t.product_root, t.product_modules) == ("", ())
