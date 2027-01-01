"""Checkpoint 21 (owner decision 2026-12-17 14:13 UTC, CR option 1 "shared run controls"; LLD C17.3, C17.10, C17.14;
FR-EV-13, FR-EV-17, FR-EV-20; S1.15.2, S1.17.9): every comparison arm A-E runs as its own engineering mechanism,
end to end, through the SAME mandatory enforcement components (B's policy engine and decider, B's routed model
gateway with its reservation budget and host-side credential, the session isolation, the frozen grader port, B's
observed-controls reader), driven by a scripted model at zero model cost (owner condition 10).

What is real and what stands in is listed in tests/dev/cp21_arms_world.py: every session runs on B's real
arm-session identity composed on the plane (no stand-in). Results here are DIAGNOSTIC by construction: no microVM
session isolation exists yet, so no arm execution qualifies.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest

from asmh.evals import arm_guest, arm_isolation, arm_mechanisms, arm_runner
from asmh.evals.arm_mechanisms import BestOfN, MinimalHoH, SequentialRefinement, SpecDrivenAgent, StandaloneAgent
from asmh.evals.arm_runner import MICROVM_SESSION_GAP, SESSION_ROLES, spend_problems
from asmh.evals.arms import registered_mechanisms
from asmh.security.api import OBSERVABLE_CONTROLS
from tests.dev.cp21_arms_world import BAD, F_BUDGET, GOOD, World, tool, write

ROOT = Path(__file__).resolve().parents[2]
HEAVY = 30000                        # output tokens the scripted model reports on a budget-consuming turn


def plan(key: str, role: str, turn: int, req: dict) -> dict:
    """One scripted model for the five arms, keyed by the session (trial-<arm>-1.s<n>.<role>)."""
    arm, n = key.split("-")[1], int(key.split(".")[1][1:])
    if arm == "A":
        return [write("calc.py", GOOD), tool("run_tests"), {"text": "done"}][min(turn, 2)]
    if arm == "B":
        docs = {"spec_specify": "specs/spec.md", "spec_plan": "specs/plan.md", "spec_tasks": "specs/tasks.md"}
        if role in docs:
            return write(docs[role], f"# {role}\nadd(a, b) returns a + b\n") if turn == 0 else {"text": "phase done"}
        return [tool("read_file", path="specs/tasks.md"), write("calc.py", GOOD), tool("run_tests"),
                {"text": "implemented"}][min(turn, 3)]
    if arm == "C":                   # sample 1 wrong, sample 2 right, every sample spends its share
        if turn == 0:
            return write("calc.py", BAD if n == 1 else GOOD) if n <= 2 else tool("list_dir", path=".")
        return {**tool("read_file", path="calc.py"), "output_tokens": HEAVY}
    if arm == "D":                   # round 0 wrong and short; round 1 fixes; later rounds review at their share
        if n == 1:
            return write("calc.py", BAD) if turn == 0 else {"text": "first attempt"}
        if n == 2 and turn == 0:
            assert "FAIL" in req["messages"][0]["content"] and "add(2, 3) != 5" in req["messages"][0]["content"]
            return write("calc.py", GOOD)
        return {**tool("read_file", path="calc.py"), "output_tokens": HEAVY}
    if arm == "E":
        if role == "planner":
            return write("PLAN.md", "1. implement add\n2. check add(2, 3)\n") if turn == 0 else {"text": "planned"}
        if role == "developer":
            return [tool("read_file", path="PLAN.md"), write("calc.py", GOOD), {"text": "built"}][min(turn, 2)]
        if role == "qa":
            import sys
            return [write("outputs/check_add.py", "import os, sys\nsys.path.insert(0, os.getcwd())\n"
                                                           "from calc import add\nassert add(0, 0) == 0\n"),
                    tool("shell", argv=[sys.executable, "outputs/check_add.py"]),
                    {"text": "checked add\nVERDICT: PASS"}][min(turn, 2)]
    raise AssertionError(key)


ARMS = {"A": StandaloneAgent(), "B": SpecDrivenAgent(), "C": BestOfN(samples=4), "D": SequentialRefinement(),
        "E": MinimalHoH()}


@pytest.fixture(scope="module")
def all_arms(tmp_path_factory, policy_trust, policy_keys):
    w = World(tmp_path_factory.mktemp("cp21-arms"), policy_trust, policy_keys, plan)
    try:
        yield w, {a: w.run(a, m) for a, m in ARMS.items()}
    finally:
        w.close()


def sessions_of(w, r):
    return [dict(w.record("arm_session_history", s["run_id"]).data) for s in r["sessions"]]


@pytest.mark.parametrize("arm", list(ARMS))
def test_every_arm_runs_end_to_end_through_the_shared_controls_and_is_graded(all_arms, arm):
    w, results = all_arms
    r = results[arm]
    assert r["status"] == "FINISHED" and r["mechanism_problems"] == [] and r["error"] is None
    assert r["kind"] == type(ARMS[arm]).MECHANISM_KIND
    # graded once, by the frozen grader port, on the published candidate
    assert re.fullmatch(r"[0-9a-f]{40}", r["candidate"])
    assert r["grading"]["candidate"] == r["candidate"] and r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}
    # every session ran on B's arm-session identity (its own record, CLOSED with the session's outcome, this arm and
    # this mechanism identity, its K5 role and task kind from SESSION_ROLES); every tool call (agent's or harness's)
    # was decided by the real policy engine through the session's bearer and logged under its run id BEFORE it executed
    logged = {d["decision_id"]: d for d in w.decided()}
    for s in sessions_of(w, r):
        assert s["run_id"] and s["outcome"] in ("COMPLETED", "BUDGET_EXHAUSTED")
        ident = w.controls.identities.record(s["run_id"])
        assert (ident["status"], ident["outcome"], ident["arm"], ident["mechanism_digest"], ident["trial_id"]) == \
            ("CLOSED", s["outcome"], arm, r["config_digest"], r["trial_id"])
        assert (ident["role"], ident["task_kind"]) == SESSION_ROLES[s["role"]] \
            == (s["k5"]["role"], s["k5"]["task_kind"])
        assert ident["project_id"] == r["project_id"] and w.p.proj("task", ident["task_id"]) is None
        conf = ident["confinement"]
        assert conf["outputs_root"] == conf["workspace_root"] + "/outputs" and "/ws/trial-" in conf["workspace_root"]
        for c in s["tool_calls"]:
            subj = logged[c["decision_id"]]["input_redacted"]["subject"]
            assert (subj["run_id"], subj["task_id"], subj["role"], subj["task_kind"]) == \
                (s["run_id"], ident["task_id"], ident["role"], ident["task_kind"])
        assert s["isolation"]["class"] == "NAMESPACE_NOT_MICROVM" and s["isolation"]["network"].startswith("none")
        for c in s["tool_calls"]:
            d = logged[c["decision_id"]]
            assert d["run_id"] == s["run_id"] and d["decision"] == c["decision"]
            assert d["enforcement"]["deny_floor"] in ("passed", "denied")
            assert c["executed"] == (c["decision"] in ("ALLOW", "MODIFY") and "isolation_refused" not in c)
        # complete expenditure: every call is in the history and the session's spend is their sum
        assert s["model_calls"] and s["spent_usd"] == round(sum(m["charged_usd"] for m in s["model_calls"]), 6)
    assert r["spend"]["model_usd"] == pytest.approx(sum(x["spent_usd"] for x in r["sessions"]), abs=1e-5)
    assert r["spend"]["calls"] == sum(len(s["model_calls"]) for s in sessions_of(w, r))
    # observed, never declared: B's reader sees the policy floor for every session and nothing else on this host
    assert r["observed_controls"] == ["policy_floor"]
    assert set(r["observed_evidence"]) == {s["run_id"] for s in r["sessions"]}
    missing = sorted(set(OBSERVABLE_CONTROLS) - {"policy_floor"})
    assert all(f"control {c} was not observed for every session" in r["qualification_problems"] for c in missing)
    assert MICROVM_SESSION_GAP in r["qualification_problems"] and r["result"] == "DIAGNOSTIC"
    assert r["arm_session_problems"] == []
    assert not any(q.startswith("arm sessions") for q in r["qualification_problems"])
    assert w.controls.identities.problems([x["run_id"] for x in r["sessions"]], arm=arm,
                                          mechanism_digest=r["config_digest"]) == []
    assert r["budget_rule"] == [] and r["spend"]["model_usd"] <= r["budget_usd"]
    stored = w.record("arm_trial", w.projects[f"trial-{arm}-1"])
    assert stored.version == 2 and dict(stored.data)["status"] == "FINISHED"


def test_the_five_arms_are_distinct_mechanisms_on_identical_controls_and_model(all_arms):
    """Conditions 1, 4 and 5: one controls identity and one model configuration for every arm; five different
    configuration identities, each derived from its executable class, settings and source."""
    w, results = all_arms
    assert len({r["controls_digest"] for r in results.values()}) == 1
    assert len({json.dumps(r["identity"]["model"], sort_keys=True) for r in results.values()}) == 1
    assert results["A"]["identity"]["model"] == w.model.identity()
    assert len({r["config_digest"] for r in results.values()}) == 5
    for arm, r in results.items():
        ident = r["identity"]
        assert ident["mechanism"] == type(ARMS[arm]).MECHANISM_KIND
        assert ident["implementation"] == f"asmh.evals.arm_mechanisms.{type(ARMS[arm]).__qualname__}"
        assert set(ident["implementation_sources"]) == set(arm_mechanisms.SOURCES)
        assert r["controls"]["policy"]["engine"] == "asmh.policy.engine.PolicyEngine"
        assert r["controls"]["policy"]["bundle_digest"] == w.reg.active()[0].digest
    assert registered_mechanisms() == {type(m).MECHANISM_KIND: type(m) for m in ARMS.values()}


def test_each_arm_executes_its_own_session_structure(all_arms):
    w, results = all_arms
    roles = {a: [s["role"] for s in r["sessions"]] for a, r in results.items()}
    assert roles["A"] == ["developer"]
    assert roles["B"] == ["spec_specify", "spec_plan", "spec_tasks", "spec_implement"]
    assert set(roles["C"]) == {"developer"} and len(roles["C"]) >= 4
    assert set(roles["D"]) == {"developer"} and len(roles["D"]) >= 3
    assert roles["E"] == ["planner", "developer", "qa"]
    # B: the implement phase worked on the workspace the document phases wrote
    impl = sessions_of(w, results["B"])[-1]
    assert impl["tool_calls"][0]["tool"] == "read_file" and impl["tool_calls"][0]["executed"]
    # C: independent samples, selection from visible feedback: sample 1 failed its visible tests, sample 2 passed
    rec = results["C"]["mechanism_record"]
    assert [s["visible"]["passed"] for s in rec["samples"]][:2] == [False, True]
    assert rec["selected_index"] == 1 and "visible tests passed" in rec["selection"]
    # D: round 1 was given round 0's visible failure (the scripted model asserts it) and fixed it
    rounds = results["D"]["mechanism_record"]["rounds"]
    assert rounds[0]["visible"]["passed"] is False and rounds[1]["visible"]["passed"] is True
    # E: QA worked on a copy (its checks are not in the product), and its verdict is recorded
    e = results["E"]["mechanism_record"]
    assert e["qa_verdict"] == "PASS"
    qa = sessions_of(w, results["E"])[-1]
    assert any(c["tool"] == "shell" and c["executed"] and c["exit_code"] == 0 for c in qa["tool_calls"])
    import subprocess
    files = subprocess.run(["git", "--git-dir", str(w.tmp / "candidates.git"), "ls-tree", "-r", "--name-only",
                            results["E"]["candidate"]], capture_output=True, text=True, check=True).stdout.split()
    assert "PLAN.md" in files and not any(f.startswith("outputs/") for f in files)


def test_compute_scaling_arms_spend_within_five_percent_of_f_and_the_others_at_most_f(all_arms):
    """CP15-04: C and D spend 95-105% of F's budget (measured, by genuinely drawing samples / rounds until the matched
    budget is spent); A, B and E are capped at F's budget."""
    _w, results = all_arms
    for arm in ("C", "D"):
        spent = results[arm]["spend"]["model_usd"]
        assert 0.95 * F_BUDGET <= spent <= 1.05 * F_BUDGET, (arm, spent)
        assert results[arm]["spend"]["refused_calls"] >= 1          # the gateway refused what no longer fitted
    for arm in ("A", "B", "E"):
        assert results[arm]["spend"]["model_usd"] <= F_BUDGET
    assert spend_problems("BEST_OF_N", 0.5 * F_BUDGET, F_BUDGET, F_BUDGET)
    assert spend_problems("REFINEMENT", 1.06 * F_BUDGET, 1.06 * F_BUDGET, F_BUDGET)
    assert spend_problems("STANDALONE", 1.01 * F_BUDGET, 1.02 * F_BUDGET, F_BUDGET)
    assert not spend_problems("MINIMAL_HOH", 0.01, F_BUDGET, F_BUDGET)


def test_a_compute_scaling_arm_that_stops_early_is_recorded_under_spent_never_padded(tmp_path, policy_trust,
                                                                                      policy_keys):
    """A best-of-N whose samples finish cheaply draws up to its max_samples and then stops: its spend is what was
    measured, and the matched-spend rule records the shortfall (the trial cannot pass the protocol's spend check)."""
    w = World(tmp_path, policy_trust, policy_keys,
              lambda key, role, turn, req: write("calc.py", GOOD) if turn == 0 else {"text": "done"})
    try:
        r = w.run("C", BestOfN(samples=2, max_samples=3))
    finally:
        w.close()
    assert len(r["sessions"]) == 3 and r["spend"]["model_usd"] < 0.1
    assert any("matched spend, CP15-04" in p for p in r["budget_rule"]) and r["result"] == "DIAGNOSTIC"


def test_the_scripted_demonstration_reaches_no_real_provider_and_spends_no_model_credit(all_arms):
    """Condition 10: every arm above ran with the scripted provider as the gateway's only transport; no pinned HTTPS
    transport exists, and the model calls the gateway forwarded are exactly the scripted provider's."""
    w, results = all_arms
    assert set(w.controls.transports) == {"scripted"} and w.provider.calls
    forwarded = sum(1 for r in results.values() for s in sessions_of(w, r) for m in s["model_calls"]
                    if m["status"] == 200)
    assert forwarded == len(w.provider.calls)


ORCHESTRATION = ("asmh.sched", "asmh.context", "asmh.router", "asmh.thread", "asmh.knowledge", "asmh.research",
                 "asmh.req", "asmh.discovery", "asmh.gates", "asmh.verify", "asmh.adapters", "asmh.evals.conductor",
                 "asmh.evals.trial_resume", "asmh.release", "asmh.repo")


def _imports(path: Path) -> set[str]:
    out = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.add(node.module)
    return out


def test_baseline_arms_inherit_no_asmh_orchestration_planning_recovery_or_context_management():
    """Condition 2: the arm mechanisms and their session runtime import none of ASMH's optimisable orchestration
    (scheduler, planner, replanner, recovery, convergence), context management, router or stage adapters. The policy,
    security and core modules they import are the mandatory controls and the kernel's data types."""
    for mod in (arm_mechanisms, arm_runner, arm_guest, arm_isolation):
        imported = _imports(Path(mod.__file__))
        bad = sorted(i for i in imported for o in ORCHESTRATION if i == o or i.startswith(o + "."))
        assert bad == [], (mod.__name__, bad)
        assert {i for i in imported if i.startswith("asmh.")} <= {
            "asmh.core.api", "asmh.evals", "asmh.evals.arms", "asmh.evals.protocol", "asmh.evals.arm_runner",
            "asmh.evals.arm_guest", "asmh.policy.api", "asmh.security.api", "asmh.evals.protected_roots"}, mod.__name__


def test_an_arm_does_not_start_on_a_grader_that_does_not_name_the_separated_method(tmp_path, policy_trust, policy_keys, monkeypatch):
    from asmh.core.api import PolicyDenied
    w = World(tmp_path, policy_trust, policy_keys, lambda key, role, turn, req: {"text": "done"})
    monkeypatch.setattr(type(w.grader), "grading", "IN_PROCESS/1")
    try:
        with pytest.raises(PolicyDenied, match="names the method"):
            w.run("C", BestOfN(samples=2, max_samples=3))
        assert not w.grader.calls
    finally:
        w.close()
