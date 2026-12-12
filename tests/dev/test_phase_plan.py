"""Phase 1 workstream plan check (tools/check_phase_plan.py): every story has exactly one owner, candidate stories
carry tests and a handoff, unauthorised phases and R31 stay closed, and workstream branches stay in their lanes."""
import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_phase_plan", ROOT / "tools/check_phase_plan.py")
cpp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cpp)

PLAN = json.loads((ROOT / "governance/plans/phase1-workstreams.json").read_text())
LEDGER = json.loads((ROOT / "governance/implementation-ledger.json").read_text())


def test_real_plan_passes_and_covers_every_phase1_story_once():
    assert cpp.check_plan(PLAN, LEDGER) == []
    assert set(PLAN["stories"]) == set(cpp.backlog_stories(1)) and len(PLAN["stories"]) == 105


def test_missing_unknown_and_double_owned_are_caught():
    p = copy.deepcopy(PLAN)
    del p["stories"]["S1.9.1"]
    p["stories"]["S1.2.1"]["ws"] = "Z"
    p["stories"]["S1.99.1"] = {"ws": "A"}
    p["workstreams"]["B"]["packages"].append("asmh/core/")
    errs = "\n".join(cpp.check_plan(p, LEDGER))
    for needle in ("S1.9.1: phase 1 backlog story has no owning workstream", "S1.2.1: unknown workstream",
                   "S1.99.1: planned but not", "package asmh/core/ owned by both"):
        assert needle in errs


@pytest.mark.parametrize("mutate, needle", [
    (lambda e: e.update(evidence=["governance/handoffs/phase1-ws-a-batch-01.md"]), "without an existing test file"),
    (lambda e: e["candidate"].update(handoff="governance/handoffs/nope.md"), "without an existing handoff"),
    (lambda e: e["candidate"].update(branch="phase1/ws-b-policy"), "is not a workstream A branch"),
])
def test_candidate_stories_need_tests_handoff_and_own_branch(mutate, needle):
    led = copy.deepcopy(LEDGER)
    led["stories"]["S1.1.1"]["status"] = "CANDIDATE_READY"    # the checks apply to candidates only
    mutate(led["stories"]["S1.1.1"])
    assert any(needle in e for e in cpp.check_plan(PLAN, led))


def test_unauthorised_phase_and_r31_stay_closed():
    led = copy.deepcopy(LEDGER)
    led["stories"]["S4.1.1"]["status"] = "IN_PROGRESS"
    led["risks"]["R31"]["status"] = "CLOSED"
    errs = "\n".join(cpp.check_plan(PLAN, led))
    assert "S4.1.1: phase 4 is not authorised" in errs and "R31 left OPEN" in errs


def test_workstream_lanes():
    ok = ["asmh/core/transitions.py", "tests/dev/test_x.py", "governance/PROGRESS.md", "asmh/sched/leases.py"]
    assert cpp.check_changes(PLAN, "phase1/ws-a-core", ok) == []
    errs = cpp.check_changes(PLAN, "phase1/ws-a-core", ["asmh/policy/pep.py", "asmh/discovery/x.py"])
    assert "owned by workstream B" in errs[0] and "no phase 1 owner" in errs[1]
    assert cpp.check_changes(PLAN, "phase1/ws-b-gov", ["asmh/router/governance.py"]) == []     # S1.17.3 extra path
    assert cpp.check_changes(PLAN, "phase1/ws-c-rt", ["asmh/router/x.py"]) == []
    assert cpp.check_changes(PLAN, "phase1/ws-q-x", ["asmh/core/a.py"])                     # unknown workstream


@pytest.mark.parametrize("branch", ["phase1/ws-d-verify", "phase0/anything", "main"])
def test_release_and_ops_are_disabled_and_baseline_forbidden_for_every_branch(branch):
    errs = "\n".join(cpp.check_changes(PLAN, branch, ["asmh/release/deployer.py", "asmh/ops/incidents.py",
                                                      "design/baseline/04-LLD.md", "asmh/core/contracts/x.yaml"]))
    assert "disabled until phase 4" in errs and "disabled until phase 6" in errs
    assert errs.count("forbidden path") == 2
