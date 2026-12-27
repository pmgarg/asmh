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
    ok = ["asmh/core/transitions.py", ("tests/dev/test_x.py", "A"), "governance/PROGRESS.md", "asmh/sched/leases.py",
          "tests/dev/test_scheduler.py", "governance/handoffs/phase1-ws-a-batch-01.md", "asmh/core/api.py"]
    assert cpp.check_changes(PLAN, "phase1/ws-a-core", ok) == []
    errs = cpp.check_changes(PLAN, "phase1/ws-a-core", ["asmh/policy/pep.py", "asmh/discovery/x.py"])
    assert "owned by workstream B" in errs[0] and "no phase 1 owner" in errs[1]
    assert cpp.check_changes(PLAN, "phase1/ws-b-gov", ["asmh/router/governance.py"]) == []     # S1.17.3 extra path
    assert cpp.check_changes(PLAN, "phase1/ws-c-rt", ["asmh/router/x.py"]) == []
    assert cpp.check_changes(PLAN, "phase1/ws-q-x", ["asmh/core/a.py"])                     # unknown workstream


@pytest.mark.parametrize("branch", ["phase1/ws-b-policy", "phase1/ws-c-router", "phase1/ws-d-batch-01"])
def test_shared_files_have_explicit_owners(branch):
    errs = "\n".join(cpp.check_changes(PLAN, branch, [
        "tests/dev/test_scheduler.py", "governance/handoffs/phase1-ws-a-batch-01.md", "asmh/core/api.py",
        "tests/dev/test_eval_runner.py", ("tests/dev/test_new_thing.py", "A")]))
    assert errs.count("owned by workstream A") == 4 and "test_new_thing" not in errs      # adding is free


@pytest.mark.parametrize("path", [".github/workflows/ci.yml", "governance/plans/phase1-workstreams.json",
                                  "tools/check_phase_plan.py", "governance/policies/x.json", "acceptance/S1.1.1.json",
                                  "governance/change-requests/CR-0009.md", "asmh/core/contracts/approved-policies.json"])
def test_protected_paths_are_refused_on_every_workstream_branch(path):
    for b in ("phase1/ws-a-core", "phase1/ws-b-policy"):
        assert "protected path" in "\n".join(cpp.check_changes(PLAN, b, [path]))
    assert cpp.check_changes(PLAN, "governance/phase1-controls", [path]) == []


def test_unrecognised_phase_branches_and_code_on_governance_branches_are_refused():
    for b in ("phase1/feature-x", "phase1/ws-a", "phase1/integration", "phase1/ws-a-CORE"):
        assert "not a recognised phase 1 workstream branch" in "\n".join(cpp.check_changes(PLAN, b, ["README.md"]))
    assert "product code on a governance branch" in "\n".join(
        cpp.check_changes(PLAN, "governance/x", ["asmh/core/transitions.py"]))


def _ledger_change(mutate):
    before = copy.deepcopy(LEDGER)
    after = copy.deepcopy(LEDGER)
    mutate(after)
    return "\n".join(cpp.ledger_errors(PLAN, "A", before, after))


def test_ledger_changes_are_limited_to_own_stories_and_never_accept():
    assert _ledger_change(lambda d: d["stories"]["S1.2.1"].update(status="IN_PROGRESS")) == ""
    assert "belongs to workstream B" in _ledger_change(lambda d: d["stories"]["S1.4.1"].update(status="IN_PROGRESS"))
    assert "no self-acceptance" in _ledger_change(lambda d: d["stories"]["S1.1.1"].update(status="ACCEPTED"))
    assert "no self-acceptance" in _ledger_change(lambda d: d["requirements"]["FR-CP-01"].update(status="ACCEPTED"))
    assert "independent_review changed" in _ledger_change(
        lambda d: d["stories"]["S1.1.1"].update(independent_review={"by": "me"}))
    assert "risks changed" in _ledger_change(lambda d: d["risks"]["R31"].update(status="MITIGATED"))
    assert "phase_reviews changed" in _ledger_change(lambda d: d["phase_reviews"].update(x=1))


def test_candidate_ready_needs_full_traceability():
    led = copy.deepcopy(LEDGER)
    e = led["stories"]["S1.2.4"]
    e["status"] = "CANDIDATE_READY"
    e["candidate"] = {k: v for k, v in (e.get("candidate") or {}).items() if k in ("branch", "handoff")}
    e["candidate"].setdefault("branch", "phase1/ws-a-core")
    e["candidate"].setdefault("handoff", "governance/handoffs/phase1-ws-a-batch-07.md")
    errs = "\n".join(cpp.check_plan(PLAN, led))
    for needle in ("candidate.commit is not a full commit SHA", "candidate.ci_run is not"):
        assert f"S1.2.4: {needle}" in errs
    e["candidate"].update(commit="a" * 40, ci_run="https://github.com/pmgarg/asmh/actions/runs/123")
    assert not [x for x in cpp.check_plan(PLAN, led) if x.startswith("S1.2.4")]
    e["candidate"]["extra_runs"] = ["https://github.com/pmgarg/asmh/actions/runs/456"]    # e.g. the KVM run
    assert not [x for x in cpp.check_plan(PLAN, led) if x.startswith("S1.2.4")]
    e["candidate"]["extra_runs"] = ["see the runner"]
    assert any("extra_runs must list" in x for x in cpp.check_plan(PLAN, led))
    del e["candidate"]["extra_runs"]
    for bad, needle in [({"requirements": ["FR-TG-01"]}, "differ from the backlog"),
                        ({"acceptance_tests": ["tests/dev/test_planner_admission.py::test_nope"]}, "does not exist"),
                        ({"acceptance_tests": []}, "no acceptance_tests"),
                        ({"code_refs": ["asmh/sched/nope.py"]}, "code ref asmh/sched/nope.py does not exist")]:
        led2 = copy.deepcopy(led)
        led2["stories"]["S1.2.4"].update(bad)
        assert any(needle in x for x in cpp.check_plan(PLAN, led2)), needle
    led["stories"]["S1.2.4"]["status"] = "DONE"
    assert any("unknown status" in x for x in cpp.check_plan(PLAN, led))


@pytest.mark.parametrize("branch", ["phase1/ws-d-verify", "phase0/anything", "main"])
def test_release_and_ops_are_disabled_and_baseline_forbidden_for_every_branch(branch):
    errs = "\n".join(cpp.check_changes(PLAN, branch, ["asmh/release/deployer.py", "asmh/ops/incidents.py",
                                                      "design/baseline/04-LLD.md", "asmh/core/contracts/x.yaml"]))
    assert "disabled until phase 4" in errs and "disabled until phase 6" in errs
    assert errs.count("forbidden path") == 2


def test_a_new_verbatim_contract_copy_is_allowed_only_when_byte_identical_to_the_baseline(monkeypatch):
    blobs = {("H", "asmh/core/contracts/external-operations.yaml"): "b1",
             ("H", "design/baseline/05-contracts/external-operations.yaml"): "b1",
             ("H", "asmh/core/contracts/edited.yaml"): "b2",
             ("H", "design/baseline/05-contracts/edited.yaml"): "b3"}
    monkeypatch.setattr(cpp, "_blob", lambda ref, path: blobs.get((ref, path)))

    def errs(changes):
        return "\n".join(cpp.check_changes(PLAN, "phase1/ws-a-core", changes, "B", "H"))
    assert "forbidden path" not in errs([("asmh/core/contracts/external-operations.yaml", "A")])
    assert "forbidden path" in errs([("asmh/core/contracts/external-operations.yaml", "M")])   # copies never change
    assert "forbidden path" in errs([("asmh/core/contracts/edited.yaml", "A")])                # not the baseline bytes
    assert "forbidden path" in errs([("asmh/core/contracts/new.yaml", "A")])                   # no baseline source
    assert "forbidden path" in errs([("asmh/schemas/k5/x.json", "A")])                         # no verbatim source dir
    assert "forbidden path" in errs([("design/baseline/05-contracts/edited.yaml", "A")])


# ------------------------------------------------------------------------------------------------ rule 7: integration

INTEG = PLAN["integration_branch"]
REFS = {"refs/remotes/origin/phase1/ws-c-api": {"asmh/api/server.py": "c1", "asmh/adapters/sdk.py": "c2"},
        "refs/remotes/origin/phase1/ws-b-policy": {"asmh/api/server.py": "b1", "asmh/policy/engine.py": "b2"},
        "refs/remotes/origin/phase1/ws-d-batch-14": {"asmh/sched/integration/githost.py": "d1"},
        "refs/remotes/origin/governance/phase1-controls": {".github/workflows/ci.yml": "g1", "asmh/core/contracts/approved-policies.json": "g1"},
        "refs/remotes/origin/governance/self-made": {".github/workflows/ci.yml": "mine", "governance/policies/x.json": "mine"}}


@pytest.fixture
def fake_git(monkeypatch):
    head = {}
    monkeypatch.setattr(cpp, "_origin_refs", lambda prefixes: [r for r in REFS if any(
        r.startswith(f"refs/remotes/origin/{p}") for p in prefixes)])
    monkeypatch.setattr(cpp, "_trees", lambda refs: {**{r: REFS[r] for r in refs if r in REFS}, "HEAD": head})
    return head


@pytest.mark.parametrize("path,blob,ok", [
    ("asmh/adapters/sdk.py", "c2", True),                 # exactly C's file
    ("asmh/adapters/sdk.py", "x", False),                 # edited on the integration branch
    ("asmh/api/server.py", "b1", True),                   # B's extra path in C's package: either owner's version
    ("asmh/policy/engine.py", "c1", False),
    (".github/workflows/ci.yml", "g1", True),             # protected: as on a governance branch
    (".github/workflows/ci.yml", "x", False),
    (".github/workflows/ci.yml", "mine", False),          # P0C-02: on a governance branch nobody merged
    ("asmh/sched/integration/githost.py", "x", False),    # D's file inside A's package is still D's
    ("asmh/sched/composition.py", "x", True),             # the integration owner's own file
    ("tests/dev/test_integration_flow.py", "x", True),
    ("tests/dev/test_some_shared.py", "x", False),        # unowned shared file must exist on some branch
])
def test_integration_branch_carries_other_owners_files_only_as_on_their_branches(fake_git, path, blob, ok):
    """Rule 7 as it stood before the owner's 2026-12-18 decision (and as it applies if the plan drops it)."""
    plan = {**PLAN, "integration_writes_all": False}
    fake_git[path] = blob
    errs = cpp.check_changes(plan, INTEG, [(path, "M")], None, "HEAD")
    assert (errs == []) is ok, errs


@pytest.mark.parametrize("path,blob,ok", [
    ("asmh/adapters/sdk.py", "x", True),                  # C's file edited on the integration branch
    ("asmh/policy/engine.py", "c1", True),
    ("asmh/sched/integration/githost.py", "x", True),
    (".github/workflows/ci.yml", "x", False),             # protected paths still only as on a governance branch
    (".github/workflows/ci.yml", "g1", True),
    ("tests/dev/test_some_shared.py", "x", False),        # an unowned shared file still has to exist on some branch
])
def test_one_thread_owns_all_phase1_code(fake_git, path, blob, ok):
    """Owner decision 2026-12-18 02:39 UTC: the integration owner writes every workstream's files directly."""
    assert PLAN["integration_writes_all"] is True
    fake_git[path] = blob
    errs = cpp.check_changes(PLAN, INTEG, [(path, "M")], None, "HEAD")
    assert (errs == []) is ok, errs


@pytest.mark.parametrize("branch", ["claude/anything", "phase0/fix", "topic"])
@pytest.mark.parametrize("path,blob,ok", [
    (".github/workflows/ci.yml", "g1", True),             # exactly the governance branch's file
    (".github/workflows/ci.yml", "x", False),
    (".github/workflows/ci.yml", "mine", False),          # P0C-02: proposed on another governance branch, not merged
    ("governance/policies/x.json", "mine", False),
    (".github/workflows/ci.yml", None, False),            # deleted here, kept there
    ("tools/requirement_verdict.py", "x", False),         # on no governance branch
    ("asmh/core/contracts/approved-policies.json", "g1", True),      # the owner's record beside the verbatim copies: as merged, or not
    ("asmh/core/contracts/approved-policies.json", "x", False),
    ("asmh/core/contracts/approved-policies.json", None, False),
    ("asmh/sched/composition.py", "x", True)])
def test_a_branch_in_no_lane_changes_protected_paths_only_as_on_a_governance_branch(fake_git, branch, path, blob, ok):
    """SW4-06: a claude/* branch had no check at all of the protected paths of the plan."""
    if blob:
        fake_git[path] = blob
    errs = cpp.check_changes(PLAN, branch, [(path, "M")], "B", "HEAD", target="main")
    assert (errs == []) is ok, errs
    assert cpp.check_changes(PLAN, branch, [(path, "M")], "B", "HEAD", target="governance/phase1-controls") == []


def test_a_protected_change_without_a_governance_ref_to_compare_with_is_refused(monkeypatch):
    monkeypatch.setattr(cpp, "_origin_refs", lambda prefixes: [])
    monkeypatch.setattr(cpp, "_trees", lambda refs: {"HEAD": {}})
    for path in (".github/workflows/ci.yml", "acceptance/new.py"):
        assert cpp.check_changes(PLAN, "claude/x", [(path, "D")], "B", "HEAD", target="main")


def test_integration_without_branch_tips_fails_closed(monkeypatch):
    monkeypatch.setattr(cpp, "_origin_refs", lambda prefixes: [])
    errs = cpp.check_changes(PLAN, INTEG, [("asmh/adapters/sdk.py", "M")], None, "HEAD")
    assert errs and "fail closed" in errs[0]


def test_integration_ledger_never_accepts_and_keeps_owners_entries():
    base = {"stories": {"S1.9.1": {"status": "IN_PROGRESS"}}, "requirements": {"FR-VR-01": {"status": "NOT_STARTED"}},
            "risks": {"R31": {"status": "OPEN"}}}
    d_entry = {"status": "IMPLEMENTED", "evidence": ["x"]}
    by_ref = {"refs/remotes/origin/phase1/ws-d-batch-14": {"stories": {"S1.9.1": d_entry},
                                              "requirements": {"FR-VR-01": {"status": "IMPLEMENTED"}}},
              "refs/remotes/origin/governance/phase1-controls": {"risks": {"R31": {"status": "OPEN"}}}}
    good = {**base, "stories": {"S1.9.1": d_entry}, "requirements": {"FR-VR-01": {"status": "IN_PROGRESS"}}}
    assert cpp.integration_ledger_errors(PLAN, base, good, by_ref, {"A", "EXIT"}) == []
    bad = copy.deepcopy(good)
    bad["stories"]["S1.9.1"]["status"] = "CANDIDATE_READY"                      # not D's entry
    bad["requirements"]["FR-VR-01"]["status"] = "CANDIDATE_READY"                # more advanced than any branch
    bad["risks"]["R31"]["status"] = "CLOSED"
    errs = "\n".join(cpp.integration_ledger_errors(PLAN, base, bad, by_ref, {"A", "EXIT"}))
    assert "S1.9.1 is not the entry" in errs and "FR-VR-01 more advanced" in errs and "risks" in errs
    acc = copy.deepcopy(good)
    acc["stories"]["S1.9.1"] = {"status": "ACCEPTED", "independent_review": {"by": "me"}}
    errs = "\n".join(cpp.integration_ledger_errors(PLAN, base, acc, by_ref, {"A", "EXIT"}))
    assert "set ACCEPTED" in errs and "independent_review changed" in errs


# ------------------------------------------------------------------------------- rule 8 (mid-phase review B13)

def _scoped(sid="S1.1.1", **fields):
    led = copy.deepcopy(LEDGER)
    led["stories"][sid].update(fields)
    return [e for e in cpp.check_plan(PLAN, led) if e.startswith(sid + ":")]


def test_evidence_scope_values_and_integrated_needs_real_integrated_tests():
    assert any("is not one of" in e for e in _scoped(evidence_scope="END_TO_END"))
    assert any("without integrated_tests" in e for e in _scoped(evidence_scope="INTEGRATED", integrated_tests=[]))
    assert any("does not exist" in e for e in _scoped(evidence_scope="INTEGRATED",
                                                      integrated_tests=["tests/dev/test_integration_flow.py::nope"]))
    ok = "tests/dev/test_phase_plan.py::test_real_plan_passes_and_covers_every_phase1_story_once"
    assert _scoped(evidence_scope="INTEGRATED", integrated_tests=[ok]) == []
    assert any("open integration_pending" in e for e in _scoped(evidence_scope="INTEGRATED", integrated_tests=[ok],
                                                                integration_pending=[{"item": "x"}]))
    assert _scoped(evidence_scope="INTEGRATED", integrated_tests=[ok],
                   integration_pending=[{"item": "x", "exercised": ok}]) == []
    assert _scoped(evidence_scope="COMPONENT") == []


def test_acceptance_needs_an_evidence_scope_and_component_scope_needs_a_rationale():
    base = {"status": "ACCEPTED"}
    assert any("ACCEPTED without an evidence_scope" in e for e in _scoped(**base))
    assert any("component_scope_rationale" in e for e in _scoped(evidence_scope="COMPONENT", **base))
    assert not any("evidence_scope" in e or "rationale" in e
                   for e in _scoped(evidence_scope="COMPONENT", component_scope_rationale="pure function", **base))


# ------------------------------------------------------------------ rule 9: every authorised phase (internal review P0EV-08)
def phase2_plan(**kw):
    return {**copy.deepcopy(PLAN), "phase": 2, "workstreams": {"A": {"title": "all", "packages": ["asmh/"]}},
            "stories": {s: {"ws": "A"} for s in cpp.backlog_stories(2)}, "owned_files": {}, "path_owners": {},
            "branch_patterns": {"workstream": "^phase2/ws-a-", "governance": "^governance/", "candidate": "^claude/project-thread-"}, **kw}


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """The tool with its own plans folder and ledger."""
    monkeypatch.setattr(cpp, "PLANS", tmp_path)
    monkeypatch.setattr(cpp, "LEDGER", tmp_path / "ledger.json")

    def put(ledger=LEDGER, **plans):
        for name, plan in plans.items():
            (tmp_path / f"{name}-workstreams.json").write_text(json.dumps(plan))
        (tmp_path / "ledger.json").write_text(json.dumps(ledger))
    return put


def started(*stories):
    """The ledger with only these stories of phase 2 begun, whatever the real one says of them by now."""
    led = copy.deepcopy(LEDGER)
    for s, row in led["stories"].items():
        if s.startswith("S2."):
            row["status"] = "NOT_STARTED"
    for s in stories:
        led["stories"][s]["status"] = "IN_PROGRESS"
    return led


def test_an_authorised_phase_without_a_plan_is_named_and_fails_when_every_phase_is_asked(folder, monkeypatch, capsys):
    monkeypatch.setattr(cpp, "named_in_code", lambda n: {})
    folder(phase1=PLAN)
    assert cpp.main([]) == 0
    assert "NOT CHECKED: phase 2 is authorised and has no plan" in capsys.readouterr().out          # before: PASS and not a word
    assert cpp.main(["--every-phase"]) == 1
    assert "FAIL: phase 2 is authorised and has no plan" in capsys.readouterr().out
    folder(phase1=PLAN, phase2=phase2_plan())
    assert cpp.main(["--every-phase"]) == 0
    assert "phase 2 plan: 34 stories" in capsys.readouterr().out


def test_a_phase_2_story_without_an_owner_or_evidence_fails_by_default(folder, capsys):
    plan, led = phase2_plan(), started("S2.1.1")
    del plan["stories"]["S2.8.2"]
    led["stories"]["S2.1.1"]["status"] = "CANDIDATE_READY"
    folder(led, phase1=PLAN, phase2=plan)
    assert cpp.main([]) == 1
    out = capsys.readouterr().out
    assert "S2.8.2: phase 2 backlog story has no owning workstream" in out and "S2.1.1: no acceptance_tests" in out
    assert "S2.1.1: candidate branch '' is not a workstream A branch" in out


def test_the_ledger_never_says_not_started_of_a_story_whose_code_is_there(folder, monkeypatch, tmp_path, capsys):
    (tmp_path / "asmh").mkdir()
    (tmp_path / "asmh/x.py").write_text('"""S2.1.1 and S2.99.9; not S1.1.1 or S2.1.12."""')
    assert cpp.named_in_code(2, tmp_path) == {"S2.1.1": "asmh/x.py", "S2.99.9": "asmh/x.py", "S2.1.12": "asmh/x.py"}
    monkeypatch.setattr(cpp, "named_in_code", lambda n: {"S2.1.1": "asmh/x.py"} if n == 2 else {})
    folder(started(), phase1=PLAN, phase2=phase2_plan())
    assert cpp.main([]) == 0 and "LEDGER BEHIND: S2.1.1: NOT_STARTED" in capsys.readouterr().out
    assert cpp.main(["--every-phase"]) == 1 and "FAIL: S2.1.1: NOT_STARTED" in capsys.readouterr().out
    folder(started("S2.1.1"))
    assert cpp.main(["--every-phase"]) == 0


def test_the_lanes_of_a_branch_come_from_the_plan_of_its_phase(folder, monkeypatch, capsys):
    folder(phase1=PLAN, phase2=phase2_plan())
    monkeypatch.setattr(cpp, "changed_files", lambda b, h: [("asmh/repo/index.py", "M")])
    monkeypatch.setattr(cpp, "named_in_code", lambda n: {})
    for branch, ok in (("phase2/ws-a-repo", True), ("phase2/ws-z-repo", False), ("phase1/ws-c-context", False), ("claude/project-thread-x", True)):
        assert (cpp.main(["--branch", branch, "--changed", "HEAD", "HEAD"]) == 0) is ok, (branch, capsys.readouterr().out)


def test_a_candidate_may_come_from_the_branch_its_plan_names():
    led = started("S2.1.1")
    led["stories"]["S2.1.1"].update(status="CANDIDATE_READY", candidate={"branch": "claude/project-thread-x"})
    assert not [e for e in cpp.check_plan(phase2_plan(), led) if "candidate branch" in e]
    led["stories"]["S2.1.1"]["candidate"]["branch"] = "wip"
    assert [e for e in cpp.check_plan(phase2_plan(), led) if "candidate branch" in e]


def test_the_real_tree_has_a_plan_for_every_authorised_phase_but_phase_2():
    """The plan of phase 2 is the owner's to merge; once it is there, the real tree is checked by it too."""
    plans = cpp.phase_plans()
    assert 1 in plans and cpp.unplanned_phases(plans) == ([] if 2 in plans else [2])
