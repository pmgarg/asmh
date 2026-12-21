"""Checkpoint 26 re-review, section 1 and plan item 3: KVM attempt history needs stage-specific outcomes.

Before (19f0ee5, unchanged tools/requirement_execution.py): the KVM attempt inventory kept only a job's conclusion;
every non-cancelled failed job counted as a failure of every cell of its workflow, whatever stage failed. Run
50708344201 failed at the separation canary (fail closed rc=3, no KVM test ran) and was indistinguishable, in the
inventory and the checklist, from a run whose microVM tests failed.

Now (ingest-kvm / kvm_attempt_inventory, from the step list of the job as the GitHub API returns it - the same
authenticated job listing verify-ci re-fetches and compares):
  SUCCESS              the job concluded success
  CANCELLED            cancelled / skipped (listed, not a failure, not a pass: unchanged)
  PRECONDITION_FAILED  the job failed, a step BEFORE the workflow's first test step failed, and every test step was
                       skipped (e.g. the separation canary); also an attempt that failed with no KVM job at all
  TEST_FAILED          any other failure, and fail closed: a failed job whose step list is absent, empty, malformed or
                       does not hold the workflow's test step, or where any test step started
Every attempt stays in the inventory and in the checklist with its stage. Policy (KVM_PRECONDITION_POLICY):
  B (the default until CR-0031): ANY failed execution, PRECONDITION_FAILED included, is a failed outcome
    of every cell of the workflow for that SHA: a later same-SHA green run never makes the history clean;
  A (CR-0031, approved 2026-12-21, the default now, guarded by its step allow-list; see
    tests/dev/test_cp27_cr0031_kvm_precondition.py): a PRECONDITION_FAILED execution at an allow-listed pre-test step
    does not count against the cells but stays listed and stated.
A recorded stage that the recorded steps do not give is refused (inventory problem); a recorded inventory that
differs from GitHub's is reported by verify-ci (steps included).

Trust anchor: GitHub's job listing (steps written by the runner executing the protected workflow file) and the
per-workflow first-test-step names in KVM_WORKFLOWS (tools/requirement_execution.py, builder-writable: governance
patch cp27). Probes: ABSENT steps, EMPTY steps, OLDER COPY (recorded inventory rolled back), ALTERED TOGETHER WITH ITS
METADATA (stage + digest edited), ALTERNATE PATH (a canary-named step after a test step; a test step of another
workflow).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402
import requirement_execution as RE  # noqa: E402
from tests.dev.cp26_kvm_fake import FakeKVMGitHub  # noqa: E402
from tests.dev.test_cp24_requirement_map import Repo, _git  # noqa: E402
from tests.dev.test_cp26_kvm_ingest import CELL, EXEC, ingest_kvm, records, role_map, role_members  # noqa: E402

KVM_WF = ".github/workflows/kvm-role-sandbox.yml"
GOOD, BAD = 50741762574, 50708344201                # the review's same-SHA pass and its canary-failed run
CANARY = "Free runner cannot reach the paid runner's state (separation canary; no content read)"
ROLE_STEPS = ["Set up job", "Run actions/checkout@11d5960a326750d5838078e36cf38b85af677262", CANARY,
              "Role sandbox tool present on this commit", "Run astral-sh/setup-uv@d0cc045d04ccac9d8b7881df0226f9e82c39688e",
              "Run uv sync --frozen",
              "KVM evidence provenance (CP25-06; the checkout's commit, tree and run, taken before any test runs)",
              "Host prerequisites", "Pinned Firecracker and guest kernel (SHA-256 checked)", "Trial rootfs",
              "One microVM per Z4 role, role probe inside each (no model spend)", "Role sandbox report",
              "KVM evidence artifact", "Complete job"]


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path / "r", monkeypatch)


def steps(fail_at: str | None, *, test_started: bool = False) -> list[dict]:
    """The job's step list as GitHub returns it: success up to `fail_at`, failure there, later steps skipped (the
    post steps `Complete job` run). test_started: the first test step ran (and failed) instead."""
    out, failed = [], False
    for n, name in enumerate(ROLE_STEPS, 1):
        if name == "Complete job":
            c = "success"
        elif failed:
            c = "skipped"
        elif name == fail_at:
            c, failed = "failure", True
        else:
            c = "success"
        out.append({"name": name, "status": "completed", "conclusion": c, "number": n,
                    "started_at": "2026-12-21T05:00:00Z", "completed_at": "2026-12-21T05:00:01Z"})
    if test_started:
        for s in out:
            if s["name"].startswith("One microVM"):
                s["conclusion"] = "failure"
    return out


def failed_run(gh: FakeKVMGitHub, rid: int, c: str, step_list) -> None:
    gh.add_kvm_run(rid, c, conclusion="failure")
    for j in gh.jobs[(rid, 1)]:
        if step_list is not None:
            j["steps"] = step_list


def good_run(repo, gh: FakeKVMGitHub, rid: int = GOOD) -> None:
    c = _git(repo.root, "rev-parse", "HEAD")
    gh.add_kvm_run(rid, c)
    for j in gh.jobs[(rid, 1)]:
        j["steps"] = steps(None)
    gh.add_kvm_artifact(rid, role_members(repo, rid, c))


def inv(repo) -> dict:
    d = json.loads((repo.root / EXEC).read_text())
    return next(i for i in d.get("kvm_inventories") or [] if i["workflow"] == KVM_WF)


def job(repo, rid: int) -> dict:
    return {r["run_id"]: r for r in inv(repo)["runs"]}[rid]["attempts"][0]["jobs"][0]


def render(repo) -> str:
    return RC.render(list(repo.rows().values()), "1", RC.execution_summary())


def cell_counted_failed(r: dict) -> bool:
    return CELL not in r["acceptance_tests"][0]["executed_nodes"] and any(
        CELL in x and str(BAD) in x for x in r["reasons"])


# ------------------------------------------------------------------------------------------- the review's history
def test_canary_failure_is_recorded_as_precondition_failed_and_still_blocks_clean_evidence_under_policy_b(repo,
                                                                                                         monkeypatch):
    """The review's KVM history: run BAD failed at the separation canary (no test ran), run GOOD of the same SHA
    passed. Stage PRECONDITION_FAILED is recorded and shown; under policy B the SHA is still not clean. (Policy B was
    the default until CR-0031 made it A with an allow-list: tests/dev/test_cp27_cr0031_kvm_precondition.py.)"""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    good_run(repo, gh)
    failed_run(gh, BAD, c, steps(CANARY))
    assert ingest_kvm(repo, gh, GOOD) is None
    assert job(repo, BAD)["stage"] == "PRECONDITION_FAILED", job(repo, BAD)          # before: no stage at all
    assert job(repo, BAD)["failed_step"] == CANARY
    assert job(repo, GOOD)["stage"] == "SUCCESS"
    monkeypatch.setattr(RE, "KVM_PRECONDITION_POLICY", "B")
    r = repo.rows()["FR-XX-01"]
    assert cell_counted_failed(r), r["reasons"]                                       # policy B: still blocks
    text = render(repo)
    assert f"run {BAD} attempt 1: failure" in text, text
    assert "PRECONDITION_FAILED" in text and "separation canary" in text and "policy B" in text, text
    assert [p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"] if "KVM attempt" in p] == []


def test_a_failed_test_step_is_test_failed_not_a_precondition(repo):
    c = role_map(repo)
    gh = FakeKVMGitHub()
    good_run(repo, gh)
    failed_run(gh, BAD, c, steps("One microVM per Z4 role, role probe inside each (no model spend)"))
    assert ingest_kvm(repo, gh, GOOD) is None
    assert job(repo, BAD)["stage"] == "TEST_FAILED", job(repo, BAD)
    assert cell_counted_failed(repo.rows()["FR-XX-01"])
    assert "TEST_FAILED" in render(repo)


def test_a_cancelled_job_keeps_its_cancelled_stage(repo):
    c = role_map(repo)
    gh = FakeKVMGitHub()
    good_run(repo, gh)
    gh.add_kvm_run(BAD, c, conclusion="cancelled")
    assert ingest_kvm(repo, gh, GOOD) is None
    assert job(repo, BAD)["stage"] == "CANCELLED"
    r = repo.rows()["FR-XX-01"]
    assert r["reached"] == "EXECUTED" and CELL in r["acceptance_tests"][0]["executed_nodes"], r


# ------------------------------------------------------------------------------------------- policy A (not default)
def test_policy_a_lists_a_precondition_failure_but_does_not_count_it_against_the_cells(repo, monkeypatch):
    """Only with an approved policy A (simulated here by setting the constant): the canary failure stays listed and
    stated, the cell counts the passing run. Before: the setting did not exist and the failure counted."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    good_run(repo, gh)
    failed_run(gh, BAD, c, steps(CANARY))
    assert ingest_kvm(repo, gh, GOOD) is None
    monkeypatch.setattr(RE, "KVM_PRECONDITION_POLICY", "A", raising=False)
    r = repo.rows()["FR-XX-01"]
    assert r["reached"] == "EXECUTED" and CELL in r["acceptance_tests"][0]["executed_nodes"], r["reasons"]
    text = render(repo)
    assert f"run {BAD} attempt 1: failure" in text and "PRECONDITION_FAILED" in text and "policy A" in text, text


@pytest.mark.parametrize("case", ["test_step_failed", "test_step_started", "steps_absent", "steps_empty",
                                  "steps_malformed", "test_step_renamed", "canary_named_step_after_tests"])
def test_policy_a_never_excuses_a_failure_that_is_not_proven_pre_test(repo, monkeypatch, case):
    """Fail closed: under policy A as well, anything but a proven pre-test failure counts against the cells.
    ABSENT / EMPTY / malformed steps, a test step that started, a renamed test step (the workflow's test step is not
    in the list), and ALTERNATE PATH: a step named like the canary that failed AFTER the test step."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    good_run(repo, gh)
    sl = {"test_step_failed": steps("One microVM per Z4 role, role probe inside each (no model spend)"),
          "test_step_started": steps(CANARY, test_started=True),
          "steps_absent": None, "steps_empty": [],
          "steps_malformed": [{"name": CANARY, "conclusion": "failure"}],
          "test_step_renamed": [dict(s, name="Something else") if s["name"].startswith("One microVM") else s
                                for s in steps(CANARY)],
          "canary_named_step_after_tests": steps(None)[:11] + [
              {"name": CANARY, "status": "completed", "conclusion": "failure", "number": 12,
               "started_at": "2026-12-21T05:00:00Z", "completed_at": "2026-12-21T05:00:01Z"}]}[case]
    failed_run(gh, BAD, c, sl)
    assert ingest_kvm(repo, gh, GOOD) is None
    assert job(repo, BAD)["stage"] == "TEST_FAILED", (case, job(repo, BAD))
    monkeypatch.setattr(RE, "KVM_PRECONDITION_POLICY", "A", raising=False)
    assert cell_counted_failed(repo.rows()["FR-XX-01"]), case


def test_an_attempt_that_failed_before_any_job_is_precondition_failed(repo):
    c = role_map(repo)
    gh = FakeKVMGitHub()
    good_run(repo, gh)
    gh.add_kvm_run(BAD, c, conclusion="failure")
    gh.jobs[(BAD, 1)] = []                                       # the run failed before its KVM job started
    assert ingest_kvm(repo, gh, GOOD) is None
    a = {r["run_id"]: r for r in inv(repo)["runs"]}[BAD]["attempts"][0]
    assert a["jobs"] == [] and a["stage"] == "PRECONDITION_FAILED", a
    assert cell_counted_failed(repo.rows()["FR-XX-01"])            # policy B


# ------------------------------------------------------------------------------------------- trust-anchor probes
def test_probe_altered_stage_with_recomputed_digest_is_refused(repo):
    """ALTERED TOGETHER WITH ITS METADATA: the builder relabels the test failure PRECONDITION_FAILED and recomputes the
    inventory digest: the inventory is dropped (its stage is not what its steps give), and verify-ci reports it."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    good_run(repo, gh)
    failed_run(gh, BAD, c, steps("One microVM per Z4 role, role probe inside each (no model spend)"))
    assert ingest_kvm(repo, gh, GOOD) is None
    d = json.loads((repo.root / EXEC).read_text())
    i = next(x for x in d["kvm_inventories"] if x["workflow"] == KVM_WF)
    j = {r["run_id"]: r for r in i["runs"]}[BAD]["attempts"][0]["jobs"][0]
    j["stage"] = "PRECONDITION_FAILED"
    i["digest"] = RE.inventory_digest(i)
    (repo.root / EXEC).write_text(json.dumps(d))
    assert "stage" in (RE._inventory_problem(i) or ""), RE._inventory_problem(i)
    r = repo.rows()["FR-XX-01"]
    assert CELL not in r["acceptance_tests"][0]["executed_nodes"], r                  # no inventory: no KVM pass
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("KVM attempt inventory" in p for p in probs), probs


def test_probe_altered_steps_and_stage_together_differ_from_github(repo):
    """Steps, stage and digest all rewritten consistently (a test failure made to look like a canary failure):
    locally consistent, but verify-ci re-fetches GitHub's job steps and reports the difference."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    good_run(repo, gh)
    failed_run(gh, BAD, c, steps("One microVM per Z4 role, role probe inside each (no model spend)"))
    assert ingest_kvm(repo, gh, GOOD) is None
    d = json.loads((repo.root / EXEC).read_text())
    i = next(x for x in d["kvm_inventories"] if x["workflow"] == KVM_WF)
    j = {r["run_id"]: r for r in i["runs"]}[BAD]["attempts"][0]["jobs"][0]
    j["steps"] = [{k: s.get(k) for k in RE.KVM_STEP_FIELDS} for s in steps(CANARY)]
    j["stage"], j["failed_step"] = "PRECONDITION_FAILED", CANARY
    i["digest"] = RE.inventory_digest(i)
    (repo.root / EXEC).write_text(json.dumps(d))
    assert RE._inventory_problem(i) is None
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("KVM attempt inventory" in p and "differs from GitHub" in p for p in probs), probs


def test_probe_older_copy_without_the_failed_run_is_reported(repo):
    """OLDER COPY: the inventory rolled back to the one recorded before the canary-failed run existed."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    good_run(repo, gh)
    assert ingest_kvm(repo, gh, GOOD) is None
    old = (repo.root / EXEC).read_text()
    failed_run(gh, BAD, c, steps(CANARY))
    assert ingest_kvm(repo, gh, GOOD) is None
    assert job(repo, BAD)["stage"] == "PRECONDITION_FAILED"
    (repo.root / EXEC).write_text(old)                              # rollback
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("KVM attempt inventory" in p and "differs from GitHub" in p for p in probs), probs


def test_stage_classifier_reads_each_workflows_own_test_step():
    """ALTERNATE PATH: the role sandbox's test step does not make a kvm-eval-trial job's canary failure pre-test, and
    every KVM workflow names a first test step that its (protected) workflow file declares."""
    for wf, spec in RE.KVM_WORKFLOWS.items():
        text = (ROOT / RE.kvm_workflow_path(wf)).read_text()
        assert f"- name: {spec['first_test_step']}" in text, wf
    st = steps(CANARY)
    assert RE.kvm_stage("kvm-role-sandbox", {"conclusion": "failure", "steps": st})[0] == "PRECONDITION_FAILED"
    assert RE.kvm_stage("kvm-eval-trial", {"conclusion": "failure", "steps": st})[0] == "TEST_FAILED"
    assert RE.kvm_stage("kvm-role-sandbox", {"conclusion": "success", "steps": st})[0] == "SUCCESS"
    assert RE.kvm_stage("kvm-role-sandbox", {"conclusion": "timed_out", "steps": st})[0] == "PRECONDITION_FAILED"
    assert RE.kvm_stage("kvm-role-sandbox", {"conclusion": "skipped", "steps": None})[0] == "CANCELLED"
