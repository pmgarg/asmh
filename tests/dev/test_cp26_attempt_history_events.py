"""Cold review of checkpoint 26 (CP25-05 / CP25-06 follow-up): "include the full same-candidate attempt history; do not
silently select the passing fresh run" was met for push runs of ci.yml only.

1. The CI attempt inventory excluded every ci.yml run whose event was not `push`. ci.yml also runs on `schedule` and
   `workflow_dispatch`, and those runs test exactly the head SHA in pmgarg/asmh; their failed jobs were never read, so a
   node that failed in a nightly or dispatch run of the candidate was not FLAKY. Now every run of the workflow for the
   exact head SHA whose event tests the head commit (push, schedule, workflow_dispatch: the workflow's `on:` list) is in
   the history; only pull_request / pull_request_target runs (GitHub's merge commit) and runs of another head
   repository are listed as excluded, with the reason. Any other event is refused (it is not known to test the head).
2. ingest-kvm refused a failed KVM job, kept no KVM attempt inventory and stored an attempt_history that nothing read,
   so a failed attempt of the ingested run or a separate failed KVM run of the candidate was hidden by a passing re-run
   and the REAL cell counted as executed. Now each KVM workflow has an attempt inventory (every run of that workflow
   for the exact head SHA, every attempt, the KVM job's conclusion), stored with a digest like the CI inventory and
   re-fetched by verify-ci; any failed attempt/run of the candidate makes that workflow's cells FLAKY (never a pass);
   cancelled runs are listed and stated, and are not failures.

Trust anchor (unchanged class): the GitHub API's workflow-run listing for pmgarg/asmh at the exact head SHA, its
attempts and jobs; neither the builder nor anything a run uploads writes it. The stored inventories are builder-
writable copies: offline only their consistency is checked (format, repository, workflow, digest, the excluded flag
following the event and head repository); a forged, self-consistent copy is the named residual that verify-ci catches.

GitHub is replaced by tests/dev/cp24_ci_fake.FakeGitHub / tests/dev/cp26_kvm_fake.FakeKVMGitHub; no network."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402
import requirement_execution as RE  # noqa: E402
from tests.dev.cp24_ci_fake import FakeGitHub  # noqa: E402
from tests.dev.cp26_kvm_fake import FakeKVMGitHub  # noqa: E402
from tests.dev.test_cp24_requirement_ci_evidence import EXEC, ci_xml, ingest_ci  # noqa: E402
from tests.dev.test_cp24_requirement_map import BOTH, Repo, _git, _not_done  # noqa: E402
from tests.dev.test_cp26_ci_attempts import FAIL_LOG, NODE_A  # noqa: E402
from tests.dev.test_cp26_kvm_ingest import CELL, ingest_kvm, records, role_map, role_members  # noqa: E402

KVM_WF = ".github/workflows/kvm-role-sandbox.yml"
GOOD, BAD = 50613184953, 50613184999


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path / "r", monkeypatch)


def _record(repo):
    return json.loads((repo.root / EXEC).read_text())


def _write(repo, d):
    (repo.root / EXEC).write_text(json.dumps(d))


def _redigest(inv):
    inv["digest"] = RE.inventory_digest(inv)
    return inv


def _render(repo) -> str:
    return RC.render(list(repo.rows().values()), "1", RC.execution_summary())


# ============================================================================== 1. CI: schedule / dispatch runs

def _ci_shape(repo, event: str, failing: bool = True) -> FakeGitHub:
    """Run 702: the push run of the head, all green. Run 705: a `event` run of the SAME head in pmgarg/asmh whose shard 0
    failed NODE_A (or passed). Job names carry the event of the run (ci.yml's name expression, P0C-01)."""
    head = _git(repo.root, "rev-parse", "HEAD")
    gh = FakeGitHub()
    gh.add_run(702, head)
    gh.add_shard(702, 0, ci_xml(repo, BOTH, 702, commit=head))
    gh.add_run(705, head, event=event, conclusion="failure" if failing else "success")
    outs = {**BOTH, NODE_A.split("::")[1]: "failed"} if failing else BOTH
    gh.add_shard(705, 0, ci_xml(repo, outs, 705, commit=head), conclusion="failure" if failing else "success",
                 log=FAIL_LOG if failing else "")
    for j in gh.jobs[(705, 1)]:
        j["name"] = j["name"].replace(" [push]", f" [{event}]")
    return gh


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
def test_a_failed_schedule_or_dispatch_run_of_the_head_makes_the_node_flaky(repo, event):
    gh = _ci_shape(repo, event)
    out = ingest_ci(repo, 702, gh)
    assert out["refused"] == [] and len(out["recorded"]) == 1, out
    inv = _record(repo)["ci_inventories"][0]
    run = {x["run_id"]: x for x in inv["runs"]}[705]
    # cold-26 negative: a schedule/dispatch run tests the head commit, so it is part of the history, not excluded
    assert run["excluded"] is None and run["event"] == event and run["attempts"], run
    s0 = run["attempts"][0]["shards"][0]
    assert s0["conclusion"] == "failure" and s0["failed_nodes"] == [NODE_A], s0
    r = repo.rows()["FR-XX-01"]
    # cold-26 negative: the node failed in the nightly/dispatch run and passed in the push run: FLAKY, never a pass
    assert r["status"] != "BUILDER_VALIDATED", (r["status"], r["reasons"])
    _not_done(r)
    assert any("FLAKY" in x and NODE_A in x and "run 705 attempt 1" in x for x in r["reasons"]), r["reasons"]
    text = _render(repo)
    assert "run 705 attempt 1: failure" in text and "FLAKY" in text, text
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"] == []


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
def test_positive_control_a_green_schedule_or_dispatch_run_is_evidence_and_can_itself_be_ingested(repo, event):
    gh = _ci_shape(repo, event, failing=False)
    out = ingest_ci(repo, 705, gh)                  # the non-push run itself: its shard reports are the head's
    assert out["refused"] == [] and [r["ci"]["run_id"] for r in out["recorded"]] == [705], out
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED", r["reasons"]        # cold-26 positive: clean history, two clean runs
    assert not any("FLAKY" in x for x in r["reasons"])
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh) == {"checked": 1, "problems": []}


@pytest.mark.parametrize("event", ["pull_request", "pull_request_target"])
def test_pull_request_runs_are_excluded_with_the_merge_commit_reason(repo, event):
    """A pull-request run of the same head (even of pmgarg/asmh's own branch) tests GitHub's merge commit: listed,
    excluded with that reason, its failure neither counts nor clears; a fork's run is excluded for its repository."""
    gh = _ci_shape(repo, event)
    head = _git(repo.root, "rev-parse", "HEAD")
    gh.add_run(706, head, event="push", head_repository="someone/asmh", conclusion="failure")
    out = ingest_ci(repo, 702, gh)
    assert out["refused"] == [], out
    runs = {x["run_id"]: x for x in _record(repo)["ci_inventories"][0]["runs"]}
    assert runs[705]["excluded"] and "merge commit" in runs[705]["excluded"] and runs[705]["attempts"] == []
    assert runs[706]["excluded"] and "someone/asmh" in runs[706]["excluded"] and runs[706]["attempts"] == []
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED", r["reasons"]        # positive control: excluded runs are no outcome
    text = _render(repo)
    assert "run 705: excluded" in text and "merge commit" in text


def test_a_run_of_an_event_not_known_to_test_the_head_is_refused_not_silently_excluded(repo):
    gh = _ci_shape(repo, "repository_dispatch")
    with pytest.raises(RE.CIRefused, match="repository_dispatch"):   # cold-26 negative: never silently dropped
        ingest_ci(repo, 702, gh)
    assert not (repo.root / EXEC).exists()


def test_ci_inventory_altered_to_exclude_the_failing_schedule_run_is_refused(repo):
    """ALTERED TOGETHER WITH ITS DIGEST: the failing schedule run rewritten as excluded (attempts dropped) and the
    digest recomputed. The excluded flag must follow the event and head repository: refused offline; verify-ci too."""
    gh = _ci_shape(repo, "schedule")
    ingest_ci(repo, 702, gh)
    d = _record(repo)
    inv = d["ci_inventories"][0]
    run = next(x for x in inv["runs"] if x["run_id"] == 705)
    run.update(excluded="schedule run: not evidence", attempts=[])
    _redigest(inv)
    _write(repo, d)
    r = repo.rows()["FR-XX-01"]
    _not_done(r)                                           # cold-26 negative: altered inventory is not counted
    assert r["acceptance_tests"][0]["ci_executed_nodes"] == [], r["acceptance_tests"][0]
    assert any("705" in p and "excluded" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("705" in p for p in probs), probs


def test_ci_inventory_older_copy_without_the_schedule_run_is_refused_by_verify_ci(repo):
    """OLDER COPY: the inventory recorded before the nightly run existed (push run only) restored over the current
    one: offline consistent (named residual), verify-ci re-fetches GitHub's list and names run 705."""
    gh = _ci_shape(repo, "schedule")
    hidden = FakeGitHub()
    hidden.__dict__.update(gh.__dict__)
    hidden.listing_hidden = {705}
    ingest_ci(repo, 702, hidden)
    older = _record(repo)
    ingest_ci(repo, 702, gh)
    _write(repo, older)
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"      # offline: consistent (residual)
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("705" in p and "missing from the record" in p for p in probs), probs   # cold-26 negative


# ============================================================================== 2. KVM attempt inventory

def _kvm_good(repo, gh: FakeKVMGitHub, rid: int = GOOD, attempt: int = 1, **kw) -> None:
    c = _git(repo.root, "rev-parse", "HEAD")
    gh.add_kvm_run(rid, c, attempt=attempt, **kw)
    gh.add_kvm_artifact(rid, role_members(repo, rid, c, attempt=attempt))


def _failed_first_attempt(gh: FakeKVMGitHub, rid: int, c: str) -> None:
    """Attempt 1 of the run: the role-sandbox job FAILED (attempt 2 is the passing re-run)."""
    gh.attempt_conclusions[(rid, 1)] = "failure"
    gh.jobs[(rid, 1)] = [{"id": 999, "run_id": rid, "run_attempt": 1, "head_sha": c, "name": "role-sandbox",
                          "status": "completed", "conclusion": "failure", "started_at": "2026-12-20T08:00:00Z",
                          "completed_at": "2026-12-20T08:20:00Z", "labels": ["self-hosted", "linux", "kvm", "asmh-free"],
                          "runner_id": 22, "runner_name": "pmgarg", "runner_group_id": 1, "runner_group_name": "Default",
                          "workflow_name": "kvm-role-sandbox"}]


def _kvm_inv(repo, wf: str = KVM_WF) -> dict:
    return next(i for i in _record(repo).get("kvm_inventories") or [] if i["workflow"] == wf)


def _cell_flaky(r: dict, where: str) -> None:
    at = r["acceptance_tests"][0]
    assert CELL not in at["executed_nodes"] and r["reached"] != "EXECUTED", (r["reached"], at["executed_nodes"])
    assert any("FLAKY" in x and CELL in x and where in x for x in r["reasons"]), r["reasons"]


def test_a_failed_earlier_attempt_of_the_ingested_kvm_run_makes_the_cell_flaky(repo):
    """The cold review's probe: attempt 1 of the role-sandbox run failed, attempt 2 passed; ingesting the run must not
    count the REAL cell as executed."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    _kvm_good(repo, gh, attempt=2)
    _failed_first_attempt(gh, GOOD, c)
    assert ingest_kvm(repo, gh, GOOD) is None                    # the passing attempt's artifact is recorded
    assert [x["kvm"]["run_attempt"] for x in records(repo, "KVM")] == [2]
    r = repo.rows()["FR-XX-01"]
    _cell_flaky(r, f"run {GOOD} attempt 1")                     # cold-26 negative: never a pass at EXECUTED
    inv = _kvm_inv(repo)
    a1, a2 = {x["run_id"]: x for x in inv["runs"]}[GOOD]["attempts"]
    assert a1["jobs"][0]["conclusion"] == "failure" and a2["jobs"][0]["conclusion"] == "success", inv
    text = _render(repo)
    assert "## KVM attempt history" in text and f"run {GOOD} attempt 1: failure" in text and CELL in text, text
    assert [p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"] if "/kvm-" in p
            or "KVM attempt" in p] == []


def test_a_separate_failed_kvm_run_of_the_candidate_makes_the_cell_flaky(repo):
    c = role_map(repo)
    gh = FakeKVMGitHub()
    _kvm_good(repo, gh)
    gh.add_kvm_run(BAD, c, conclusion="failure")                # another run of the same candidate FAILED
    assert ingest_kvm(repo, gh, GOOD) is None
    r = repo.rows()["FR-XX-01"]
    _cell_flaky(r, f"run {BAD} attempt 1")                      # cold-26 negative: the passing run is not the story
    # ingesting the failed run itself records no evidence, but its failure is in the stored history
    why = ingest_kvm(repo, gh, BAD)
    assert why and "concluded failure" in why and "attempt inventory" in why, why
    assert [x["kvm"]["run_id"] for x in records(repo, "KVM")] == [GOOD]
    assert sorted(x["run_id"] for x in _kvm_inv(repo)["runs"]) == [GOOD, BAD]
    _cell_flaky(repo.rows()["FR-XX-01"], f"run {BAD} attempt 1")


def test_a_failed_kvm_run_recorded_before_any_pass_keeps_the_cell_failed(repo):
    """Only the failed run exists and is ingested: no record, the inventory names the failure, the cell is not executed."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    gh.add_kvm_run(BAD, c, conclusion="failure")
    why = ingest_kvm(repo, gh, BAD)
    assert why and "concluded failure" in why, why
    assert records(repo, "KVM") == [] and _kvm_inv(repo)["runs"][0]["run_id"] == BAD
    r = repo.rows()["FR-XX-01"]
    assert CELL not in r["acceptance_tests"][0]["executed_nodes"] and r["blocked_on"] == "KVM", r
    assert any(CELL in x and str(BAD) in x for x in r["reasons"]), r["reasons"]


def test_a_cancelled_kvm_run_is_listed_and_stated_but_is_not_a_failure(repo):
    c = role_map(repo)
    gh = FakeKVMGitHub()
    _kvm_good(repo, gh)
    gh.add_kvm_run(BAD, c, conclusion="cancelled")
    assert ingest_kvm(repo, gh, GOOD) is None
    r = repo.rows()["FR-XX-01"]
    assert r["reached"] == "EXECUTED" and CELL in r["acceptance_tests"][0]["executed_nodes"], r   # positive control
    assert not any("FLAKY" in x for x in r["reasons"]), r["reasons"]
    text = _render(repo)
    assert f"run {BAD} attempt 1: cancelled" in text and "not a failure" in text, text


def test_positive_control_a_clean_single_kvm_run_ingests_with_its_inventory(repo):
    c = role_map(repo)
    gh = FakeKVMGitHub()
    _kvm_good(repo, gh)
    assert ingest_kvm(repo, gh, GOOD) is None
    assert f"repos/pmgarg/asmh/actions/workflows/kvm-role-sandbox.yml/runs?head_sha={c}&per_page=100" in gh.calls
    inv = _kvm_inv(repo)
    assert inv["head_sha"] == c and inv["repository"] == "pmgarg/asmh" and inv["digest"] == RE.inventory_digest(inv)
    assert [x["run_id"] for x in inv["runs"]] == [GOOD]
    r = repo.rows()["FR-XX-01"]
    assert r["reached"] == "EXECUTED" and r["acceptance_tests"][0]["provided_level"] == "REAL", r
    assert not any("FLAKY" in x for x in r["reasons"])
    out = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh, download=True)
    assert [p for p in out["problems"] if "kvm" in p.lower()] == [] and out["checked_kvm"] == 1, out
    assert f"run {GOOD} attempt 1: success" in _render(repo)


@pytest.mark.parametrize("hole", ["run_in_progress", "truncated_listing", "run_not_listed", "attempt_missing"])
def test_an_incomplete_kvm_history_is_refused(repo, hole):
    c = role_map(repo)
    gh = FakeKVMGitHub()
    _kvm_good(repo, gh, attempt=2)
    _failed_first_attempt(gh, GOOD, c)
    if hole == "run_in_progress":
        gh.add_kvm_run(BAD, c, status="in_progress", conclusion=None)
    elif hole == "truncated_listing":
        gh.listing_total = 3
    elif hole == "run_not_listed":
        gh.listing_hidden = {GOOD}
    else:                                                    # GitHub says 2 attempts; attempt 1's jobs are gone
        gh.jobs[(GOOD, 1)] = []
        gh.attempt_conclusions[(GOOD, 1)] = "success"
    why = ingest_kvm(repo, gh, GOOD)
    assert why, hole                                         # cold-26 negative: never a partial KVM history
    assert records(repo, "KVM") == [] and "kvm_inventories" not in (_record(repo) if (repo.root / EXEC).exists()
                                                                    else {})


# ------------------------------------------------------------------------------ KVM inventory: five probes

def _ingested(repo, with_failed_run: bool = True):
    c = role_map(repo)
    gh = FakeKVMGitHub()
    _kvm_good(repo, gh)
    if with_failed_run:
        gh.add_kvm_run(BAD, c, conclusion="failure")
    assert ingest_kvm(repo, gh, GOOD) is None
    return c, gh


def test_kvm_inventory_absent(repo):
    """ABSENT: the KVM inventory removed from the record (or a record of the older tool): the KVM record shows no pass,
    and verify / verify-ci name the missing inventory."""
    _, gh = _ingested(repo, with_failed_run=False)
    d = _record(repo)
    d.pop("kvm_inventories", None)
    _write(repo, d)
    r = repo.rows()["FR-XX-01"]
    assert CELL not in r["acceptance_tests"][0]["executed_nodes"], r     # cold-26 negative: absent inventory
    assert any("KVM attempt inventory" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])
    assert any("KVM attempt inventory" in p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"])


def test_kvm_inventory_empty(repo):
    """EMPTY: an inventory without runs (digest recomputed): the KVM record is not an execution it lists."""
    _ingested(repo)
    d = _record(repo)
    d["kvm_inventories"][0]["runs"] = []
    _redigest(d["kvm_inventories"][0])
    _write(repo, d)
    r = repo.rows()["FR-XX-01"]
    assert CELL not in r["acceptance_tests"][0]["executed_nodes"], r     # cold-26 negative: empty inventory
    probs = RE.verify(repo.root, repo.root / EXEC)[1]
    assert any("not an execution listed in the KVM attempt inventory" in p for p in probs), probs


def test_kvm_inventory_older_copy(repo):
    """OLDER COPY: (a) the inventory recorded before the failed run existed restored over the current one: offline
    consistent (named residual), verify-ci names the missing run; (b) another commit's inventory: not counted."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    _kvm_good(repo, gh)
    assert ingest_kvm(repo, gh, GOOD) is None
    older = _record(repo)
    gh.add_kvm_run(BAD, c, conclusion="failure")
    assert ingest_kvm(repo, gh, GOOD) is None
    _cell_flaky(repo.rows()["FR-XX-01"], f"run {BAD}")
    _write(repo, older)
    assert repo.rows()["FR-XX-01"]["reached"] == "EXECUTED"              # offline: consistent (residual)
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any(str(BAD) in p and "KVM attempt inventory" in p for p in probs), probs   # cold-26 negative
    d = json.loads(json.dumps(older))
    d["kvm_inventories"][0]["head_sha"] = "0" * 40
    _redigest(d["kvm_inventories"][0])
    _write(repo, d)
    assert CELL not in repo.rows()["FR-XX-01"]["acceptance_tests"][0]["executed_nodes"]


def test_kvm_inventory_altered_with_its_own_digest(repo):
    """ALTERED TOGETHER WITH ITS DIGEST: the failed run rewritten as a success, digest recomputed: offline
    self-consistent (named residual), verify-ci refuses; edited without the digest: refused offline. Rewritten as
    excluded (a push/dispatch run of pmgarg/asmh): refused offline (the excluded flag must follow the event)."""
    _, gh = _ingested(repo)
    d = _record(repo)
    inv = d["kvm_inventories"][0]
    bad = next(x for x in inv["runs"] if x["run_id"] == BAD)
    bad["conclusion"] = bad["attempts"][0]["conclusion"] = bad["attempts"][0]["jobs"][0]["conclusion"] = "success"
    _write(repo, d)
    assert any("digest" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])
    _redigest(inv)
    _write(repo, d)
    # CP27 (KVM stages): the conclusion rewritten without its stage label is refused offline now
    assert any("stage" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])
    assert CELL not in repo.rows()["FR-XX-01"]["acceptance_tests"][0]["executed_nodes"]
    bad["attempts"][0]["jobs"][0].update(stage="SUCCESS", failed_step=None)
    _redigest(inv)
    _write(repo, d)
    assert repo.rows()["FR-XX-01"]["reached"] == "EXECUTED"              # offline: self-consistent (residual)
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("differs from GitHub" in p and "KVM" in p for p in probs), probs   # cold-26 negative
    bad.update(excluded="not evidence", attempts=[])
    _redigest(inv)
    _write(repo, d)
    assert CELL not in repo.rows()["FR-XX-01"]["acceptance_tests"][0]["executed_nodes"]
    assert any(str(BAD) in p and "excluded" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])


def test_kvm_inventory_alternate_repository_workflow_or_event(repo):
    """ALTERNATE ROOT: GitHub's answer listing a run of another repository or workflow is refused at ingestion; a
    pull-request run of the head is excluded (merge commit), a fork's run too; a recorded inventory of another
    repository, or of another KVM workflow, does not cover the record."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    _kvm_good(repo, gh)
    gh.listing_extra = [{**gh.runs[GOOD], "id": 799, "repository": {"id": 1, "full_name": "someone/asmh"}}]
    why = ingest_kvm(repo, gh, GOOD)
    assert why and "someone/asmh" in why, why
    gh.listing_extra = [{**gh.runs[GOOD], "id": 798, "path": ".github/workflows/kvm-eval-trial.yml"}]
    why = ingest_kvm(repo, gh, GOOD)
    assert why and "workflow" in why, why
    assert records(repo, "KVM") == []
    gh.listing_extra = []
    gh.add_kvm_run(797, c, event="pull_request", conclusion="failure")
    gh.add_kvm_run(796, c, head_repository="someone/asmh", conclusion="failure")
    assert ingest_kvm(repo, gh, GOOD) is None
    runs = {x["run_id"]: x for x in _kvm_inv(repo)["runs"]}
    assert "merge commit" in runs[797]["excluded"] and "someone/asmh" in runs[796]["excluded"]
    assert repo.rows()["FR-XX-01"]["reached"] == "EXECUTED"              # excluded runs: no outcome either way
    orig = _record(repo)
    for key, value in (("repository", "someone/asmh"), ("workflow", ".github/workflows/kvm-eval-trial.yml")):
        d = json.loads(json.dumps(orig))
        d["kvm_inventories"][0][key] = value
        _redigest(d["kvm_inventories"][0])
        _write(repo, d)
        r = repo.rows()["FR-XX-01"]
        assert CELL not in r["acceptance_tests"][0]["executed_nodes"], (key, r)   # cold-26 negative
        assert RE.verify(repo.root, repo.root / EXEC)[1], key
