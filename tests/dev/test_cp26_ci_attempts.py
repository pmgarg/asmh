"""CP25-05 part 2 (checkpoint 25 independent review): the candidate's CI attempt history.

Candidate 42414e5 had two CI runs of .github/workflows/ci.yml: 50614928936, whose attempt 1 failed shard 0
(tests/dev/test_trial_runtime.py::test_trial_on_the_real_runtime_reaches_a_verified_increment_with_no_stand_ins ended
STALLED) and whose attempt 2 re-ran it and passed, and the fresh run 50625679530 (all green). The checkpoint 25 checklist
ingested only the fresh run: `ingest-ci` read one run's latest attempt, and requirement_execution.node_result saw
failures only in the records it was given, so the failed attempt never reached the checklist and the node counted as a
clean pass. (`ingest-ci 50614928936` itself was refused: two test-results-0 artifacts, and the carried shards' reports
name attempt 1.)

Now `ingest-ci` records the candidate's attempt INVENTORY: every run of the workflow for the exact head SHA, listed by
the GitHub API (repos/pmgarg/asmh/actions/workflows/ci.yml/runs?head_sha=...), every attempt of each run with its shard
jobs (which ran in that attempt and which were carried over from an earlier one), and for each failed shard job the
failing test nodes named in its GitHub job log. A node that failed in any attempt and passed in another is FLAKY: not a
pass, shown as such by the checklist. Every CI record must be an execution the inventory lists; `verify-ci` re-fetches
the inventory from GitHub (an attempt missing from the record, an older copy or an edited one is refused).

Trust anchor: the GitHub API (runs, attempts, jobs, job logs, artifact digests) for pmgarg/asmh's ci.yml at the exact
head SHA; neither the builder nor anything uploaded writes it. The record file and evidence directory are the
builder's: offline the checklist checks their consistency (a forged, self-consistent inventory is the named residual
that only verify-ci catches, as for the artifact zips)."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402
import requirement_execution as RE  # noqa: E402
from tests.dev.cp24_ci_fake import FakeGitHub  # noqa: E402
from tests.dev.test_cp24_requirement_ci_evidence import EXEC, ci_xml, ingest_ci  # noqa: E402
from tests.dev.test_cp24_requirement_map import BOTH, Repo, _git, _not_done  # noqa: E402

NODE_A = "tests/dev/test_x.py::test_at_fr_xx_01_valid_proposal_is_committed"
NODE_B = "tests/dev/test_x.py::test_at_fr_xx_01_direct_write_is_refused"
FAIL_LOG = (f"2026-12-20T11:38:45.2841462Z FAILED {NODE_A} - AssertionError: ('STALLED', 'IMPLEMENTATION', ...)\n"
            "2026-12-20T11:38:45.2843611Z 1 failed, 3416 passed in 3170.39s (0:52:50)\n")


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


def _cp25_shape(repo) -> FakeGitHub:
    """Run 701 = 50614928936 (attempt 1 failed shard 0 with NODE_A failing, attempt 2 re-ran shard 0 and passed;
    shard 1 carried), run 702 = 50625679530 (a fresh run of the same head, all green)."""
    head = _git(repo.root, "rev-parse", "HEAD")
    gh = FakeGitHub()
    gh.add_run(701, head, conclusion="failure")
    gh.add_shard(701, 0, ci_xml(repo, {**BOTH, NODE_A.split("::")[1]: "failed"}, 701, attempt=1, commit=head),
                 conclusion="failure", log=FAIL_LOG)
    gh.add_shard(701, 1, ci_xml(repo, {"test_overhead_formula_component": "passed"}, 701, attempt=1, commit=head))
    gh.add_attempt(701, conclusion="success")
    gh.add_shard(701, 0, ci_xml(repo, BOTH, 701, attempt=2, commit=head))
    gh.add_run(702, head)
    gh.add_shard(702, 0, ci_xml(repo, BOTH, 702, commit=head))
    gh.add_shard(702, 1, ci_xml(repo, {"test_overhead_formula_component": "passed"}, 702, commit=head))
    return gh


# ------------------------------------------------------------------------------------------- the CP25 shape

def test_a_failed_attempt_of_the_same_head_makes_the_node_flaky_when_a_fresh_run_passes(repo):
    """The checkpoint 25 sequence: ingest only the fresh green run. Before: BUILDER_VALIDATED (the failed attempt of
    the other run was invisible). Now the inventory lists both runs; NODE_A is FLAKY (failed in run 701 attempt 1,
    passed elsewhere), never a pass, and the checklist says so."""
    gh = _cp25_shape(repo)
    out = ingest_ci(repo, 702, gh)
    assert out["refused"] == [] and [r["ci"]["shard"] for r in out["recorded"]] == [0, 1], out
    r = repo.rows()["FR-XX-01"]
    # CP25-05 negative: a failed attempt followed by a passing run is FLAKY, never silently a pass
    assert r["status"] != "BUILDER_VALIDATED", (r["status"], r["reasons"])
    _not_done(r)
    flaky = [x for x in r["reasons"] if "FLAKY" in x and NODE_A in x]
    assert flaky and "run 701 attempt 1" in flaky[0] and "shard 0" in flaky[0], r["reasons"]
    text = RC.render(list(repo.rows().values()), "1", RC.execution_summary())
    assert "## CI attempt history" in text and "FLAKY" in text and NODE_A in text and "701" in text
    inv = _record(repo)["ci_inventories"][0]
    assert inv["head_sha"] == _git(repo.root, "rev-parse", "HEAD")
    assert sorted(x["run_id"] for x in inv["runs"]) == [701, 702]
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"] == []


def test_a_re_run_attempt_is_ingested_with_its_whole_history(repo):
    """`ingest-ci 701` (the re-run run itself). Before: both shards refused (two test-results-0 artifacts; the carried
    shard's report names attempt 1). Now: shard 0 is recorded from attempt 2 (ci-701-a2-0), shard 1 from attempt 1
    where it ran (carried into attempt 2), and the attempt-1 failure of shard 0 is FLAKY."""
    gh = _cp25_shape(repo)
    out = ingest_ci(repo, 701, gh)
    got = sorted((r["ci"]["shard"], r["ci"]["run_attempt"], r["junit"].rsplit("/", 1)[1]) for r in out["recorded"])
    # CP25-05 negative: every attempt of the run is accounted for, the passing re-run is not the only story
    assert got == [(0, 2, "ci-701-a2-0.xml"), (1, 1, "ci-701-1.xml")], out
    inv = {x["run_id"]: x for x in _record(repo)["ci_inventories"][0]["runs"]}[701]
    a1, a2 = inv["attempts"]
    s0 = {s["shard"]: s for s in a1["shards"]}[0]
    assert s0["conclusion"] == "failure" and s0["failed_nodes"] == [NODE_A] and s0["carried_from"] is None
    assert {s["shard"]: s["carried_from"] for s in a2["shards"]} == {0: None, 1: 1}
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("FLAKY" in x and NODE_A in x for x in r["reasons"]), r["reasons"]
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"] == []


def test_positive_control_a_single_attempt_clean_run_ingests_as_before(repo):
    head = _git(repo.root, "rev-parse", "HEAD")
    gh = FakeGitHub()
    gh.add_run(703, head)
    gh.add_shard(703, 0, ci_xml(repo, BOTH, 703, commit=head))
    out = ingest_ci(repo, 703, gh)
    assert out["refused"] == [] and out["recorded"][0]["junit"].endswith("/ci-703-0.xml")
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED", r["reasons"]      # CP25-05 positive: a clean single attempt
    assert not any("FLAKY" in x for x in r["reasons"])
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh) == {"checked": 1, "problems": []}
    text = RC.render(list(repo.rows().values()), "1", RC.execution_summary())
    assert "## CI attempt history" in text and "run 703 attempt 1" in text


def test_a_failed_shard_job_without_a_named_test_still_blocks_its_shards_nodes(repo):
    """A job that failed outside a test (setup error) names no node in its log: the failure is kept, unattributed,
    and every node that shard ran in another attempt is not a clean pass."""
    head = _git(repo.root, "rev-parse", "HEAD")
    gh = FakeGitHub()
    gh.add_run(704, head, conclusion="failure")
    gh.add_shard(704, 0, ci_xml(repo, BOTH, 704, commit=head), conclusion="failure", log="ERROR: setup failed\n")
    gh.add_attempt(704)
    gh.add_shard(704, 0, ci_xml(repo, BOTH, 704, attempt=2, commit=head))
    ingest_ci(repo, 704, gh)
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("FLAKY" in x and "no failing test named" in x for x in r["reasons"]), r["reasons"]


# ------------------------------------------------------------------------------------------- refusing an incomplete history

@pytest.mark.parametrize("hole", ["attempt_missing", "log_missing", "truncated_listing", "run_in_progress",
                                  "run_not_listed"])
def test_an_incomplete_attempt_history_is_refused(repo, hole):
    gh = _cp25_shape(repo)
    if hole == "attempt_missing":                       # GitHub says 2 attempts, attempt 1's jobs are gone
        del gh.jobs[(701, 1)]
    elif hole == "log_missing":                         # the failed job's log can no longer be read
        del gh.logs[next(j["id"] for j in gh.jobs[(701, 1)] if j["conclusion"] == "failure")]
    elif hole == "truncated_listing":
        gh.listing_total = 3
    elif hole == "run_in_progress":
        gh.runs[702]["status"] = "in_progress"
    else:                                               # the ingested run is not in GitHub's list for the head
        gh.listing_hidden = {701}
    with pytest.raises(RE.CIRefused):                   # CP25-05 negative: never a partial history
        ingest_ci(repo, 701, gh)
    assert not (repo.root / EXEC).exists()


# ------------------------------------------------------------------------------------------- trust anchor: five probes

def test_attempt_inventory_absent(repo):
    """ABSENT: the inventory removed from the record (or never written: a record of an older tool): the CI records
    are not counted offline, and verify-ci names the missing inventory."""
    gh = _cp25_shape(repo)
    ingest_ci(repo, 702, gh)
    d = _record(repo)
    d.pop("ci_inventories")
    _write(repo, d)
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["acceptance_tests"][0]["ci_executed_nodes"] == []          # CP25-05 negative: absent inventory
    assert any("attempt inventory" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])
    assert any("attempt inventory" in p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"])


def test_attempt_inventory_empty(repo):
    """EMPTY: an inventory with no runs (digest recomputed): no CI record is covered by it."""
    gh = _cp25_shape(repo)
    ingest_ci(repo, 702, gh)
    d = _record(repo)
    d["ci_inventories"][0]["runs"] = []
    _redigest(d["ci_inventories"][0])
    _write(repo, d)
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["acceptance_tests"][0]["ci_executed_nodes"] == []          # CP25-05 negative: empty inventory
    probs = RE.verify(repo.root, repo.root / EXEC)[1]
    assert any("not an execution listed in the attempt inventory" in p for p in probs), probs


def test_attempt_inventory_older_copy(repo):
    """OLDER COPY: (a) the inventory fetched before the failing run existed, restored over the current one: offline
    it is consistent (named residual), verify-ci re-fetches and names the missing run; (b) the inventory of the
    previous commit restored for the candidate's records: refused offline."""
    head = _git(repo.root, "rev-parse", "HEAD")
    gh = FakeGitHub()
    gh.add_run(702, head)
    gh.add_shard(702, 0, ci_xml(repo, BOTH, 702, commit=head))
    ingest_ci(repo, 702, gh)
    older = _record(repo)
    gh2 = _cp25_shape(repo)                              # later: run 701 (with its failed attempt) is known too
    ingest_ci(repo, 702, gh2)
    _write(repo, older)
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"          # offline: consistent (residual)
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh2)["problems"]
    assert any("701" in p and "inventory" in p for p in probs), probs  # CP25-05 negative: older copy refused
    d = json.loads(json.dumps(older))
    d["ci_inventories"][0]["head_sha"] = "0" * 40                       # another commit's inventory
    _redigest(d["ci_inventories"][0])
    _write(repo, d)
    _not_done(repo.rows()["FR-XX-01"])


def test_attempt_inventory_altered_with_its_own_digest(repo):
    """ALTERED TOGETHER WITH ITS OWN METADATA: the failed attempt rewritten as a success and the inventory digest
    recomputed. Offline that is self-consistent (the named residual); verify-ci asks GitHub and refuses it. Edited
    without the digest it is refused offline."""
    gh = _cp25_shape(repo)
    ingest_ci(repo, 702, gh)
    d = _record(repo)
    inv = d["ci_inventories"][0]
    run701 = next(x for x in inv["runs"] if x["run_id"] == 701)
    s0 = next(s for s in run701["attempts"][0]["shards"] if s["shard"] == 0)
    s0.update(conclusion="success", failed_nodes=None)
    _write(repo, d)
    assert any("digest" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])     # without its digest
    _redigest(inv)
    _write(repo, d)
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"          # offline: self-consistent (residual)
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("differs from GitHub" in p for p in probs), probs        # CP25-05 negative: altered inventory refused


def test_attempt_inventory_alternate_repository_or_workflow(repo):
    """ALTERNATE ROOT: GitHub's answer for the head lists a run of another repository or workflow (an answer that
    is not this workflow's): ingest refuses. A fork's pull-request run of the same head is listed but excluded: it
    neither satisfies nor clears the history. A recorded inventory naming another repository/workflow is refused."""
    gh = _cp25_shape(repo)
    foreign = {**gh.runs[702], "id": 799, "repository": {"id": 1, "full_name": "someone/asmh"}}
    gh.listing_extra = [foreign]
    with pytest.raises(RE.CIRefused, match="repository"):
        ingest_ci(repo, 702, gh)
    gh.listing_extra = [{**gh.runs[702], "id": 798, "path": ".github/workflows/kvm.yml"}]
    with pytest.raises(RE.CIRefused, match="workflow"):
        ingest_ci(repo, 702, gh)
    fork = {**gh.runs[702], "id": 797, "event": "pull_request", "conclusion": "failure",
            "head_repository": {"id": 2, "full_name": "someone/asmh"}}
    gh.runs[797] = fork
    gh.listing_extra = []
    ingest_ci(repo, 702, gh)
    inv = _record(repo)["ci_inventories"][0]
    ex = {x["run_id"]: x for x in inv["runs"]}[797]
    assert ex["excluded"] and "someone/asmh" in ex["excluded"] and ex["attempts"] == []
    d = _record(repo)
    d["ci_inventories"][0]["repository"] = "someone/asmh"
    _redigest(d["ci_inventories"][0])
    _write(repo, d)
    r = repo.rows()["FR-XX-01"]
    _not_done(r)                                        # CP25-05 negative: an inventory of another repository
    assert any("someone/asmh" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])


def test_production_inventory_reads_the_github_api_for_the_exact_head_and_workflow(repo):
    """The inventory's list comes from the workflow's runs filtered by the exact head SHA (not from the artifacts)."""
    gh = _cp25_shape(repo)
    ingest_ci(repo, 702, gh)
    head = _git(repo.root, "rev-parse", "HEAD")
    assert f"repos/pmgarg/asmh/actions/workflows/ci.yml/runs?head_sha={head}&per_page=100" in gh.calls
    assert "repos/pmgarg/asmh/actions/runs/701/attempts/1/jobs?per_page=100" in gh.calls
    assert hashlib.sha256(b"").hexdigest() != _record(repo)["ci_inventories"][0]["digest"]
