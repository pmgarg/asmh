"""Checkpoint 28 (Y10): a CI shard job cancelled BEFORE its test step started is CANCELLED, not a failure.

Observed: a duplicate push run 50998680547 of ci.yml on the candidate f8544488 was cancelled about a minute after it
started. In every python-shard job an image-build step was cancelled and the step "Developer and acceptance tests,
shard N/4 (...)" has conclusion `skipped` (it never started); only GitHub's post steps and the `if: always()`
upload-artifact step ran after it. tools/requirement_execution.py counted each such job as a failure naming no test,
so every node of that shard was FLAKY (failed in 50998680547, passed in the green run 50983829307) and every
EXECUTED/BUILDER_VALIDATED row dropped to TEST_MAPPED.

Now (mirroring the KVM stage classification, kvm_stage / CR-0031): a CI shard job of the candidate's attempt inventory
whose conclusion is `cancelled` AND whose GitHub step list is well formed, holds exactly one test step of its own shard
with conclusion `skipped`, and shows nothing run after it but GitHub's post steps and the upload-artifact step, has
stage CANCELLED: recorded with its step list in the inventory (inside the digest), listed by ingest-ci, verify-ci and
the checklist's execution summary, counted neither as a failure nor as a pass. Every other non-success job stays a
failure naming no test (fail closed): the test step started (in progress / cancelled / failure / success), the step
list absent, empty, malformed or the test step renamed / of another shard, a step that ran after the test step, or
any conclusion other than cancelled (failure, timed_out, ...).

Trust anchor: the step list GitHub's authenticated job listing returns for the job (repos/pmgarg/asmh/actions/runs/
{run}/attempts/{n}/jobs: written by GitHub's runner for the protected workflow file), fetched by ingest-ci and
re-fetched by verify-ci. The recorded copy (inventory in the record file) is the builder's: offline its stage must be
what its recorded steps give; a forged, self-consistent copy is the named residual that verify-ci catches (digest
compare with GitHub's answer)."""
from __future__ import annotations

import json
import re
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

UPLOAD = "Run actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
CANCEL_LOG = "2026-12-22T10:01:02.0000000Z ##[error]The operation was canceled.\n"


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


def _step(number, name, conclusion, status="completed"):
    return {"number": number, "name": name, "status": status, "conclusion": conclusion,
            "started_at": "2026-12-22T10:00:00Z", "completed_at": "2026-12-22T10:01:00Z"}


def real_steps(shard: int, test: str = "skipped", test_status: str = "completed") -> list[dict]:
    """The step list GitHub returned for python-shard (N) [push] of run 50998680547 (cancelled at the Pi image)."""
    return [_step(1, "Set up job", "success"),
            _step(2, "Run actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "success"),
            _step(3, "Run astral-sh/setup-uv@d0cc045d04ccac9d8b7881df0226f9e82c39688e", "success"),
            _step(4, "Run uv sync --frozen", "success"),
            _step(5, "Import contract (LLD-0.1)", "skipped"),
            _step(6, "Generated artifacts are in sync (K5 examples, models, K2 tables)", "skipped"),
            _step(7, "Unprivileged user namespaces for the comparison arms' development sandbox (unshare -rnm --pid)",
                  "success"),
            _step(8, "Pinned policy tools (OPA, cosign; SHA-256 checked) for workstream B tests", "success"),
            _step(9, "Build the offline runner image (the isolated grader; review 05 IR18)", "success"),
            _step(10, "Pi runtime image for workstream C tests (S1.6.2; pinned Node and npm lockfile, hash-checked)",
                  "cancelled"),
            _step(11, "Browser adapter image for workstream D product validation (S1.18.3; base pinned by digest, "
                      "offline build)", "skipped"),
            _step(12, f"Developer and acceptance tests, shard {shard}/4 (no skips or xfails allowed; grader tests may "
                      "not skip)", test, test_status),
            _step(13, UPLOAD, "success"),
            _step(25, "Post Run astral-sh/setup-uv@d0cc045d04ccac9d8b7881df0226f9e82c39688e", "skipped"),
            _step(26, "Post Run actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "success"),
            _step(27, "Complete job", "success")]


def _shape(repo, steps=None, conclusion="cancelled", log=CANCEL_LOG, absent=False) -> FakeGitHub:
    """Run 801 = 50983829307 (green: shard 0 runs FR-XX-01's nodes), run 802 = 50998680547 (its shard 0 job ended
    `conclusion` with the given step list; default: the real cancelled-before-tests list)."""
    head = _git(repo.root, "rev-parse", "HEAD")
    gh = FakeGitHub()
    gh.add_run(801, head)
    gh.add_shard(801, 0, ci_xml(repo, BOTH, 801, commit=head))
    gh.add_run(802, head, conclusion="cancelled" if conclusion == "cancelled" else "failure")
    gh.add_shard(802, 0, ci_xml(repo, BOTH, 802, commit=head), conclusion=conclusion, log=log)
    job = gh.jobs[(802, 1)][0]
    if not absent:
        job["steps"] = real_steps(0) if steps is None else steps
    return gh


def _entry(repo, run=802):
    inv = _record(repo)["ci_inventories"][0]
    return next(x for x in inv["runs"] if x["run_id"] == run)["attempts"][0]["shards"][0]


def _flaky(repo):
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("FLAKY" in x and "802" in x and "no failing test named" in x for x in r["reasons"]), r["reasons"]


# ------------------------------------------------------------------------------------------- the observed case

def test_a_shard_cancelled_before_its_test_step_is_cancelled_not_flaky(repo):
    """Run 50998680547's shape. Before: FR-XX-01 not BUILDER_VALIDATED, its nodes FLAKY ("no failing test named in its
    log: every node of that shard counts as failed"). Now: CANCELLED, listed, the nodes keep their pass."""
    gh = _shape(repo)
    out = ingest_ci(repo, 801, gh)
    assert out["refused"] == [] and [r["ci"]["shard"] for r in out["recorded"]] == [0], out
    r = repo.rows()["FR-XX-01"]
    # Y10 POSITIVE: a job cancelled before its tests started is not a failure of the shard's nodes
    assert r["status"] == "BUILDER_VALIDATED", (r["status"], r["reasons"])
    assert not any("FLAKY" in x for x in r["reasons"]), r["reasons"]
    e = _entry(repo)
    assert e["stage"] == "CANCELLED" and e["conclusion"] == "cancelled" and e["steps"], e
    assert out["inventory"]["failed_executions"] == []
    assert [(x["run_id"], x["shard"], x["stage"]) for x in out["inventory"]["cancelled_executions"]] == \
        [(802, 0, "CANCELLED")]
    results, problems, _ = RE.verify(repo.root, repo.root / EXEC)
    assert problems == [] and RE.flaky_nodes(results) == {}
    assert all(x["outcome"] == "passed" for v in results.values() for x in v)
    v = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)
    assert v["problems"] == [] and [(x["run_id"], x["shard"], x["stage"]) for x in v["cancelled_executions"]] == \
        [(802, 0, "CANCELLED")], v
    summary = RC.execution_summary()
    assert summary["flaky"] == {}
    listed = [s for i in summary["ci_inventories"] for run in i["runs"] for a in run["attempts"] for s in a["shards"]
              if s.get("stage") == "CANCELLED"]
    assert [s["job_id"] for s in listed] == [e["job_id"]]


def test_the_production_rule_matches_the_ci_workflow_step_names():
    """The test step prefix and the upload step the classification relies on are the protected ci.yml's."""
    text = (ROOT / ".github/workflows/ci.yml").read_text()
    assert re.search(r"\n      - name: " + re.escape(RE.CI_TEST_STEP) + r" \$\{\{ matrix\.shard \}\}/\d+ ", text)
    assert "      - uses: " + UPLOAD.removeprefix("Run ") + " # v4\n        if: always()" in text
    assert RE.ci_stage({"shard": 2, "conclusion": "cancelled", "steps": real_steps(2)}) == "CANCELLED"


def _queued(gh, run=802, **other):
    """What GitHub lists for a shard of run 51919061270 (cancelled in the queue, 2026-12-26); it has no log for it."""
    gh.jobs[(run, 1)][0].update({"status": "completed", "conclusion": "cancelled", "runner_id": 0, "runner_name": "", "steps": [], **other})
    job, real = gh.jobs[(run, 1)][0]["id"], gh.__class__.__call__

    def fetch(path):
        if path.endswith(f"/actions/jobs/{job}/logs"):
            raise OSError("gh: Not Found (HTTP 404)")
        return real(gh, path)
    return fetch


def test_a_shard_cancelled_before_it_got_a_machine_does_not_make_the_commit_unreadable(repo):
    """P0D-02, commit ba9dba72: the push run was cancelled in the queue, the dispatched run passed. Before: ingest-ci refused the
    whole commit for the missing log, for good (the old attempt stays in GitHub's history)."""
    fetch = _queued(_shape(repo))
    out = ingest_ci(repo, 801, fetch)
    assert out["refused"] == [] and [r["ci"]["shard"] for r in out["recorded"]] == [0], out
    assert (_entry(repo)["stage"], _entry(repo)["steps"], _entry(repo)["log_sha256"]) == ("CANCELLED", [], None)
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"
    assert [(x["run_id"], x["stage"]) for x in out["inventory"]["cancelled_executions"]] == [(802, "CANCELLED")]
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=fetch)["problems"] == []


@pytest.mark.parametrize("other", [{"runner_id": 21}, {"runner_name": "GitHub Actions 21"}, {"runner_id": None}, {"runner_id": False}, {"runner_name": None},
                                   {"steps": None}, {"conclusion": "failure"}, {"conclusion": "timed_out"}, {"status": "in_progress"}],
                         ids=lambda o: "-".join(f"{k}={v}" for k, v in o.items()))
def test_a_job_without_a_log_that_may_have_run_is_still_refused(repo, other):
    """Y10 NEGATIVE: only GitHub's own answer that no machine was given says that nothing ran; its failing tests would be unknown."""
    with pytest.raises(RE.CIRefused, match="its failing tests would be unknown|has not finished|not completed"):
        ingest_ci(repo, 801, _queued(_shape(repo), **other))


def test_the_entry_of_a_queued_job_cannot_be_claimed_for_one_with_steps(repo):
    assert RE.ci_stage({"shard": 0, "conclusion": "cancelled", "steps": [], "runner": {"id": 0, "name": ""}}) == "CANCELLED"
    for entry in ({"steps": []}, {"steps": [], "runner": {"id": 7, "name": "x"}}, {"steps": real_steps(0, test="failure"), "runner": dict(RE.NO_RUNNER)},
                  {"steps": None, "runner": dict(RE.NO_RUNNER)}):
        assert RE.ci_stage({"shard": 0, "conclusion": "cancelled", **entry}) == "FAILED", entry


# ------------------------------------------------------------------------------------------- fail closed

@pytest.mark.parametrize("test,status", [("cancelled", "completed"), ("failure", "completed"),
                                         ("success", "completed"), (None, "in_progress")])
def test_cancelled_after_the_test_step_started_is_a_failure_of_every_node(repo, test, status):
    gh = _shape(repo, steps=real_steps(0, test=test, test_status=status))
    ingest_ci(repo, 801, gh)
    assert _entry(repo)["stage"] == "FAILED"
    _flaky(repo)                       # Y10 NEGATIVE: the tests started, so the cancelled job counts as failed
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"] == []


@pytest.mark.parametrize("shape", ["absent", "empty", "renamed", "other_shard", "twice", "not_a_list",
                                   "number_not_int", "duplicate_number", "step_ran_after", "failed_before",
                                   "upload_renamed"])
def test_a_step_list_that_does_not_show_a_pre_test_cancel_is_a_failure(repo, shape):
    steps = real_steps(0)
    test_at = next(i for i, x in enumerate(steps) if x["name"].startswith("Developer"))
    if shape == "empty":
        steps = []
    elif shape == "renamed":
        steps[test_at]["name"] = "Developer tests, shard 0/4"
    elif shape == "other_shard":
        steps[test_at]["name"] = real_steps(1)[test_at]["name"]
    elif shape == "twice":
        steps.insert(test_at + 1, {**steps[test_at], "number": 14, "conclusion": "success"})
    elif shape == "not_a_list":
        steps = {"12": steps[test_at]}
    elif shape == "number_not_int":
        steps[3]["number"] = "4"
    elif shape == "duplicate_number":
        steps[4]["number"] = 4
    elif shape == "step_ran_after":
        steps.insert(test_at + 1, _step(14, "Run uv run --frozen pytest tests/dev", "success"))
    elif shape == "failed_before":
        steps[8]["conclusion"] = "failure"
    elif shape == "upload_renamed":
        steps[test_at + 1]["name"] = "Run actions/upload-artifact@v4 && pytest"
    gh = _shape(repo, steps=steps, absent=shape == "absent")
    ingest_ci(repo, 801, gh)
    assert _entry(repo)["stage"] == "FAILED"
    _flaky(repo)                       # Y10 NEGATIVE: no proof the tests never started: a failure naming no test


@pytest.mark.parametrize("conclusion", ["failure", "timed_out", "skipped", "action_required"])
def test_any_other_conclusion_is_unchanged_a_failure(repo, conclusion):
    """Even with the cancelled-before-tests step list, only conclusion `cancelled` can be CANCELLED."""
    gh = _shape(repo, conclusion=conclusion)
    ingest_ci(repo, 801, gh)
    assert _entry(repo)["stage"] == "FAILED"
    _flaky(repo)                       # Y10 NEGATIVE: a failed / timed-out / skipped shard job stays a failure


def test_a_named_failure_in_a_cancelled_job_still_counts(repo):
    """A job cancelled after a test failed (the log names it): the test step started, the named node failed."""
    node = "tests/dev/test_x.py::test_at_fr_xx_01_valid_proposal_is_committed"
    gh = _shape(repo, steps=real_steps(0, test="cancelled"), log=f"2026-12-22T10:00:00Z FAILED {node} - boom\n")
    ingest_ci(repo, 801, gh)
    results = RE.verify(repo.root, repo.root / EXEC)[0]
    assert node in RE.flaky_nodes(results)


# ------------------------------------------------------------------------------------------- trust anchor: five probes

def test_probe_absent_recorded_steps_removed(repo):
    """ABSENT: the recorded step list removed from the CANCELLED entry (digest recomputed): the stage no longer follows
    from the record, so the inventory is refused offline (no CI record counts) and verify-ci names the difference."""
    gh = _shape(repo)
    ingest_ci(repo, 801, gh)
    d = _record(repo)
    run = next(x for x in d["ci_inventories"][0]["runs"] if x["run_id"] == 802)
    run["attempts"][0]["shards"][0].pop("steps")
    _redigest(d["ci_inventories"][0])
    _write(repo, d)
    probs = RE.verify(repo.root, repo.root / EXEC)[1]
    assert any("stage" in p and "CANCELLED" in p for p in probs), probs   # Y10 NEGATIVE: absent steps
    _not_done(repo.rows()["FR-XX-01"])
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("recorded stage CANCELLED" in p for p in probs) and \
        any("no CI attempt inventory recorded" in p for p in probs), probs


def test_probe_empty_recorded_steps(repo):
    gh = _shape(repo)
    ingest_ci(repo, 801, gh)
    d = _record(repo)
    run = next(x for x in d["ci_inventories"][0]["runs"] if x["run_id"] == 802)
    run["attempts"][0]["shards"][0]["steps"] = []
    _redigest(d["ci_inventories"][0])
    _write(repo, d)
    probs = RE.verify(repo.root, repo.root / EXEC)[1]
    assert any("stage" in p for p in probs), probs                       # Y10 NEGATIVE: empty steps
    _not_done(repo.rows()["FR-XX-01"])


def test_probe_older_copy_without_stage_counts_as_failure(repo):
    """OLDER COPY: the inventory as the previous tool wrote it (no stage, no steps; its own digest): the cancelled job
    is a failure naming no test offline (fail closed), and verify-ci names the difference from GitHub's answer."""
    gh = _shape(repo)
    ingest_ci(repo, 801, gh)
    d = _record(repo)
    run = next(x for x in d["ci_inventories"][0]["runs"] if x["run_id"] == 802)
    for k in ("stage", "steps"):
        run["attempts"][0]["shards"][0].pop(k)
    _redigest(d["ci_inventories"][0])
    _write(repo, d)
    _flaky(repo)                                                         # Y10 NEGATIVE: older copy
    assert any("differs from GitHub" in p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"])


def test_probe_altered_with_its_own_metadata(repo):
    """ALTERED TOGETHER WITH ITS OWN METADATA: a job whose test step was cancelled mid-run rewritten as skipped, stage
    CANCELLED, digest recomputed: offline self-consistent (the named residual), verify-ci re-derives the stage from
    GitHub's step list and refuses it. The stage alone altered (steps left): refused offline."""
    gh = _shape(repo, steps=real_steps(0, test="cancelled"))
    ingest_ci(repo, 801, gh)
    d = _record(repo)
    sh = next(x for x in d["ci_inventories"][0]["runs"] if x["run_id"] == 802)["attempts"][0]["shards"][0]
    assert sh["stage"] == "FAILED"
    sh["stage"] = "CANCELLED"
    _redigest(d["ci_inventories"][0])
    _write(repo, d)
    probs = RE.verify(repo.root, repo.root / EXEC)[1]
    assert any("recorded stage CANCELLED" in p for p in probs), probs     # Y10 NEGATIVE: stage alone altered
    _not_done(repo.rows()["FR-XX-01"])
    sh["steps"] = RE._kvm_steps(real_steps(0))
    _redigest(d["ci_inventories"][0])
    _write(repo, d)
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"     # offline: self-consistent (residual)
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("differs from GitHub" in p and "802" in p for p in probs), probs   # Y10 NEGATIVE: verify-ci refuses


def test_probe_github_step_list_changed_between_ingest_and_verify_ci(repo):
    """The record says CANCELLED; GitHub's job listing now shows the test step started: verify-ci refuses."""
    gh = _shape(repo)
    ingest_ci(repo, 801, gh)
    gh.jobs[(802, 1)][0]["steps"] = real_steps(0, test="cancelled")
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("differs from GitHub" in p and "802" in p for p in probs), probs   # Y10 NEGATIVE
    gh.jobs[(802, 1)][0].pop("steps")                                  # now absent at GitHub
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert any("differs from GitHub" in p for p in probs), probs          # Y10 NEGATIVE


def test_probe_alternate_path_stage_on_a_carried_or_non_cancelled_entry(repo):
    """ALTERNATE PATH: CANCELLED written onto an entry that is not a cancelled job (a `failure` job with the
    cancelled-before-tests step list), or steps placed under another key: refused / a failure."""
    gh = _shape(repo, conclusion="failure")
    ingest_ci(repo, 801, gh)
    d = _record(repo)
    sh = next(x for x in d["ci_inventories"][0]["runs"] if x["run_id"] == 802)["attempts"][0]["shards"][0]
    sh["stage"] = "CANCELLED"
    _redigest(d["ci_inventories"][0])
    _write(repo, d)
    assert any("recorded stage CANCELLED" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])
    _not_done(repo.rows()["FR-XX-01"])                                   # Y10 NEGATIVE: alternate path
    gh2 = _shape(repo, absent=True)
    gh2.jobs[(802, 1)][0]["step_list"] = real_steps(0)                   # not GitHub's `steps` field
    ingest_ci(repo, 801, gh2)
    assert _entry(repo)["stage"] == "FAILED"
    _flaky(repo)
