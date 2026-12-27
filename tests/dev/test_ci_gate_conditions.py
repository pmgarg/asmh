"""P0EV-02: a gate job that failed or was lost never lets a required check end "skipped" (GitHub counts a check skipped
by its job condition as passed). Reads the committed workflow and evaluates each job's condition itself."""
import pathlib

import pytest
import yaml

JOBS = yaml.safe_load((pathlib.Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml").read_text())["jobs"]
GATED = sorted(j for j in JOBS if j != "gate")


def _runs(job: str, *, output: str, cancelled: bool = False, needs_ok: bool = True) -> bool:
    """The job condition for a pull request into main, with the gate's output as given."""
    cond = str(JOBS[job]["if"]).strip().removeprefix("${{").removesuffix("}}")
    if not any(f in cond for f in ("always()", "cancelled()", "failure()")) and not needs_ok:
        return False                                      # the implicit success() of a condition without a status check
    for a, b in (("always()", "True"), ("!cancelled()", str(not cancelled)), ("needs.gate.outputs.run", repr(output)),
                 ("github.event_name", "'pull_request'"), ("github.base_ref", "'main'"),
                 ("github.ref", "'refs/pull/1/merge'"), ("&&", " and "), ("||", " or ")):
        cond = cond.replace(a, b)
    return bool(eval(cond, {"__builtins__": {}}))         # noqa: S307 - the repository's own workflow text


def test_every_job_waits_for_the_gate():
    assert GATED and all("gate" in ([n] if isinstance(n := JOBS[j]["needs"], str) else n) for j in GATED)


@pytest.mark.parametrize("job", GATED)
def test_only_an_explicit_false_skips_a_check(job):
    assert _runs(job, output="true")
    assert not _runs(job, output="false", needs_ok=False)
    assert _runs(job, output="", needs_ok=False)          # the gate job failed or its runner was lost


def test_a_cancelled_run_stops_the_work_but_never_leaves_the_python_check_skipped():
    assert _runs("python", output="", cancelled=True, needs_ok=False)
    assert JOBS["python"]["steps"][0]["run"] == 'test "$RESULT" = success'
    assert not any(_runs(j, output="true", cancelled=True, needs_ok=False) for j in GATED if j != "python")


def _name(job: str, event: str) -> str:
    """The check name GitHub shows for a run of ``event``: the committed expression, evaluated."""
    cond = str(JOBS[job]["name"]).strip().removeprefix("${{").removesuffix("}}")
    for a, b in (("github.event_name", repr(event)), ("matrix.shard", "3"), ("&&", " and "), ("||", " or ")):
        cond = cond.replace(a, b)
    return str(eval(cond, {"__builtins__": {}, "format": lambda t, *a: t.format(*a)}))        # noqa: S307 - as above


def test_only_a_pull_request_s_run_reports_the_names_of_the_required_checks():
    """P0C-01: a dispatch on the same commit skips the comparison with the base branch, and its green `baseline-integrity` stood
    beside the red one of the pull request."""
    from asmh.evals.reviewers import REQUIRED_CHECKS
    names = {_name(j, "pull_request") for j in GATED}
    assert {n.replace("(3)", "") for n in REQUIRED_CHECKS if "(" not in n or "(3)" in n} == {
        n.replace("(3)", "") for n in names if not n.startswith("python-shard")}
    for event in ("push", "workflow_dispatch", "schedule"):
        assert not {_name(j, event) for j in GATED} & set(REQUIRED_CHECKS)
        assert _name("python", event) == f"python [{event}]"


def test_the_evidence_reader_knows_the_shards_of_every_event():
    import sys
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "tools"))
    import requirement_execution as RE
    for event in ("pull_request", "push", "workflow_dispatch", "schedule"):
        assert RE.CI_JOB.fullmatch(_name("python-shard", event)).group(1) == "3"
    assert not RE.CI_JOB.fullmatch("python-shard (3) [x] y")
