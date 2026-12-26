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
