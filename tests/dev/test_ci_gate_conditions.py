"""P0EV-02: a gate job that failed or was lost never lets a required check end "skipped" (GitHub counts a check skipped
by its job condition as passed). Reads the committed workflow and evaluates each job's condition itself."""
import json
import pathlib
import re
import subprocess

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
FLOW = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
JOBS = FLOW["jobs"]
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


# ---------------------------------------------------------------------------- P0C-01: which run reports a required check's name

def _value(text: str, github: dict, matrix: dict | None = None) -> str:
    """The text with its ${{ }} expressions evaluated as GitHub does for the operators ci.yml uses (&&, ||, !, ==, !=, format)."""
    def look(path: str):
        v = {"github": github, "matrix": matrix or {}}
        for k in path.split("."):
            v = v.get(k) if isinstance(v, dict) else None
        return v

    def one(m):
        parts = re.split(r"('[^']*')", m.group(1))
        for i in range(0, len(parts), 2):
            t = re.sub(r"\b(?:github|matrix)(?:\.[a-z_]+)+", lambda n: f" L({n.group(0)!r}) ", parts[i])
            parts[i] = re.sub(r"!(?!=)", " not ", t).replace("&&", " and ").replace("||", " or ")
        got = eval("".join(parts).strip(), {"__builtins__": {}, "L": look, "format": lambda f, *a: f.format(*a)})   # noqa: S307
        return {True: "true", False: "false", None: ""}.get(got, str(got)) if got is None or isinstance(got, bool) else str(got)
    return re.sub(r"\$\{\{(.*?)\}\}", one, text)


def _names(github: dict) -> set[str]:
    out = set()
    for job, spec in JOBS.items():
        shards = ((spec.get("strategy") or {}).get("matrix") or {}).get("shard") or [None]
        out |= {_value(spec.get("name", job), github, {"shard": s}) for s in shards}
    return out


PR = {"event_name": "pull_request", "base_ref": "main", "event": {"action": "synchronize"}}
RETARGETED = {**PR, "event": {"action": "edited", "changes": {"base": {"ref": {"from": "claude/other"}}}}}
RETITLED = {**PR, "event": {"action": "edited", "changes": {"title": {"from": "x"}}}}


def _required() -> set[str]:
    from asmh.evals.reviewers import REQUIRED_CHECKS
    return set(REQUIRED_CHECKS)


@pytest.mark.parametrize("github", [PR, RETARGETED], ids=["pushed", "retargeted"])
def test_a_pull_request_into_main_reports_every_required_check(github):
    assert _required() <= _names(github)


@pytest.mark.parametrize("github", [{"event_name": e, "base_ref": "", "event": {}} for e in ("push", "workflow_dispatch", "schedule")]
                         + [RETITLED], ids=["push", "dispatch", "schedule", "retitled"])
def test_no_other_run_reports_the_name_of_a_required_check(github):
    """A dispatch of ci.yml gave a second, green `baseline-integrity` at the same commit without the protected-path steps."""
    assert not _required() & _names(github)
    assert any(n.startswith("baseline-integrity [") for n in _names(github))


@pytest.mark.parametrize("base", ["governance/phase1-controls", "claude/other", "main2"])
def test_the_comparison_with_another_branch_is_no_comparison_with_main(base):
    names = _names({**PR, "base_ref": base})
    assert "baseline-integrity" not in names and f"baseline-integrity [into {base}]" in names
    assert {"python", "formal", "eval-corpus", "ajv-differential", "contract-validator"} <= names


def test_a_new_target_branch_is_checked_again_and_a_new_title_neither_runs_nor_cancels_anything(tmp_path):
    assert set(FLOW[True]["pull_request"]["types"]) == {"opened", "synchronize", "reopened", "edited"}
    group = FLOW["concurrency"]["group"]
    assert _value(group, {**PR, "head_ref": "claude/x"}) == _value(group, {**RETARGETED, "head_ref": "claude/x"})
    assert _value(group, {**RETITLED, "head_ref": "claude/x"}) != _value(group, {**PR, "head_ref": "claude/x"})
    step = JOBS["gate"]["steps"][0]
    for github, run in ((PR, "true"), (RETARGETED, "true"), (RETITLED, "false")):
        out = tmp_path / json.dumps(github)[-20:].replace("/", "_")
        out.write_text("")
        subprocess.run(["bash", "-e", "-c", step["run"]], check=True, capture_output=True,
                       env={"PATH": "/usr/bin:/bin", "GITHUB_OUTPUT": str(out), "EVENT": github["event_name"],
                            "TEXT_ONLY": _value(step["env"]["TEXT_ONLY"], github)})
        assert out.read_text() == f"run={run}\n"


def test_the_two_steps_that_compare_with_the_target_run_exactly_where_the_plain_name_is_given():
    steps = {s["name"]: s for s in JOBS["baseline-integrity"]["steps"] if "name" in s}
    compared = [s for s in steps.values() if "origin/" in str(s.get("run"))]
    assert len(compared) == 2 and all(s["if"] == "github.event_name == 'pull_request'" for s in compared)


def test_the_shard_reports_of_every_run_that_tests_the_head_are_still_read():
    import importlib
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    ex = importlib.import_module("requirement_execution")
    for e in ex.HEAD_EVENTS:
        assert ex.CI_JOB.fullmatch(_value(JOBS["python-shard"]["name"], {"event_name": e, "event": {}}, {"shard": 7})).group(1) == "7"
    assert not ex.CI_JOB.fullmatch("python-shard (7) [edited]")
