"""P0EV-02: a gate job that failed or was lost never lets a required check end "skipped" (GitHub counts a check skipped
by its job condition as passed). Reads the committed workflow and evaluates each job's condition itself."""
import json
import pathlib
import re
import subprocess
import tempfile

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
                 ("needs.gate.outputs.into", repr("main" if output else "")),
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

class _Text(str):
    """GitHub compares strings without case (V-VB-01)."""
    def __eq__(self, other):
        return str(self).casefold() == str(other).casefold() if isinstance(other, str) else False

    def __ne__(self, other):
        return not self == other
    __hash__ = str.__hash__


def _gate(github: dict) -> dict:
    """What the gate job really hands on for this event: its own script, run."""
    step = JOBS["gate"]["steps"][0]
    with tempfile.TemporaryDirectory(prefix="ci-gate-") as d:
        out = pathlib.Path(d) / "out"
        out.touch()
        # its own folder and home: a newer `gh` writes a state file (.local/state/gh), which must not land in the checkout
        subprocess.run(["bash", "-e", "-c", step["run"]], check=True, capture_output=True, cwd=d, env={
            "PATH": "/usr/bin:/bin", "HOME": d, "GITHUB_OUTPUT": str(out), "REPO": "o/r", "BRANCH": "b",
            **{k: _value(step["env"][k], github, gate={}) for k in ("EVENT", "BASE", "TEXT_ONLY")}})
        return dict(ln.split("=", 1) for ln in out.read_text().splitlines())


def _value(text: str, github: dict, matrix: dict | None = None, gate: dict | None = None) -> str:
    """The text with its ${{ }} expressions evaluated as GitHub does for the operators ci.yml uses (&&, ||, !, ==, !=, format)."""
    gate = _gate(github) if gate is None and "needs.gate" in text else gate

    def look(path: str):
        v = {"github": github, "matrix": matrix or {}, "needs": {"gate": {"outputs": gate or {}}}}
        for k in path.split("."):
            v = v.get(k) if isinstance(v, dict) else None
        return _Text(v) if isinstance(v, str) else v

    def one(m):
        parts = re.split(r"('[^']*')", m.group(1))
        for i in range(0, len(parts), 2):
            t = re.sub(r"\b(?:github|matrix|needs)(?:\.[a-z_]+)+", lambda n: f" L({n.group(0)!r}) ", parts[i])
            parts[i] = re.sub(r"!(?!=)", " not ", t).replace("&&", " and ").replace("||", " or ")
        got = eval("".join(parts).strip(), {"__builtins__": {}, "L": look, "format": lambda f, *a: f.format(*a)})   # noqa: S307
        return {True: "true", False: "false", None: ""}.get(got, str(got)) if got is None or isinstance(got, bool) else str(got)
    return re.sub(r"\$\{\{(.*?)\}\}", one, text)


def _names(github: dict, gate: dict | None = None) -> set[str]:
    out, gate = set(), _gate(github) if gate is None else gate
    for job, spec in JOBS.items():
        shards = ((spec.get("strategy") or {}).get("matrix") or {}).get("shard") or [None]
        out |= {_value(spec.get("name", job), github, {"shard": s}, gate) for s in shards}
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


@pytest.mark.parametrize("base", ["governance/phase1-controls", "claude/other", "main2", "Main", "MAIN", "$(echo main)", "main'"])
def test_a_pull_request_into_another_branch_reports_no_required_name(base):
    """V-VB-01: it tests the merge with that branch. GitHub's == takes `Main` for `main`, so the gate's shell decides."""
    names = _names({**PR, "base_ref": base})
    assert not {n.casefold() for n in names} & {n.casefold() for n in _required()}
    assert {f"{n} [into {base}]" for n in ("baseline-integrity", "python", "formal", "eval-corpus", "ajv-differential")} <= names


def test_a_run_whose_gate_was_lost_reports_no_required_name_and_still_runs_the_full_validator():
    assert not _required() & _names(PR, gate={}) and "python [gate failed]" in _names(PR, gate={})
    assert _runs("contract-validator-full", output="", needs_ok=False)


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
        assert f"run={run}\n" in out.read_text()


def test_the_two_steps_that_compare_with_the_target_run_exactly_where_the_plain_name_is_given():
    steps = {s["name"]: s for s in JOBS["baseline-integrity"]["steps"] if "name" in s}
    compared = [s for s in steps.values() if "origin/" in str(s.get("run"))]
    assert all("refs/remotes/origin/$BASE_BRANCH" in s["run"] and s["env"]["BASE_BRANCH"] == "${{ github.base_ref }}" for s in compared)
    assert len(compared) == 2 and all(s["if"] == "github.event_name == 'pull_request'" for s in compared)


def test_the_shard_reports_of_every_run_that_tests_the_head_are_still_read():
    import importlib
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    ex = importlib.import_module("requirement_execution")
    for e in ex.HEAD_EVENTS:
        assert ex.CI_JOB.fullmatch(_value(JOBS["python-shard"]["name"], {"event_name": e, "event": {}}, {"shard": 7}, {"into": e})).group(1) == "7"
    assert not ex.CI_JOB.fullmatch("python-shard (7) [edited]")


def test_no_workflow_and_no_check_tool_names_a_remote_branch_by_its_short_name():
    """V-VB-02: git takes a tag called origin/main, or origin/governance/phase1-controls, before the branch."""
    short = re.compile(r"(?<![\w/])origin/(?=[$\w{])")
    for f in [*(ROOT / ".github/workflows").glob("*.yml"), *(ROOT / "tools").glob("*.py"), *(ROOT / "tools").glob("*.sh")]:
        said = [ln for ln in f.read_text("utf-8").splitlines() if short.search(ln.split("#")[0])]
        assert said == [], (f.name, said)
