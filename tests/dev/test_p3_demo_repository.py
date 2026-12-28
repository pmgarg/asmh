"""S3.1.1: the files the owner's test repository gets (candidates/phase3/demo-repository; `github` is `.github` there).
The adapter reads the CODEOWNERS file, and the required check says PASS only when tests of the product ran and passed."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

from asmh.api import code_owners

HERE = Path(__file__).resolve().parents[2] / "candidates" / "phase3" / "demo-repository" / "github"
FLOW = yaml.safe_load((HERE / "workflows" / "product-tests.yml").read_text())
(JOB,) = FLOW["jobs"].values()


def test_every_path_belongs_to_the_owner():
    text = (HERE / "CODEOWNERS").read_bytes()
    owners = code_owners.read(lambda path: text if path == ".github/CODEOWNERS" else None)
    assert not owners.problems
    assert {tuple(owners.owners_of(p)) for p in ("README.md", "src/a/b.py", ".github/workflows/product-tests.yml")} == {("@pmgarg",)}


def test_the_workflow_may_only_read_and_its_actions_are_pinned():
    on = FLOW[True]                                         # YAML 1.1 reads the key `on` as true
    assert set(on) == {"pull_request", "push"}              # never pull_request_target: it would run a stranger's code with rights
    assert FLOW["permissions"] == {"contents": "read"} and "permissions" not in JOB
    for step in JOB["steps"]:
        if "uses" in step:
            assert len(step["uses"].split("@")[1]) == 40
            assert step["with"]["persist-credentials"] is False
        assert "secrets." not in str(step)
    assert JOB["name"] == "product-tests"                   # the name the branch protection and HostConfig.required_checks use


@pytest.mark.parametrize("files, passes, says", [
    ({"README.md": "x"}, False, "has no tests that this check can run"),
    ({"build.sh": "exit 3\n", "test_a.py": ""}, False, ""),
    ({"build.sh": "echo built > out\n", "test_a.py": "PY"}, True, "pytest ran"),
    ({"test_a.py": "PY-FAILS"}, False, "pytest ran"),
    ({"package.json": "{}"}, True, "npm test ran"),
    ({"package.json": "FAILS"}, False, "npm test ran"),
])
def test_the_check_passes_only_when_tests_ran_and_passed(tmp_path, files, passes, says):
    """The workflow's own script; npm and the virtual environment are stand-ins, so this shows its decisions, not GitHub's runner."""
    tree, tools, temp = tmp_path / "tree", tmp_path / "bin", tmp_path / "temp"
    for d in (tree, tools, temp):
        d.mkdir()
    for name, text in files.items():
        (tree / name).write_text(text)
    stand_ins = {
        "npm": 'if [ "$1" = test ]; then echo "npm test ran"; ! grep -q FAILS package.json; fi\n',
        "python3": 'mkdir -p "$3/bin"; : > "$3/bin/activate"\n',
        "pip": "exit 0\n",
        "python": 'echo "pytest ran"; ! grep -q FAILS test_a.py\n',
    }
    for name, text in stand_ins.items():
        (tools / name).write_text("#!/bin/sh\n" + text)
        (tools / name).chmod(0o755)
    (script,) = [s["run"] for s in JOB["steps"] if "run" in s]
    r = subprocess.run(["bash", "-c", script], cwd=tree, capture_output=True, text=True, timeout=30,
                       env={"PATH": f"{tools}:{os.environ['PATH']}", "RUNNER_TEMP": str(temp)})
    assert (r.returncode == 0) is passes, r.stdout + r.stderr
    assert says in r.stdout


# ------------------------------------------------------------------------------------------------ the run of the whole path, on a machine of GitHub
RUN = yaml.safe_load((HERE / "workflows" / "path-run.yml").read_text())
KEY_STEP = "The key into its file"


def test_only_a_person_starts_the_path_run_and_only_an_approved_job_from_main_names_the_key():
    assert set(RUN[True]) == {"workflow_dispatch"}           # no push, no pull request: the harness writes both, with code of agents
    assert RUN["permissions"] == {"contents": "read"} and not any("permissions" in j for j in RUN["jobs"].values())
    real, rehearsal = RUN["jobs"]["real"], RUN["jobs"]["rehearsal"]
    assert real["environment"] == "path-run" and "refs/heads/main" in real["if"] and "environment" not in rehearsal
    assert [x["name"] for j in RUN["jobs"].values() for x in j["steps"] if "secrets." in str(x) or "github.token" in str(x)] == [KEY_STEP]
    assert "secrets." not in str(FLOW)


def test_the_path_run_takes_only_pinned_code_of_the_shared_branch():
    for job in RUN["jobs"].values():
        assert [x.get("name", x.get("uses", "").split("@")[0]) for x in job["steps"][:4]] == [
            "The commit is a full id", "actions/checkout", "The commit is on the shared branch of asmh", "astral-sh/setup-uv"]
        assert all(len(x["uses"].split("@")[1]) == 40 for x in job["steps"] if "uses" in x)
        assert job["steps"][1]["with"]["persist-credentials"] is False
    check = RUN["jobs"]["real"]["steps"][0]["run"]
    for commit, ok in (("a" * 40, True), ("main", False), ("a" * 39, False), ("a" * 40 + "\nx", False), ("", False)):
        assert (subprocess.run(["bash", "-e", "-c", check], env={"PATH": "/usr/bin:/bin", "COMMIT": commit}).returncode == 0) is ok, commit


def test_the_key_goes_into_a_closed_file_and_is_taken_away_also_after_a_failure(tmp_path):
    steps = {x.get("name"): x for x in RUN["jobs"]["real"]["steps"]}
    false_key, env = "-----BEGIN FALSE KEY-----\nplanted\n-----END FALSE KEY-----", {"PATH": "/usr/bin:/bin", "RUNNER_TEMP": str(tmp_path)}

    def go(name, **more):
        return subprocess.run(["bash", "-e", "-c", steps[name]["run"]], env={**env, **more}, capture_output=True, text=True)
    r = go(KEY_STEP, APP_KEY=false_key)
    at = tmp_path / "app-key" / "app.pem"
    assert r.returncode == 0 and r.stdout + r.stderr == "" and at.read_text() == false_key + "\n"
    assert at.stat().st_mode & 0o777 == 0o600 and at.parent.stat().st_mode & 0o777 == 0o700
    assert steps["The key is taken away"]["if"] == "always()" and go("The key is taken away").returncode == 0 and not at.parent.exists()
    assert go(KEY_STEP, APP_KEY="").returncode == 1
    assert not any("upload" in str(x.get("uses")) for x in steps.values())


def test_the_job_with_the_key_takes_nothing_from_a_cache():
    uv = [s for s in RUN["jobs"]["real"]["steps"] if s.get("uses", "").startswith("astral-sh/setup-uv@")]
    assert uv and all(s["with"]["enable-cache"] is False for s in uv)
    assert not [s for s in RUN["jobs"]["real"]["steps"] if s.get("uses", "").startswith("actions/cache")]
