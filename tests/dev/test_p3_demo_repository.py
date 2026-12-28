"""S3.1.1: the two files the owner's test repository gets before its branch protection (candidates/phase3/demo-repository; `github` is `.github` there).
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
