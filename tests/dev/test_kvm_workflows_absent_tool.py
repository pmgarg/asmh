"""P0EV-11: a KVM workflow whose test or tool is not on the commit fails; a green tick always means that it ran."""
import pathlib
import subprocess

import pytest
import yaml

WF = pathlib.Path(__file__).resolve().parents[2] / ".github/workflows"
GUARDED = {p.name: s["run"] for p in sorted(WF.glob("*.yml")) for j in yaml.safe_load(p.read_text())["jobs"].values()
           for s in j.get("steps", []) if s.get("id") == "tool"}


def test_the_guarded_workflows_are_known():
    assert set(GUARDED) == {"kvm-dep-mediation.yml", "kvm-eval-trial.yml", "kvm-pf01-reference.yml",
                            "kvm-role-sandbox.yml", "kvm-verify-executor.yml"}


@pytest.mark.parametrize("name", sorted(GUARDED))
def test_an_absent_tool_fails_the_job_and_a_present_one_runs_it(name, tmp_path):
    def run(cwd):
        out = tmp_path / "out"
        out.write_text("")
        r = subprocess.run(["bash", "-e", "-c", GUARDED[name]], cwd=cwd, env={"GITHUB_OUTPUT": str(out), "PATH": "/usr/bin:/bin"},
                           capture_output=True, text=True)
        return r.returncode, out.read_text()
    empty = tmp_path / "empty"
    empty.mkdir()
    assert run(empty) == (1, "")
    assert run(WF.parents[1]) == (0, "present=true\n")
