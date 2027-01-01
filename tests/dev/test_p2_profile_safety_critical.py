"""CR-0062 (LLD C08.3): the active profile of a project marks single components safety-critical, and a change to one runs the full suite.
Builder tests on the composed phase 2 plane; the profile is a packaged bundle the test makes from the shipped cpp-native one."""
from __future__ import annotations

import json
import shutil

import pytest
import yaml

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest
from asmh.gates.api import builtin_bundle_path, read_bundle
import asmh.gates.api as gates
from tests.dev.repo_fixture import git
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_repo import VM, baseline, world  # noqa: F401


def bundle(dest, marks):
    shutil.copytree(builtin_bundle_path("cpp-native"), dest)
    d = json.loads((dest / "profile.json").read_text())
    d["safety_critical_components"] = marks
    (dest / "profile.json").write_text(json.dumps(d))
    man = yaml.safe_load((dest / "bundle.yaml").read_text())
    man["files"]["profile.json"] = bytes_digest((dest / "profile.json").read_bytes())
    (dest / "bundle.yaml").write_text(yaml.safe_dump(man))
    return dest


def scope(world, monkeypatch, path):  # noqa: F811
    """The scope a one-file change (app/calc.py) gets, in a LOW or MEDIUM project whose active profile is the bundle at `path`."""
    p, repo, c1, plane = world
    real = p.cp.active_profiles
    monkeypatch.setattr(p.cp, "active_profiles", lambda v, pid: ("cpp-native",) if path else real(v, pid))
    if path:
        monkeypatch.setattr(gates, "builtin_bundle_path", lambda n: path)
    ru = plane(VM()).repository
    baseline(p, repo, c1, 1)
    ru.step(p.prj)
    (repo / "app/calc.py").write_text("def add(a, b):\n    return b + a\n")
    git(repo, "commit", "-qam", "candidate")
    with p.store.read() as u:
        project = u.projections.get("project", p.prj)
    assert project.data["risk_class"] in ("LOW", "MEDIUM")
    assert ru.safety_critical_of("prj_unknown") == ("*",)              # no class: every component, whatever the profile marks
    rep, _comps, why = ru.impact_of("tsk_1", git(repo, "rev-parse", "HEAD"), repo)
    return (rep or {}).get("verification_scope"), why


@pytest.mark.parametrize("marks, want", [
    (None, "EXPANDED"), (["app"], "FULL_SUITE"), (["*"], "FULL_SUITE"), (["."], "EXPANDED"), (["aap"], "FULL_SUITE")],
    ids=["no-profile", "marked", "all", "another-component", "a-name-that-is-no-component"])
def test_a_marked_component_runs_the_full_suite(world, tmp_path, monkeypatch, marks, want):  # noqa: F811
    path = bundle(tmp_path / "bundle", marks) if marks else None
    assert scope(world, monkeypatch, path) == (want, None)


@pytest.mark.parametrize("left", ["pay/README.md", "pay/__init__.py", "pay/settings.json", "pay/Dockerfile", "pay/py.typed",
                                  "pay/requirements.txt", "pay/schema.sql", "pay/tests/test_old.py", "pay/test_old.py", "pay/logo.svg"])
def test_a_renamed_mark_is_not_kept_by_a_file_left_under_the_old_name(world, tmp_path, monkeypatch, left):  # noqa: F811   (review 4, A3)
    repo = world[1]
    (repo / left).parent.mkdir(parents=True)
    (repo / left).write_text("def test_x():\n    assert 1\n" if "test_" in left else "{}\n" if left.endswith("json") else "" if left.endswith((".py", ".typed")) else "moved to app\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "moved")
    assert scope((world[0], repo, git(repo, "rev-parse", "HEAD"), world[3]), monkeypatch, bundle(tmp_path / "bundle", ["pay"])) == ("FULL_SUITE", None)


def test_an_altered_bundle_refuses_the_report(world, tmp_path, monkeypatch):  # noqa: F811
    path = bundle(tmp_path / "bundle", ["app"])
    (path / "profile.json").write_text((path / "profile.json").read_text().replace('["app"]', '["tests"]'))
    got, why = scope(world, monkeypatch, path)
    assert got is None and "digest mismatch" in why                       # no report: the candidate gets the full suite


@pytest.mark.parametrize("marks", [[], ["app", "app"], ["/app"], ["app/"], ["a b"], "app", [1]])
def test_a_mark_that_is_no_component_name_is_no_profile(tmp_path, marks):
    with pytest.raises((ValidationError, PolicyDenied)):
        read_bundle(bundle(tmp_path / "bundle", marks))
    assert read_bundle(bundle(tmp_path / "good", ["app/core", "*"])).definition["safety_critical_components"]


def test_the_shipped_profiles_mark_nothing():
    for n in ("cpp-native", "web-saas"):
        assert "safety_critical_components" not in read_bundle(builtin_bundle_path(n)).definition
